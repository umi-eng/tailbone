use crate::config::Auth;
use crate::config::ClientConfig;
use crate::config::ControlUrl;
use crate::h2_client::H2Client;
use crate::h2_client::H2Error;
use crate::noise_stream::NoiseStream;
use crate::noise_stream::PrefetchStream;
use crate::noise_stream::StreamError;
use core::fmt::Write as _;
use core::net::SocketAddr;
use embedded_io_async::Read as _;
use embedded_io_async::Write as _;
use tailbone_proto::CollectSink;
use tailbone_proto::MachinePublic;
use tailbone_proto::MapSink;
use tailbone_proto::MapStreamParser;
use tailbone_proto::MapUpdate;
use tailbone_proto::TcpConnector;
use tailbone_proto::TcpStream;
use tailbone_proto::control::ControlError;
use tailbone_proto::control::MapParams;
use tailbone_proto::control::RegisterParams;
use tailbone_proto::control::RegisterResponse;
use tailbone_proto::control::decode_chunked;
use tailbone_proto::control::encode_map_request;
use tailbone_proto::control::encode_register_request;
use tailbone_proto::control::find_http_head_end;
use tailbone_proto::control::is_chunked_encoding;
use tailbone_proto::control::parse_content_length;
use tailbone_proto::control::parse_http_status_line;
use tailbone_proto::control::parse_register_response;
use tailbone_proto::control::parse_server_key_response;
use tailbone_proto::noise::HANDSHAKE_HEADER_NAME;
use tailbone_proto::noise::HandshakeClient;
use tailbone_proto::noise::NoiseError;
use tailbone_proto::noise::RESPONSE_SIZE;
use tailbone_proto::noise::UPGRADE_HEADER_VALUE;
use tailbone_proto::noise::base64_encode;
use wg_proto::Crypto;
use wg_proto::Random;

#[derive(Debug)]
pub enum ControlClientError<CE, SE> {
    InvalidUrl,
    Connect(CE),
    Io(SE),
    Eof,
    Noise(NoiseError),
    H2(H2Error<SE>),
    Protocol(ControlError),
    UpgradeFailed(u16),
    BufferTooSmall,
}

impl<CE, SE> From<NoiseError> for ControlClientError<CE, SE> {
    fn from(e: NoiseError) -> Self {
        Self::Noise(e)
    }
}

impl<CE, SE> From<ControlError> for ControlClientError<CE, SE> {
    fn from(e: ControlError) -> Self {
        Self::Protocol(e)
    }
}

impl<CE, SE> From<H2Error<SE>> for ControlClientError<CE, SE> {
    fn from(e: H2Error<SE>) -> Self {
        Self::H2(e)
    }
}

impl<CE, SE> From<StreamError<SE>> for ControlClientError<CE, SE> {
    fn from(e: StreamError<SE>) -> Self {
        match e {
            StreamError::Io(io) => Self::Io(io),
            StreamError::Eof => Self::Eof,
            StreamError::Noise(n) => Self::Noise(n),
        }
    }
}

pub async fn fetch_server_key<Conn: TcpConnector>(
    connector: &mut Conn,
    url: ControlUrl<'_>,
    capability_version: u16,
) -> Result<
    MachinePublic,
    ControlClientError<Conn::Error, <Conn::Stream as embedded_io_async::ErrorType>::Error>,
> {
    let mut stream = connector
        .connect(url.host, url.port, url.tls)
        .await
        .map_err(ControlClientError::Connect)?;

    let mut host_hdr = heapless::String::<80>::new();
    let is_default_port = (url.tls && url.port == 443) || (!url.tls && url.port == 80);
    if is_default_port {
        let _ = host_hdr.push_str(url.host);
    } else {
        let _ = write!(host_hdr, "{}:{}", url.host, url.port);
    }

    let mut req = heapless::String::<256>::new();
    let _ = write!(
        req,
        "GET /key?v={capability_version} HTTP/1.1\r\nHost: {host_hdr}\r\nConnection: close\r\n\r\n"
    );
    write_all_raw(&mut stream, req.as_bytes()).await?;
    stream.flush().await.map_err(ControlClientError::Io)?;

    let mut buf = [0u8; 2048];
    let mut total = 0usize;
    let head_end = loop {
        if total >= buf.len() {
            return Err(ControlClientError::BufferTooSmall);
        }
        let n = stream.read(&mut buf[total..]).await.map_err(ControlClientError::Io)?;
        if n == 0 {
            return Err(ControlClientError::Eof);
        }
        total += n;
        if let Some(end) = find_http_head_end(&buf[..total]) {
            break end;
        }
    };

    let head = &buf[..head_end];
    let status =
        parse_http_status_line(head).ok_or(ControlClientError::Protocol(ControlError::BadHttp))?;
    if status != 200 {
        return Err(ControlClientError::Protocol(ControlError::HttpStatus(status)));
    }

    let content_len = parse_content_length(head);
    let chunked = is_chunked_encoding(head);

    loop {
        let body_len = total - head_end;
        if let Some(cl) = content_len
            && body_len >= cl
        {
            return Ok(parse_server_key_response(&buf[head_end..head_end + cl])?);
        }
        if chunked {
            let mut decoded = [0u8; 1024];
            if let Some(dlen) = decode_chunked(&buf[head_end..total], &mut decoded) {
                return Ok(parse_server_key_response(&decoded[..dlen])?);
            }
        }
        if total >= buf.len() {
            return Err(ControlClientError::BufferTooSmall);
        }
        let n = stream.read(&mut buf[total..]).await.map_err(ControlClientError::Io)?;
        if n == 0 {
            if chunked {
                let mut decoded = [0u8; 1024];
                if let Some(dlen) = decode_chunked(&buf[head_end..total], &mut decoded) {
                    return Ok(parse_server_key_response(&decoded[..dlen])?);
                }
            }
            return Ok(parse_server_key_response(&buf[head_end..total])?);
        }
        total += n;
    }
}

pub struct ControlClient<S: TcpStream, C: Crypto> {
    h2: H2Client<S, C>,
    authority: heapless::String<64>,
}

impl<S: TcpStream, C: Crypto> ControlClient<S, C> {
    pub async fn connect<Conn>(
        connector: &mut Conn,
        crypto: C,
        rng: &mut impl Random,
        cfg: &ClientConfig<'_>,
    ) -> Result<Self, ControlClientError<Conn::Error, S::Error>>
    where
        Conn: TcpConnector<Stream = S>,
    {
        // The connect future is large (~29 KiB on constrained targets, dominated
        // by the TLS handshake future). Box it when `alloc` is available so it
        // does not inflate every future that awaits a connection.
        #[cfg(feature = "alloc")]
        {
            alloc::boxed::Box::pin(Self::connect_inner::<Conn>(connector, crypto, rng, cfg)).await
        }
        #[cfg(not(feature = "alloc"))]
        {
            Self::connect_inner::<Conn>(connector, crypto, rng, cfg).await
        }
    }

    async fn connect_inner<Conn>(
        connector: &mut Conn,
        mut crypto: C,
        rng: &mut impl Random,
        cfg: &ClientConfig<'_>,
    ) -> Result<Self, ControlClientError<Conn::Error, S::Error>>
    where
        Conn: TcpConnector<Stream = S>,
    {
        let url = ControlUrl::parse(cfg.control_url).ok_or(ControlClientError::InvalidUrl)?;
        let server_key = match cfg.server_key {
            Some(k) => k,
            None => fetch_server_key(connector, url, cfg.capability_version).await?,
        };

        let (hs, init_bytes) = HandshakeClient::initiate(
            &mut crypto,
            rng,
            cfg.machine_key.clone(),
            server_key,
            cfg.capability_version,
        )?;
        let mut b64_buf = [0u8; 160];
        let b64 =
            base64_encode(&init_bytes, &mut b64_buf).ok_or(ControlClientError::BufferTooSmall)?;

        let mut stream = connector
            .connect(url.host, url.port, url.tls)
            .await
            .map_err(ControlClientError::Connect)?;

        let mut authority = heapless::String::<80>::new();
        let is_default_port = (url.tls && url.port == 443) || (!url.tls && url.port == 80);
        if is_default_port {
            let _ = authority.push_str(url.host);
        } else {
            let _ = write!(authority, "{}:{}", url.host, url.port);
        }

        let mut req = heapless::String::<512>::new();
        let _ = write!(
            req,
            "POST /ts2021 HTTP/1.1\r\nHost: {authority}\r\nUpgrade: {UPGRADE_HEADER_VALUE}\r\nConnection: upgrade\r\n{HANDSHAKE_HEADER_NAME}: {b64}\r\nContent-Length: 0\r\n\r\n"
        );
        write_all_raw(&mut stream, req.as_bytes()).await?;
        stream.flush().await.map_err(ControlClientError::Io)?;

        let mut head_buf = [0u8; 1024];
        let mut total = 0usize;
        let head_end = loop {
            if total >= head_buf.len() {
                return Err(ControlClientError::BufferTooSmall);
            }
            let n = stream.read(&mut head_buf[total..]).await.map_err(ControlClientError::Io)?;
            if n == 0 {
                return Err(ControlClientError::Eof);
            }
            total += n;
            if let Some(end) = find_http_head_end(&head_buf[..total]) {
                break end;
            }
        };

        let status = parse_http_status_line(&head_buf[..head_end])
            .ok_or(ControlClientError::Protocol(ControlError::BadHttp))?;
        if status != 101 {
            return Err(ControlClientError::UpgradeFailed(status));
        }

        let mut prefetch = PrefetchStream::<S, 512>::new(stream, &head_buf[head_end..total]);
        let mut resp_bytes = [0u8; RESPONSE_SIZE];
        prefetch.read_exact(&mut resp_bytes).await?;

        let session = hs.finish(&mut crypto, &resp_bytes)?;
        let noise = NoiseStream::new(prefetch, crypto, session);
        let h2 = H2Client::connect(noise).await?;

        let mut auth_short = heapless::String::new();
        let _ = auth_short.push_str(&authority);
        Ok(Self { h2, authority: auth_short })
    }

    pub async fn register<CE>(
        &mut self,
        cfg: &ClientConfig<'_>,
        crypto: &mut impl Crypto,
        followup: Option<&str>,
    ) -> Result<RegisterResponse, ControlClientError<CE, S::Error>> {
        let mut req_buf = [0u8; 512];
        let auth_key = match cfg.auth {
            Auth::PreAuthKey(k) if followup.is_none() => Some(k),
            _ => None,
        };
        let req_len = encode_register_request(
            &RegisterParams {
                version: cfg.capability_version,
                node_key: cfg.node_key.public(crypto),
                auth_key,
                followup,
                hostname: cfg.hostname,
                os: cfg.os,
                os_version: cfg.os_version,
                ipn_version: cfg.ipn_version,
                ephemeral: cfg.ephemeral,
                peerapi_port: cfg.peerapi_port,
                peerapi_ipv6: cfg.peerapi_ipv6,
            },
            &mut req_buf,
        )?;

        let mut resp_buf = [0u8; 2048];
        let (status, resp_len) = self
            .h2
            .post_json(&self.authority, "/machine/register", &req_buf[..req_len], &mut resp_buf)
            .await?;
        if status != 200 {
            return Err(ControlClientError::Protocol(ControlError::HttpStatus(status)));
        }
        Ok(parse_register_response(&resp_buf[..resp_len])?)
    }

    pub async fn start_map_poll<CE>(
        &mut self,
        cfg: &ClientConfig<'_>,
        crypto: &mut impl Crypto,
        endpoints: &[SocketAddr],
        preferred_derp: u16,
    ) -> Result<u32, ControlClientError<CE, S::Error>> {
        let mut req_buf = [0u8; 1024];
        let req_len = encode_map_request(
            &MapParams {
                version: cfg.capability_version,
                node_key: cfg.node_key.public(crypto),
                disco_key: cfg.disco_key.public(crypto),
                endpoints,
                stream: true,
                omit_peers: false,
                read_only: false,
                hostname: cfg.hostname,
                os: cfg.os,
                os_version: cfg.os_version,
                ipn_version: cfg.ipn_version,
                preferred_derp,
                peerapi_port: cfg.peerapi_port,
                peerapi_ipv6: cfg.peerapi_ipv6,
            },
            &mut req_buf,
        )?;
        Ok(self.h2.open_map_stream(&self.authority, "/machine/map", &req_buf[..req_len]).await?)
    }

    pub async fn send_endpoint_update<CE>(
        &mut self,
        cfg: &ClientConfig<'_>,
        crypto: &mut impl Crypto,
        endpoints: &[SocketAddr],
        preferred_derp: u16,
    ) -> Result<(), ControlClientError<CE, S::Error>> {
        let mut req_buf = [0u8; 1024];
        let req_len = encode_map_request(
            &MapParams {
                version: cfg.capability_version,
                node_key: cfg.node_key.public(crypto),
                disco_key: cfg.disco_key.public(crypto),
                endpoints,
                stream: false,
                omit_peers: true,
                read_only: false,
                hostname: cfg.hostname,
                os: cfg.os,
                os_version: cfg.os_version,
                ipn_version: cfg.ipn_version,
                preferred_derp,
                peerapi_port: cfg.peerapi_port,
                peerapi_ipv6: cfg.peerapi_ipv6,
            },
            &mut req_buf,
        )?;
        let _ =
            self.h2.send_lite_request(&self.authority, "/machine/map", &req_buf[..req_len]).await?;
        Ok(())
    }

    pub async fn send_endpoint_update_raw<CE>(
        &mut self,
        body: &[u8],
    ) -> Result<(), ControlClientError<CE, S::Error>> {
        let _ = self.h2.send_lite_request(&self.authority, "/machine/map", body).await?;
        Ok(())
    }

    /// Streams the next map response from the control stream into `sink`.
    ///
    /// `parser` and `sink` must outlive any individual call because the future
    /// is cancel-safe: partial JSON state and accumulated sink output survive
    /// cancellation (e.g. an unrelated wake-up in a `select`) and resume on the
    /// next call.
    pub async fn next_map_into<
        CE,
        const MAX_PEERS: usize,
        const MAX_IPS: usize,
        const MAX_EPS: usize,
        const MAX_REGIONS: usize,
    >(
        &mut self,
        parser: &mut MapStreamParser<MAX_PEERS, MAX_IPS, MAX_EPS, MAX_REGIONS>,
        sink: &mut impl MapSink<MAX_IPS, MAX_EPS, MAX_REGIONS>,
    ) -> Result<(), ControlClientError<CE, S::Error>> {
        self.h2.read_map_frame_chunks(|chunk| parser.feed(chunk, sink)).await?;
        parser.finish_frame().map_err(ControlError::from)?;
        Ok(())
    }

    pub async fn next_map_update<
        CE,
        const MAX_PEERS: usize,
        const MAX_IPS: usize,
        const MAX_EPS: usize,
        const MAX_REGIONS: usize,
    >(
        &mut self,
        parser: &mut MapStreamParser<MAX_PEERS, MAX_IPS, MAX_EPS, MAX_REGIONS>,
        sink: &mut CollectSink<MAX_PEERS, MAX_IPS, MAX_EPS, MAX_REGIONS>,
    ) -> Result<MapUpdate<MAX_PEERS, MAX_IPS, MAX_EPS, MAX_REGIONS>, ControlClientError<CE, S::Error>>
    {
        self.next_map_into::<CE, MAX_PEERS, MAX_IPS, MAX_EPS, MAX_REGIONS>(parser, sink).await?;
        Ok(core::mem::take(&mut sink.update))
    }
}

async fn write_all_raw<S: TcpStream, CE>(
    stream: &mut S,
    mut src: &[u8],
) -> Result<(), ControlClientError<CE, S::Error>> {
    while !src.is_empty() {
        let n = stream.write(src).await.map_err(ControlClientError::Io)?;
        if n == 0 {
            return Err(ControlClientError::Eof);
        }
        src = &src[n..];
    }
    Ok(())
}
