use crate::noise_stream::PrefetchStream;
use crate::noise_stream::StreamError;
use tailbone_proto::NodePrivate;
use tailbone_proto::NodePublic;
use tailbone_proto::TcpConnector;
use tailbone_proto::TcpStream;
use tailbone_proto::control::find_http_head_end;
use tailbone_proto::control::parse_http_status_line;
use tailbone_proto::derp;
use tailbone_proto::derp::DerpError;
use tailbone_proto::derp::FRAME_HEADER_LEN;
use tailbone_proto::derp::FRAME_KEEP_ALIVE;
use tailbone_proto::derp::FRAME_PEER_GONE;
use tailbone_proto::derp::FRAME_PING;
use tailbone_proto::derp::FRAME_RECV_PACKET;
use tailbone_proto::derp::FRAME_RESTARTING;
use tailbone_proto::derp::FRAME_SERVER_INFO;
use tailbone_proto::derp::FRAME_SERVER_KEY;
use wg_proto::Crypto;
use wg_proto::Random;

#[derive(Debug)]
pub enum DerpClientError<CE, SE> {
    Connect(CE),
    Io(SE),
    Eof,
    Protocol(DerpError),
    BufferTooSmall,
}

impl<CE, SE> From<DerpError> for DerpClientError<CE, SE> {
    fn from(e: DerpError) -> Self {
        Self::Protocol(e)
    }
}

impl<CE, SE> From<StreamError<SE>> for DerpClientError<CE, SE> {
    fn from(e: StreamError<SE>) -> Self {
        match e {
            StreamError::Io(io) => Self::Io(io),
            StreamError::Eof => Self::Eof,
            StreamError::Noise(_) => Self::Protocol(DerpError::BadGreeting),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DerpEvent {
    Packet { src: NodePublic, len: usize },
    PeerGone(NodePublic),
    KeepAlive,
    Restarting,
    Other,
}

pub struct DerpClient<S: TcpStream, const RX_BUF: usize = 2048> {
    io: PrefetchStream<S, 512>,
    region_id: u16,
    raw_buf: [u8; RX_BUF],
    raw_len: usize,
    discard_rem: usize,
}

impl<S: TcpStream, const RX_BUF: usize> DerpClient<S, RX_BUF> {
    #[allow(clippy::too_many_arguments)]
    pub async fn connect<Conn, C: Crypto>(
        connector: &mut Conn,
        crypto: &mut C,
        rng: &mut impl Random,
        region_id: u16,
        host: &str,
        port: u16,
        tls: bool,
        node_priv: &NodePrivate,
    ) -> Result<Self, DerpClientError<Conn::Error, S::Error>>
    where
        Conn: TcpConnector<Stream = S>,
    {
        let mut stream =
            connector.connect(host, port, tls).await.map_err(DerpClientError::Connect)?;

        let mut req_buf = [0u8; 256];
        let req_len = derp::write_upgrade_request(host, &mut req_buf)
            .ok_or(DerpClientError::BufferTooSmall)?;
        write_all_raw(&mut stream, &req_buf[..req_len]).await?;
        stream.flush().await.map_err(DerpClientError::Io)?;

        let mut head_buf = [0u8; 1024];
        let mut total = 0usize;
        let head_end = loop {
            if total >= head_buf.len() {
                return Err(DerpClientError::BufferTooSmall);
            }
            let n = stream.read(&mut head_buf[total..]).await.map_err(DerpClientError::Io)?;
            if n == 0 {
                return Err(DerpClientError::Eof);
            }
            total += n;
            if let Some(end) = find_http_head_end(&head_buf[..total]) {
                break end;
            }
        };

        let status = parse_http_status_line(&head_buf[..head_end])
            .ok_or(DerpClientError::Protocol(DerpError::BadHttpResponse))?;
        if status != 101 {
            return Err(DerpClientError::Protocol(DerpError::UpgradeFailed(status)));
        }

        let mut io = PrefetchStream::<S, 512>::new(stream, &head_buf[head_end..total]);

        // 1. Read FrameServerKey.
        let mut fh = [0u8; FRAME_HEADER_LEN];
        io.read_exact(&mut fh).await?;
        let (ft, flen) = derp::decode_frame_header(&fh);
        if ft != FRAME_SERVER_KEY || !(40..=256).contains(&flen) {
            return Err(DerpClientError::Protocol(DerpError::BadGreeting));
        }
        let mut sk_buf = [0u8; 256];
        io.read_exact(&mut sk_buf[..flen as usize]).await?;
        let server_pub = derp::parse_server_key(&sk_buf[..flen as usize])?;

        // 2. Send FrameClientInfo.
        let mut ci_buf = [0u8; 256];
        let (shared, ci_len) =
            derp::build_client_info(crypto, rng, node_priv, &server_pub, &mut ci_buf)?;
        io.write_all(&ci_buf[..ci_len]).await?;
        io.flush().await?;

        // 3. Read FrameServerInfo.
        io.read_exact(&mut fh).await?;
        let (ft, flen) = derp::decode_frame_header(&fh);
        if ft != FRAME_SERVER_INFO || flen > 512 {
            return Err(DerpClientError::Protocol(DerpError::BadGreeting));
        }
        let mut si_buf = [0u8; 512];
        io.read_exact(&mut si_buf[..flen as usize]).await?;
        derp::verify_server_info(&shared, &si_buf[..flen as usize])?;

        // 4. Mark as preferred home DERP.
        let pref = derp::encode_note_preferred(true);
        io.write_all(&pref).await?;
        io.flush().await?;

        Ok(Self { io, region_id, raw_buf: [0u8; RX_BUF], raw_len: 0, discard_rem: 0 })
    }

    pub fn region_id(&self) -> u16 {
        self.region_id
    }

    pub async fn send_packet<CE>(
        &mut self,
        dst: &NodePublic,
        packet: &[u8],
    ) -> Result<(), DerpClientError<CE, S::Error>> {
        let hdr = derp::encode_send_packet_header(dst, packet.len());
        self.io.write_all(&hdr).await?;
        self.io.write_all(packet).await?;
        self.io.flush().await?;
        Ok(())
    }

    /// Cancel-safe: reads the next DERP frame and copies any received packet into `packet_buf`.
    pub async fn recv_event<CE>(
        &mut self,
        packet_buf: &mut [u8],
    ) -> Result<DerpEvent, DerpClientError<CE, S::Error>> {
        loop {
            if self.discard_rem > 0 {
                let mut tmp = [0u8; 128];
                let want = self.discard_rem.min(tmp.len());
                let n = self.io.read(&mut tmp[..want]).await?;
                self.discard_rem -= n;
                continue;
            }

            while self.raw_len < FRAME_HEADER_LEN {
                let n = self.io.read(&mut self.raw_buf[self.raw_len..]).await?;
                self.raw_len += n;
            }
            let (ft, flen) =
                derp::decode_frame_header(self.raw_buf[..FRAME_HEADER_LEN].try_into().unwrap());
            let len = flen as usize;
            let frame_total = FRAME_HEADER_LEN.saturating_add(len);

            if frame_total > RX_BUF {
                let already = self.raw_len - FRAME_HEADER_LEN;
                self.discard_rem = len.saturating_sub(already);
                self.raw_len = 0;
                return Ok(DerpEvent::Other);
            }

            while self.raw_len < frame_total {
                let n = self.io.read(&mut self.raw_buf[self.raw_len..]).await?;
                self.raw_len += n;
            }

            let payload = &self.raw_buf[FRAME_HEADER_LEN..frame_total];
            let mut ping_reply: Option<[u8; 8]> = None;
            let event = match ft {
                FRAME_RECV_PACKET => {
                    if len < 32 {
                        return Err(DerpClientError::Protocol(DerpError::BadGreeting));
                    }
                    let mut src = [0u8; 32];
                    src.copy_from_slice(&payload[..32]);
                    let data_len = len - 32;
                    if data_len <= packet_buf.len() {
                        packet_buf[..data_len].copy_from_slice(&payload[32..]);
                        DerpEvent::Packet { src: NodePublic::from_bytes(src), len: data_len }
                    } else {
                        DerpEvent::Other
                    }
                }
                FRAME_PING => {
                    if len == 8 {
                        let mut p = [0u8; 8];
                        p.copy_from_slice(payload);
                        ping_reply = Some(p);
                    }
                    DerpEvent::KeepAlive
                }
                FRAME_KEEP_ALIVE => DerpEvent::KeepAlive,
                FRAME_PEER_GONE => {
                    if len >= 32 {
                        let mut key = [0u8; 32];
                        key.copy_from_slice(&payload[..32]);
                        DerpEvent::PeerGone(NodePublic::from_bytes(key))
                    } else {
                        DerpEvent::Other
                    }
                }
                FRAME_RESTARTING => DerpEvent::Restarting,
                _ => DerpEvent::Other,
            };

            let rem = self.raw_len - frame_total;
            if rem > 0 {
                self.raw_buf.copy_within(frame_total..self.raw_len, 0);
            }
            self.raw_len = rem;

            if let Some(ping) = ping_reply {
                let pong = derp::encode_pong(&ping);
                self.io.write_all(&pong).await?;
                self.io.flush().await?;
            }
            return Ok(event);
        }
    }
}

async fn write_all_raw<S: TcpStream, CE>(
    stream: &mut S,
    mut src: &[u8],
) -> Result<(), DerpClientError<CE, S::Error>> {
    while !src.is_empty() {
        let n = stream.write(src).await.map_err(DerpClientError::Io)?;
        if n == 0 {
            return Err(DerpClientError::Eof);
        }
        src = &src[n..];
    }
    Ok(())
}
