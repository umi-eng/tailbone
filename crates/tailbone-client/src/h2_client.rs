use crate::noise_stream::NoiseStream;
use crate::noise_stream::StreamError;
use tailbone_proto::TcpStream;
use tailbone_proto::h2;
use tailbone_proto::h2::FLAG_ACK;
use tailbone_proto::h2::FLAG_END_HEADERS;
use tailbone_proto::h2::FLAG_END_STREAM;
use tailbone_proto::h2::FLAG_PADDED;
use tailbone_proto::h2::FRAME_CONTINUATION;
use tailbone_proto::h2::FRAME_DATA;
use tailbone_proto::h2::FRAME_GOAWAY;
use tailbone_proto::h2::FRAME_HEADER_LEN;
use tailbone_proto::h2::FRAME_HEADERS;
use tailbone_proto::h2::FRAME_PING;
use tailbone_proto::h2::FRAME_RST_STREAM;
use tailbone_proto::h2::FRAME_SETTINGS;
use tailbone_proto::h2::FRAME_WINDOW_UPDATE;
use tailbone_proto::h2::FrameHeader;
use tailbone_proto::noise::EARLY_NOISE_MAGIC;
use wg_proto::Crypto;

const INITIAL_WINDOW: u32 = 65_535;
const MAX_FRAME_SIZE: u32 = 16_384;
const DATA_CHUNK_SIZE: usize = 1_000;
const HDR_SCRATCH: usize = 512;

#[derive(Debug)]
pub enum H2Error<E> {
    Stream(StreamError<E>),
    Protocol,
    HttpStatus(u16),
    StreamReset(u32),
    GoAway(u32),
    BufferTooSmall,
    FrameTooLarge,
}

impl<E> From<StreamError<E>> for H2Error<E> {
    fn from(e: StreamError<E>) -> Self {
        Self::Stream(e)
    }
}

/// Streaming, cancel-safe, low-RAM HTTP/2 client over `NoiseStream`.
pub struct H2Client<S: TcpStream, C: Crypto> {
    noise: NoiseStream<S, C>,
    next_stream_id: u32,
    // Cancel-safe frame header / streaming DATA state.
    hdr_buf: [u8; FRAME_HEADER_LEN],
    hdr_got: usize,
    data_rem: usize,
    pad_rem: usize,
    data_stream_id: u32,
    data_frame_len: u32,
    data_end_stream: bool,
    discard_rem: usize,
    // Map long-poll stream state.
    map_stream_id: Option<u32>,
    map_eof: bool,
    map_len_buf: [u8; 4],
    map_len_got: usize,
    map_body_target: Option<usize>,
    map_body_got: usize,
}

impl<S: TcpStream, C: Crypto> H2Client<S, C> {
    pub async fn connect(mut noise: NoiseStream<S, C>) -> Result<Self, H2Error<S::Error>> {
        let mut init = [0u8; 24 + FRAME_HEADER_LEN + 24 + FRAME_HEADER_LEN + 4];
        init[..24].copy_from_slice(h2::CLIENT_PREFACE);
        let s_len = h2::encode_client_settings(&mut init[24..], INITIAL_WINDOW, MAX_FRAME_SIZE);
        let wu = h2::encode_window_update(0, 1_048_576);
        let total = 24 + s_len + wu.len();
        init[24 + s_len..total].copy_from_slice(&wu);
        noise.write_all(&init[..total]).await?;
        noise.flush().await?;

        let mut first9 = [0u8; FRAME_HEADER_LEN];
        noise.read_exact(&mut first9).await?;
        let (hdr_buf, hdr_got) = if &first9[..5] == EARLY_NOISE_MAGIC {
            let early_len =
                u32::from_be_bytes([first9[5], first9[6], first9[7], first9[8]]) as usize;
            if early_len > 65_536 {
                return Err(H2Error::FrameTooLarge);
            }
            let mut rem = early_len;
            while rem > 0 {
                let avail = noise.fill_plaintext().await?;
                let n = avail.len().min(rem);
                noise.consume_plaintext(n);
                rem -= n;
            }
            ([0u8; FRAME_HEADER_LEN], 0)
        } else {
            (first9, FRAME_HEADER_LEN)
        };

        Ok(Self {
            noise,
            next_stream_id: 1,
            hdr_buf,
            hdr_got,
            data_rem: 0,
            pad_rem: 0,
            data_stream_id: 0,
            data_frame_len: 0,
            data_end_stream: false,
            discard_rem: 0,
            map_stream_id: None,
            map_eof: false,
            map_len_buf: [0u8; 4],
            map_len_got: 0,
            map_body_target: None,
            map_body_got: 0,
        })
    }

    fn alloc_stream(&mut self) -> u32 {
        let id = self.next_stream_id;
        self.next_stream_id += 2;
        id
    }

    async fn send_request(
        &mut self,
        stream_id: u32,
        method_post: bool,
        authority: &str,
        path: &str,
        body: &[u8],
    ) -> Result<(), H2Error<S::Error>> {
        let mut hdr_buf = [0u8; 256];
        let ct = if method_post { Some("application/json") } else { None };
        let hdr_len = h2::encode_request_headers(
            stream_id,
            method_post,
            authority,
            path,
            ct,
            body.is_empty(),
            &mut hdr_buf,
        )
        .ok_or(H2Error::BufferTooSmall)?;
        self.noise.write_all(&hdr_buf[..hdr_len]).await?;

        if !body.is_empty() {
            let mut pos = 0;
            while pos < body.len() {
                let end = (pos + DATA_CHUNK_SIZE).min(body.len());
                let is_last = end == body.len();
                let mut fh = [0u8; FRAME_HEADER_LEN];
                FrameHeader {
                    length: (end - pos) as u32,
                    frame_type: FRAME_DATA,
                    flags: if is_last { FLAG_END_STREAM } else { 0 },
                    stream_id,
                }
                .write(&mut fh);
                self.noise.write_all(&fh).await?;
                self.noise.write_all(&body[pos..end]).await?;
                pos = end;
            }
        }
        self.noise.flush().await?;
        Ok(())
    }

    async fn drain_discard(&mut self) -> Result<(), H2Error<S::Error>> {
        while self.discard_rem > 0 {
            let avail = self.noise.fill_plaintext().await?;
            let n = avail.len().min(self.discard_rem);
            self.noise.consume_plaintext(n);
            self.discard_rem -= n;
        }
        Ok(())
    }

    async fn read_header(&mut self) -> Result<FrameHeader, H2Error<S::Error>> {
        self.drain_discard().await?;
        while self.hdr_got < FRAME_HEADER_LEN {
            let n = self.noise.read_some(&mut self.hdr_buf[self.hdr_got..]).await?;
            self.hdr_got += n;
        }
        self.hdr_got = 0;
        Ok(FrameHeader::parse(&self.hdr_buf))
    }

    async fn handle_control_frame(&mut self, hdr: FrameHeader) -> Result<bool, H2Error<S::Error>> {
        match hdr.frame_type {
            FRAME_SETTINGS => {
                self.discard_rem = hdr.length as usize;
                self.drain_discard().await?;
                if hdr.flags & FLAG_ACK == 0 {
                    let ack = h2::encode_settings_ack();
                    self.noise.write_all(&ack).await?;
                    self.noise.flush().await?;
                }
                Ok(true)
            }
            FRAME_PING => {
                if hdr.length != 8 {
                    return Err(H2Error::Protocol);
                }
                let mut opaque = [0u8; 8];
                self.noise.read_exact(&mut opaque).await?;
                if hdr.flags & FLAG_ACK == 0 {
                    let ack = h2::encode_ping_ack(&opaque);
                    self.noise.write_all(&ack).await?;
                    self.noise.flush().await?;
                }
                Ok(true)
            }
            FRAME_WINDOW_UPDATE => {
                self.discard_rem = hdr.length as usize;
                self.drain_discard().await?;
                Ok(true)
            }
            FRAME_GOAWAY => {
                let mut code = 0u32;
                if hdr.length >= 8 {
                    let mut buf = [0u8; 8];
                    self.noise.read_exact(&mut buf).await?;
                    code = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
                    self.discard_rem = hdr.length as usize - 8;
                    self.drain_discard().await?;
                } else {
                    self.discard_rem = hdr.length as usize;
                    self.drain_discard().await?;
                }
                Err(H2Error::GoAway(code))
            }
            _ => Ok(false),
        }
    }

    async fn read_headers_status(
        &mut self,
        hdr: FrameHeader,
    ) -> Result<Option<u16>, H2Error<S::Error>> {
        let len = hdr.length as usize;
        let read_len = len.min(HDR_SCRATCH);
        let mut scratch = [0u8; HDR_SCRATCH];
        self.noise.read_exact(&mut scratch[..read_len]).await?;
        if len > read_len {
            self.discard_rem = len - read_len;
            self.drain_discard().await?;
        }
        let status = h2::decode_response_status(&scratch[..read_len], hdr.flags);
        let mut end_headers = hdr.flags & FLAG_END_HEADERS != 0;
        while !end_headers {
            let ch = self.read_header().await?;
            if ch.frame_type != FRAME_CONTINUATION {
                return Err(H2Error::Protocol);
            }
            self.discard_rem = ch.length as usize;
            self.drain_discard().await?;
            end_headers = ch.flags & FLAG_END_HEADERS != 0;
        }
        Ok(status)
    }

    async fn replenish_window(
        &mut self,
        stream_id: u32,
        len: u32,
    ) -> Result<(), H2Error<S::Error>> {
        if len == 0 {
            return Ok(());
        }
        let wu0 = h2::encode_window_update(0, len);
        let wus = h2::encode_window_update(stream_id, len);
        self.noise.write_all(&wu0).await?;
        self.noise.write_all(&wus).await?;
        self.noise.flush().await?;
        Ok(())
    }

    pub async fn post_json(
        &mut self,
        authority: &str,
        path: &str,
        body: &[u8],
        resp_buf: &mut [u8],
    ) -> Result<(u16, usize), H2Error<S::Error>> {
        let stream_id = self.alloc_stream();
        self.send_request(stream_id, true, authority, path, body).await?;

        let mut status: Option<u16> = None;
        let mut written = 0usize;

        loop {
            let hdr = self.read_header().await?;
            if self.handle_control_frame(hdr).await? {
                continue;
            }
            if hdr.stream_id != stream_id {
                self.discard_rem = hdr.length as usize;
                self.drain_discard().await?;
                if hdr.frame_type == FRAME_DATA && hdr.length > 0 {
                    self.replenish_window(hdr.stream_id, hdr.length).await?;
                }
                continue;
            }
            match hdr.frame_type {
                FRAME_HEADERS => {
                    if let Some(st) = self.read_headers_status(hdr).await?
                        && status.is_none()
                    {
                        status = Some(st);
                    }
                    if hdr.flags & FLAG_END_STREAM != 0 {
                        return Ok((status.unwrap_or(200), written));
                    }
                }
                FRAME_DATA => {
                    let total = hdr.length as usize;
                    let (data_len, pad_len) = if hdr.flags & FLAG_PADDED != 0 {
                        let mut p = [0u8; 1];
                        self.noise.read_exact(&mut p).await?;
                        let pad = p[0] as usize;
                        (total.checked_sub(1 + pad).ok_or(H2Error::Protocol)?, pad)
                    } else {
                        (total, 0)
                    };
                    if written + data_len > resp_buf.len() {
                        return Err(H2Error::BufferTooSmall);
                    }
                    self.noise.read_exact(&mut resp_buf[written..written + data_len]).await?;
                    written += data_len;
                    if pad_len > 0 {
                        self.discard_rem = pad_len;
                        self.drain_discard().await?;
                    }
                    self.replenish_window(stream_id, hdr.length).await?;
                    if hdr.flags & FLAG_END_STREAM != 0 {
                        return Ok((status.unwrap_or(200), written));
                    }
                }
                FRAME_RST_STREAM => {
                    let mut code = [0u8; 4];
                    if hdr.length == 4 {
                        self.noise.read_exact(&mut code).await?;
                    } else {
                        self.discard_rem = hdr.length as usize;
                        self.drain_discard().await?;
                    }
                    return Err(H2Error::StreamReset(u32::from_be_bytes(code)));
                }
                _ => {
                    self.discard_rem = hdr.length as usize;
                    self.drain_discard().await?;
                }
            }
        }
    }

    pub async fn open_map_stream(
        &mut self,
        authority: &str,
        path: &str,
        body: &[u8],
    ) -> Result<u32, H2Error<S::Error>> {
        let stream_id = self.alloc_stream();
        self.send_request(stream_id, true, authority, path, body).await?;
        self.map_stream_id = Some(stream_id);
        self.map_eof = false;
        self.map_len_got = 0;
        self.map_body_target = None;
        self.map_body_got = 0;
        self.data_rem = 0;
        self.pad_rem = 0;

        loop {
            let hdr = self.read_header().await?;
            if self.handle_control_frame(hdr).await? {
                continue;
            }
            if hdr.stream_id != stream_id {
                self.discard_rem = hdr.length as usize;
                self.drain_discard().await?;
                if hdr.frame_type == FRAME_DATA && hdr.length > 0 {
                    self.replenish_window(hdr.stream_id, hdr.length).await?;
                }
                continue;
            }
            match hdr.frame_type {
                FRAME_HEADERS => {
                    let status = self.read_headers_status(hdr).await?.unwrap_or(0);
                    if hdr.flags & FLAG_END_STREAM != 0 {
                        self.map_eof = true;
                    }
                    if status != 200 {
                        return Err(H2Error::HttpStatus(status));
                    }
                    return Ok(stream_id);
                }
                FRAME_RST_STREAM => {
                    let mut code = [0u8; 4];
                    if hdr.length == 4 {
                        self.noise.read_exact(&mut code).await?;
                    } else {
                        self.discard_rem = hdr.length as usize;
                        self.drain_discard().await?;
                    }
                    return Err(H2Error::StreamReset(u32::from_be_bytes(code)));
                }
                _ => {
                    self.discard_rem = hdr.length as usize;
                    self.drain_discard().await?;
                }
            }
        }
    }

    pub async fn send_lite_request(
        &mut self,
        authority: &str,
        path: &str,
        body: &[u8],
    ) -> Result<u32, H2Error<S::Error>> {
        let stream_id = self.alloc_stream();
        self.send_request(stream_id, true, authority, path, body).await?;
        Ok(stream_id)
    }

    /// Cancel-safe: streams the next 4-byte LE length-prefixed MapResponse
    /// directly into `on_bytes` in arbitrarily sized chunks. `on_bytes` is
    /// invoked synchronously without any `.await` between consuming bytes from
    /// the transport and handing them to the callback, so the future can be
    /// cancelled at any await point and resumed without losing data.
    pub async fn read_map_frame_chunks(
        &mut self,
        mut on_bytes: impl FnMut(&[u8]),
    ) -> Result<(), H2Error<S::Error>> {
        let stream_id = self.map_stream_id.ok_or(H2Error::Protocol)?;
        loop {
            // Stream bytes from an in-progress DATA frame on the map stream.
            if self.data_rem > 0 {
                let avail = self.noise.fill_plaintext().await?;
                let take = avail.len().min(self.data_rem);
                let consumed = match self.map_body_target {
                    None => {
                        let need = 4 - self.map_len_got;
                        let n = take.min(need);
                        self.map_len_buf[self.map_len_got..self.map_len_got + n]
                            .copy_from_slice(&avail[..n]);
                        self.map_len_got += n;
                        if self.map_len_got == 4 {
                            let target = u32::from_le_bytes(self.map_len_buf) as usize;
                            self.map_len_got = 0;
                            self.map_body_got = 0;
                            self.map_body_target = Some(target);
                        }
                        n
                    }
                    Some(target) => {
                        let need = target - self.map_body_got;
                        let n = take.min(need);
                        if n > 0 {
                            on_bytes(&avail[..n]);
                            self.map_body_got += n;
                        }
                        n
                    }
                };
                self.noise.consume_plaintext(consumed);
                self.data_rem -= consumed;

                if self.data_rem == 0 {
                    if self.pad_rem > 0 {
                        self.discard_rem = self.pad_rem;
                        self.pad_rem = 0;
                        self.drain_discard().await?;
                    }
                    if self.data_end_stream {
                        self.map_eof = true;
                    }
                    let f_len = self.data_frame_len;
                    let f_sid = self.data_stream_id;
                    self.data_frame_len = 0;
                    self.replenish_window(f_sid, f_len).await?;
                }

                if let Some(target) = self.map_body_target
                    && self.map_body_got == target
                {
                    self.map_body_target = None;
                    self.map_body_got = 0;
                    return Ok(());
                }
                continue;
            }

            if self.map_eof {
                return Err(H2Error::Stream(StreamError::Eof));
            }

            let hdr = self.read_header().await?;
            if self.handle_control_frame(hdr).await? {
                continue;
            }
            if hdr.stream_id != stream_id {
                self.discard_rem = hdr.length as usize;
                self.drain_discard().await?;
                if hdr.frame_type == FRAME_DATA && hdr.length > 0 {
                    self.replenish_window(hdr.stream_id, hdr.length).await?;
                }
                continue;
            }
            match hdr.frame_type {
                FRAME_DATA => {
                    let total = hdr.length as usize;
                    let (data_len, pad_len) = if hdr.flags & FLAG_PADDED != 0 {
                        let mut p = [0u8; 1];
                        self.noise.read_exact(&mut p).await?;
                        let pad = p[0] as usize;
                        (total.checked_sub(1 + pad).ok_or(H2Error::Protocol)?, pad)
                    } else {
                        (total, 0)
                    };
                    if data_len == 0 {
                        if pad_len > 0 {
                            self.discard_rem = pad_len;
                            self.drain_discard().await?;
                        }
                        if hdr.flags & FLAG_END_STREAM != 0 {
                            self.map_eof = true;
                        }
                        self.replenish_window(stream_id, hdr.length).await?;
                    } else {
                        self.data_rem = data_len;
                        self.pad_rem = pad_len;
                        self.data_stream_id = stream_id;
                        self.data_frame_len = hdr.length;
                        self.data_end_stream = hdr.flags & FLAG_END_STREAM != 0;
                    }
                }
                FRAME_RST_STREAM => {
                    let mut code = [0u8; 4];
                    if hdr.length == 4 {
                        self.noise.read_exact(&mut code).await?;
                    } else {
                        self.discard_rem = hdr.length as usize;
                        self.drain_discard().await?;
                    }
                    return Err(H2Error::StreamReset(u32::from_be_bytes(code)));
                }
                _ => {
                    self.discard_rem = hdr.length as usize;
                    self.drain_discard().await?;
                }
            }
        }
    }

    /// Cancel-safe: streams the next 4-byte LE length-prefixed MapResponse directly into `out`.
    pub async fn read_map_frame(&mut self, out: &mut [u8]) -> Result<usize, H2Error<S::Error>> {
        let stream_id = self.map_stream_id.ok_or(H2Error::Protocol)?;
        loop {
            // Stream bytes from an in-progress DATA frame on the map stream.
            if self.data_rem > 0 {
                let avail = self.noise.fill_plaintext().await?;
                let take = avail.len().min(self.data_rem);
                let consumed = match self.map_body_target {
                    None => {
                        let need = 4 - self.map_len_got;
                        let n = take.min(need);
                        self.map_len_buf[self.map_len_got..self.map_len_got + n]
                            .copy_from_slice(&avail[..n]);
                        self.map_len_got += n;
                        if self.map_len_got == 4 {
                            let target = u32::from_le_bytes(self.map_len_buf) as usize;
                            self.map_len_got = 0;
                            self.map_body_got = 0;
                            if target > out.len() {
                                self.noise.consume_plaintext(n);
                                self.data_rem -= n;
                                return Err(H2Error::BufferTooSmall);
                            }
                            self.map_body_target = Some(target);
                        }
                        n
                    }
                    Some(target) => {
                        let need = target - self.map_body_got;
                        let n = take.min(need);
                        out[self.map_body_got..self.map_body_got + n].copy_from_slice(&avail[..n]);
                        self.map_body_got += n;
                        n
                    }
                };
                self.noise.consume_plaintext(consumed);
                self.data_rem -= consumed;

                if self.data_rem == 0 {
                    if self.pad_rem > 0 {
                        self.discard_rem = self.pad_rem;
                        self.pad_rem = 0;
                        self.drain_discard().await?;
                    }
                    if self.data_end_stream {
                        self.map_eof = true;
                    }
                    let f_len = self.data_frame_len;
                    let f_sid = self.data_stream_id;
                    self.data_frame_len = 0;
                    self.replenish_window(f_sid, f_len).await?;
                }

                if let Some(target) = self.map_body_target
                    && self.map_body_got == target
                {
                    self.map_body_target = None;
                    self.map_body_got = 0;
                    return Ok(target);
                }
                continue;
            }

            if self.map_eof {
                return Err(H2Error::Stream(StreamError::Eof));
            }

            let hdr = self.read_header().await?;
            if self.handle_control_frame(hdr).await? {
                continue;
            }
            if hdr.stream_id != stream_id {
                self.discard_rem = hdr.length as usize;
                self.drain_discard().await?;
                if hdr.frame_type == FRAME_DATA && hdr.length > 0 {
                    self.replenish_window(hdr.stream_id, hdr.length).await?;
                }
                continue;
            }
            match hdr.frame_type {
                FRAME_DATA => {
                    let total = hdr.length as usize;
                    let (data_len, pad_len) = if hdr.flags & FLAG_PADDED != 0 {
                        let mut p = [0u8; 1];
                        self.noise.read_exact(&mut p).await?;
                        let pad = p[0] as usize;
                        (total.checked_sub(1 + pad).ok_or(H2Error::Protocol)?, pad)
                    } else {
                        (total, 0)
                    };
                    if data_len == 0 {
                        if pad_len > 0 {
                            self.discard_rem = pad_len;
                            self.drain_discard().await?;
                        }
                        if hdr.flags & FLAG_END_STREAM != 0 {
                            self.map_eof = true;
                        }
                        self.replenish_window(stream_id, hdr.length).await?;
                    } else {
                        self.data_rem = data_len;
                        self.pad_rem = pad_len;
                        self.data_stream_id = stream_id;
                        self.data_frame_len = hdr.length;
                        self.data_end_stream = hdr.flags & FLAG_END_STREAM != 0;
                    }
                }
                FRAME_RST_STREAM => {
                    let mut code = [0u8; 4];
                    if hdr.length == 4 {
                        self.noise.read_exact(&mut code).await?;
                    } else {
                        self.discard_rem = hdr.length as usize;
                        self.drain_discard().await?;
                    }
                    return Err(H2Error::StreamReset(u32::from_be_bytes(code)));
                }
                _ => {
                    self.discard_rem = hdr.length as usize;
                    self.drain_discard().await?;
                }
            }
        }
    }
}
