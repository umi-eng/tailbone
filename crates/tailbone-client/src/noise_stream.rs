use tailbone_proto::TcpStream;
use tailbone_proto::noise::HEADER_LEN;
use tailbone_proto::noise::MAX_MESSAGE_SIZE;
use tailbone_proto::noise::MSG_RECORD;
use tailbone_proto::noise::NoiseError;
use tailbone_proto::noise::NoiseSession;
use wg_proto::Crypto;

const TX_CHUNK_SIZE: usize = 1024;
const TX_BUF_SIZE: usize = HEADER_LEN + TX_CHUNK_SIZE + 16;

#[derive(Debug)]
pub enum StreamError<E> {
    Io(E),
    Eof,
    Noise(NoiseError),
}

impl<E> From<NoiseError> for StreamError<E> {
    fn from(e: NoiseError) -> Self {
        Self::Noise(e)
    }
}

pub struct PrefetchStream<S, const N: usize = 512> {
    inner: S,
    buf: [u8; N],
    pos: usize,
    len: usize,
}

impl<S: TcpStream, const N: usize> PrefetchStream<S, N> {
    pub fn new(inner: S, leftover: &[u8]) -> Self {
        let mut buf = [0u8; N];
        let n = leftover.len().min(N);
        buf[..n].copy_from_slice(&leftover[..n]);
        Self { inner, buf, pos: 0, len: n }
    }

    pub async fn read(&mut self, dst: &mut [u8]) -> Result<usize, StreamError<S::Error>> {
        if self.pos < self.len {
            let avail = (self.len - self.pos).min(dst.len());
            dst[..avail].copy_from_slice(&self.buf[self.pos..self.pos + avail]);
            self.pos += avail;
            return Ok(avail);
        }
        let n = self.inner.read(dst).await.map_err(StreamError::Io)?;
        if n == 0 {
            return Err(StreamError::Eof);
        }
        Ok(n)
    }

    pub async fn read_exact(&mut self, mut dst: &mut [u8]) -> Result<(), StreamError<S::Error>> {
        while !dst.is_empty() {
            let n = self.read(dst).await?;
            dst = &mut dst[n..];
        }
        Ok(())
    }

    pub async fn write_all(&mut self, mut src: &[u8]) -> Result<(), StreamError<S::Error>> {
        while !src.is_empty() {
            let n = self.inner.write(src).await.map_err(StreamError::Io)?;
            if n == 0 {
                return Err(StreamError::Eof);
            }
            src = &src[n..];
        }
        Ok(())
    }

    pub async fn flush(&mut self) -> Result<(), StreamError<S::Error>> {
        self.inner.flush().await.map_err(StreamError::Io)
    }
}

/// Cancel-safe buffered Noise record stream with in-place decryption.
pub struct NoiseStream<S: TcpStream, C: Crypto> {
    io: PrefetchStream<S>,
    crypto: C,
    session: NoiseSession,
    // Layout: [0..pt_pos] consumed, [pt_pos..pt_len] decrypted plaintext,
    // [raw_start..raw_end] unread raw wire bytes for subsequent frames.
    buf: [u8; MAX_MESSAGE_SIZE],
    pt_pos: usize,
    pt_len: usize,
    raw_start: usize,
    raw_end: usize,
}

impl<S: TcpStream, C: Crypto> NoiseStream<S, C> {
    pub fn new(io: PrefetchStream<S>, crypto: C, session: NoiseSession) -> Self {
        Self {
            io,
            crypto,
            session,
            buf: [0u8; MAX_MESSAGE_SIZE],
            pt_pos: 0,
            pt_len: 0,
            raw_start: 0,
            raw_end: 0,
        }
    }

    pub fn session(&self) -> &NoiseSession {
        &self.session
    }

    pub async fn fill_plaintext(&mut self) -> Result<&[u8], StreamError<S::Error>> {
        while self.pt_pos >= self.pt_len {
            self.decrypt_next_frame().await?;
        }
        Ok(&self.buf[self.pt_pos..self.pt_len])
    }

    pub fn consume_plaintext(&mut self, n: usize) {
        self.pt_pos = (self.pt_pos + n).min(self.pt_len);
    }

    pub async fn read_some(&mut self, dst: &mut [u8]) -> Result<usize, StreamError<S::Error>> {
        let avail = self.fill_plaintext().await?;
        let n = avail.len().min(dst.len());
        dst[..n].copy_from_slice(&avail[..n]);
        self.consume_plaintext(n);
        Ok(n)
    }

    pub async fn read_exact(&mut self, mut dst: &mut [u8]) -> Result<(), StreamError<S::Error>> {
        while !dst.is_empty() {
            let n = self.read_some(dst).await?;
            dst = &mut dst[n..];
        }
        Ok(())
    }

    async fn decrypt_next_frame(&mut self) -> Result<(), StreamError<S::Error>> {
        loop {
            if self.raw_start > 0 {
                let rem = self.raw_end - self.raw_start;
                if rem > 0 {
                    self.buf.copy_within(self.raw_start..self.raw_end, 0);
                }
                self.raw_start = 0;
                self.raw_end = rem;
            }
            self.pt_pos = 0;
            self.pt_len = 0;

            while self.raw_end < HEADER_LEN {
                let n = self.io.read(&mut self.buf[self.raw_end..]).await?;
                self.raw_end += n;
            }
            if self.buf[0] != MSG_RECORD {
                return Err(StreamError::Noise(NoiseError::BadMessageType(self.buf[0])));
            }
            let ct_len = u16::from_be_bytes([self.buf[1], self.buf[2]]) as usize;
            if !(16..=MAX_MESSAGE_SIZE - HEADER_LEN).contains(&ct_len) {
                return Err(StreamError::Noise(NoiseError::BadLength));
            }
            let frame_total = HEADER_LEN + ct_len;
            while self.raw_end < frame_total {
                let n = self.io.read(&mut self.buf[self.raw_end..]).await?;
                self.raw_end += n;
            }

            let pt_len = self.session.decrypt_payload_in_place(
                &mut self.crypto,
                &mut self.buf[HEADER_LEN..frame_total],
            )?;
            self.pt_pos = HEADER_LEN;
            self.pt_len = HEADER_LEN + pt_len;
            self.raw_start = frame_total;

            if pt_len > 0 {
                return Ok(());
            }
        }
    }

    pub async fn write_all(&mut self, mut src: &[u8]) -> Result<(), StreamError<S::Error>> {
        let mut tx_buf = [0u8; TX_BUF_SIZE];
        while !src.is_empty() {
            let chunk_len = src.len().min(TX_CHUNK_SIZE);
            let wire_len =
                self.session.encrypt_frame(&mut self.crypto, &src[..chunk_len], &mut tx_buf)?;
            self.io.write_all(&tx_buf[..wire_len]).await?;
            src = &src[chunk_len..];
        }
        Ok(())
    }

    pub async fn flush(&mut self) -> Result<(), StreamError<S::Error>> {
        self.io.flush().await
    }
}
