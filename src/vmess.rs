//! VMess AEAD stream adapter. All protocol cryptography lives in marmo-proto.
use crate::proxy::{Pipe, Target};
use marmo_proto::vmess::*;
use prost::bytes::{Buf, Bytes, BytesMut};
use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use uuid::Uuid;
#[derive(serde::Deserialize, Clone, Copy, Default)]
pub enum Cipher {
    #[default]
    #[serde(rename = "aes-128-gcm")]
    Aes,
    #[serde(rename = "chacha20-poly1305")]
    ChaCha,
}
fn bad() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid VMess stream")
}
fn random<const N: usize>() -> io::Result<[u8; N]> {
    let mut b = [0; N];
    getrandom::fill(&mut b).map_err(|_| io::Error::other("random generation failed"))?;
    Ok(b)
}
pub(crate) fn key(id: &Uuid) -> io::Result<CmdKey> {
    let user = marmo_proto::vless::Uuid::parse(&id.to_string()).map_err(|_| bad())?;
    Ok(CmdKey::derive(&user))
}
pub(crate) async fn open(
    mut io: Pipe,
    id: &Uuid,
    t: &Target,
    udp: bool,
    cipher: Cipher,
) -> io::Result<Pipe> {
    let cmd = key(id)?;
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_secs();
    let secrets = RequestSecrets {
        body_key: random()?,
        body_iv: random()?,
        response_auth: random::<1>()?[0],
        auth_rand: random()?,
        connection_nonce: random()?,
    };
    let security = match cipher {
        Cipher::Aes => Security::Aes128Gcm,
        Cipher::ChaCha => Security::ChaCha20Poly1305,
    };
    let target = t
        .authority()
        .parse::<marmo_net::Endpoint>()
        .map_err(|_| bad())?;
    let pad = random::<16>()?;
    let spec = RequestSpec {
        command: if udp { COMMAND_UDP } else { COMMAND_TCP },
        target: &target,
        padding: &pad[..usize::from(pad[15] % 16)],
        timestamp,
        secrets: &secrets,
        security,
    };
    let mut buf = [0; REQUEST_HEADER_MAX];
    let n = encode_request(&cmd, &spec, &mut buf).map_err(|_| bad())?;
    let request = Request {
        command: spec.command,
        security,
        option: OPTION_STREAM | OPTION_MASKING | OPTION_PADDING,
        target,
        body_key: secrets.body_key,
        body_iv: secrets.body_iv,
        response_auth: secrets.response_auth,
        auth_id: buf[..16].try_into().unwrap(),
        consumed: n,
    };
    let encoder = ChunkEncoder::new(
        security,
        &request.body_key,
        &request.body_iv,
        request.option,
        random()?,
    );
    let (k, iv) = response_keys(&request.body_key, &request.body_iv);
    let decoder = ChunkDecoder::new(security, &k, &iv, request.option);
    io.write_all(&buf[..n]).await?;
    io.flush().await?;
    Ok(Box::new(Session {
        io,
        request: Some(request),
        encoder,
        decoder,
        wire: BytesMut::new(),
        plain: Bytes::new(),
        pending: Bytes::new(),
        udp,
        eof: false,
        shutdown: false,
    }))
}
struct Session {
    io: Pipe,
    request: Option<Request>,
    encoder: ChunkEncoder,
    decoder: ChunkDecoder,
    wire: BytesMut,
    plain: Bytes,
    pending: Bytes,
    udp: bool,
    eof: bool,
    shutdown: bool,
}
impl Session {
    fn drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.pending.is_empty() {
            let n = ready!(Pin::new(&mut self.io).poll_write(cx, &self.pending))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.pending.advance(n)
        }
        Poll::Ready(Ok(()))
    }
    fn queue(&mut self, payload: &[u8]) -> io::Result<()> {
        let mut b = vec![];
        self.encoder.encode(payload, &mut b).map_err(|_| bad())?;
        self.pending = b.into();
        Ok(())
    }
    fn decode(&mut self) -> io::Result<bool> {
        if let Some(req) = &self.request {
            match response_progress(&self.wire, req) {
                ResponseProgress::NeedMore { needed } if needed <= 65536 => return Ok(false),
                ResponseProgress::Complete { consumed } => {
                    self.wire.advance(consumed);
                    self.request = None;
                }
                _ => return Err(bad()),
            }
        }
        match self.decoder.progress(&self.wire).map_err(|_| bad())? {
            ChunkProgress::NeedMore { .. } => Ok(false),
            ChunkProgress::Complete { consumed, data } => {
                self.wire.advance(consumed);
                if data.is_empty() {
                    self.eof = true
                } else if self.udp {
                    if data.len() > 1500 {
                        return Err(bad());
                    }
                    let mut b = (data.len() as u16).to_be_bytes().to_vec();
                    b.extend(data);
                    self.plain = b.into()
                } else {
                    self.plain = data.into()
                }
                Ok(true)
            }
        }
    }
}
impl AsyncRead for Session {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        if dst.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        while s.plain.is_empty() && !s.eof {
            if s.decode()? {
                continue;
            }
            let mut chunk = [0; 4096];
            let mut buf = ReadBuf::new(&mut chunk);
            ready!(Pin::new(&mut s.io).poll_read(cx, &mut buf))?;
            if buf.filled().is_empty() {
                if s.request.is_some() || !s.wire.is_empty() {
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
                s.eof = true;
                break;
            }
            s.wire.extend_from_slice(buf.filled());
        }
        let n = s.plain.len().min(dst.remaining());
        dst.put_slice(&s.plain.split_to(n));
        Poll::Ready(Ok(()))
    }
}
impl AsyncWrite for Session {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let s = self.get_mut();
        if s.shutdown {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        ready!(s.drain(cx))?;
        let n = data.len().min(CHUNK_PLAINTEXT_MAX);
        s.queue(&data[..n])?;
        if let Poll::Ready(r) = s.drain(cx) {
            r?
        }
        Poll::Ready(Ok(n))
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        ready!(s.drain(cx))?;
        Pin::new(&mut s.io).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        ready!(s.drain(cx))?;
        if !s.shutdown {
            s.queue(&[])?;
            s.shutdown = true;
            ready!(s.drain(cx))?
        }
        Pin::new(&mut s.io).poll_shutdown(cx)
    }
}
