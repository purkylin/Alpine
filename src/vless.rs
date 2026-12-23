//! VLESS v0 with no flow or encryption extensions.
use crate::proxy::{Pipe, Target};
use std::{
    io,
    net::IpAddr,
    pin::Pin,
    task::{Context, Poll, ready},
};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use uuid::Uuid;
pub(crate) async fn open(
    mut pipe: Pipe,
    id: &Uuid,
    target: &Target,
    udp: bool,
) -> io::Result<Pipe> {
    let mut header = vec![0];
    header.extend(id.as_bytes());
    header.extend([0, if udp { 2 } else { 1 }]);
    header.extend(target.1.to_be_bytes());
    match target.0.parse() {
        Ok(IpAddr::V4(ip)) => {
            header.push(1);
            header.extend(ip.octets())
        }
        Ok(IpAddr::V6(ip)) => {
            header.push(3);
            header.extend(ip.octets())
        }
        Err(_) => {
            header.extend([
                2,
                u8::try_from(target.0.len()).map_err(|_| io::ErrorKind::InvalidInput)?,
            ]);
            header.extend(target.0.as_bytes())
        }
    }
    pipe.write_all(&header).await?;
    pipe.flush().await?;
    // The server may delay its response header until the client sends data.
    Ok(Box::new(Response {
        pipe,
        prefix: [0; 257],
        used: 0,
        need: 2,
    }))
}
struct Response {
    pipe: Pipe,
    prefix: [u8; 257],
    used: usize,
    need: usize,
}
impl AsyncRead for Response {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        if dst.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        while s.used < s.need {
            let mut buf = ReadBuf::new(&mut s.prefix[s.used..s.need]);
            ready!(Pin::new(&mut s.pipe).poll_read(cx, &mut buf))?;
            let n = buf.filled().len();
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            s.used += n;
            if s.prefix[0] != 0 {
                return Poll::Ready(Err(io::ErrorKind::InvalidData.into()));
            }
            if s.used == 2 {
                s.need += usize::from(s.prefix[1])
            }
        }
        Pin::new(&mut s.pipe).poll_read(cx, dst)
    }
}
impl AsyncWrite for Response {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.pipe).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.pipe).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.pipe).poll_shutdown(cx)
    }
}
