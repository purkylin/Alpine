//! Xray compatible bidirectional gRPC transport, one h2 stream per connection.
use crate::proxy::Pipe;
use h2::{RecvStream, SendStream, client::ResponseFuture};
use prost::{
    Message,
    bytes::{Buf, Bytes, BytesMut},
};
use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const LIMIT: usize = 1024 * 1024;
#[derive(Message)]
struct Hunk {
    // A single repeated item has the same wire representation as Tun's bytes field.
    #[prost(bytes = "bytes", repeated, tag = "1")]
    data: Vec<Bytes>,
}
fn bad() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid gRPC tunnel response")
}
pub(crate) fn uri(
    service: &str,
    authority: &str,
    secure: bool,
    multi: bool,
) -> io::Result<http::Uri> {
    if service.is_empty()
        || !service
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        || authority.contains('@')
    {
        return Err(bad());
    }
    let method = if multi { "TunMulti" } else { "Tun" };
    http::Uri::builder()
        .scheme(if secure { "https" } else { "http" })
        .authority(authority)
        .path_and_query(format!("/{service}/{method}"))
        .build()
        .map_err(io::Error::other)
}
pub(crate) async fn open(io: Pipe, uri: http::Uri) -> io::Result<Pipe> {
    let (client, driver) = h2::client::handshake(io).await.map_err(io::Error::other)?;
    tokio::spawn(driver);
    let mut client = client.ready().await.map_err(io::Error::other)?;
    let request = http::Request::post(uri)
        .version(http::Version::HTTP_2)
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(())
        .map_err(io::Error::other)?;
    let (response, tx) = client
        .send_request(request, false)
        .map_err(io::Error::other)?;
    // Do not await response headers here: servers can wait for the first Hunk.
    Ok(Box::new(Grpc {
        tx,
        response,
        rx: None,
        wire: BytesMut::new(),
        plain: Bytes::new(),
        ended: false,
        header_status: false,
        closed: false,
    }))
}
struct Grpc {
    tx: SendStream<Bytes>,
    response: ResponseFuture,
    rx: Option<RecvStream>,
    wire: BytesMut,
    plain: Bytes,
    ended: bool,
    header_status: bool,
    closed: bool,
}
impl Grpc {
    fn decode(&mut self) -> io::Result<bool> {
        if self.wire.len() < 5 {
            return Ok(false);
        }
        let n = u32::from_be_bytes(self.wire[1..5].try_into().unwrap()) as usize;
        if self.wire[0] != 0 || n > LIMIT {
            return Err(bad());
        }
        if self.wire.len() < n + 5 {
            return Ok(false);
        }
        self.wire.advance(5);
        // Decode repeated bytes directly to avoid allocating a Vec entry per tiny item.
        let mut body = self.wire.split_to(n).freeze();
        let mut plain = BytesMut::new();
        while !body.is_empty() {
            if body.get_u8() != 0x0a {
                return Err(bad());
            }
            let len = prost::decode_length_delimiter(&mut body).map_err(|_| bad())?;
            if len > body.len() {
                return Err(bad());
            }
            if plain.is_empty() && len == body.len() {
                self.plain = body;
                return Ok(true);
            }
            plain.extend_from_slice(&body.split_to(len));
        }
        self.plain = plain.freeze();
        Ok(true)
    }
}
impl AsyncRead for Grpc {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        if s.ended || dst.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if s.rx.is_none() {
            let response = ready!(Pin::new(&mut s.response).poll(cx)).map_err(io::Error::other)?;
            let h = response.headers();
            if response.status() != 200
                || !h.get("content-type").is_some_and(|v| {
                    matches!(
                        v.as_bytes(),
                        b"application/grpc" | b"application/grpc+proto"
                    )
                })
                || h.get("grpc-status").is_some_and(|v| v != "0")
            {
                return Poll::Ready(Err(bad()));
            }
            s.header_status = h.contains_key("grpc-status");
            s.rx = Some(response.into_body());
        }
        while s.plain.is_empty() {
            if s.decode()? {
                continue;
            }
            let rx = s.rx.as_mut().unwrap();
            match ready!(rx.poll_data(cx)) {
                Some(Ok(data)) => {
                    rx.flow_control()
                        .release_capacity(data.len())
                        .map_err(io::Error::other)?;
                    s.wire.extend_from_slice(&data)
                }
                Some(Err(e)) => return Poll::Ready(Err(io::Error::other(e))),
                None => {
                    let trailers = ready!(rx.poll_trailers(cx)).map_err(io::Error::other)?;
                    if !s.wire.is_empty()
                        || trailers
                            .as_ref()
                            .and_then(|h| h.get("grpc-status"))
                            .map_or(!s.header_status, |v| v != "0")
                    {
                        return Poll::Ready(Err(bad()));
                    }
                    s.ended = true;
                    return Poll::Ready(Ok(()));
                }
            }
        }
        let n = dst.remaining().min(s.plain.len());
        dst.put_slice(&s.plain.split_to(n));
        Poll::Ready(Ok(()))
    }
}
impl AsyncWrite for Grpc {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let n = data.len().min(16384);
        let tx = &mut self.tx;
        tx.reserve_capacity(n + 10);
        if tx.capacity() == 0 {
            ready!(tx.poll_capacity(cx))
                .ok_or(io::ErrorKind::BrokenPipe)?
                .map_err(io::Error::other)?;
        }
        // h2 buffers the remainder of one frame if the available window is smaller.
        let h = Hunk {
            data: vec![Bytes::copy_from_slice(&data[..n])],
        };
        let mut frame = Vec::with_capacity(n + 10);
        frame.push(0);
        frame.extend((h.encoded_len() as u32).to_be_bytes());
        h.encode(&mut frame).map_err(io::Error::other)?;
        tx.send_data(frame.into(), false)
            .map_err(io::Error::other)?;
        Poll::Ready(Ok(n))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.closed {
            self.tx
                .send_data(Bytes::new(), true)
                .map_err(io::Error::other)?;
            self.closed = true;
        }
        Poll::Ready(Ok(()))
    }
}
