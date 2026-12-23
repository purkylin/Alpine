//! Dial TCP, optionally authenticate TLS, then upgrade to WebSocket.
use crate::proxy::Pipe;
use futures_util::{Sink, Stream};
use serde::Deserialize;
use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
};
use tokio_rustls::{TlsConnector, rustls::pki_types::ServerName};
use tokio_tungstenite::{
    WebSocketStream, client_async_with_config,
    tungstenite::{
        Bytes, Message,
        client::IntoClientRequest,
        http::{Uri, uri::Authority},
        protocol::WebSocketConfig,
    },
};

#[derive(Default, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Transport {
    #[default]
    Tcp,
    Grpc {
        service_name: String,
        authority: Option<String>,
        #[serde(default)]
        multi: bool,
    },
    Websocket {
        path: String,
        host: Option<String>,
    },
}
fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "invalid transport settings")
}
fn authority(value: &str) -> io::Result<Authority> {
    let a = value.parse::<Authority>().map_err(|_| invalid())?;
    if value.contains('@') || a.host().is_empty() {
        return Err(invalid());
    }
    Ok(a)
}
impl Transport {
    fn uri(&self, server: &str, secure: bool) -> io::Result<Option<Uri>> {
        let endpoint = authority(server)?;
        if endpoint.port_u16().unwrap_or(0) == 0 {
            return Err(invalid());
        }
        let Self::Websocket { path, host } = self else {
            return Ok(None);
        };
        if !path.starts_with('/') || path.contains('#') {
            return Err(invalid());
        }
        let uri = Uri::builder()
            .scheme(if secure { "wss" } else { "ws" })
            .authority(authority(host.as_deref().unwrap_or(server))?)
            .path_and_query(path.as_str())
            .build()
            .map_err(|_| invalid())?;
        Ok(Some(uri))
    }
    pub(crate) fn grpc(&self) -> bool {
        matches!(self, Self::Grpc { .. })
    }
    fn grpc_uri(&self, server: &str, name: Option<&str>) -> io::Result<Option<http::Uri>> {
        let Self::Grpc {
            service_name,
            authority: host,
            multi,
        } = self
        else {
            return Ok(None);
        };
        let host = host.as_deref().or(name).unwrap_or(server);
        authority(host)?;
        crate::grpc::uri(service_name, host, name.is_some(), *multi).map(Some)
    }
    pub(crate) fn validate(&self, server: &str, name: Option<&str>) -> io::Result<()> {
        self.uri(server, name.is_some())?;
        self.grpc_uri(server, name)?;
        if let Some(n) = name {
            ServerName::try_from(n).map_err(|_| invalid())?;
        }
        Ok(())
    }
    pub(crate) async fn dial(
        &self,
        server: &str,
        tls: Option<(&TlsConnector, &str)>,
    ) -> io::Result<Pipe> {
        let uri = self.uri(server, tls.is_some())?;
        let tcp = TcpStream::connect(server).await?;
        tcp.set_nodelay(true)?;
        let grpc = self.grpc_uri(server, tls.map(|(_, name)| name))?;
        let stream: Pipe = match tls {
            Some((connector, name)) => {
                let conn = connector
                    .connect(
                        ServerName::try_from(name.to_owned()).map_err(|_| invalid())?,
                        tcp,
                    )
                    .await?;
                if grpc.is_some() && conn.get_ref().1.alpn_protocol() != Some(b"h2") {
                    return Err(io::Error::other("gRPC needs h2 ALPN"));
                }
                Box::new(conn)
            }
            None => Box::new(tcp),
        };
        if let Some(uri) = grpc {
            return crate::grpc::open(stream, uri).await;
        }
        let Some(uri) = uri else { return Ok(stream) };
        let request = uri.into_client_request().map_err(|_| invalid())?;
        let cfg = WebSocketConfig::default()
            .read_buffer_size(8192)
            .write_buffer_size(0)
            .max_write_buffer_size(65536)
            .max_frame_size(Some(1024 * 1024))
            .max_message_size(Some(1024 * 1024));
        let (ws, _) = client_async_with_config(request, stream, Some(cfg))
            .await
            .map_err(io::Error::other)?;
        Ok(Box::new(BinaryStream {
            ws,
            pending: Bytes::new(),
            closed: false,
        }))
    }
}

struct BinaryStream {
    ws: WebSocketStream<Pipe>,
    pending: Bytes,
    closed: bool,
}
impl AsyncRead for BinaryStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if dst.remaining() == 0 || self.closed {
            return Poll::Ready(Ok(()));
        }
        while self.pending.is_empty() {
            match ready!(Pin::new(&mut self.ws).poll_next(cx)) {
                Some(Ok(Message::Binary(data))) => self.pending = data,
                Some(Ok(Message::Close(_))) | None => {
                    self.closed = true;
                    return Poll::Ready(Ok(()));
                }
                Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
                Some(Ok(_)) => return Poll::Ready(Err(io::ErrorKind::InvalidData.into())),
                Some(Err(e)) => return Poll::Ready(Err(io::Error::other(e))),
            }
        }
        let n = dst.remaining().min(self.pending.len());
        dst.put_slice(&self.pending.split_to(n));
        Poll::Ready(Ok(()))
    }
}
impl AsyncWrite for BinaryStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut ws = Pin::new(&mut self.ws);
        ready!(ws.as_mut().poll_ready(cx)).map_err(io::Error::other)?;
        let n = data.len().min(16384);
        ws.start_send(Message::Binary(Bytes::copy_from_slice(&data[..n])))
            .map_err(io::Error::other)?;
        Poll::Ready(Ok(n))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.ws)
            .poll_flush(cx)
            .map_err(io::Error::other)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.ws)
            .poll_close(cx)
            .map_err(io::Error::other)
    }
}
