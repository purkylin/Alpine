//! QUIC clients for Hysteria 2 and TUIC v5. No 0-RTT or insecure verification.
use crate::proxy::{Pipe, Target};
use prost::bytes::Bytes;
use quinn::{Connection, Endpoint, crypto::rustls::QuicClientConfig};
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex as Lock},
    time::{Duration, Instant},
};
use tokio::{
    io::AsyncReadExt,
    sync::{Mutex, mpsc},
};
use tokio_rustls::rustls;
use uuid::Uuid;
mod datagram;
use datagram::Packet;
fn bad() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid QUIC proxy message or settings",
    )
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub server: String,
    pub server_name: String,
    pub password: String,
}
pub(crate) struct Client {
    remote: String,
    name: String,
    password: String,
    user: Option<Uuid>,
    tls: rustls::ClientConfig,
    session: Mutex<Option<Arc<Session>>>,
}
type Routes = Arc<Lock<HashMap<u32, mpsc::Sender<Packet>>>>;
struct Session {
    conn: Connection,
    udp: bool,
    routes: Routes,
}
impl Drop for Session {
    fn drop(&mut self) {
        self.conn.close(0u32.into(), b"")
    }
}
impl Client {
    pub fn new(config: &Settings, user: Option<Uuid>) -> io::Result<Self> {
        let a = config
            .server
            .parse::<http1::uri::Authority>()
            .map_err(|_| bad())?;
        if a.port_u16().unwrap_or(0) == 0
            || a.host().is_empty()
            || config.server.contains('@')
            || config.password.is_empty()
            || user.is_some_and(|u| u.is_nil())
        {
            return Err(bad());
        }
        if user.is_none() {
            http1::HeaderValue::from_str(&config.password).map_err(|_| bad())?;
        }
        rustls::pki_types::ServerName::try_from(config.server_name.as_str()).map_err(|_| bad())?;
        let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(io::Error::other)?
        .with_root_certificates(rustls::RootCertStore::from_iter(
            webpki_roots::TLS_SERVER_ROOTS.iter().cloned(),
        ))
        .with_no_client_auth();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        Ok(Self {
            remote: config.server.clone(),
            name: config.server_name.clone(),
            password: config.password.clone(),
            user,
            tls,
            session: Mutex::new(None),
        })
    }
    async fn get(&self) -> io::Result<Arc<Session>> {
        let mut saved = self.session.lock().await;
        if let Some(s) = saved.as_ref()
            && s.conn.close_reason().is_none()
        {
            return Ok(s.clone());
        }
        let mut cfg = quinn::ClientConfig::new(Arc::new(
            QuicClientConfig::try_from(self.tls.clone()).map_err(io::Error::other)?,
        ));
        let mut transport = quinn::TransportConfig::default();
        transport
            .datagram_receive_buffer_size(Some(256 * 1024))
            .datagram_send_buffer_size(256 * 1024);
        cfg.transport_config(Arc::new(transport));
        let mut last = bad();
        for addr in tokio::net::lookup_host(&self.remote).await? {
            let bind = if addr.is_ipv4() {
                "0.0.0.0:0"
            } else {
                "[::]:0"
            };
            let endpoint = match Endpoint::client(bind.parse().unwrap()) {
                Ok(e) => e,
                Err(e) => {
                    last = e;
                    continue;
                }
            };
            let connecting = endpoint
                .connect_with(cfg.clone(), addr, &self.name)
                .map_err(io::Error::other)?;
            let conn = match tokio::time::timeout(Duration::from_secs(6), connecting).await {
                Ok(Ok(c)) => c,
                Ok(Err(e)) => {
                    last = io::Error::other(e);
                    continue;
                }
                Err(_) => {
                    last = io::ErrorKind::TimedOut.into();
                    continue;
                }
            };
            let udp = match self.user {
                Some(user) => {
                    tuic_auth(&conn, user, &self.password).await?;
                    true
                }
                None => hy_auth(&conn, &self.password).await?,
            };
            let routes = Routes::default();
            if udp {
                datagram::dispatch(conn.clone(), self.user.is_some(), routes.clone())
            }
            let session = Arc::new(Session { conn, udp, routes });
            *saved = Some(session.clone());
            return Ok(session);
        }
        Err(last)
    }
    pub async fn tcp(&self, target: &Target) -> io::Result<Pipe> {
        let session = self.get().await?;
        let (mut tx, mut rx) = session.conn.open_bi().await.map_err(io::Error::other)?;
        let mut b = vec![];
        if self.user.is_some() {
            b.extend([5, 1]);
            tuic_addr(&mut b, target)?;
        } else {
            b.extend([0x44, 1]);
            hy_addr(&mut b, target);
            b.push(0)
        }
        tx.write_all(&b).await.map_err(io::Error::other)?;
        if self.user.is_none() {
            let status = rx.read_u8().await?;
            for _ in 0..2 {
                let first = rx.read_u8().await?;
                let mut n = usize::from(first & 63);
                for _ in 1..(1usize << (first >> 6)) {
                    n = n * 256 + usize::from(rx.read_u8().await?)
                }
                if n > 4096 {
                    return Err(bad());
                }
                rx.read_exact(&mut vec![0; n])
                    .await
                    .map_err(io::Error::other)?;
            }
            if status != 0 {
                return Err(io::Error::other("Hysteria 2 target rejected"));
            }
        }
        Ok(Box::new(tokio::io::join(rx, tx)))
    }
    pub async fn udp(&self, target: SocketAddr) -> io::Result<datagram::Association> {
        let session = self.get().await?;
        if !session.udp || session.conn.max_datagram_size().is_none() {
            return Err(io::ErrorKind::Unsupported.into());
        }
        datagram::Association::new(session, target, self.user.is_some())
    }
}

async fn tuic_auth(conn: &Connection, user: Uuid, password: &str) -> io::Result<()> {
    let mut token = [0; 32];
    conn.export_keying_material(&mut token, user.as_bytes(), password.as_bytes())
        .map_err(|_| bad())?;
    let mut stream = conn.open_uni().await.map_err(io::Error::other)?;
    let mut auth = vec![5, 0];
    auth.extend(user.as_bytes());
    auth.extend(token);
    stream.write_all(&auth).await.map_err(io::Error::other)?;
    stream.finish().map_err(io::Error::other)?;
    let c = conn.clone();
    tokio::spawn(async move {
        loop {
            tokio::select! {
            _ = c.closed()=>break,
            _ = tokio::time::sleep(Duration::from_secs(10))=>{
            if c.send_datagram(Bytes::from_static(&[5,4])).is_err(){break}
            }
            }
        }
    });
    Ok(())
}
async fn hy_auth(conn: &Connection, password: &str) -> io::Result<bool> {
    let (mut driver, mut sender) = h3::client::new(h3_quinn::Connection::new(conn.clone()))
        .await
        .map_err(io::Error::other)?;
    let task = tokio::spawn(async move { driver.wait_idle().await });
    let request = http1::Request::post("https://hysteria/auth")
        .header("hysteria-auth", password)
        .header("hysteria-cc-rx", "0")
        .body(())
        .map_err(|_| bad())?;
    let mut s = sender
        .send_request(request)
        .await
        .map_err(io::Error::other)?;
    s.finish().await.map_err(io::Error::other)?;
    let response = s.recv_response().await.map_err(io::Error::other)?;
    if response.status().as_u16() != 233 {
        conn.close(0u32.into(), b"auth rejected");
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Hysteria 2 authorization failed",
        ));
    }
    let udp = response
        .headers()
        .get("hysteria-udp")
        .is_some_and(|v| v == "true");
    // Dropping h3's last sender closes the connection, including its proxy streams.
    let c = conn.clone();
    tokio::spawn(async move {
        c.closed().await;
        drop(sender);
        task.abort()
    });
    Ok(udp)
}
fn hy_addr(b: &mut Vec<u8>, target: &Target) {
    let addr = target.authority();
    let len = addr.len();
    if len < 64 {
        b.push(len as u8)
    } else {
        b.extend((len as u16 | 0x4000).to_be_bytes())
    }
    b.extend(addr.as_bytes())
}
fn tuic_addr(b: &mut Vec<u8>, target: &Target) -> io::Result<()> {
    match target.0.parse::<IpAddr>() {
        Ok(IpAddr::V4(a)) => {
            b.push(1);
            b.extend(a.octets())
        }
        Ok(IpAddr::V6(a)) => {
            b.push(2);
            b.extend(a.octets())
        }
        Err(_) => {
            b.extend([0, u8::try_from(target.0.len()).map_err(|_| bad())?]);
            b.extend(target.0.as_bytes())
        }
    }
    b.extend(target.1.to_be_bytes());
    Ok(())
}

#[cfg(test)]
mod tests;
