use crate::stack::{Incoming, Route, Tunnel, udp_packet};
use crate::transport::Transport;
use serde::Deserialize;
use sha2::{Digest, Sha224};
use shadowsocks::{
    ProxyClientStream, ServerConfig,
    config::ServerType,
    context::{Context, SharedContext},
    relay::socks5::Address,
};
use std::{
    io::{self, Error, ErrorKind},
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    time::timeout,
};
use tokio_rustls::{
    TlsConnector,
    rustls::{ClientConfig, RootCertStore},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub listen: SocketAddr,
    pub outbound: Outbound,
}
#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Outbound {
    Direct,
    Hysteria2(crate::quic::Settings),
    Tuic {
        server: String,
        server_name: String,
        uuid: uuid::Uuid,
        password: String,
    },
    Reject,
    Socks5 {
        server: String,
    },
    Http {
        server: String,
    },
    Shadowsocks {
        server: String,
        method: String,
        password: String,
    },
    Vmess {
        server: String,
        uuid: uuid::Uuid,
        tls: bool,
        server_name: Option<String>,
        #[serde(default)]
        transport: Transport,
        #[serde(default)]
        security: crate::vmess::Cipher,
        #[serde(default)]
        alter_id: u16,
    },
    Vless {
        flow: Option<crate::vision::Flow>,
        reality: Option<crate::vision::Reality>,
        server: String,
        uuid: uuid::Uuid,
        tls: bool,
        server_name: Option<String>,
        #[serde(default)]
        transport: Transport,
    },
    Trojan {
        #[serde(default)]
        transport: Transport,
        server: String,
        server_name: String,
        password: String,
    },
}
pub trait Stream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Stream for T {}
pub(crate) type Pipe = Box<dyn Stream>;
fn invalid() -> Error {
    Error::new(
        ErrorKind::InvalidData,
        "invalid proxy message or configuration",
    )
}
fn denied() -> Error {
    Error::new(ErrorKind::PermissionDenied, "connection rejected")
}
fn check(ok: bool) -> io::Result<()> {
    if ok { Ok(()) } else { Err(invalid()) }
}
const CONNECT: Duration = Duration::from_secs(15);
#[derive(Clone, Debug, PartialEq)]
pub struct Target(pub String, pub u16);
impl From<SocketAddr> for Target {
    fn from(a: SocketAddr) -> Self {
        Self(a.ip().to_string(), a.port())
    }
}
impl Target {
    fn validate(&self) -> io::Result<()> {
        check(
            self.1 != 0
                && !self.0.is_empty()
                && self.0.len() <= 255
                && (self.0.parse::<IpAddr>().is_ok()
                    || self
                        .0
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b".-_".contains(&b))),
        )
    }
    fn encode(&self) -> Vec<u8> {
        let mut b = vec![];
        match self.0.parse() {
            Ok(IpAddr::V4(ip)) => {
                b.push(1);
                b.extend(ip.octets())
            }
            Ok(IpAddr::V6(ip)) => {
                b.push(4);
                b.extend(ip.octets())
            }
            Err(_) => {
                b.extend([3, self.0.len() as u8]);
                b.extend(self.0.as_bytes())
            }
        }
        b.extend(self.1.to_be_bytes());
        b
    }
    async fn read(s: &mut (impl AsyncRead + Unpin)) -> io::Result<Self> {
        let host = match s.read_u8().await? {
            1 => std::net::Ipv4Addr::from(s.read_u32().await?).to_string(),
            4 => std::net::Ipv6Addr::from(s.read_u128().await?).to_string(),
            3 => {
                let mut b = vec![0; s.read_u8().await? as usize];
                s.read_exact(&mut b).await?;
                String::from_utf8(b).map_err(|_| invalid())?
            }
            _ => return Err(invalid()),
        };
        Ok(Self(host, s.read_u16().await?))
    }
    pub(crate) fn authority(&self) -> String {
        if self.0.contains(':') {
            format!("[{}]:{}", self.0, self.1)
        } else {
            format!("{}:{}", self.0, self.1)
        }
    }
    fn address(&self) -> Address {
        match self.0.parse::<IpAddr>() {
            Ok(ip) => Address::SocketAddress(SocketAddr::new(ip, self.1)),
            Err(_) => Address::DomainNameAddress(self.0.clone(), self.1),
        }
    }
}
async fn header(s: &mut TcpStream) -> io::Result<String> {
    let mut b = vec![];
    while b.len() < 16384 {
        b.push(s.read_u8().await?);
        if b.ends_with(b"\r\n\r\n") {
            return String::from_utf8(b).map_err(|_| invalid());
        }
    }
    Err(invalid())
}
async fn socks(server: &str, target: &Target, cmd: u8) -> io::Result<(TcpStream, Target)> {
    let mut s = TcpStream::connect(server).await?;
    s.write_all(&[5, 1, 0]).await?;
    check(s.read_u16().await? == 0x0500)?;
    let mut b = vec![5, cmd, 0];
    b.extend(target.encode());
    s.write_all(&b).await?;
    check(s.read_u16().await? == 0x0500 && s.read_u8().await? == 0)?;
    let bound = Target::read(&mut s).await?;
    Ok((s, bound))
}
pub struct Engine {
    policy: Option<crate::router::Policy>,
    out: Outbound,
    ss: Option<(SharedContext, ServerConfig)>,
    tls: Option<TlsConnector>,
    vision: Option<crate::vision::Client>,
    quic: Option<crate::quic::Client>,
}
impl Engine {
    pub fn new(out: Outbound) -> io::Result<Self> {
        let quic = match &out {
            Outbound::Hysteria2(config) => Some(crate::quic::Client::new(config, None)?),
            Outbound::Tuic {
                server,
                server_name,
                uuid,
                password,
            } => Some(crate::quic::Client::new(
                &crate::quic::Settings {
                    server: server.clone(),
                    server_name: server_name.clone(),
                    password: password.clone(),
                },
                Some(*uuid),
            )?),
            _ => None,
        };
        let mut ss = None;
        let mut tls = None;
        if let Outbound::Vmess { alter_id, uuid, .. } = &out {
            check(*alter_id == 0)?;
            crate::vmess::key(uuid)?;
        }
        match &out {
            Outbound::Shadowsocks {
                server,
                method,
                password,
            } => {
                check(
                    matches!(
                        method.as_str(),
                        "aes-128-gcm" | "aes-256-gcm" | "chacha20-ietf-poly1305"
                    ) && !password.is_empty(),
                )?;
                let config = ServerConfig::new(
                    server
                        .parse::<shadowsocks::config::ServerAddr>()
                        .map_err(|_| invalid())?,
                    password,
                    method.parse().map_err(|_| invalid())?,
                )
                .map_err(|_| invalid())?;
                ss = Some((Context::new_shared(ServerType::Local), config));
            }
            Outbound::Vmess {
                server,
                uuid,
                tls: secure,
                server_name,
                transport,
                ..
            }
            | Outbound::Vless {
                server,
                uuid,
                tls: secure,
                server_name,
                transport,
                ..
            } => {
                check(!uuid.is_nil() && *secure == server_name.is_some())?;
                transport.validate(server, server_name.as_deref())?;
            }
            Outbound::Trojan {
                server,
                server_name,
                password,
                transport,
            } => {
                check(!password.is_empty())?;
                transport.validate(server, Some(server_name))?;
            }
            _ => (),
        }
        let vision = crate::vision::Client::build(&out)?;
        if vision.is_none()
            && matches!(
                out,
                Outbound::Trojan { .. }
                    | Outbound::Vless { tls: true, .. }
                    | Outbound::Vmess { tls: true, .. }
            )
        {
            let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            let mut config = ClientConfig::builder_with_provider(Arc::new(
                tokio_rustls::rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .expect("AWS-LC TLS defaults")
            .with_root_certificates(roots)
            .with_no_client_auth();
            if matches!(
                &out,
                Outbound::Vless { transport, .. }
                    | Outbound::Vmess { transport, .. }
                    | Outbound::Trojan { transport, .. } if transport.grpc()
            ) {
                config.alpn_protocols = vec![b"h2".to_vec()];
            }
            tls = Some(TlsConnector::from(Arc::new(config)));
        }
        Ok(Self {
            out,
            ss,
            vision,
            quic,
            tls,
            policy: None,
        })
    }
    pub fn configured(cfg: crate::router::Settings) -> io::Result<Self> {
        let mut e = Self::new(Outbound::Reject)?;
        e.policy = Some(crate::router::Policy::build(cfg)?);
        Ok(e)
    }
    fn dns(&self) -> Option<&crate::dns::Dns> {
        self.policy.as_ref()?.dns.as_ref()
    }
    fn select(&self, t: &Target, tcp: bool) -> io::Result<(&Engine, Target)> {
        match &self.policy {
            Some(p) => p.select(t, tcp),
            None => Ok((self, t.clone())),
        }
    }
    pub async fn connect(&self, t: &Target) -> io::Result<Pipe> {
        t.validate()?;
        let (exit, target) = self.select(t, true)?;
        target.validate()?;
        timeout(CONNECT, async {
            if matches!(exit.out, Outbound::Direct)
                && target.0.parse::<IpAddr>().is_err()
                && let Some(dns) = self.dns()
            {
                let addresses = dns.addresses(&target).await?;
                return Ok(Box::new(TcpStream::connect(addresses.as_slice()).await?) as Pipe);
            }
            exit.open(&target).await
        })
        .await?
    }
    async fn open(&self, t: &Target) -> io::Result<Pipe> {
        if let Some(vision) = &self.vision {
            return vision.tcp(t).await;
        }
        match &self.out {
            Outbound::Hysteria2(_) | Outbound::Tuic { .. } => {
                self.quic.as_ref().ok_or_else(invalid)?.tcp(t).await
            }
            Outbound::Direct => Ok(Box::new(TcpStream::connect((t.0.as_str(), t.1)).await?)),
            Outbound::Reject => Err(denied()),
            Outbound::Socks5 { server } => Ok(Box::new(socks(server, t, 1).await?.0)),
            Outbound::Http { server } => {
                let mut s = TcpStream::connect(server).await?;
                let h = t.authority();
                s.write_all(format!("CONNECT {h} HTTP/1.1\r\nHost: {h}\r\n\r\n").as_bytes())
                    .await?;
                let response = header(&mut s).await?;
                let mut parts = response
                    .lines()
                    .next()
                    .ok_or_else(invalid)?
                    .split_whitespace();
                check(
                    matches!(parts.next(), Some("HTTP/1.1" | "HTTP/1.0"))
                        && parts.next() == Some("200"),
                )?;
                Ok(Box::new(s))
            }
            Outbound::Shadowsocks { .. } => {
                let (ctx, cfg) = self.ss.as_ref().unwrap();
                let mut s = ProxyClientStream::connect(ctx.clone(), cfg, t.address()).await?;
                let _ = s.write(&[]).await?; // Flush the target for server-first protocols.
                Ok(Box::new(s))
            }
            Outbound::Vmess { .. } => self.vmess(t, false).await,
            Outbound::Vless { .. } => self.vless(t, false).await,
            Outbound::Trojan { .. } => self.trojan(t, 1).await,
        }
    }
    async fn vmess(&self, t: &Target, udp: bool) -> io::Result<Pipe> {
        let Outbound::Vmess {
            server,
            uuid,
            server_name,
            transport,
            security,
            ..
        } = &self.out
        else {
            return Err(invalid());
        };
        let stream = transport
            .dial(server, self.tls.as_ref().zip(server_name.as_deref()))
            .await?;
        crate::vmess::open(stream, uuid, t, udp, *security).await
    }
    async fn vless(&self, t: &Target, udp: bool) -> io::Result<Pipe> {
        let Outbound::Vless {
            server,
            uuid,
            server_name,
            transport,
            ..
        } = &self.out
        else {
            return Err(invalid());
        };
        let stream = transport
            .dial(server, self.tls.as_ref().zip(server_name.as_deref()))
            .await?;
        crate::vless::open(stream, uuid, t, udp).await
    }
    async fn trojan(&self, t: &Target, cmd: u8) -> io::Result<Pipe> {
        let Outbound::Trojan {
            server,
            server_name,
            password,
            transport,
        } = &self.out
        else {
            return Err(invalid());
        };
        let mut s = transport
            .dial(
                server,
                Some((self.tls.as_ref().ok_or_else(invalid)?, server_name)),
            )
            .await?;
        let mut b = format!("{:x}\r\n", Sha224::digest(password.as_bytes())).into_bytes();
        b.push(cmd);
        b.extend(t.encode());
        b.extend(b"\r\n");
        s.write_all(&b).await?;
        s.flush().await?;
        Ok(s)
    }
}
async fn handshake(s: &mut TcpStream) -> io::Result<(bool, Target)> {
    let mut first = [0];
    check(s.peek(&mut first).await? > 0)?;
    let socks = first[0] == 5;
    let t = if socks {
        s.read_u8().await?;
        let mut methods = vec![0; s.read_u8().await? as usize];
        s.read_exact(&mut methods).await?;
        if !methods.contains(&0) {
            s.write_all(&[5, 255]).await?;
            return Err(denied());
        }
        s.write_all(&[5, 0]).await?;
        if s.read_u16().await? != 0x0501 || s.read_u8().await? != 0 {
            s.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            return Err(invalid());
        }
        Target::read(s).await?
    } else {
        let h = header(s).await?;
        let mut parts = h.lines().next().ok_or_else(invalid)?.split_whitespace();
        if parts.next() != Some("CONNECT") {
            s.write_all(b"HTTP/1.1 405 Method Not Allowed\r\n\r\n")
                .await?;
            return Err(invalid());
        }
        let (host, p) = parts
            .next()
            .and_then(|v| v.rsplit_once(':'))
            .ok_or_else(invalid)?;
        check(matches!(parts.next(), Some("HTTP/1.0" | "HTTP/1.1")))?;
        Target(
            host.trim_matches(['[', ']']).to_owned(),
            p.parse().map_err(|_| invalid())?,
        )
    };
    t.validate()?;
    Ok((socks, t))
}
async fn session(mut client: TcpStream, e: Arc<Engine>) -> io::Result<()> {
    let (socks, target) = timeout(CONNECT, handshake(&mut client)).await??;
    let upstream = e.connect(&target).await;
    let ok = upstream.is_ok();
    if socks {
        client
            .write_all(&[5, if ok { 0 } else { 1 }, 0, 1, 0, 0, 0, 0, 0, 0])
            .await?
    } else {
        client
            .write_all(if ok {
                b"HTTP/1.1 200 Connection Established\r\n\r\n"
            } else {
                b"HTTP/1.1 502 Bad Gateway\r\n\r\n"
            })
            .await?
    }
    tokio::io::copy_bidirectional(&mut client, &mut upstream?).await?;
    Ok(())
}

pub async fn serve(listener: TcpListener, engine: Arc<Engine>) -> io::Result<()> {
    check(listener.local_addr()?.ip().is_loopback())?;
    let mut tasks = tokio::task::JoinSet::new();
    loop {
        let accepted = tokio::select! {
            Some(_) = tasks.join_next() => continue,
            r = listener.accept(), if tasks.len() < 1024 => r,
        };
        let (socket, _) = accepted?;
        let engine = engine.clone();
        tasks.spawn(async move {
            if let Err(err) = session(socket, engine).await {
                eprintln!("proxy: {:?}", err.kind());
            }
        });
    }
}

async fn udp_flow(
    e: Arc<Engine>,
    r: Route,
    mut packets: tokio::sync::mpsc::Receiver<Vec<u8>>,
    out: tokio::sync::mpsc::Sender<Vec<u8>>,
) -> io::Result<()> {
    let reply = Route {
        source: r.target,
        target: r.source,
    };
    if let Some(dns) = e.dns().filter(|d| d.matches(r.target)) {
        while let Ok(Some(data)) = timeout(Duration::from_secs(15), packets.recv()).await {
            if let Ok(bytes) = dns.answer(&data, 512).await
                && let Some(packet) = udp_packet(reply, &bytes)
            {
                let _ = out.try_send(packet);
            }
        }
        return Ok(());
    }
    let (exit, mut target) = e.select(&r.target.into(), false)?;
    if matches!(exit.out, Outbound::Reject | Outbound::Http { .. }) {
        return Err(denied());
    }
    if target.0.parse::<IpAddr>().is_err() {
        target = Target::from(e.dns().ok_or_else(invalid)?.addresses(&target).await?[0]);
    }
    let resolved = SocketAddr::new(target.0.parse().map_err(|_| invalid())?, target.1);
    let e = exit;
    if let Some(client) = &e.quic {
        let mut flow = timeout(CONNECT, client.udp(resolved)).await??;
        loop {
            tokio::select! {
                packet=packets.recv()=>{
                    let Some(data)=packet else{return Ok(())};
                    flow.send(&data)?;
                }
                result=flow.recv()=>{
                    if let Some(p)=udp_packet(reply,&result?){let _=out.try_send(p);}
                }
                _=tokio::time::sleep(Duration::from_secs(60))=>return Ok(()),
            }
        }
    }
    if let Some(client) = &e.vision {
        let socket = timeout(CONNECT, client.udp(resolved)).await??;
        let mut buf = vec![0; 2048];
        loop {
            tokio::select! {
                packet=packets.recv()=>{
                    let Some(data)=packet else{break};
                    socket.write_packet(&data,&resolved).await.map_err(Error::other)?;
                }
                result=socket.read_packet(&mut buf)=>{
                    let (n,from)=result.map_err(Error::other)?;
                    if from==resolved && let Some(p)=udp_packet(reply,&buf[..n]){let _=out.try_send(p);}
                }
                _=tokio::time::sleep(Duration::from_secs(60))=>break,
            }
        }
        return socket.close().map_err(Error::other);
    }
    if let Some((ctx, cfg)) = &e.ss {
        let socket = timeout(CONNECT, shadowsocks::ProxySocket::connect(ctx.clone(), cfg))
            .await?
            .map_err(Error::other)?;
        let mut buf = vec![0; 2048];
        let addr = target.address();
        loop {
            tokio::select! {
                packet = packets.recv() => {
                    let Some(data) = packet else { return Ok(()) };
                    socket.send(&addr, &data).await.map_err(Error::other)?;
                }
                res = socket.recv(&mut buf) => {
                    let (n, from, _) = res.map_err(Error::other)?;
                    if from == addr && let Some(p) = udp_packet(reply, &buf[..n]) {
                        let _ = out.try_send(p);
                    }
                }
                _ = tokio::time::sleep(Duration::from_secs(60)) => return Ok(()),
            }
        }
    }
    let vless = matches!(e.out, Outbound::Vless { .. });
    let vmess = matches!(e.out, Outbound::Vmess { .. });
    if vmess || vless || matches!(e.out, Outbound::Trojan { .. }) {
        let stream = timeout(CONNECT, async {
            if vmess {
                e.vmess(&target, true).await
            } else if vless {
                e.vless(&target, true).await
            } else {
                e.trojan(&target, 3).await
            }
        })
        .await??;
        let (mut reader, mut writer) = tokio::io::split(stream);
        let (pulse, mut activity) = tokio::sync::watch::channel(());
        let send = async {
            while let Some(data) = packets.recv().await {
                if vmess {
                    // One datagram per VMess chunk, without an extra length prefix.
                    if !data.is_empty() {
                        writer.write_all(&data).await?;
                        writer.flush().await?;
                        pulse.send_replace(());
                    }
                    continue;
                }
                let mut b = if vless { vec![] } else { target.encode() };
                b.extend((data.len() as u16).to_be_bytes());
                if !vless {
                    b.extend(b"\r\n");
                }
                b.extend(data);
                writer.write_all(&b).await?;
                writer.flush().await?;
                pulse.send_replace(());
            }
            Ok::<(), Error>(())
        };
        let recv = async {
            loop {
                let from = if vmess || vless {
                    target.clone()
                } else {
                    Target::read(&mut reader).await?
                };
                let len = reader.read_u16().await? as usize;
                check(len <= 1500 && (vmess || vless || reader.read_u16().await? == 0x0d0a))?;
                let mut data = vec![0; len];
                reader.read_exact(&mut data).await?;
                pulse.send_replace(());
                if from == target
                    && let Some(p) = udp_packet(reply, &data)
                {
                    let _ = out.try_send(p);
                }
            }
        };
        let idle = async {
            while let Ok(Ok(())) = timeout(Duration::from_secs(60), activity.changed()).await {}
        };
        return tokio::select! {
        r = send => r,
        r = recv => r,
        _ = idle => Ok(()),
        };
    }
    let mut ctrl = None;
    let mut prefix = vec![];
    let remote = match &e.out {
        Outbound::Direct => resolved,
        Outbound::Socks5 { server } => {
            let (s, bound) =
                timeout(CONNECT, socks(server, &Target("0.0.0.0".into(), 0), 3)).await??;
            let mut addr = tokio::net::lookup_host((bound.0.as_str(), bound.1))
                .await?
                .next()
                .ok_or_else(invalid)?;
            if addr.ip().is_unspecified() {
                addr.set_ip(s.peer_addr()?.ip())
            }
            ctrl = Some(s);
            prefix.extend([0, 0, 0]);
            prefix.extend(target.encode());
            addr
        }
        Outbound::Reject => return Err(denied()),
        _ => return Err(ErrorKind::Unsupported.into()),
    };
    let socket = UdpSocket::bind(if remote.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    })
    .await?;
    socket.connect(remote).await?;
    let mut buf = [0; 1600];
    // Read readiness alone can be stale after the ASSOCIATE handshake.
    let control_closed = async {
        if let Some(mut stream) = ctrl {
            let _ = stream.read_u8().await;
        } else {
            std::future::pending::<()>().await
        }
    };
    tokio::pin!(control_closed);
    loop {
        tokio::select! {
            data = packets.recv() => {
                let Some(data) = data else { return Ok(()) };
                let mut payload = prefix.clone();
                payload.extend(data);
                socket.send(&payload).await?;
            }
            n = socket.recv(&mut buf) => {
                if let Some(data) = buf[..n?].strip_prefix(prefix.as_slice())
                    && let Some(p) = udp_packet(reply, data) {
                    let _ = out.try_send(p);
                }
            }
            _ = tokio::time::sleep(Duration::from_secs(60)) => return Ok(()),
            _ = &mut control_closed => return Ok(()),
        }
    }
}

/// Returns raw ingress and egress channels. Dropping egress cancels child relays.
pub fn forward(
    engine: Arc<Engine>,
) -> (
    tokio::sync::mpsc::Sender<Vec<u8>>,
    tokio::sync::mpsc::Receiver<Vec<u8>>,
) {
    let Tunnel {
        input,
        mut output,
        mut incoming,
    } = Tunnel::start();
    let (tx, rx) = tokio::sync::mpsc::channel(128);
    tokio::spawn(async move {
        let mut tasks = tokio::task::JoinSet::new();
        let mut udp = std::collections::HashMap::<Route, tokio::sync::mpsc::Sender<Vec<u8>>>::new();
        loop {
            let item = tokio::select! {
                _ = tx.closed() => break,
                Some(_) = tasks.join_next() => {
                    udp.retain(|_, v| !v.is_closed());
                    continue;
                }
                p = output.recv() => {
                    let Some(p) = p else { break };
                    if tx.send(p).await.is_err() { break }
                    continue;
                }
                item = incoming.recv() => item,
            };
            let Some(item) = item else { break };
            let e = engine.clone();
            match item {
                Incoming::Tcp(r, mut client) => {
                    if tasks.len() >= 1536 {
                        continue;
                    }
                    tasks.spawn(async move {
                        if let Some(dns) = e.dns().filter(|d| d.matches(r.target)) {
                            return dns.tcp(client).await;
                        }
                        let mut remote = e.connect(&r.target.into()).await?;
                        tokio::io::copy_bidirectional(&mut client, &mut remote).await?;
                        Ok::<(), Error>(())
                    });
                }
                Incoming::Udp(r, p) => {
                    if udp.get(&r).is_none_or(|s| s.is_closed()) {
                        if udp.len() >= 512 {
                            continue;
                        }
                        let (send, recv) = tokio::sync::mpsc::channel(16);
                        udp.insert(r, send);
                        tasks.spawn(udp_flow(e, r, recv, tx.clone()));
                    }
                    let _ = udp[&r].try_send(p);
                }
            }
        }
    });
    (input, rx)
}
#[cfg(test)]
mod tests {
    use super::*;
    use tokio_rustls::{
        TlsAcceptor,
        rustls::{ServerConfig as TlsServer, pki_types::PrivatePkcs8KeyDer},
    };
    #[tokio::test]
    async fn trojan_tls() {
        timeout(Duration::from_secs(6), async {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
            let der = cert.cert.der().clone();
            let key = PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der());
            let tls = TlsAcceptor::from(Arc::new(
                TlsServer::builder_with_provider(Arc::new(
                    tokio_rustls::rustls::crypto::aws_lc_rs::default_provider(),
                ))
                .with_safe_default_protocol_versions()
                .expect("AWS-LC TLS defaults")
                .with_no_client_auth()
                .with_single_cert(vec![der.clone()], key.into())
                .unwrap(),
            ));
            let mut e = Engine::new(Outbound::Trojan {
                transport: Transport::Tcp,
                server: l.local_addr().unwrap().to_string(),
                server_name: "localhost".into(),
                password: "test".into(),
            })
            .unwrap();
            let task = tokio::spawn(async move {
                assert!(tls.accept(l.accept().await.unwrap().0).await.is_err());
                let mut s = tls.accept(l.accept().await.unwrap().0).await.unwrap();
                let mut h = [0; 68];
                s.read_exact(&mut h).await.unwrap();
                assert_eq!(
                    &h[..56],
                    format!("{:x}", Sha224::digest(b"test")).as_bytes()
                );
                assert_eq!(&h[56..], b"\r\n\x01\x01\x7f\x00\x00\x01\x01\xbb\r\n");
                let mut b = [0; 4];
                s.read_exact(&mut b).await.unwrap();
                s.write_all(&b).await.unwrap();
                let mut udp = tls.accept(l.accept().await.unwrap().0).await.unwrap();
                udp.read_exact(&mut h).await.unwrap();
                assert_eq!(&h[56..], b"\r\n\x03\x01\x7f\x00\x00\x01\x01\xbb\r\n");
                let mut frame = [0; 15];
                udp.read_exact(&mut frame).await.unwrap();
                assert_eq!(&frame, b"\x01\x7f\x00\x00\x01\x01\xbb\x00\x04\r\ntest");
                udp.write_all(&frame).await.unwrap();
            });
            let t = Target("127.0.0.1".into(), 443);
            assert!(e.connect(&t).await.is_err());
            let mut roots = RootCertStore::empty();
            roots.add(der).unwrap();
            e.tls = Some(TlsConnector::from(Arc::new(
                ClientConfig::builder_with_provider(Arc::new(
                    tokio_rustls::rustls::crypto::aws_lc_rs::default_provider(),
                ))
                .with_safe_default_protocol_versions()
                .expect("AWS-LC TLS defaults")
                .with_root_certificates(roots)
                .with_no_client_auth(),
            )));
            let mut s = e.connect(&t).await.unwrap();
            s.write_all(b"test").await.unwrap();
            let mut b = [0; 4];
            s.read_exact(&mut b).await.unwrap();
            assert_eq!(&b, b"test");
            let (tx, mut rx) = forward(Arc::new(e));
            let r = Route {
                source: "10.1.1.3:1000".parse().unwrap(),
                target: "127.0.0.1:443".parse().unwrap(),
            };
            tx.send(udp_packet(r, b"test").unwrap()).await.unwrap();
            assert_eq!(
                rx.recv().await.unwrap(),
                udp_packet(
                    Route {
                        source: r.target,
                        target: r.source
                    },
                    b"test"
                )
                .unwrap()
            );
            task.await.unwrap();
        })
        .await
        .unwrap()
    }
}

#[cfg(test)]
mod transport_tests;

#[cfg(test)]
mod vmess_grpc_tests;
