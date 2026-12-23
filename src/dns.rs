use crate::proxy::Target;
use hickory_resolver::{
    TokioAsyncResolver,
    config::{LookupIpStrategy, NameServerConfig, Protocol, ResolverConfig, ResolverOpts},
    error::ResolveErrorKind,
    proto::{
        op::{Message, MessageType, OpCode, ResponseCode},
        rr::{
            DNSClass, RData, Record, RecordType,
            rdata::{A, AAAA},
        },
    },
};
use serde::Deserialize;
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Mutex,
    time::{Duration, Instant},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsConfig {
    pub upstream: SocketAddr,
    pub tls_name: Option<String>,
    pub intercept: Option<SocketAddr>,
    #[serde(default)]
    pub fake_ip: bool,
}

const V4: u32 = 0xc6120000;
const V6: u128 = 0xfd00_0198_0018_0000_0000_0000_0000_0000;
#[derive(Default)]
struct Table {
    ids: HashMap<String, usize>,
    names: Vec<String>,
}
pub(crate) struct Dns {
    resolver: TokioAsyncResolver,
    intercept: Option<SocketAddr>,
    fake: Option<Mutex<Table>>,
}
fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "invalid DNS configuration or packet",
    )
}
impl Dns {
    pub fn new(c: DnsConfig) -> io::Result<Self> {
        Self::build(c, |_| {})
    }
    fn build(c: DnsConfig, configure: impl FnOnce(&mut ResolverConfig)) -> io::Result<Self> {
        if c.upstream.port() == 0
            || c.intercept.is_some_and(|a| a.port() == 0)
            || c.fake_ip && c.intercept.is_none()
        {
            return Err(invalid());
        }
        let mut config = ResolverConfig::new();
        if let Some(name) = c.tls_name {
            if name.is_empty()
                || name.parse::<IpAddr>().is_ok()
                || !name.split('.').all(|label| {
                    !label.is_empty()
                        && label
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                })
            {
                return Err(invalid());
            }
            let mut ns = NameServerConfig::new(c.upstream, Protocol::Https);
            ns.tls_dns_name = Some(name);
            config.add_name_server(ns);
        } else {
            for p in [Protocol::Udp, Protocol::Tcp] {
                config.add_name_server(NameServerConfig::new(c.upstream, p))
            }
        }
        configure(&mut config);
        let mut opts = ResolverOpts::default();
        opts.cache_size = 512;
        opts.use_hosts_file = false;
        opts.ip_strategy = LookupIpStrategy::Ipv4AndIpv6;
        opts.timeout = Duration::from_secs(4);
        opts.attempts = 1;
        Ok(Self {
            resolver: TokioAsyncResolver::tokio(config, opts),
            intercept: c.intercept,
            fake: c.fake_ip.then(Default::default),
        })
    }
    pub fn matches(&self, a: SocketAddr) -> bool {
        self.intercept == Some(a)
    }
    pub async fn addresses(&self, t: &Target) -> io::Result<Vec<SocketAddr>> {
        let lookup = self
            .resolver
            .lookup_ip(format!("{}.", t.0.trim_end_matches('.')))
            .await
            .map_err(io::Error::other)?;
        let mut result = vec![];
        for ip in lookup.iter() {
            if self.reverse(ip)?.is_some() {
                return Err(invalid());
            }
            result.push(SocketAddr::new(ip, t.1))
        }
        if result.is_empty() {
            return Err(invalid());
        }
        Ok(result)
    }
    pub fn reverse(&self, ip: IpAddr) -> io::Result<Option<String>> {
        let Some(table) = &self.fake else {
            return Ok(None);
        };
        let id = match ip.to_canonical() {
            IpAddr::V4(a) if u32::from(a) >> 17 == V4 >> 17 => (u32::from(a) - V4) as usize,
            IpAddr::V6(a) if u128::from(a) >> 64 == V6 >> 64 => (u128::from(a) - V6) as usize,
            _ => return Ok(None),
        };
        table
            .lock()
            .unwrap()
            .names
            .get(id.wrapping_sub(1))
            .cloned()
            .map(Some)
            .ok_or_else(invalid)
    }
    fn synthesize(&self, name: String, v6: bool) -> Option<RData> {
        let mut table = self.fake.as_ref()?.lock().unwrap();
        let id = if let Some(id) = table.ids.get(&name) {
            *id
        } else {
            if table.names.len() >= 8192 {
                return None;
            }
            let id = table.names.len() + 1;
            table.names.push(name.clone());
            table.ids.insert(name, id);
            id
        };
        Some(if v6 {
            RData::AAAA(AAAA(Ipv6Addr::from(V6 + id as u128)))
        } else {
            RData::A(A(Ipv4Addr::from(V4 + id as u32)))
        })
    }
    pub async fn answer(&self, raw: &[u8], limit: usize) -> io::Result<Vec<u8>> {
        let req = Message::from_vec(raw).map_err(|_| invalid())?;
        if req.message_type() != MessageType::Query
            || req.op_code() != OpCode::Query
            || req.queries().len() != 1
        {
            return Err(invalid());
        }
        let q = &req.queries()[0];
        let ty = q.query_type();
        let mut ans = Message::new();
        ans.set_id(req.id())
            .set_message_type(MessageType::Response)
            .set_recursion_desired(req.recursion_desired())
            .set_recursion_available(true)
            .add_query(q.clone());
        if q.query_class() != DNSClass::IN || !matches!(ty, RecordType::A | RecordType::AAAA) {
            ans.set_response_code(ResponseCode::NotImp);
        } else if self.fake.is_some() {
            let name = q
                .name()
                .to_ascii()
                .trim_end_matches('.')
                .to_ascii_lowercase();
            if let Some(data) = self.synthesize(name, ty == RecordType::AAAA) {
                ans.add_answer(Record::from_rdata(q.name().clone(), 60, data));
            } else {
                ans.set_response_code(ResponseCode::ServFail);
            }
        } else {
            match self.resolver.lookup(q.name().clone(), ty).await {
                Ok(records) => {
                    let ttl = records
                        .valid_until()
                        .saturating_duration_since(Instant::now())
                        .as_secs()
                        .min(u32::MAX as u64) as u32;
                    for data in records.iter().filter(|d| d.record_type() == ty) {
                        ans.add_answer(Record::from_rdata(q.name().clone(), ttl, data.clone()));
                    }
                }
                Err(e) => {
                    ans.set_response_code(match e.kind() {
                        ResolveErrorKind::NoRecordsFound { response_code, .. } => *response_code,
                        _ => ResponseCode::ServFail,
                    });
                }
            }
        }
        let mut bytes = ans.to_vec().map_err(|_| invalid())?;
        if bytes.len() > limit {
            ans.take_answers();
            ans.set_truncated(true);
            bytes = ans.to_vec().map_err(|_| invalid())?
        }
        Ok(bytes)
    }
    pub async fn tcp(&self, mut stream: DuplexStream) -> io::Result<()> {
        while let Ok(Ok(n)) = tokio::time::timeout(Duration::from_secs(30), stream.read_u16()).await
        {
            if n > 4096 {
                return Err(invalid());
            }
            let mut buf = vec![0; n as usize];
            stream.read_exact(&mut buf).await?;
            let bytes = self.answer(&buf, 65535).await?;
            stream.write_u16(bytes.len() as u16).await?;
            stream.write_all(&bytes).await?;
        }
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use hickory_resolver::proto::{op::Query, rr::Name};
    use std::sync::Arc;
    use tokio::net::{TcpListener, UdpSocket};
    fn query(id: u16) -> Vec<u8> {
        let mut m = Message::new();
        m.set_id(id)
            .set_recursion_desired(true)
            .add_query(Query::query(
                Name::from_ascii("alpine.example.").unwrap(),
                RecordType::A,
            ));
        m.to_vec().unwrap()
    }
    fn response(req: &[u8]) -> Vec<u8> {
        let mut m = Message::from_vec(req).unwrap();
        let name = m.queries()[0].name().clone();
        m.set_message_type(MessageType::Response)
            .set_recursion_available(true)
            .add_answer(Record::from_rdata(
                name,
                30,
                RData::A(A(Ipv4Addr::LOCALHOST)),
            ));
        m.to_vec().unwrap()
    }
    #[tokio::test]
    async fn cache_and_ids() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dns = Dns::new(DnsConfig {
            upstream: server.local_addr().unwrap(),
            tls_name: None,
            fake_ip: false,
            intercept: None,
        })
        .unwrap();
        let task = tokio::spawn(async move {
            let mut buf = [0; 1024];
            let (n, src) = server.recv_from(&mut buf).await.unwrap();
            server.send_to(&response(&buf[..n]), src).await.unwrap();
            server
        });
        for id in [12, 34] {
            let a = Message::from_vec(&dns.answer(&query(id), 512).await.unwrap()).unwrap();
            assert_eq!(a.id(), id);
            assert_eq!(a.answers().len(), 1);
            assert!(a.answers()[0].ttl() <= 30);
        }
        let s = task.await.unwrap();
        assert!(s.try_recv(&mut [0; 512]).is_err());
    }
    #[tokio::test]
    async fn doh_local_http2() {
        use tokio_rustls::{
            TlsAcceptor,
            rustls::{ServerConfig, pki_types::PrivatePkcs8KeyDer},
        };
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let der = cert.cert.der().clone();
        let mut server = ServerConfig::builder_with_provider(Arc::new(
            tokio_rustls::rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![der.clone()],
            PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()).into(),
        )
        .unwrap();
        server.alpn_protocols = vec![b"h2".to_vec()];
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cfg = DnsConfig {
            upstream: l.local_addr().unwrap(),
            tls_name: Some("localhost".into()),
            fake_ip: false,
            intercept: None,
        };
        let mut roots = rustls21::RootCertStore::empty();
        roots.add(&rustls21::Certificate(der.to_vec())).unwrap();
        let mut client = rustls21::ClientConfig::builder()
            .with_safe_defaults()
            .with_root_certificates(roots)
            .with_no_client_auth();
        client.alpn_protocols = vec![b"h2".to_vec()];
        let dns = Dns::build(cfg, |config| config.set_tls_client_config(Arc::new(client))).unwrap();
        let task = tokio::spawn(async move {
            let s = TlsAcceptor::from(Arc::new(server))
                .accept(l.accept().await.unwrap().0)
                .await
                .unwrap();
            let mut conn = h2::server::handshake(s).await.unwrap();
            let (mut req, mut stream) = conn.accept().await.unwrap().unwrap();
            assert_eq!(req.uri().path(), "/dns-query");
            let data = req.body_mut().data().await.unwrap().unwrap();
            let body = response(&data);
            let headers = http::Response::builder()
                .status(200)
                .header("content-type", "application/dns-message")
                .body(())
                .unwrap();
            stream
                .send_response(headers, false)
                .unwrap()
                .send_data(body.into(), true)
                .unwrap();
            conn.graceful_shutdown();
            while conn.accept().await.is_some() {}
        });
        let a = Message::from_vec(&dns.answer(&query(55), 512).await.unwrap()).unwrap();
        assert_eq!(a.answers().len(), 1);
        drop(dns);
        tokio::time::timeout(Duration::from_secs(3), task)
            .await
            .unwrap()
            .unwrap();
    }
}
