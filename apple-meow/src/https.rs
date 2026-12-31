use anyhow::{Result, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
};
use serde::{Deserialize, Serialize};
use std::{collections::HashSet, sync::Arc, time::Duration};
use time::{Duration as Span, OffsetDateTime};
use tokio_rustls::{
    TlsAcceptor, TlsConnector,
    rustls::{
        self, ClientConfig, RootCertStore, ServerConfig,
        pki_types::{PrivatePkcs8KeyDer, ServerName},
    },
};

#[derive(Serialize, Deserialize)]
struct Identity {
    key: String,
    created: i64,
    // The issuer must keep the subject of the CA already installed by the user.
    #[serde(default)]
    subject: Subject,
}

#[derive(Default, Serialize, Deserialize)]
enum Subject {
    #[default]
    Legacy,
    Root,
}
impl Identity {
    fn generate() -> Result<Self> {
        Ok(Self {
            key: STANDARD.encode(KeyPair::generate()?.serialize_der()),
            subject: Subject::Root,
            created: OffsetDateTime::now_utc().unix_timestamp(),
        })
    }
    fn issuer(&self) -> Result<(Certificate, KeyPair)> {
        let key = KeyPair::try_from(STANDARD.decode(&self.key)?.as_slice())?;
        let start = OffsetDateTime::from_unix_timestamp(self.created)?;
        let mut ca = CertificateParams::default();
        ca.distinguished_name = DistinguishedName::new();
        let name = match self.subject {
            Subject::Legacy => "Voldy Local Debug CA",
            Subject::Root => "Voldy Root CA",
        };
        ca.distinguished_name.push(DnType::CommonName, name);
        ca.not_before = start - Span::days(1);
        ca.not_after = start + Span::days(3650);
        ca.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        ca.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        Ok((ca.self_signed(&key)?, key))
    }
}

// The app stores the opaque record in the shared device-only Keychain.
// Only the public DER field may be exported.
/// # Safety
/// out must be writable for capacity bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn alpine_create_debug_identity(out: *mut u8, capacity: usize) -> usize {
    let result = (|| -> Result<Vec<u8>> {
        let identity = Identity::generate()?;
        let (ca, _) = identity.issuer()?;
        Ok(serde_json::to_vec(
            &serde_json::json!({"identity":identity,"certificate":STANDARD.encode(ca.der())}),
        )?)
    })();
    let Ok(bytes) = result else { return 0 };
    if out.is_null() || bytes.len() > capacity {
        return 0;
    }
    unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), out, bytes.len()) };
    bytes.len()
}

#[derive(Deserialize)]
pub struct Settings {
    domains: Vec<String>,
    identity: Identity,
}
pub struct Https {
    domains: HashSet<String>,
    issuer: Certificate,
    signing_key: KeyPair,
    client: TlsConnector,
}
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}
fn client(roots: RootCertStore) -> Result<TlsConnector> {
    let mut cfg = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(TlsConnector::from(Arc::new(cfg)))
}
impl Https {
    pub fn new(settings: Settings) -> Result<Self> {
        let (issuer, signing_key) = settings.identity.issuer()?;
        let mut domains = HashSet::new();
        for host in settings.domains {
            ensure!(
                host.contains('.')
                    && !host.ends_with('.')
                    && matches!(
                        ServerName::try_from(host.as_str()),
                        Ok(ServerName::DnsName(_))
                    )
            );
            domains.insert(host.to_ascii_lowercase());
        }
        ensure!(!domains.is_empty());
        let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        Ok(Self {
            domains,
            issuer,
            signing_key,
            client: client(roots)?,
        })
    }
    pub fn includes(&self, host: &str) -> bool {
        self.domains.contains(&host.to_ascii_lowercase())
    }
    fn acceptor(&self, host: &str) -> Result<TlsAcceptor> {
        ensure!(self.includes(host));
        let key = KeyPair::generate()?;
        let mut params = CertificateParams::new(vec![host.to_owned()])?;
        let now = OffsetDateTime::now_utc();
        params.not_before = now - Span::hours(1);
        params.not_after = now + Span::days(7);
        params.distinguished_name = DistinguishedName::new();
        params.distinguished_name.push(DnType::CommonName, host);
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;
        let leaf = params.signed_by(&key, &self.issuer, &self.signing_key)?;
        let mut cfg = ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(
                vec![leaf.der().clone()],
                PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
            )?;
        cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        Ok(TlsAcceptor::from(Arc::new(cfg)))
    }
    pub async fn connect(
        &self,
        host: &str,
        io: tokio::io::DuplexStream,
    ) -> Result<tokio_rustls::client::TlsStream<tokio::io::DuplexStream>> {
        ensure!(self.includes(host));
        Ok(tokio::time::timeout(
            Duration::from_secs(15),
            self.client
                .connect(ServerName::try_from(host.to_owned())?, io),
        )
        .await??)
    }
}
pub async fn accept<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static>(
    e: Arc<super::Engine>,
    stream: S,
    m: meow_common::Metadata,
    prefix: Vec<u8>,
) -> Result<()> {
    use tokio::io::AsyncReadExt;
    let host = m.sniff_host.to_ascii_lowercase();
    let acceptor =
        e.6.as_ref()
            .ok_or_else(|| anyhow::anyhow!("HTTPS disabled"))?
            .acceptor(&host)?;
    let (r, w) = tokio::io::split(stream);
    let io = tokio::io::join(std::io::Cursor::new(prefix).chain(r), w);
    let tls = tokio::time::timeout(Duration::from_secs(10), acceptor.accept(io)).await??;
    ensure!(
        tls.get_ref()
            .1
            .server_name()
            .is_some_and(|v| v.eq_ignore_ascii_case(&host))
    );
    let h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2");
    crate::proxy::rewrite::serve_http(e, tls, m, Some(host), h2).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::Engine;
    use http_body_util::{BodyExt, Empty};
    use hyper::{Request, body::Bytes};
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use serde_json::json;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    const HOST: &str = "debug.example";
    #[test]
    fn issuer_preserves_existing_subjects() {
        let mut record = serde_json::to_value(Identity::generate().unwrap()).unwrap();
        for name in ["Voldy Root CA", "Voldy Local Debug CA"] {
            let id: Identity = serde_json::from_value(record.clone()).unwrap();
            let (cert, _) = id.issuer().unwrap();
            assert!(cert.der().windows(name.len()).any(|bytes| bytes == name.as_bytes()));
            record.as_object_mut().unwrap().remove("subject");
        }
    }

    fn setup() -> (Engine, RootCertStore) {
        let mut record = [0; 4096];
        let n = unsafe { alpine_create_debug_identity(record.as_mut_ptr(), record.len()) };
        let v: serde_json::Value = serde_json::from_slice(&record[..n]).unwrap();
        let mut roots = RootCertStore::empty();
        roots
            .add(
                STANDARD
                    .decode(v["certificate"].as_str().unwrap())
                    .unwrap()
                    .into(),
            )
            .unwrap();
        let settings=serde_json::from_value(json!({"outbound":{"type":"direct"},
 "https":{"domains":[HOST],"identity":v["identity"]},
 "rewrites":[{"kind":"responseScript","pattern":"^https://debug[.]example/test","body":true,"value":"$done({body:$response.body+'!'})"}]})).unwrap();
        (Engine::configured(settings).unwrap(), roots)
    }
    #[tokio::test]
    async fn tls_routes() {
        for (h2, trust) in [(false, true), (true, true), (false, false)] {
            tokio::time::timeout(Duration::from_secs(5), roundtrip(h2, trust))
                .await
                .unwrap()
        }
    }
    async fn roundtrip(h2: bool, trust: bool) {
        let (mut e, roots) = setup();
        let https = e.6.as_mut().unwrap();
        assert!(!https.includes("sub.debug.example"));
        assert!(https.acceptor("other.example").is_err());
        let upstream = https.acceptor(HOST).unwrap();
        if trust {
            https.client = client(roots.clone()).unwrap();
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (io, _) = listener.accept().await.unwrap();
            let Ok(mut stream) = upstream.accept(io).await else {
                assert!(!trust);
                return;
            };
            assert!(trust);
            let mut data = [0; 4096];
            let n = stream.read(&mut data).await.unwrap();
            assert!(data[..n].starts_with(b"GET /test HTTP/1.1"));
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await
                .unwrap();
            stream.shutdown().await.unwrap();
        });
        let (downstream, mut s) = tokio::io::duplex(32768);
        tokio::spawn(async move {
            let mut prefix = vec![0; 8192];
            let n = s.read(&mut prefix).await.unwrap();
            prefix.truncate(n);
            let meow_common::sniffer::SniffResult::Host(host) =
                meow_common::sniffer::tls::inspect_tls(&prefix)
            else {
                panic!()
            };
            let m = meow_common::Metadata {
                network: meow_common::Network::Tcp,
                dst_ip: Some("127.0.0.1".parse().unwrap()),
                dst_port: port,
                sniff_host: host,
                ..Default::default()
            };
            accept(Arc::new(e), s, m, prefix).await.unwrap();
        });
        let mut config = ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = vec![if h2 {
            b"h2".to_vec()
        } else {
            b"http/1.1".to_vec()
        }];
        let io = TlsConnector::from(Arc::new(config))
            .connect(ServerName::try_from(HOST).unwrap(), downstream)
            .await
            .unwrap();
        let io = TokioIo::new(io);
        let req = Request::builder()
            .uri(if h2 {
                "https://debug.example/test"
            } else {
                "/test"
            })
            .header("host", HOST)
            .body(Empty::<Bytes>::new())
            .unwrap();
        let res = if h2 {
            let (mut tx, conn) = hyper::client::conn::http2::handshake(TokioExecutor::new(), io)
                .await
                .unwrap();
            tokio::spawn(conn);
            tx.send_request(req).await.unwrap()
        } else {
            let (mut tx, conn) = hyper::client::conn::http1::handshake(io).await.unwrap();
            tokio::spawn(conn);
            tx.send_request(req).await.unwrap()
        };
        if trust {
            assert_eq!(res.into_body().collect().await.unwrap().to_bytes(), "ok!");
        } else {
            assert_eq!(res.status(), 502)
        }
        server.await.unwrap();
    }
}
