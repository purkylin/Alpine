use super::*;
use crate::proxy::{Engine, Outbound, forward};
use crate::stack::{Route, udp_packet};
use rustls::pki_types::PrivatePkcs8KeyDer;
use tokio::io::AsyncWriteExt;
use tokio::time::timeout;

fn fixture(tuic: bool) -> (Endpoint, Engine, Uuid) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let der = cert.cert.der().clone();
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![der.clone()],
        PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()).into(),
    )
    .unwrap();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
    let endpoint = Endpoint::server(
        quinn::ServerConfig::with_crypto(Arc::new(crypto)),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let addr = endpoint.local_addr().unwrap().to_string();
    let id = Uuid::from_u128(123456);
    let mut engine = Engine::new(if tuic {
        Outbound::Tuic {
            server: addr,
            server_name: "localhost".into(),
            uuid: id,
            password: "test".into(),
        }
    } else {
        Outbound::Hysteria2(Settings {
            server: addr,
            server_name: "localhost".into(),
            password: "test".into(),
        })
    })
    .unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(der).unwrap();
    let mut client = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    client.alpn_protocols = vec![b"h3".to_vec()];
    engine.quic.as_mut().unwrap().tls = client;
    (endpoint, engine, id)
}
async fn accept_hy(conn: &Connection, status: u16) {
    let mut server =
        h3::server::Connection::<_, Bytes>::new(h3_quinn::Connection::new(conn.clone()))
            .await
            .unwrap();
    let (req, mut stream) = server
        .accept()
        .await
        .unwrap()
        .unwrap()
        .resolve_request()
        .await
        .unwrap();
    assert_eq!(req.uri().path(), "/auth");
    assert_eq!(req.headers()["hysteria-auth"], "test");
    stream
        .send_response(
            http1::Response::builder()
                .status(status)
                .header("hysteria-udp", "true")
                .header("hysteria-cc-rx", "0")
                .body(())
                .unwrap(),
        )
        .await
        .unwrap();
    stream.finish().await.unwrap();
    tokio::spawn(async move {
        let _ = server.accept().await;
    });
}
async fn roundtrip(tuic: bool) {
    let (server, engine, id) = fixture(tuic);
    let engine = Arc::new(engine);
    let peer = tokio::spawn(async move {
        let c = server.accept().await.unwrap().await.unwrap();
        if tuic {
            let auth = c.accept_uni().await.unwrap().read_to_end(64).await.unwrap();
            assert_eq!(&auth[..2], &[5, 0]);
            assert_eq!(&auth[2..18], id.as_bytes());
            let mut token = [0; 32];
            c.export_keying_material(&mut token, id.as_bytes(), b"test")
                .unwrap();
            assert_eq!(&auth[18..], &token);
        } else {
            accept_hy(&c, 233).await
        }
        let (mut tx, mut rx) = c.accept_bi().await.unwrap();
        let expected = if tuic {
            b"\x05\x01\x00\x0bexample.org\x01\xbb".as_slice()
        } else {
            b"\x44\x01\x0fexample.org:443\0".as_slice()
        };
        let mut header = vec![0; expected.len()];
        rx.read_exact(&mut header).await.unwrap();
        assert_eq!(header, expected);
        if !tuic {
            tx.write_all(&[0, 0, 0]).await.unwrap()
        }
        let mut msg = [0; 4];
        rx.read_exact(&mut msg).await.unwrap();
        assert_eq!(&msg, b"ping");
        tx.write_all(b"pong").await.unwrap();
        let first = c.read_datagram().await.unwrap();
        if tuic {
            assert_eq!(&first[..2], &[5, 2]);
            assert_eq!(&first[10..17], &[1, 192, 0, 2, 1, 0, 53])
        } else {
            assert_eq!(&first[8..21], b"\x0c192.0.2.1:53")
        }
        let count = first[if tuic { 6 } else { 7 }];
        let mut frames = vec![first];
        for _ in 1..count {
            frames.push(c.read_datagram().await.unwrap())
        }
        for frame in frames.into_iter().rev() {
            c.send_datagram(frame).unwrap()
        }
        c.closed().await;
    });
    let mut pipe = engine
        .connect(&Target("example.org".into(), 443))
        .await
        .unwrap();
    pipe.write_all(b"ping").await.unwrap();
    let mut reply = [0; 4];
    pipe.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"pong");
    drop(pipe);
    let r = Route {
        source: "10.77.0.2:1234".parse().unwrap(),
        target: "192.0.2.1:53".parse().unwrap(),
    };
    let (tx, mut rx) = forward(engine);
    let data = vec![0xab; 1472];
    tx.send(udp_packet(r, &data).unwrap()).await.unwrap();
    assert_eq!(
        rx.recv().await.unwrap(),
        udp_packet(
            Route {
                source: r.target,
                target: r.source
            },
            &data
        )
        .unwrap()
    );
    drop(tx);
    drop(rx);
    peer.await.unwrap()
}
#[tokio::test]
async fn tuic_tcp_udp() {
    timeout(Duration::from_secs(8), roundtrip(true))
        .await
        .unwrap()
}
#[tokio::test]
async fn hy2_tcp_udp() {
    timeout(Duration::from_secs(8), roundtrip(false))
        .await
        .unwrap()
}
#[tokio::test]
async fn hy2_reject() {
    timeout(Duration::from_secs(6), async {
        let (server, engine, _) = fixture(false);
        let task = tokio::spawn(async move {
            let c = server.accept().await.unwrap().await.unwrap();
            accept_hy(&c, 403).await;
            c.closed().await;
        });
        let result = engine.connect(&Target("example.org".into(), 443)).await;
        assert!(matches!(result,Err(e) if e.kind()==io::ErrorKind::PermissionDenied));
        task.await.unwrap()
    })
    .await
    .unwrap()
}
