use super::*;
use futures_util::{SinkExt, StreamExt};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{ServerConfig as Server, pki_types::PrivatePkcs8KeyDer},
};
use tokio_tungstenite::{
    accept_hdr_async,
    tungstenite::{
        Message,
        handshake::server::{Request, Response},
    },
};

const ID: &str = "00010203-0405-4607-8809-0a0b0c0d0e0f";
fn vless(server: SocketAddr, secure: bool, transport: Transport) -> Engine {
    Engine::new(Outbound::Vless {
        flow: None,
        reality: None,
        server: server.to_string(),
        uuid: ID.parse().unwrap(),
        tls: secure,
        server_name: secure.then(|| "localhost".into()),
        transport,
    })
    .unwrap()
}
fn expected(cmd: u8, addr: &[u8]) -> Vec<u8> {
    let mut b = vec![
        0, 0, 1, 2, 3, 4, 5, 70, 7, 136, 9, 10, 11, 12, 13, 14, 15, 0, cmd, 1, 187,
    ];
    b.extend(addr);
    b
}

#[tokio::test]
async fn vless_tcp_and_invalid_version() {
    timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let engine = vless(listener.local_addr().unwrap(), false, Transport::Tcp);
        let server = tokio::spawn(async move {
            for version in [0, 1] {
                let (mut s, _) = listener.accept().await.unwrap();
                let mut request = expected(1, b"\x02\x0bexample.org");
                request.extend(b"hello");
                let mut got = vec![0; request.len()];
                s.read_exact(&mut got).await.unwrap();
                assert_eq!(got, request);
                s.write_all(&[version, 0, 42]).await.unwrap();
            }
        });
        for version in [0, 1] {
            let mut s = engine
                .connect(&Target("example.org".into(), 443))
                .await
                .unwrap();
            s.write_all(b"hello").await.unwrap();
            let r = s.read_u8().await;
            if version == 0 {
                assert_eq!(r.unwrap(), 42)
            } else {
                assert_eq!(r.unwrap_err().kind(), ErrorKind::InvalidData)
            }
        }
        server.await.unwrap()
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn vless_udp_over_ws() {
    timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let engine = vless(
            listener.local_addr().unwrap(),
            false,
            Transport::Websocket {
                path: "/tunnel?q=1".into(),
                host: Some("ws.example".into()),
            },
        );
        let (tx, mut rx) = forward(Arc::new(engine));
        let route = Route {
            source: "[fd01::1]:4000".parse().unwrap(),
            target: "[2001:db8::1]:443".parse().unwrap(),
        };
        for data in [b"one", b"two"] {
            tx.send(udp_packet(route, data).unwrap()).await.unwrap()
        }
        let mut ws = accept_hdr_async(listener.accept().await.unwrap().0, check_upgrade)
            .await
            .unwrap();
        let mut addr = vec![3];
        addr.extend(
            "2001:db8::1"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets(),
        );
        let mut request = expected(2, &addr);
        request.extend(b"\0\x03one\0\x03two");
        let mut buf = Vec::new();
        while buf.len() < request.len() {
            buf.extend(ws.next().await.unwrap().unwrap().into_data())
        }
        assert_eq!(buf, request);
        for b in [b"\0".as_slice(), b"\x02\xff", b"\x00\0\x03one\0\x03two"] {
            ws.send(Message::binary(b.to_vec())).await.unwrap();
        }
        for data in [b"one", b"two"] {
            assert_eq!(
                rx.recv().await.unwrap(),
                udp_packet(
                    Route {
                        source: route.target,
                        target: route.source
                    },
                    data
                )
                .unwrap()
            )
        }
    })
    .await
    .unwrap()
}
#[allow(clippy::result_large_err)]
fn check_upgrade(
    req: &Request,
    res: Response,
) -> Result<Response, tokio_tungstenite::tungstenite::handshake::server::ErrorResponse> {
    assert_eq!(req.uri().path_and_query().unwrap().as_str(), "/tunnel?q=1");
    assert_eq!(req.headers()["host"], "ws.example");
    Ok(res)
}
#[tokio::test]
async fn wss_vless_and_trojan() {
    timeout(Duration::from_secs(6), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let der = cert.cert.der().clone();
        let provider = Arc::new(tokio_rustls::rustls::crypto::aws_lc_rs::default_provider());
        let accept = TlsAcceptor::from(Arc::new(
            Server::builder_with_provider(provider.clone())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![der.clone()],
                    PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()).into(),
                )
                .unwrap(),
        ));
        let server = tokio::spawn(async move {
            for trojan in [false, true] {
                let conn = accept
                    .accept(listener.accept().await.unwrap().0)
                    .await
                    .unwrap();
                let mut ws = accept_hdr_async(conn, check_upgrade).await.unwrap();
                let h = ws.next().await.unwrap().unwrap().into_data();
                if trojan {
                    assert_eq!(&h[56..], b"\r\n\x01\x01\xc0\x00\x02\x01\x01\xbb\r\n")
                } else {
                    assert_eq!(&h[..], expected(1, &[1, 192, 0, 2, 1]))
                }
                let payload = ws.next().await.unwrap().unwrap().into_data();
                assert_eq!(&payload[..], b"data");
                ws.send(Message::Ping(vec![7].into())).await.unwrap();
                if !trojan {
                    ws.send(Message::binary(vec![0, 0])).await.unwrap()
                }
                ws.send(Message::Binary(payload)).await.unwrap();
                assert!(matches!(
                    ws.next().await.unwrap().unwrap(),
                    Message::Pong(_)
                ));
            }
        });
        let mut roots = RootCertStore::empty();
        roots.add(der).unwrap();
        let tls = TlsConnector::from(Arc::new(
            ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        ));
        for trojan in [false, true] {
            let transport = Transport::Websocket {
                path: "/tunnel?q=1".into(),
                host: Some("ws.example".into()),
            };
            let mut e = if trojan {
                Engine::new(Outbound::Trojan {
                    server: addr.to_string(),
                    server_name: "localhost".into(),
                    password: "test".into(),
                    transport,
                })
                .unwrap()
            } else {
                vless(addr, true, transport)
            };
            e.tls = Some(tls.clone());
            let mut s = e.connect(&Target("192.0.2.1".into(), 443)).await.unwrap();
            s.write_all(b"data").await.unwrap();
            s.flush().await.unwrap();
            let mut b = [0; 4];
            s.read_exact(&mut b).await.unwrap();
            assert_eq!(&b, b"data")
        }
        server.await.unwrap();
    })
    .await
    .unwrap()
}

#[test]
fn validate_config() {
    let cfg: crate::router::FileConfig =
        serde_json::from_str(include_str!("../../examples/vless-wss.json")).unwrap();
    Engine::configured(cfg.settings).unwrap();
    let value: serde_json::Value =
        serde_json::from_str(include_str!("../../examples/vless-wss.json")).unwrap();
    for (k, v) in [
        ("tls", serde_json::json!(false)),
        ("server_name", serde_json::Value::Null),
        (
            "transport",
            serde_json::json!({"type":"websocket","path":"bad"}),
        ),
    ] {
        let mut out = value["outbound"].clone();
        out[k] = v;
        assert!(Engine::new(serde_json::from_value(out).unwrap()).is_err());
    }
    let legacy = serde_json::json!({"type":"trojan","server":"localhost:443","server_name":"localhost","password":"test"});
    Engine::new(serde_json::from_value(legacy).unwrap()).unwrap();
}
