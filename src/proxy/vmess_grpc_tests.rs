use super::*;
use marmo_proto::vmess::*;
use prost::bytes::{Buf, Bytes, BytesMut};
use std::time::{SystemTime, UNIX_EPOCH};

const ID: &str = "00010203-0405-4607-8809-0a0b0c0d0e0f";
fn vmess(server: SocketAddr, transport: Transport, security: crate::vmess::Cipher) -> Engine {
    Engine::new(Outbound::Vmess {
        server: server.to_string(),
        uuid: ID.parse().unwrap(),
        transport,
        tls: false,
        server_name: None,
        security,
        alter_id: 0,
    })
    .unwrap()
}
fn answer(buf: &[u8], udp: bool) -> Option<Vec<u8>> {
    let key = crate::vmess::key(&ID.parse().unwrap()).unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let req = match request_progress(buf, &key, now) {
        RequestProgress::NeedMore => return None,
        RequestProgress::Complete(r) => r,
        _ => panic!("bad header"),
    };
    assert_eq!(req.command, if udp { COMMAND_UDP } else { COMMAND_TCP });
    assert_eq!(
        req.target.to_string(),
        if udp {
            "192.0.2.1:53"
        } else {
            "example.org:443"
        }
    );
    let mut dec = ChunkDecoder::new(req.security, &req.body_key, &req.body_iv, req.option);
    let ChunkProgress::Complete { data, .. } = dec.progress(&buf[req.consumed..]).unwrap() else {
        return None;
    };
    assert_eq!(data, b"hello");
    let mut h = [0; 128];
    let n = encode_response(&req, &mut h).unwrap();
    let (key, iv) = response_keys(&req.body_key, &req.body_iv);
    let mut enc = ChunkEncoder::new(req.security, &key, &iv, req.option, [7; 64]);
    let mut chunk = vec![];
    enc.encode(b"world", &mut chunk).unwrap();
    Some([&h[..n], &chunk].concat())
}
#[tokio::test]
async fn vmess_udp_and_tcp() {
    timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for udp in [true, false] {
                let (mut s, _) = listener.accept().await.unwrap();
                let mut buf = vec![];
                loop {
                    assert!(s.read_buf(&mut buf).await.unwrap() > 0);
                    if let Some(reply) = answer(&buf, udp) {
                        for part in reply.chunks(7) {
                            s.write_all(part).await.unwrap()
                        }
                        break;
                    }
                }
            }
        });
        let (tx, mut rx) = forward(Arc::new(vmess(
            addr,
            Transport::Tcp,
            crate::vmess::Cipher::ChaCha,
        )));
        let r = Route {
            source: "10.1.0.2:3000".parse().unwrap(),
            target: "192.0.2.1:53".parse().unwrap(),
        };
        tx.send(udp_packet(r, b"hello").unwrap()).await.unwrap();
        assert_eq!(
            rx.recv().await.unwrap(),
            udp_packet(
                Route {
                    source: r.target,
                    target: r.source
                },
                b"world"
            )
            .unwrap()
        );
        let e = vmess(addr, Transport::Tcp, crate::vmess::Cipher::Aes);
        let mut pipe = e.connect(&Target("example.org".into(), 443)).await.unwrap();
        exchange(&mut pipe).await;
        server.await.unwrap()
    })
    .await
    .unwrap()
}
async fn exchange(s: &mut Pipe) {
    s.write_all(b"hello").await.unwrap();
    s.flush().await.unwrap();
    let mut data = [0; 5];
    s.read_exact(&mut data).await.unwrap();
    assert_eq!(&data, b"world")
}
fn frame(data: &[u8]) -> Bytes {
    assert!(data.len() < 128);
    let mut b = vec![0, 0, 0, 0, (data.len() + 2) as u8, 10, data.len() as u8];
    b.extend(data);
    b.into()
}
async fn service(io: impl AsyncRead + AsyncWrite + Unpin + Send + 'static, multi: bool) {
    let mut conn = h2::server::handshake(io).await.unwrap();
    let (mut req, mut response) = conn.accept().await.unwrap().unwrap();
    assert_eq!(
        req.uri().path(),
        if multi {
            "/bridge/TunMulti"
        } else {
            "/bridge/Tun"
        }
    );
    assert_eq!(req.uri().authority().unwrap().as_str(), "rpc.example");
    assert_eq!(req.headers()["te"], "trailers");
    let drive = tokio::spawn(async move { while conn.accept().await.is_some() {} });
    let mut wire = BytesMut::new();
    let mut raw = vec![];
    loop {
        let chunk = req.body_mut().data().await.unwrap().unwrap();
        wire.extend(chunk);
        while wire.len() >= 5 {
            let n = u32::from_be_bytes(wire[1..5].try_into().unwrap()) as usize;
            if wire.len() < 5 + n {
                break;
            }
            wire.advance(5);
            let mut data = wire.split_to(n);
            assert_eq!(data.get_u8(), 10);
            while data.get_u8() & 128 != 0 {}
            raw.extend(data);
        }
        let reply = if multi {
            if !raw.ends_with(b"hello") {
                continue;
            }
            assert_eq!(raw[0], 0);
            vec![0, 0, b'w', b'o', b'r', b'l', b'd']
        } else if let Some(reply) = answer(&raw, false) {
            reply
        } else {
            continue;
        };
        let headers = http::Response::builder()
            .status(200)
            .header("content-type", "application/grpc")
            .body(())
            .unwrap();
        let mut send = response.send_response(headers, false).unwrap();
        let bytes = if multi {
            Bytes::from_static(b"\0\0\0\0\x0b\x0a\x02\0\0\x0a\x05world")
        } else {
            frame(&reply)
        };
        send.send_data(bytes.slice(..3), false).unwrap();
        send.send_data(bytes.slice(3..), false).unwrap();
        let mut trailers = http::HeaderMap::new();
        trailers.insert("grpc-status", "0".parse().unwrap());
        send.send_trailers(trailers).unwrap();
        break;
    }
    drop(req);
    drop(response);
    drive.await.unwrap()
}
fn grpc(multi: bool) -> Transport {
    Transport::Grpc {
        service_name: "bridge".into(),
        authority: Some("rpc.example".into()),
        multi,
    }
}
#[tokio::test]
async fn vmess_grpc() {
    timeout(Duration::from_secs(5), async {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let e = vmess(
            l.local_addr().unwrap(),
            grpc(false),
            crate::vmess::Cipher::Aes,
        );
        let server = tokio::spawn(async move { service(l.accept().await.unwrap().0, false).await });
        let mut s = e.connect(&Target("example.org".into(), 443)).await.unwrap();
        exchange(&mut s).await;
        drop(s);
        server.await.unwrap();
    })
    .await
    .unwrap()
}
#[tokio::test]
async fn vless_tls_grpc_multi() {
    use tokio_rustls::{
        TlsAcceptor,
        rustls::{ServerConfig as Server, pki_types::PrivatePkcs8KeyDer},
    };
    timeout(Duration::from_secs(5), async {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let der = cert.cert.der().clone();
        let provider = Arc::new(tokio_rustls::rustls::crypto::aws_lc_rs::default_provider());
        let mut tls = Server::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![der.clone()],
                PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()).into(),
            )
            .unwrap();
        tls.alpn_protocols = vec![b"h2".to_vec()];
        let mut e = Engine::new(Outbound::Vless {
            flow: None,
            reality: None,
            server: l.local_addr().unwrap().to_string(),
            uuid: ID.parse().unwrap(),
            tls: true,
            server_name: Some("localhost".into()),
            transport: grpc(true),
        })
        .unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(der).unwrap();
        let mut client = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        client.alpn_protocols = vec![b"h2".to_vec()];
        e.tls = Some(TlsConnector::from(Arc::new(client)));
        let server = tokio::spawn(async move {
            let io = TlsAcceptor::from(Arc::new(tls))
                .accept(l.accept().await.unwrap().0)
                .await
                .unwrap();
            service(io, true).await
        });
        let mut s = e.connect(&Target("example.org".into(), 443)).await.unwrap();
        exchange(&mut s).await;
        drop(s);
        server.await.unwrap()
    })
    .await
    .unwrap()
}

#[test]
fn config_checks() {
    let config: serde_json::Value =
        serde_json::from_str(include_str!("../../examples/vmess-grpc.json")).unwrap();
    let out = config["outbound"].clone();
    Engine::new(serde_json::from_value(out.clone()).unwrap()).unwrap();
    let mut legacy = out.clone();
    legacy["alter_id"] = 1.into();
    assert!(Engine::new(serde_json::from_value(legacy).unwrap()).is_err());
    let mut invalid = out;
    invalid["transport"]["service_name"] = "/bad/path".into();
    assert!(Engine::new(serde_json::from_value(invalid).unwrap()).is_err());
}

#[tokio::test]
async fn rejects_invalid_grpc_responses() {
    timeout(Duration::from_secs(5), async {
        for (status, body) in [
            ("7", vec![]),
            ("0", vec![1, 0, 0, 0, 0]),
            ("0", vec![0, 0, 16, 0, 1]),
            ("0", vec![0, 0, 0, 0, 2, 10, 5]),
        ] {
            let (client, server) = tokio::io::duplex(4096);
            let task = tokio::spawn(async move {
                let mut conn = h2::server::handshake(server).await.unwrap();
                let (_, mut tx) = conn.accept().await.unwrap().unwrap();
                let res = http::Response::builder()
                    .status(200)
                    .header("content-type", "application/grpc")
                    .body(())
                    .unwrap();
                let mut s = tx.send_response(res, false).unwrap();
                if !body.is_empty() {
                    s.send_data(body.into(), false).unwrap()
                }
                let mut h = http::HeaderMap::new();
                h.insert("grpc-status", status.parse().unwrap());
                s.send_trailers(h).unwrap();
                while conn.accept().await.is_some() {}
            });
            let mut pipe = crate::grpc::open(
                Box::new(client),
                "http://localhost/example/Tun".parse().unwrap(),
            )
            .await
            .unwrap();
            assert_eq!(
                pipe.read_u8().await.unwrap_err().kind(),
                ErrorKind::InvalidData
            );
            drop(pipe);
            task.await.unwrap()
        }
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn vmess_websocket() {
    use futures_util::{SinkExt, StreamExt};
    timeout(Duration::from_secs(5), async {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let e = vmess(
            l.local_addr().unwrap(),
            Transport::Websocket {
                path: "/ws".into(),
                host: None,
            },
            crate::vmess::Cipher::ChaCha,
        );
        let server = tokio::spawn(async move {
            let mut ws = tokio_tungstenite::accept_async(l.accept().await.unwrap().0)
                .await
                .unwrap();
            let mut raw = vec![];
            while let Some(frame) = ws.next().await {
                raw.extend(frame.unwrap().into_data());
                if let Some(reply) = answer(&raw, false) {
                    ws.send(tokio_tungstenite::tungstenite::Message::binary(reply))
                        .await
                        .unwrap();
                    return;
                }
            }
            panic!("missing VMess data")
        });
        let mut s = e.connect(&Target("example.org".into(), 443)).await.unwrap();
        exchange(&mut s).await;
        server.await.unwrap()
    })
    .await
    .unwrap()
}
