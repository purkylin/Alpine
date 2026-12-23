use alpine_core::{proxy::*, stack::*};
use smoltcp::{phy::ChecksumCapabilities, wire::*};
use std::{net::SocketAddr, sync::Arc};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    time::{Duration, timeout},
};
async fn listener() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").await.unwrap()
}
fn engine(out: Outbound) -> Arc<Engine> {
    Arc::new(Engine::new(out).unwrap())
}
async fn echo() -> SocketAddr {
    let l = listener().await;
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let (mut a, mut b) = s.split();
                let _ = tokio::io::copy(&mut a, &mut b).await;
            });
        }
    });
    addr
}
async fn exchange(mut s: impl Stream) {
    let bytes = vec![42; 32768];
    s.write_all(&bytes).await.unwrap();
    let mut result = vec![0; bytes.len()];
    s.read_exact(&mut result).await.unwrap();
    assert_eq!(bytes, result)
}
#[tokio::test]
async fn mixed_proxy() {
    timeout(Duration::from_secs(5), async {
        let l = listener().await;
        let server = l.local_addr().unwrap().to_string();
        tokio::spawn(serve(l, engine(Outbound::Direct)));
        let dest = echo().await;
        for out in [
            Outbound::Direct,
            Outbound::Http {
                server: server.clone(),
            },
            Outbound::Socks5 { server },
        ] {
            exchange(engine(out).connect(&dest.into()).await.unwrap()).await;
        }
        let l = listener().await;
        let host = l.local_addr().unwrap();
        tokio::spawn(serve(l, engine(Outbound::Reject)));
        let mut s = TcpStream::connect(host).await.unwrap();
        s.write_all(b"CONNECT localhost:1 HTTP/1.1\r\n\r\n")
            .await
            .unwrap();
        let mut response = String::new();
        s.read_to_string(&mut response).await.unwrap();
        assert!(response.contains("502"));
    })
    .await
    .unwrap()
}

fn packet(
    r: Route,
    ctrl: TcpControl,
    seq: i32,
    ack: Option<TcpSeqNumber>,
    payload: &[u8],
) -> Vec<u8> {
    let tcp = TcpRepr {
        src_port: r.source.port(),
        dst_port: r.target.port(),
        seq_number: TcpSeqNumber(seq),
        ack_number: ack,
        control: ctrl,
        window_len: 4096,
        window_scale: None,
        max_seg_size: None,
        sack_permitted: false,
        sack_ranges: [None; 3],
        timestamp: None,
        payload,
    };
    let ip = IpRepr::new(
        r.source.ip().into(),
        r.target.ip().into(),
        IpProtocol::Tcp,
        tcp.buffer_len(),
        64,
    );
    let mut buf = vec![0; ip.header_len() + tcp.buffer_len()];
    let (h, d) = buf.split_at_mut(ip.header_len());
    let caps = ChecksumCapabilities::default();
    ip.emit(h, &caps);
    tcp.emit(
        &mut TcpPacket::new_unchecked(d),
        &ip.src_addr(),
        &ip.dst_addr(),
        &caps,
    );
    buf
}
fn route(a: &str, b: &str) -> Route {
    Route {
        source: a.parse().unwrap(),
        target: b.parse().unwrap(),
    }
}
#[tokio::test]
async fn syn_dual_stack_and_half_close() {
    timeout(Duration::from_secs(4), async {
        let mut t = Tunnel::start();
        let mut streams = vec![];
        for r in [
            route("10.1.1.2:1234", "192.0.2.1:443"),
            route("10.1.1.2:1234", "192.0.2.2:443"),
            route("[fd01::2]:2345", "[2001:db8::1]:443"),
        ] {
            let offset = if r.source.is_ipv4() { 20 } else { 40 };
            t.input
                .send(packet(r, TcpControl::Syn, 100, None, &[]))
                .await
                .unwrap();
            let buf = t.output.recv().await.unwrap();
            let reply = TcpPacket::new_checked(&buf[offset..]).unwrap();
            assert!(reply.syn() && reply.ack());
            let ack = Some(reply.seq_number() + 1);
            t.input
                .send(packet(r, TcpControl::None, 101, ack, &[]))
                .await
                .unwrap();
            let Incoming::Tcp(got, s) = t.incoming.recv().await.unwrap() else {
                panic!()
            };
            assert_eq!(got, r);
            streams.push((r, s, ack, offset));
        }
        for (r, mut s, ack, offset) in streams {
            t.input
                .send(packet(r, TcpControl::Fin, 101, ack, b"ping"))
                .await
                .unwrap();
            let mut bytes = vec![];
            s.read_to_end(&mut bytes).await.unwrap();
            assert_eq!(bytes, b"ping");
            s.write_all(b"pong").await.unwrap();
            loop {
                let buf = t.output.recv().await.unwrap();
                let reply = TcpPacket::new_checked(&buf[offset..]).unwrap();
                if !reply.payload().is_empty() {
                    assert_eq!(reply.payload(), b"pong");
                    break;
                }
            }
            s.shutdown().await.unwrap();
            let _ = t.output.recv().await;
        }
    })
    .await
    .unwrap()
}
#[tokio::test]
async fn udp_roundtrip() {
    timeout(Duration::from_secs(4), async {
        for (a, b) in [
            ("10.1.1.2:1234", "127.0.0.1:0"),
            ("[fd01::2]:2345", "[::1]:0"),
        ] {
            let s = UdpSocket::bind(b).await.unwrap();
            let r = Route {
                source: a.parse().unwrap(),
                target: s.local_addr().unwrap(),
            };
            let (tx, mut rx) = forward(engine(Outbound::Direct));
            tx.send(vec![]).await.unwrap();
            tx.send(udp_packet(r, b"hello").unwrap()).await.unwrap();
            let mut buf = [0; 10];
            let (n, src) = s.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"hello");
            s.send_to(b"ok", src).await.unwrap();
            assert_eq!(
                rx.recv().await.unwrap(),
                udp_packet(
                    Route {
                        source: r.target,
                        target: r.source
                    },
                    b"ok"
                )
                .unwrap()
            )
        }
    })
    .await
    .unwrap()
}
#[tokio::test]
async fn shadowsocks_aead() {
    use shadowsocks::{
        ServerConfig, config::ServerType, context::Context,
        relay::tcprelay::proxy_stream::ProxyServerStream,
    };
    timeout(Duration::from_secs(5), async {
        let l = listener().await;
        let addr = l.local_addr().unwrap();
        let cfg = ServerConfig::new(addr, "test", "aes-128-gcm".parse().unwrap()).unwrap();
        let server = tokio::spawn(async move {
            let (s, _) = l.accept().await.unwrap();
            let mut ss = ProxyServerStream::from_stream(
                Context::new_shared(ServerType::Server),
                s,
                cfg.method(),
                cfg.key(),
            );
            assert_eq!(ss.handshake().await.unwrap().to_string(), "example.org:443");
            let mut b = vec![0; 32768];
            ss.read_exact(&mut b).await.unwrap();
            ss.write_all(&b).await.unwrap();
        });
        let e = engine(Outbound::Shadowsocks {
            server: addr.to_string(),
            password: "test".into(),
            method: "aes-128-gcm".into(),
        });
        exchange(e.connect(&Target("example.org".into(), 443)).await.unwrap()).await;
        server.await.unwrap();
    })
    .await
    .unwrap()
}
#[tokio::test]
async fn raw_tcp_to_direct() {
    timeout(Duration::from_secs(3), async {
        let dest = echo().await;
        let r = Route {
            source: "10.1.0.3:1234".parse().unwrap(),
            target: dest,
        };
        let (tx, mut rx) = forward(engine(Outbound::Direct));
        tx.send(packet(r, TcpControl::Syn, 10, None, &[]))
            .await
            .unwrap();
        let buf = rx.recv().await.unwrap();
        let ack = TcpPacket::new_checked(&buf[20..]).unwrap().seq_number() + 1;
        tx.send(packet(r, TcpControl::None, 11, Some(ack), b"through"))
            .await
            .unwrap();
        loop {
            let buf = rx.recv().await.unwrap();
            let reply = TcpPacket::new_checked(&buf[20..]).unwrap();
            if !reply.payload().is_empty() {
                assert_eq!(reply.payload(), b"through");
                break;
            }
        }
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn socks_udp_associate() {
    timeout(Duration::from_secs(3), async {
        let l = listener().await;
        let server = l.local_addr().unwrap().to_string();
        let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let r = route("10.1.0.3:1234", "192.0.2.1:53");
        let (tx, mut rx) = forward(engine(Outbound::Socks5 { server }));
        tx.send(udp_packet(r, b"hi").unwrap()).await.unwrap();
        let (mut s, _) = l.accept().await.unwrap();
        let mut hello = [0; 3];
        s.read_exact(&mut hello).await.unwrap();
        assert_eq!(hello, [5, 1, 0]);
        s.write_all(&[5, 0]).await.unwrap();
        let mut req = [0; 10];
        s.read_exact(&mut req).await.unwrap();
        assert_eq!(&req[..3], &[5, 3, 0]);
        s.write_all(&[5, 0, 0, 1, 127, 0, 0, 1]).await.unwrap();
        s.write_u16(relay.local_addr().unwrap().port())
            .await
            .unwrap();
        let mut b = [0; 32];
        let (n, src) = relay.recv_from(&mut b).await.unwrap();
        assert_eq!(&b[..n], &[0, 0, 0, 1, 192, 0, 2, 1, 0, 53, 104, 105]);
        relay.send_to(&b[..n], src).await.unwrap();
        assert_eq!(
            rx.recv().await.unwrap(),
            udp_packet(
                Route {
                    source: r.target,
                    target: r.source
                },
                b"hi"
            )
            .unwrap()
        )
    })
    .await
    .unwrap()
}
#[tokio::test]
async fn ss_datagrams() {
    use shadowsocks::{ProxySocket, ServerConfig, config::ServerType, context::Context};
    timeout(Duration::from_secs(5), async {
        let cfg = ServerConfig::new(
            "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
            "test",
            "aes-256-gcm".parse().unwrap(),
        )
        .unwrap();
        let socket = ProxySocket::bind(Context::new_shared(ServerType::Server), &cfg)
            .await
            .unwrap();
        let (tx, mut rx) = forward(engine(Outbound::Shadowsocks {
            server: socket.local_addr().unwrap().to_string(),
            password: "test".into(),
            method: "aes-256-gcm".into(),
        }));
        let r = route("10.1.0.3:1234", "192.0.2.1:53");
        tx.send(udp_packet(r, b"hi").unwrap()).await.unwrap();
        let mut buf = [0; 1024];
        let (n, src, addr, _) = socket.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"hi");
        socket.send_to(src, &addr, b"ok").await.unwrap();
        assert_eq!(
            rx.recv().await.unwrap(),
            udp_packet(
                Route {
                    source: r.target,
                    target: r.source
                },
                b"ok"
            )
            .unwrap()
        );
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn fake_ip_restores_domain_for_proxy() {
    use hickory_resolver::proto::{
        op::{Message, Query},
        rr::{Name, RData, RecordType},
    };
    timeout(Duration::from_secs(4),async{
let proxy=listener().await;
let cfg=serde_json::json!({
"outbounds":{"proxy":{"type":"http","server":proxy.local_addr().unwrap()},"deny":{"type":"reject"}},
"rules":["DOMAIN-SUFFIX,alpine.example,proxy","FINAL,deny"],
"dns":{"intercept":"10.1.0.1:53","upstream":"127.0.0.1:1","fake_ip":true}
});
let e=Arc::new(Engine::configured(serde_json::from_value(cfg).unwrap()).unwrap());
let (tx,mut rx)=forward(e.clone());
let r=route("10.1.0.3:4444","10.1.0.1:53");
for ty in [RecordType::A,RecordType::AAAA]{
let mut q=Message::new();
q.set_id(7).add_query(Query::query(Name::from_ascii("www.alpine.example.").unwrap(),ty));
tx.send(udp_packet(r,&q.to_vec().unwrap()).unwrap()).await.unwrap();
let raw=rx.recv().await.unwrap();
let ans=Message::from_vec(&raw[28..]).unwrap();
assert_eq!(ans.id(),7);
let ip=match ans.answers()[0].data().unwrap(){RData::A(a)=>a.0.to_string(),RData::AAAA(a)=>a.0.to_string(),_=>panic!()};
let run=async{
let (mut sock,_)=proxy.accept().await.unwrap();
let mut request=vec![];
while !request.ends_with(b"\r\n\r\n"){request.push(sock.read_u8().await.unwrap());}
assert!(request.starts_with(b"CONNECT www.alpine.example:443 HTTP/1.1\r\n"));
sock.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap()
};
let target=Target(ip,443);
let (connected,())=tokio::join!(e.connect(&target),run);
connected.unwrap();
}
assert!(e.connect(&Target("198.18.0.222".into(),443)).await.is_err());
}).await.unwrap()
}

/// Explicit opt-in live check for the same raw packet pipeline used by PacketTunnel.
#[tokio::test]
#[ignore = "requires ALPINE_TEST_SOCKS and ALPINE_TEST_DNS, queries example.com"]
async fn live_socks_packets() {
    use hickory_resolver::proto::{
        op::{Message, Query},
        rr::{Name, RData, RecordType},
    };
    let server = std::env::var("ALPINE_TEST_SOCKS").unwrap();
    let dns = route(
        "10.77.0.2:53001",
        &std::env::var("ALPINE_TEST_DNS").unwrap(),
    );
    let (tx, mut rx) = forward(engine(Outbound::Socks5 { server }));
    let mut q = Message::new();
    q.set_id(12345)
        .set_recursion_desired(true)
        .add_query(Query::query(
            Name::from_ascii("example.com.").unwrap(),
            RecordType::A,
        ));
    tx.send(udp_packet(dns, &q.to_vec().unwrap()).unwrap())
        .await
        .unwrap();
    let buf = timeout(Duration::from_secs(10), rx.recv())
        .await
        .expect("SOCKS UDP DNS timed out")
        .unwrap();
    let ip = Ipv4Packet::new_checked(&buf[..]).unwrap();
    let udp = UdpPacket::new_checked(ip.payload()).unwrap();
    assert_eq!(udp.src_port(), 53);
    assert_eq!(udp.dst_port(), 53001);
    let answer = Message::from_vec(udp.payload()).unwrap();
    assert_eq!(answer.id(), 12345);
    assert_eq!(answer.queries(), q.queries());
    let address = answer
        .answers()
        .iter()
        .find_map(|r| match r.data() {
            Some(RData::A(a)) => Some(a.0),
            _ => None,
        })
        .expect("no A record");
    println!("SOCKS UDP DNS answer {address}");
    let r = route("10.77.0.2:53002", &format!("{address}:80"));
    tx.send(packet(r, TcpControl::Syn, 10, None, &[]))
        .await
        .unwrap();
    let buf = timeout(Duration::from_secs(3), rx.recv())
        .await
        .unwrap()
        .unwrap();
    let ack = TcpPacket::new_checked(&buf[20..]).unwrap().seq_number() + 1;
    let request = b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n";
    tx.send(packet(r, TcpControl::None, 11, Some(ack), request))
        .await
        .unwrap();
    timeout(Duration::from_secs(12), async {
        loop {
            let buf = rx.recv().await.unwrap();
            let tcp = TcpPacket::new_checked(&buf[20..]).unwrap();
            assert!(!tcp.rst());
            if !tcp.payload().is_empty() {
                let body = String::from_utf8_lossy(tcp.payload());
                println!("SOCKS TCP {}", body.lines().next().unwrap());
                assert!(body.starts_with("HTTP/1."));
                break;
            }
            assert!(!tcp.fin(), "closed before response");
        }
    })
    .await
    .expect("SOCKS TCP timed out");
}
