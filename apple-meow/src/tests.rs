use crate::{
    proxy::{Engine, metadata},
    router::{Outbound, Settings},
    stack::Route,
};
use meow_common::Network;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    time::{Duration, timeout},
};

#[tokio::test]
async fn tcp_via_meow_socks() {
    socks_roundtrip("127.0.0.1:0", false).await;
}
#[tokio::test]
async fn ipv6_socks_server_and_destination() {
    socks_roundtrip("[::1]:0", true).await;
}
async fn socks_roundtrip(bind: &str, v6: bool) {
    timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind(bind).await.unwrap();
        let server = listener.local_addr().unwrap();
        let engine = Engine::configured(Settings { https: None, rewrites: vec![],
            outbound: Outbound::Socks5 {
                server,
                rules: vec![],
            },
        })
        .unwrap();
        let r = Route {
            source: if v6 {
                "[fd77::2]:3456"
            } else {
                "10.77.0.2:3456"
            }
            .parse()
            .unwrap(),
            target: if v6 {
                "[2001:db8::1234]:443"
            } else {
                "192.0.2.1:443"
            }
            .parse()
            .unwrap(),
        };
        let (mut app, mut stream) = tokio::io::duplex(1024);
        let task = tokio::spawn(async move {
            meow_tunnel::tcp::handle_tcp_stream(
                engine.0.inner(),
                &mut stream,
                metadata(r, Network::Tcp),
                &mut Vec::new(),
            )
            .await
        });
        app.write_all(b"ping").await.unwrap();
        let (mut peer, _) = listener.accept().await.unwrap();
        assert_eq!(peer.read_u8().await.unwrap(), 5);
        let n = peer.read_u8().await.unwrap();
        let mut methods = vec![0; n as usize];
        peer.read_exact(&mut methods).await.unwrap();
        assert!(methods.contains(&0));
        peer.write_all(&[5, 0]).await.unwrap();
        let mut expected = vec![5, 1, 0, if v6 { 4 } else { 1 }];
        match r.target.ip() {
            std::net::IpAddr::V4(ip) => expected.extend(ip.octets()),
            std::net::IpAddr::V6(ip) => expected.extend(ip.octets()),
        }
        expected.extend(r.target.port().to_be_bytes());
        let mut req = vec![0; expected.len()];
        peer.read_exact(&mut req).await.unwrap();
        assert_eq!(req, expected);
        peer.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 1, 1])
            .await
            .unwrap();
        let mut buf = [0; 4];
        peer.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
        peer.write_all(b"pong").await.unwrap();
        app.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"pong");
        drop(app);
        drop(peer);
        task.await.unwrap();
    })
    .await
    .unwrap();
}

#[test]
fn raw_tcp_through_lwip() {
    raw_roundtrip(false)
}

#[test]
fn tagged_tcp_through_lwip() {
    raw_roundtrip(true)
}

fn raw_roundtrip(scoped: bool) {
    let _guard = crate::apple::STACK_TEST.lock().unwrap();
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            timeout(Duration::from_secs(5), async {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let port = listener.local_addr().unwrap().port();
                let engine = std::sync::Arc::new(
                    Engine::configured(Settings { https: None, rewrites: vec![],
                        outbound: if scoped {Outbound::Apps{
                      proxies:vec![],sniff:vec![2],dns_tcp:"1.1.1.1".parse().unwrap(),
                      rules:vec!["AND,((IN-NAME,app2),(DOMAIN-SUFFIX,example.org),(IP-CIDR,127.0.0.0/8,no-resolve)),DIRECT".into(),"MATCH,REJECT".into()]
                    }}else{Outbound::Direct},
                    })
                    .unwrap(),
                );
                let (tx, mut rx, shutdown) = super::apple_forward(engine.clone()).unwrap();
                assert!(super::apple_forward(engine).is_none());
                let frame = |ack: Option<u32>, payload: &[u8]| {
                    let mut packet = Vec::new();
                    let tcp = etherparse::PacketBuilder::ipv4([10, 77, 0, 2], [127, 0, 0, 1], 64)
                        .tcp(4567, port, if ack.is_some() { 101 } else { 100 }, 32768);
                    match ack {
                        Some(n) => tcp.ack(n).psh(),
                        None => tcp.syn(),
                    }
                    .write(&mut packet, payload)
                    .unwrap();
                    if scoped {packet.splice(..0,[0,0,2]);}
                    packet
                };
                tx.send(frame(None, &[])).await.unwrap();
                let syn = rx.recv().await.unwrap();
                let header = etherparse::TcpSlice::from_slice(&syn[20..]).unwrap();
                assert!(header.syn() && header.ack());
                assert_eq!(header.acknowledgment_number(), 101);
                let request:&[u8]=if scoped {b"GET / HTTP/1.1\r\nHost: www.example.org\r\n\r\n"} else {b"ping"};
                tx.send(frame(
                    Some(header.sequence_number().wrapping_add(1)),
                    request,
                ))
                .await
                .unwrap();
                let (mut peer, _) = listener.accept().await.unwrap();
                let mut data = vec![0; request.len()];
                peer.read_exact(&mut data).await.unwrap();
                assert_eq!(data,request);
                peer.write_all(b"pong").await.unwrap();
                loop {
                    let pkt = rx.recv().await.unwrap();
                    let tcp = etherparse::TcpSlice::from_slice(&pkt[20..]).unwrap();
                    if !tcp.payload().is_empty() {
                        assert_eq!(tcp.payload(), b"pong");
                        break;
                    }
                }
                drop(rx);
                shutdown.await;
            })
            .await
            .unwrap()
        })
}

#[tokio::test]
async fn profile_routes_ip_before_fallback() {
    let settings: Settings = serde_json::from_str(r#"{"outbound":{"type":"socks5","server":"127.0.0.1:1080","rules":[{"cidr":"192.168.0.0/16","action":"direct"},{"cidr":"10.0.0.0/8","action":"reject"}]}}"#).unwrap();
    let engine = Engine::configured(settings).unwrap();
    for (dst, expected) in [
        ("192.168.0.1:80", "DIRECT"),
        ("10.0.0.1:80", "REJECT"),
        ("192.0.2.1:80", "upstream"),
    ] {
        let r = Route {
            source: "10.77.0.2:1234".parse().unwrap(),
            target: dst.parse().unwrap(),
        };
        let mut m = metadata(r, Network::Tcp);
        let result = engine.0.inner().resolve_proxy_flow(&mut m).await.unwrap();
        assert_eq!(result.adapter.name(), expected);
    }
}

#[tokio::test]
async fn apple_node_profiles() {
    for mut proxy in [
        serde_json::json!({"type":"socks5"}),
        serde_json::json!({"type":"ss","cipher":"aes-256-gcm","password":"test: #123"}),
        serde_json::json!({"type":"trojan","password":"test","sni":"example.com"}),
        serde_json::json!({"type":"vless","uuid":"70324165-0a44-4b19-b22f-6b67e67cf7cf","tls":true,"servername":"example.com","network":"tcp"}),
        serde_json::json!({"type":"vmess","uuid":"70324165-0a44-4b19-b22f-6b67e67cf7cf","cipher":"auto","alterId":0,"tls":true,"servername":"example.com","network":"tcp"}),
    ] {
        proxy["server"] = "example.com".into();
        proxy["port"] = 443.into();
        let kind = proxy["type"].clone();
        let cfg =
            serde_json::from_value(serde_json::json!({"outbound":{"type":"node","proxy":proxy}}))
                .unwrap();
        let engine = Engine::configured(cfg).unwrap_or_else(|error| panic!("{kind}: {error}"));
        let r = Route {
            source: "10.77.0.2:1234".parse().unwrap(),
            target: "192.0.2.1:80".parse().unwrap(),
        };
        let mut m = metadata(r, Network::Tcp);
        let route = engine.0.inner().resolve_proxy_flow(&mut m).await.unwrap();
        assert_eq!(route.adapter.name(), "upstream");
    }
}

#[tokio::test]
async fn shadowsocks_ipv6_aes256() {
    use shadowsocks::{
        ServerConfig, config::ServerType, context::Context,
        relay::tcprelay::proxy_stream::ProxyServerStream,
    };
    timeout(Duration::from_secs(5),async {
        let listener=TcpListener::bind("[::1]:0").await.unwrap();
        let addr=listener.local_addr().unwrap();
        let cfg=ServerConfig::new(addr,"local-test","aes-256-gcm".parse().unwrap()).unwrap();
        let engine=Engine::configured(serde_json::from_value(serde_json::json!({"outbound":{"type":"node","proxy":{"server":"::1","type":"ss","port":addr.port(),"cipher":"aes-256-gcm","password":"local-test"}}})).unwrap()).unwrap();
        let r=Route{source:"10.77.0.2:3456".parse().unwrap(),target:"192.0.2.1:443".parse().unwrap()};
        let (mut app,mut stream)=tokio::io::duplex(1024);
        let task=tokio::spawn(async move{meow_tunnel::tcp::handle_tcp_stream(engine.0.inner(),&mut stream,metadata(r,Network::Tcp),&mut Vec::new()).await;});
        app.write_all(b"ping").await.unwrap();
        let (s,_)=listener.accept().await.unwrap();
        let mut ss=ProxyServerStream::from_stream(Context::new_shared(ServerType::Server),s,cfg.method(),cfg.key());
        assert_eq!(ss.handshake().await.unwrap().to_string(),"192.0.2.1:443");
        let mut buf=[0;4];
        ss.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf,b"ping");
        ss.write_all(b"pong").await.unwrap();
        app.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf,b"pong");
        drop(app);drop(ss);task.await.unwrap();
    }).await.unwrap();
}

#[test]
fn shadowsocks_udp_dns_via_tcp() {
    use shadowsocks::{
        ServerConfig, config::ServerType, context::Context,
        relay::tcprelay::proxy_stream::ProxyServerStream,
    };
    let _guard = crate::apple::STACK_TEST.lock().unwrap();
    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
        timeout(Duration::from_secs(5), async {
            let listener = TcpListener::bind("[::1]:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let cfg = ServerConfig::new(addr,"test","aes-256-gcm".parse().unwrap()).unwrap();
            let settings = serde_json::json!({"outbound":{"type":"node","dns_tcp":"192.0.2.1",
                "proxy":{"server":"::1","type":"ss","port":addr.port(),"cipher":"aes-256-gcm","password":"test"}}});
            let engine = Engine::configured(serde_json::from_value(settings).unwrap()).unwrap();
            let (tx, mut rx, stop) = super::apple_forward(std::sync::Arc::new(engine)).unwrap();
            let r = Route {source:"10.77.0.2:12345".parse().unwrap(),target:"192.0.2.1:53".parse().unwrap()};
            let query = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01";
            tx.send(crate::stack::udp_packet(r,query).unwrap()).await.unwrap();
            let (s,_) = listener.accept().await.unwrap();
            let mut ss = ProxyServerStream::from_stream(Context::new_shared(ServerType::Server),s,cfg.method(),cfg.key());
            assert_eq!(ss.handshake().await.unwrap().to_string(),"192.0.2.1:53");
            let mut bytes = vec![0;ss.read_u16().await.unwrap() as usize];
            ss.read_exact(&mut bytes).await.unwrap();
            assert_eq!(bytes,query);
            bytes[2] |= 0x80;
            ss.write_u16(bytes.len() as u16).await.unwrap();
            ss.write_all(&bytes).await.unwrap();
            while let Some(packet) = rx.recv().await {
                if packet[0]>>4 == 4 && packet[9]==17 {
                    assert_eq!(&packet[28..],bytes.as_slice());
                    break;
                }
            }
            drop(rx);
            stop.await;
        }).await.unwrap();
    });
}

#[tokio::test]
async fn app_routes() {
    let e = Engine::configured(
        serde_json::from_value(serde_json::json!({"outbound":{
            "type":"apps","dns_tcp":"1.1.1.1","sniff":[1],
            "proxies":[{"type":"socks5","name":"n1","server":"127.0.0.1","port":1234,"udp":true},
                       {"type":"socks5","name":"n2","server":"127.0.0.1","port":1235,"udp":true}],
            "rules":["AND,((IN-NAME,app1),(DOMAIN-SUFFIX,example.org),(IP-CIDR,2001:db8::/32,no-resolve)),n2",
                     "AND,((IN-NAME,app1),(DOMAIN-SUFFIX,example.org)),DIRECT",
                     "AND,((IN-NAME,app1),(IP-CIDR,192.0.2.0/24,no-resolve)),REJECT",
                     "IN-NAME,app1,n1","IN-NAME,app2,n2","MATCH,REJECT"]
        }}))
        .unwrap(),
    )
    .unwrap();
    for (app, ip, host, expected) in [
        ("app1", "192.0.2.1", "www.example.org", "DIRECT"),
        ("app1", "192.0.2.1", "", "REJECT"),
        ("app1", "2001:db8::2", "", "n1"),
        ("app1", "2001:db8::2", "www.example.org", "n2"),
        ("app2", "192.0.2.1", "www.example.org", "n2"),
        ("unknown", "192.0.2.1", "", "REJECT"),
    ] {
        let mut m = metadata(
            Route {
                source: "10.77.0.2:2345".parse().unwrap(),
                target: (ip.parse::<std::net::IpAddr>().unwrap(), 443).into(),
            },
            Network::Tcp,
        );
        m.in_name = app.into();
        m.sniff_host = host.into();
        let p = e.0.inner().resolve_proxy_flow(&mut m).await.unwrap();
        assert_eq!(p.adapter.name(), expected);
    }
}

#[tokio::test]
async fn advanced_outbounds() {
    for proxy in [
        serde_json::json!({"type":"vless","server":"example.org","port":443,"uuid":"70324165-0a44-4b19-b22f-6b67e67cf7cf","tls":true,"network":"tcp","flow":"xtls-rprx-vision","servername":"example.org","client-fingerprint":"chrome","reality-opts":{"public-key":"hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo","short-id":"ab01"}}),
        serde_json::json!({"type":"hysteria2","server":"example.org","port":443,"password":"demo","sni":"example.org","obfs":"salamander","obfs-password":"example"}),
        serde_json::json!({"type":"hysteria2","server":"example.org","port":443,"password":"demo","obfs":"gecko","obfs-password":"example","ports":"20000-30000","hop-interval":"30"}),
    ] {
        let cfg =
            serde_json::from_value(serde_json::json!({"outbound":{"type":"node","proxy":proxy}}))
                .unwrap();
        Engine::configured(cfg).unwrap();
    }
}

#[tokio::test]
async fn global_domain_rules() {
    let e = Engine::configured(
        serde_json::from_value(serde_json::json!({"outbound":{
    "type":"socks5","server":"127.0.0.1:1080","rules":[
    {"kind":"DOMAIN","cidr":"api.example.org","action":"reject"},
    {"kind":"DOMAIN-SUFFIX","cidr":"example.org","action":"direct"},
    {"cidr":"192.0.2.0/24","action":"proxy"}]}}))
        .unwrap(),
    )
    .unwrap();
    assert!(e.3.is_none() && e.4);
    for (host, expected) in [
        ("api.example.org", "REJECT"),
        ("www.example.org", "DIRECT"),
        ("example.org", "DIRECT"),
        ("notexample.org", "upstream"),
        ("", "upstream"),
    ] {
        let mut m = metadata(
            Route {
                source: "10.77.0.2:2345".parse().unwrap(),
                target: "192.0.2.1:443".parse().unwrap(),
            },
            Network::Tcp,
        );
        m.sniff_host = host.into();
        assert_eq!(
            e.0.inner()
                .resolve_proxy_flow(&mut m)
                .await
                .unwrap()
                .adapter
                .name(),
            expected
        );
    }
}

#[tokio::test]
async fn geo_in_original_order() {
    use crate::geo::fixture;
    let (ip, site) = fixture();
    let config = serde_json::json!({"outbound":{
      "type":"socks5","server":"127.0.0.1:1080","rules":[
       {"kind":"DOMAIN","cidr":"direct.example.org","action":"direct"},
       {"kind":"GEOSITE","cidr":"search","action":"reject","geo_path":site},
       {"kind":"GEOIP","cidr":"CN","action":"direct","geo_path":ip},
       {"kind":"MATCH","cidr":"","action":"proxy"}]}});
    let e = Engine::configured(serde_json::from_value(config.clone()).unwrap()).unwrap();
    std::fs::remove_file(&ip).unwrap();
    std::fs::remove_file(&site).unwrap();
    assert!(Engine::configured(serde_json::from_value(config).unwrap()).is_err());
    for (host, target, want) in [
        ("direct.example.org", "192.0.2.1:443", "DIRECT"),
        ("example.org", "192.0.2.1:443", "REJECT"),
        ("www.example.org", "198.51.100.1:443", "REJECT"),
        ("", "192.0.2.1:443", "DIRECT"),
        ("", "198.51.100.1:443", "upstream"),
    ] {
        let mut m = metadata(
            Route {
                source: "10.77.0.2:1234".parse().unwrap(),
                target: target.parse().unwrap(),
            },
            Network::Tcp,
        );
        m.sniff_host = host.into();
        assert_eq!(
            e.0.inner()
                .resolve_proxy_flow(&mut m)
                .await
                .unwrap()
                .adapter
                .name(),
            want
        );
    }
}
#[test]
fn script_through_lwip() {
    let _guard = crate::apple::STACK_TEST.lock().unwrap();
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            timeout(Duration::from_secs(5), async {
                let cfg = serde_json::from_value(serde_json::json!({
                    "outbound":{"type":"direct"},
                    "rewrites":[{"kind":"requestScript","pattern":"^http://example[.]org/",
                        "value":"$done({response:{status:200,body:'voldy-ok'}})"}]
                }))
                .unwrap();
                let engine = std::sync::Arc::new(Engine::configured(cfg).unwrap());
                let (tx, mut rx, shutdown) = super::apple_forward(engine).unwrap();
                let frame = |ack: Option<u32>, data: &[u8]| {
                    let tcp = etherparse::PacketBuilder::ipv4([10, 77, 0, 2], [192, 0, 2, 1], 64)
                        .tcp(4956, 80, if ack.is_some() { 101 } else { 100 }, 32768);
                    let mut bytes = Vec::new();
                    match ack {
                        Some(n) => tcp.ack(n).psh(),
                        None => tcp.syn(),
                    }
                    .write(&mut bytes, data)
                    .unwrap();
                    bytes
                };
                tx.send(frame(None, &[])).await.unwrap();
                let syn = rx.recv().await.unwrap();
                let ack = etherparse::TcpSlice::from_slice(&syn[20..])
                    .unwrap()
                    .sequence_number()
                    .wrapping_add(1);
                tx.send(frame(
                    Some(ack),
                    b"GET /a HTTP/1.1\r\nHost: example.org\r\n\r\n",
                ))
                .await
                .unwrap();
                let mut result = Vec::new();
                while !result.ends_with(b"voldy-ok") {
                    let packet = rx.recv().await.unwrap();
                    result.extend_from_slice(
                        etherparse::TcpSlice::from_slice(&packet[20..])
                            .unwrap()
                            .payload(),
                    );
                }
                assert!(result.starts_with(b"HTTP/1.1 200"));
                drop(rx);
                shutdown.await;
            })
            .await
            .unwrap()
        })
}
