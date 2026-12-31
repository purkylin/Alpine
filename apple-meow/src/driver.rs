use super::*;
use futures::{SinkExt, StreamExt};
use std::sync::atomic::{AtomicBool, Ordering};

// A single lwIP stack runs in the process. Read both counts in one snapshot.
static LIVE_FLOWS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
const TCP_UNIT: u64 = 1 << 32;
const UDP_UNIT: u64 = 1;

#[unsafe(no_mangle)]
pub extern "C" fn alpine_active_flows() -> u64 {
    LIVE_FLOWS.load(Ordering::Relaxed)
}

struct ActiveFlow(u64);

impl ActiveFlow {
    fn new(unit: u64) -> Self {
        LIVE_FLOWS.fetch_add(unit, Ordering::Relaxed);
        Self(unit)
    }
}

impl Drop for ActiveFlow {
    fn drop(&mut self) {
        LIVE_FLOWS.fetch_sub(self.0, Ordering::Relaxed);
    }
}

type Owners = std::sync::Arc<
    std::sync::Mutex<std::collections::HashMap<(bool, Route), (u16, std::time::Instant)>>,
>;

// Keep the association until lwIP accepts the TCP connection or emits the UDP datagram.
fn unpack(pkt: &[u8]) -> Option<(bool, Route, u16, bool)> {
    use etherparse::{NetSlice, SlicedPacket, TransportSlice};
    if pkt.first() != Some(&0) {
        return None;
    }
    let tag = u16::from_be_bytes(pkt.get(1..3)?.try_into().ok()?);
    if tag == 0 {
        return None;
    }
    let s = SlicedPacket::from_ip(&pkt[3..]).ok()?;
    let (src, dst): (std::net::IpAddr, std::net::IpAddr) = match s.net? {
        NetSlice::Ipv4(ip) => (
            ip.header().source_addr().into(),
            ip.header().destination_addr().into(),
        ),
        NetSlice::Ipv6(ip) => (
            ip.header().source_addr().into(),
            ip.header().destination_addr().into(),
        ),
        _ => return None,
    };
    let (tcp, a, b, record) = match s.transport? {
        TransportSlice::Tcp(t) => (true, t.source_port(), t.destination_port(), t.syn()),
        TransportSlice::Udp(u) => (false, u.source_port(), u.destination_port(), true),
        _ => return None,
    };
    Some((
        tcp,
        Route {
            source: (src, a).into(),
            target: (dst, b).into(),
        },
        tag,
        record,
    ))
}

// Only a domain proxy rule may replace the original TCP dial address.
// Run before adding cached DNS hints, which can alias unrelated sites.
async fn select_dial_host(e: &Engine, m: &mut Metadata) {
    if !e.4 || !m.host.is_empty() || !valid_domain(&m.sniff_host)
        || m.sniff_host.parse::<std::net::IpAddr>().is_ok()
    {
        return;
    }
    if let Some(route) = e.0.inner().resolve_proxy(m).await {
        if route.adapter.name() == "upstream"
            && matches!(route.rule_name.as_str(), "Domain" | "DomainSuffix" | "GeoSite")
        {
            m.host = m.sniff_host.clone();
        }
    }
}

async fn inspect(
    stream: &mut (impl tokio::io::AsyncRead + Unpin),
    m: &mut Metadata,
    prefix: &mut Vec<u8>,
) {
    use meow_common::sniffer::{SniffResult, http::inspect_http, tls::inspect_tls};
    use tokio::io::AsyncReadExt;
    let mut buf = [0; 2048];
    let _ = tokio::time::timeout(Duration::from_millis(250), async {
        while prefix.len() < 8192 {
            let Ok(n) = stream.read(&mut buf).await else {
                break;
            };
            if n == 0 {
                break;
            }
            prefix.extend_from_slice(&buf[..n]);
            let result = if prefix[0] == 0x16 {
                inspect_tls(prefix)
            } else {
                inspect_http(prefix)
            };
            match result {
                SniffResult::Host(h) => {
                    m.sniff_host = h;
                    break;
                }
                SniffResult::NoMatch => break,
                _ => (),
            }
        }
    })
    .await;
}

// The process has exactly one lwIP stack. Commands run on its Tokio runtime,
// serialized with flow admission. Existing flows keep their original Arc.
#[cfg(target_os = "macos")]
type Reload = (crate::router::Settings, std::sync::mpsc::Sender<bool>);
#[cfg(target_os = "macos")]
static CONTROL: std::sync::Mutex<Option<Sender<Reload>>> = std::sync::Mutex::new(None);

/// # Safety
/// Caller must own the live engine and serialize with push/stop on its host queue.
/// The JSON pointer is borrowed for this call and valid for len bytes.
#[cfg(target_os = "macos")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn alpine_reload(json: *const u8, len: usize) -> bool {
    if json.is_null() || len == 0 || len > 1048576 {
        return false;
    }
    let Ok(cfg) = serde_json::from_slice(unsafe { std::slice::from_raw_parts(json, len) }) else {
        return false;
    };
    let Some(tx) = CONTROL.lock().ok().and_then(|slot| slot.clone()) else {
        return false;
    };
    let (reply, rx) = std::sync::mpsc::channel();
    tx.try_send((cfg, reply)).is_ok() && rx.recv().unwrap_or(false)
}

static ACTIVE: AtomicBool = AtomicBool::new(false);

pub(crate) fn apple_forward(
    engine: Arc<Engine>,
) -> Option<(Sender<Vec<u8>>, Receiver<Vec<u8>>, impl Future<Output = ()>)> {
    if ACTIVE.swap(true, Ordering::AcqRel) {
        return None;
    }
    let Ok((stack, mut tcp, udp_socket)) = lwip::NetStack::with_buffer_size(128, 64) else {
        ACTIVE.store(false, Ordering::Release);
        return None;
    };
    let mut done = stack.core_done();
    let (writer, mut reader) = udp_socket.split();
    let writer = Arc::new(writer);
    let (input, mut packets) = mpsc::channel::<Vec<u8>>(128);
    let (tx, output) = mpsc::channel(128);
    let (mut sink, mut frames) = stack.split();
    #[cfg(target_os = "macos")]
    let mut changes = {
        let (tx, rx) = mpsc::channel::<Reload>(1);
        *CONTROL.lock().unwrap() = Some(tx);
        rx
    };
    let task = tokio::spawn(async move {
        #[cfg(target_os = "macos")]
        let mut engine = engine;

        let mut tasks = tokio::task::JoinSet::new();
        let mut flows = std::collections::HashMap::<(Route, u16), Sender<Vec<u8>>>::new();
        let owners = Owners::default();
        let pending = owners.clone();
        let scoped = engine.3.is_some();
        let ingress = async move {
            while let Some(pkt) = packets.recv().await {
                let pkt = if scoped {
                    let Some((tcp, r, tag, record)) = unpack(&pkt) else {
                        continue;
                    };
                    if record {
                        let mut map = pending.lock().unwrap();
                        if map.len() >= 8192 && !map.contains_key(&(tcp, r)) {
                            map.retain(|_, (_, at)| at.elapsed() < Duration::from_secs(90));
                            if map.len() >= 8192 {
                                continue;
                            }
                        }
                        if map.get(&(tcp, r)).is_some_and(|(prior, t)| {
                            *prior != tag && t.elapsed() < Duration::from_secs(1)
                        }) {
                            continue;
                        }
                        map.insert((tcp, r), (tag, std::time::Instant::now()));
                    }
                    pkt[3..].to_vec()
                } else {
                    pkt
                };
                if sink.send(pkt).await.is_err() {
                    break;
                }
            }
        };
        tokio::pin!(ingress);
        loop {
            tokio::select! {
                            command = async {
                                #[cfg(target_os="macos")]
                                { changes.recv().await }
                                #[cfg(not(target_os="macos"))]
                                { std::future::pending::<Option<(crate::router::Settings,std::sync::mpsc::Sender<bool>)>>().await }
                            } => {
                                #[cfg(target_os="macos")]
                                {
                                    let Some((cfg,reply))=command else{break};
                                    let next=Engine::configured(cfg).ok().filter(|e|e.3.is_some()==scoped);
                                    let ok=next.is_some();
                                    if let Some(next)=next {engine=Arc::new(next);}
                                    let _=reply.send(ok);
                                }
                                #[cfg(not(target_os="macos"))]
                                let _=command;
                            }
                            _ = tx.closed()=>break,
                            _ = &mut ingress=>break,
                            Some(_) = tasks.join_next()=>flows.retain(|_,s| !s.is_closed()),
                            packet = frames.next()=>{
                                let Some(Ok(packet))=packet else{break};
                                if tx.send(packet).await.is_err(){break}
                            }
                            accepted = tcp.next()=>{
                                let Some((mut stream,source,target))=accepted else{break};
                                if tasks.len()>=1536 {continue}
                                let r=Route{source,target};
                                let tag=if scoped{let Some((tag,_))=owners.lock().unwrap().remove(&(true,r)) else{continue}; tag}else{0};
                                let e=engine.clone();
                                tasks.spawn(async move {
                                    let _active = ActiveFlow::new(TCP_UNIT);
                                    let mut m=metadata(r,Network::Tcp);
                                    let mut prefix=Vec::new();
                                    if tag!=0 {m.in_name=format!("app{tag}").into();}
                                    if (m.dst_port==443 && e.6.is_some()) || (!e.5.is_empty() && m.dst_port==80) || e.4 || e.3.as_ref().is_some_and(|ids|ids.contains(&tag)){inspect(&mut stream,&mut m,&mut prefix).await}
                                    if m.dst_port==443 && prefix.first()==Some(&0x16) && e.6.as_ref().is_some_and(|tls|tls.includes(&m.sniff_host)) {
                                        let _=https::accept(e,stream,m,prefix).await;
                                    } else if m.dst_port==80 && rewrite::matches(&e.5,&prefix) {
                                        rewrite::serve(e,stream,m,prefix).await;
                                    } else {
                                        #[cfg(target_os="macos")]
                                        let source = if m.sniff_host.is_empty() {"DNS"} else if prefix.first()==Some(&0x16) {"TLS"} else {"HTTP"};
                                        select_dial_host(&e, &mut m).await;
                                        // DNS hints are only for routing, never for HTTPS interception.
                                        if m.sniff_host.is_empty() && m.dst_port != 53 {
                                            if let Some(name) = e.7.as_ref().and_then(|(_,names)| names.lookup(target.ip())) {
                                                m.sniff_host = name.into();
                                            }
                                        }
                                        #[cfg(target_os="macos")]
                                        if crate::route_log::enabled() {
                                            use tracing::instrument::WithSubscriber;
                                            let trace=crate::route_log::Flow::new("TCP",&m,if m.sniff_host.is_empty() {"unknown"} else {source});
                                            trace.note("accepted");
                                            meow_tunnel::tcp::handle_tcp_stream(e.0.inner(),&mut stream,m,&mut prefix).with_subscriber(trace).await;
                                            return;
                                        }
                                        meow_tunnel::tcp::handle_tcp_stream(e.0.inner(),&mut stream,m,&mut prefix).await;
                                    }
                                });
                            }
                            datagram = reader.recv_from()=>{
                                let Ok((packet,source,target))=datagram else{break};
                                let r=Route{source,target};
                                                        let tag=if scoped{let Some((tag,_))=owners.lock().unwrap().get(&(false,r)).copied() else{continue};tag}else{0};
            if flows.get(&(r,tag)).is_none_or(Sender::is_closed) {
                                    if flows.len()>=512 {continue}
                                    let (s,recv)=mpsc::channel(16);
                                    flows.insert((r,tag),s);
                                    let relay = udp(engine.clone(),tag,r,recv,writer.clone());
                                    tasks.spawn(async move {
                                        let _active = ActiveFlow::new(UDP_UNIT);
                                        relay.await
                                    });
                                }
                                let _=flows[&(r,tag)].try_send(packet);
                            }
                        }
        }
        tasks.shutdown().await;
    });
    Some((input, output, async move {
        let _ = task.await;
        // A crashed core cannot safely be replaced in this process.
        if done.wait_for(|finished| *finished).await.is_ok() {
            ACTIVE.store(false, Ordering::Release);
        }
    }))
}

#[tokio::test]
async fn scoped_metadata_and_http_prefix() {
    let r = Route {
        source: "10.77.0.2:1234".parse().unwrap(),
        target: "192.0.2.1:80".parse().unwrap(),
    };
    let mut packet = vec![0, 1, 2];
    packet.extend(crate::stack::udp_packet(r, b"test").unwrap());
    assert_eq!(unpack(&packet), Some((false, r, 258, true)));
    assert!(unpack(&packet[3..]).is_none());
    let req = b"GET / HTTP/1.1\r\nHost: www.example.org\r\n\r\n";
    let mut m = metadata(r, Network::Tcp);
    let mut bytes = vec![];
    inspect(&mut &req[..], &mut m, &mut bytes).await;
    assert_eq!(m.sniff_host, "www.example.org");
    assert_eq!(bytes, req);
}

#[cfg(target_os = "macos")]
#[test]
fn live_switch_keeps_stack_and_checks_new_flows() {
    use crate::apple::{STACK_TEST, alpine_push, alpine_start, alpine_stop};
    use crate::stack::udp_packet;
    let _guard = STACK_TEST.lock().unwrap();
    extern "C" fn write(_: usize, _: *const u8, _: usize) -> bool {
        true
    }
    let reject = br#"{"outbound":{"type":"reject"}}"#;
    let direct = br#"{"outbound":{"type":"direct"}}"#;
    let h = unsafe { alpine_start(reject.as_ptr(), reject.len(), 0, write) };
    assert!(!h.is_null());
    let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    sock.set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    let send = |port| {
        let r = Route {
            source: ([10, 77, 0, 2], port).into(),
            target: sock.local_addr().unwrap(),
        };
        let packet = udp_packet(r, b"switch").unwrap();
        let mut frame = (packet.len() as u16).to_be_bytes().to_vec();
        frame.extend(packet);
        assert_eq!(
            unsafe { alpine_push(h, frame.as_ptr(), frame.len()) },
            frame.len() as isize
        );
        let mut buf = [0; 6];
        sock.recv_from(&mut buf).is_ok() && &buf == b"switch"
    };
    let reload = |bytes: &[u8]| unsafe { alpine_reload(bytes.as_ptr(), bytes.len()) };
    assert!(!send(45000));
    assert!(reload(direct));
    assert!(send(45001));
    assert!(!reload(br#"{"outbound":{"type":"node","proxy":{}}}"#));
    assert!(send(45002));
    assert!(reload(reject));
    assert!(!send(45003));
    assert!(send(45001));
    unsafe { alpine_stop(h) };
}

#[tokio::test]
async fn domain_proxy_dials_by_name_only_for_matched_hosts() {
    let e = Engine::configured(serde_json::from_value(serde_json::json!({"outbound":{
        "type":"socks5","server":"127.0.0.1:1080","rules":[
            {"kind":"DOMAIN","cidr":"local.example.org","action":"direct"},
            {"kind":"DOMAIN","cidr":"example.net","action":"proxy"},
            {"kind":"DOMAIN-SUFFIX","cidr":"example.org","action":"proxy"},
            {"kind":"MATCH","cidr":"","action":"proxy"}
        ]}})).unwrap()).unwrap();
    let r = Route {
        source: "10.77.0.2:2345".parse().unwrap(),
        target: "192.0.2.1:443".parse().unwrap(),
    };
    for (host, expected) in [
        ("local.example.org", ""),
        ("example.net", "example.net"),
        ("www.example.org", "www.example.org"),
        ("bad/name.example.org", ""),
        ("other.example", ""),
        ("", ""),
    ] {
        let mut m = metadata(r, Network::Tcp);
        m.sniff_host = host.into();
        select_dial_host(&e, &mut m).await;
        assert_eq!(m.host, expected, "{host}");
        assert_eq!(m.dst_ip, Some(r.target.ip()));
    }
}
