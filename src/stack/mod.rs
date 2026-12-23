//! Raw IP interface. Each stack owns its sockets on one Tokio task.
use smoltcp::{
    iface::{Config, Interface, SocketHandle, SocketSet},
    phy::{self, ChecksumCapabilities, Device, DeviceCapabilities, Medium},
    socket::tcp::{Socket, SocketBuffer, State},
    time::Instant,
    wire::*,
};
use std::{
    collections::{HashMap, VecDeque},
    net::SocketAddr,
    pin::Pin,
    task::{Context, Poll},
    time::Instant as Clock,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf},
    sync::mpsc,
};
mod device;
use device::Link;

#[derive(Debug, Clone, Copy, Hash, Eq, PartialEq)]
pub struct Route {
    pub source: SocketAddr,
    pub target: SocketAddr,
}
pub enum Incoming {
    Tcp(Route, DuplexStream),
    Udp(Route, Vec<u8>),
}
pub struct Tunnel {
    pub input: mpsc::Sender<Vec<u8>>,
    pub output: mpsc::Receiver<Vec<u8>>,
    pub incoming: mpsc::Receiver<Incoming>,
}
impl Tunnel {
    pub fn start() -> Self {
        let (input, rx) = mpsc::channel(128);
        let (tx, output) = mpsc::channel(128);
        let (accept, incoming) = mpsc::channel(64);
        tokio::spawn(run(rx, tx, accept));
        Self {
            input,
            output,
            incoming,
        }
    }
}

pub fn udp_packet(route: Route, data: &[u8]) -> Option<Vec<u8>> {
    let (a, b) = (route.source, route.target);
    if a.is_ipv4() != b.is_ipv4() || data.len() > 1472 {
        return None;
    }
    let ip = IpRepr::new(
        a.ip().into(),
        b.ip().into(),
        IpProtocol::Udp,
        8 + data.len(),
        64,
    );
    let size = ip.header_len() + 8 + data.len();
    if size > 1500 {
        return None;
    }
    let mut buf = vec![0; size];
    let (header, body) = buf.split_at_mut(ip.header_len());
    let caps = ChecksumCapabilities::default();
    ip.emit(header, &caps);
    UdpRepr {
        src_port: a.port(),
        dst_port: b.port(),
    }
    .emit(
        &mut UdpPacket::new_unchecked(body),
        &ip.src_addr(),
        &ip.dst_addr(),
        data.len(),
        |p| p.copy_from_slice(data),
        &caps,
    );
    Some(buf)
}

enum Payload<'a> {
    Syn(Route),
    Tcp,
    Udp(Route, &'a [u8]),
}
fn inspect(raw: &[u8]) -> Option<Payload<'_>> {
    let caps = ChecksumCapabilities::default();
    let ip = match IpVersion::of_packet(raw).ok()? {
        IpVersion::Ipv4 => {
            let p = Ipv4Packet::new_checked(raw).ok()?;
            if p.header_len() != 20 || p.more_frags() || p.frag_offset() != 0 {
                return None;
            }
            IpRepr::Ipv4(Ipv4Repr::parse(&p, &caps).ok()?)
        }
        IpVersion::Ipv6 => IpRepr::Ipv6(Ipv6Repr::parse(&Ipv6Packet::new_checked(raw).ok()?).ok()?),
    };
    let a = ip.src_addr();
    let b = ip.dst_addr();
    if !a.is_unicast() || !b.is_unicast() {
        return None;
    }
    let route = |x, y| Route {
        source: SocketAddr::new(a.into(), x),
        target: SocketAddr::new(b.into(), y),
    };
    let data = raw.get(ip.header_len()..ip.header_len() + ip.payload_len())?;
    match ip.next_header() {
        IpProtocol::Tcp => {
            let p = TcpPacket::new_checked(data).ok()?;
            let r = TcpRepr::parse(&p, &a, &b, &caps).ok()?;
            Some(if p.syn() && !p.ack() {
                Payload::Syn(route(r.src_port, r.dst_port))
            } else {
                Payload::Tcp
            })
        }
        IpProtocol::Udp => {
            let p = UdpPacket::new_checked(data).ok()?;
            let r = UdpRepr::parse(&p, &a, &b, &caps).ok()?;
            Some(Payload::Udp(route(r.src_port, r.dst_port), p.payload()))
        }
        _ => None,
    }
}

struct Flow {
    handle: SocketHandle,
    pipe: Option<DuplexStream>,
    fin: bool,
}
fn pump(cx: &mut Context<'_>, s: &mut Socket, flow: &mut Flow) -> bool {
    let Some(io) = flow.pipe.as_mut() else {
        return false;
    };
    let mut progress = false;
    if s.can_recv() {
        let result = s
            .recv(|p| match Pin::new(&mut *io).poll_write(cx, p) {
                Poll::Ready(Ok(n)) => (n, Ok(n)),
                Poll::Pending => (0, Ok(0)),
                Poll::Ready(Err(e)) => (0, Err(e)),
            })
            .unwrap();
        match result {
            Ok(n) => progress = n > 0,
            Err(_) => s.abort(),
        }
    } else if !s.may_recv() && !flow.fin {
        let _ = Pin::new(&mut *io).poll_shutdown(cx);
        flow.fin = true;
    }
    if s.can_send() {
        let r = s
            .send(|p| {
                let mut buf = ReadBuf::new(p);
                match Pin::new(&mut *io).poll_read(cx, &mut buf) {
                    Poll::Ready(Ok(())) => (buf.filled().len(), Some(buf.filled().len())),
                    Poll::Pending => (0, None),
                    Poll::Ready(Err(_)) => (0, Some(0)),
                }
            })
            .unwrap();
        if let Some(n) = r {
            progress = true;
            if n == 0 {
                s.close()
            }
        }
    }
    progress
}

async fn run(
    mut rx: mpsc::Receiver<Vec<u8>>,
    tx: mpsc::Sender<Vec<u8>>,
    accept: mpsc::Sender<Incoming>,
) {
    let mut dev = Link {
        rx: VecDeque::new(),
        tx: VecDeque::new(),
    };
    let mut config = Config::new(HardwareAddress::Ip);
    config.random_seed =
        std::hash::BuildHasher::hash_one(&std::collections::hash_map::RandomState::new(), 0u8);
    let mut iface = Interface::new(config, &mut dev, Instant::ZERO);
    let v4 = Ipv4Address::new(10, 0, 0, 1);
    let v6 = Ipv6Address::new(0xfd00, 0, 0, 0, 0, 0, 0, 1);
    iface.update_ip_addrs(|a| {
        a.push(IpCidr::new(v4.into(), 32)).unwrap();
        a.push(IpCidr::new(v6.into(), 128)).unwrap()
    });
    iface.routes_mut().add_default_ipv4_route(v4).unwrap();
    iface.routes_mut().add_default_ipv6_route(v6).unwrap();
    iface.set_any_ip(true);
    let mut sockets = SocketSet::new(vec![]);
    let mut flows = HashMap::<Route, Flow>::new();
    let clock = Clock::now();
    let mut delay = None;
    loop {
        let ready = std::future::poll_fn(|cx| {
            let mut work = false;
            for f in flows.values_mut() {
                work |= pump(cx, sockets.get_mut(f.handle), f);
            }
            if work { Poll::Ready(()) } else { Poll::Pending }
        });
        let timer = async {
            if let Some(d) = delay {
                tokio::time::sleep(d).await
            } else {
                std::future::pending().await
            }
        };
        let packet = tokio::select! {
            p = rx.recv() => Some(match p {Some(p)=>p,None=>return}),
            _ = timer => None,
            _ = tx.closed() => return,
            _ = ready => None,
        };
        if let Some(p) = packet {
            if p.len() > 1500 || p.is_empty() {
                continue;
            }
            match inspect(&p) {
                Some(Payload::Syn(route)) => {
                    if flows.len() >= 1024 && !flows.contains_key(&route) {
                        continue;
                    }
                    if let std::collections::hash_map::Entry::Vacant(entry) = flows.entry(route) {
                        let buf = || SocketBuffer::new(vec![0; 4096]);
                        let mut s = Socket::new(buf(), buf());
                        if s.listen(route.target).is_err() {
                            continue;
                        }
                        s.set_timeout(Some(smoltcp::time::Duration::from_secs(120)));
                        entry.insert(Flow {
                            handle: sockets.add(s),
                            pipe: None,
                            fin: false,
                        });
                    }
                    dev.rx.push_back(p);
                }
                Some(Payload::Tcp) => dev.rx.push_back(p),
                Some(Payload::Udp(r, d)) => {
                    let _ = accept.try_send(Incoming::Udp(r, d.to_vec()));
                }
                None => {}
            }
        }
        let now = Instant::from_micros(clock.elapsed().as_micros() as i64);
        iface.poll(now, &mut dev, &mut sockets);
        flows.retain(|route, f| {
            let s = sockets.get_mut::<Socket>(f.handle);
            if f.pipe.is_none() && matches!(s.state(), State::Established | State::CloseWait) {
                let (a, b) = tokio::io::duplex(4096);
                if accept.try_send(Incoming::Tcp(*route, a)).is_err() {
                    s.abort()
                } else {
                    f.pipe = Some(b)
                }
            }
            if matches!(s.state(), State::Closed | State::Listen) {
                sockets.remove(f.handle);
                false
            } else {
                true
            }
        });
        delay = iface
            .poll_delay(now, &sockets)
            .map(|d| std::time::Duration::from_micros(d.total_micros()));
        while let Some(p) = dev.tx.pop_front() {
            if tx.send(p).await.is_err() {
                return;
            }
        }
    }
}
