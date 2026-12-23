//! In-memory two-stack IPv4/TCP benchmark. No host routes or sockets.
use smoltcp::{
    iface::{Config, Interface, SocketSet},
    phy::{self, Device, DeviceCapabilities, Medium},
    socket::tcp::{Socket, SocketBuffer, State},
    time::Instant,
    wire::{HardwareAddress, IpCidr, Ipv4Address},
};
use std::{collections::VecDeque, time::Instant as Clock};

type Queue = VecDeque<Vec<u8>>;
struct Link {
    rx: Queue,
    tx: Queue,
}
struct Rx(Vec<u8>);
struct Tx<'a>(&'a mut Queue);
impl phy::RxToken for Rx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}
impl phy::TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        assert!(len <= 1500);
        let mut p = vec![0; len];
        let r = f(&mut p);
        self.0.push_back(p);
        r
    }
}
impl Device for Link {
    type RxToken<'a> = Rx;
    type TxToken<'a> = Tx<'a>;
    fn capabilities(&self) -> DeviceCapabilities {
        let mut c = DeviceCapabilities::default();
        c.medium = Medium::Ip;
        c.max_transmission_unit = 1500;
        c
    }
    fn receive(&mut self, _: Instant) -> Option<(Rx, Tx<'_>)> {
        Some((Rx(self.rx.pop_front()?), Tx(&mut self.tx)))
    }
    fn transmit(&mut self, _: Instant) -> Option<Tx<'_>> {
        Some(Tx(&mut self.tx))
    }
}

fn endpoint(id: u8) -> (Interface, Link) {
    let mut dev = Link {
        rx: Queue::new(),
        tx: Queue::new(),
    };
    let mut cfg = Config::new(HardwareAddress::Ip);
    cfg.random_seed = id.into();
    let mut iface = Interface::new(cfg, &mut dev, Instant::ZERO);
    let ip = Ipv4Address::new(10, 0, 0, id);
    iface.update_ip_addrs(|a| a.push(IpCidr::new(ip.into(), 24)).unwrap());
    iface.routes_mut().add_default_ipv4_route(ip).unwrap();
    iface.set_any_ip(id == 2);
    (iface, dev)
}

#[cfg(target_os = "macos")]
fn rss() -> f64 {
    let out = std::process::Command::new("/bin/ps")
        .args(["-o", "rss=", "-p", &std::process::id().to_string()])
        .output()
        .unwrap();
    String::from_utf8(out.stdout)
        .unwrap()
        .trim()
        .parse::<f64>()
        .unwrap()
        / 1024.
}
#[cfg(not(target_os = "macos"))]
fn rss() -> f64 {
    f64::NAN
}

fn run(n: usize, kib: usize, mib: usize) {
    let (mut client, mut a) = endpoint(1);
    let (mut server, mut b) = endpoint(2);
    let mut cs = SocketSet::new(vec![]);
    let mut ss = SocketSet::new(vec![]);
    let buf = || SocketBuffer::new(vec![0; kib * 1024]);
    let target = (mib * 1024 * 1024).div_ceil(n).max(2 * kib * 1024);
    let mut flows = vec![];
    for i in 0..n {
        let dest = Ipv4Address::new(192, 0, 2, 1 + (i % 250) as u8);
        let mut c = Socket::new(buf(), buf());
        let mut s = Socket::new(buf(), buf());
        s.listen((dest, 443)).unwrap();
        c.connect(client.context(), (dest, 443), 10000 + i as u16)
            .unwrap();
        for socket in [&mut c, &mut s] {
            socket.set_ack_delay(None);
            socket.set_nagle_enabled(false);
        }
        flows.push((cs.add(c), ss.add(s), 0usize, 0usize, 0usize));
    }
    let start = Clock::now();
    let mut transfer = None;
    let mut end = None;
    let mut live = 0.;
    let mut packets = 0;
    loop {
        assert!(start.elapsed().as_secs() < 60, "stalled");
        let now = Instant::from_micros(start.elapsed().as_micros() as i64);
        client.poll(now, &mut a, &mut cs);
        packets += a.tx.len();
        std::mem::swap(&mut a.tx, &mut b.rx);
        server.poll(now, &mut b, &mut ss);
        packets += b.tx.len();
        std::mem::swap(&mut b.tx, &mut a.rx);
        if transfer.is_none() {
            if !flows.iter().all(|&(c, s, ..)| {
                cs.get::<Socket>(c).state() == State::Established
                    && ss.get::<Socket>(s).state() == State::Established
            }) {
                continue;
            }
            transfer = Some(Clock::now());
        }
        let mut done = true;
        let mut closed = true;
        for (i, (ch, sh, sent, echoed, received)) in flows.iter_mut().enumerate() {
            let c = cs.get_mut::<Socket>(*ch);
            let s = ss.get_mut::<Socket>(*sh);
            if *sent < target && c.can_send() {
                *sent += c
                    .send(|p| {
                        let len = p.len().min(target - *sent);
                        for (j, x) in p[..len].iter_mut().enumerate() {
                            *x = (*sent + j + i) as u8
                        }
                        (len, len)
                    })
                    .unwrap();
            }
            if s.can_recv() && s.can_send() {
                let len = s
                    .recv_queue()
                    .min(s.send_capacity() - s.send_queue())
                    .min(8192);
                let mut tmp = [0; 8192];
                let got = s.recv_slice(&mut tmp[..len]).unwrap();
                assert_eq!(s.send_slice(&tmp[..got]).unwrap(), got);
                *echoed += got;
            }
            if c.can_recv() {
                *received += c
                    .recv(|p| {
                        for (j, x) in p.iter().enumerate() {
                            assert_eq!(*x, (*received + j + i) as u8)
                        }
                        (p.len(), p.len())
                    })
                    .unwrap();
            }
            done &= *received == target && *echoed == target;
            if s.state() == State::CloseWait {
                s.close();
            }
            closed &= c.state() == State::TimeWait && s.state() == State::Closed;
        }
        if done && end.is_none() {
            end = Some(Clock::now());
            live = rss();
            heap();
            for &(c, ..) in &flows {
                cs.get_mut::<Socket>(c).close();
            }
        }
        if closed {
            break;
        }
    }
    let t = transfer.unwrap();
    let seconds = end.unwrap().duration_since(t).as_secs_f64();
    println!(
        "n={n} windowKiB={kib} echoMiB={:.2} setup_ms={:.2} seconds={seconds:.4} echo_MiBs={:.2} live_RSS_MiB={live:.2} packets={packets}",
        (n * target) as f64 / 1048576.,
        t.duration_since(start).as_secs_f64() * 1000.,
        (n * target) as f64 / 1048576. / seconds
    );
}

#[cfg(target_os = "macos")]
fn heap() {
    #[repr(C)]
    #[derive(Default)]
    struct Stats {
        blocks: u32,
        used: usize,
        high: usize,
        allocated: usize,
    }
    unsafe extern "C" {
        fn malloc_zone_statistics(zone: *mut std::ffi::c_void, stats: *mut Stats);
    }
    let mut stats = Stats::default();
    // SAFETY: malloc/malloc.h defines this layout and NULL aggregates all zones.
    unsafe {
        malloc_zone_statistics(std::ptr::null_mut(), &mut stats);
    }
    println!("heap_used_MiB={:.3}", stats.used as f64 / 1048576.);
}
#[cfg(not(target_os = "macos"))]
fn heap() {}
fn main() {
    let mut args = std::env::args()
        .skip(1)
        .map(|x| x.parse::<usize>().unwrap());
    let n = args.next().unwrap_or(1);
    let k = args.next().unwrap_or(8);
    let m = args.next().unwrap_or(16);
    assert!((1..=1000).contains(&n) && (1..=64).contains(&k) && (1..=512).contains(&m));
    println!("base_RSS_MiB={:.2}", rss());
    heap();
    let rounds = args.next().unwrap_or(1);
    assert!((1..=100).contains(&rounds));
    for _ in 0..rounds {
        run(n, k, m);
        heap();
        println!("after_drop_RSS_MiB={:.2}", rss());
    }
}
