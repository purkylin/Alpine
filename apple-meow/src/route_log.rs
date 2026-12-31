// Diagnostics are leased by the macOS Connection Log view. Never persist requests.
use std::{
    collections::VecDeque,
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tracing::{
    Event, Metadata, Subscriber,
    field::{Field, Visit},
    span::{Attributes, Id, Record},
};
static LOG: Mutex<(Option<Instant>, VecDeque<String>)> = Mutex::new((None, VecDeque::new()));
static SEQ: AtomicU64 = AtomicU64::new(1);
pub fn enabled() -> bool {
    LOG.lock()
        .is_ok_and(|l| l.0.is_some_and(|until| Instant::now() < until))
}
fn push(line: String) {
    if let Ok(mut l) = LOG.lock() {
        if !l.0.is_some_and(|until| Instant::now() < until) {
            return;
        }
        if l.1.len() >= 64 {
            l.1.pop_front();
        }
        l.1.push_back(line);
    }
}
/// Safety: caller provides a writable buffer of capacity bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn alpine_route_log(buf: *mut u8, capacity: usize) -> usize {
    let Ok(mut l) = LOG.lock() else { return 0 };
    let now = Instant::now();
    if buf.is_null() || capacity == 0 {
        l.0 = None;
        l.1.clear();
        return 0;
    }
    if l.0.is_none_or(|until| until <= now) {
        l.1.clear();
    }
    l.0 = Some(now + Duration::from_secs(4));
    let mut n = 0;
    for line in l.1.drain(..) {
        if n + line.len() + 1 > capacity {
            break;
        }
        unsafe {
            std::ptr::copy_nonoverlapping(line.as_ptr(), buf.add(n), line.len());
            n += line.len();
            *buf.add(n) = b'\n';
            n += 1;
        }
    }
    n
}

pub struct Flow(String);
impl Flow {
    pub fn new(protocol: &str, m: &meow_common::Metadata, source: &str) -> Self {
        let host = m.sniff_host.as_str();
        let name = if host.is_empty() {
            "-"
        } else if host.len() <= 253
            && host
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b".-".contains(&c))
        {
            host
        } else {
            "redacted"
        };
        Self(format!(
            "#{} {protocol}/{} {source}={name}",
            SEQ.fetch_add(1, Ordering::Relaxed),
            m.dst_port
        ))
    }
    pub fn route(&self, rule: &str, adapter: &str) {
        let action = match adapter {
            "DIRECT" => "Direct",
            "REJECT" => "Reject",
            _ => "Proxy",
        };
        let rule = if rule.len() <= 32
            && rule
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
        {
            rule
        } else {
            "Other"
        };
        push(format!("{} {rule} → {action}", self.0));
    }
    pub fn note(&self, msg: &'static str) {
        push(format!("{} {msg}", self.0))
    }
}
// Capture the tunnel's actual decision without a second routing pass.
// Discard the raw message, which can include addresses, rule payloads and errors.
impl Visit for &Flow {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        if field.name() != "message" {
            return;
        }
        let msg = format!("{value:?}");
        if let Some((_, tail)) = msg.rsplit_once(" match ") {
            if let Some((rule, via)) = tail.split_once(" using ") {
                self.route(
                    rule.split('(').next().unwrap_or("Other"),
                    via.split('[').next().unwrap_or(""),
                );
            }
        } else if msg.contains(" dial error using ") {
            self.note("dial failed")
        } else if msg.contains(" prefix write error:") {
            self.note("write failed")
        } else if msg.contains(" no matching rule ") {
            self.note("no match")
        } else if msg.contains(" relay error ") {
            self.note("relay failed")
        } else if msg.contains(" relay closed:") {
            self.note("relay closed")
        }
    }
}
impl Subscriber for Flow {
    fn enabled(&self, m: &Metadata<'_>) -> bool {
        m.target() == "meow_tunnel::tcp" && enabled()
    }
    fn new_span(&self, _: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }
    fn record(&self, _: &Id, _: &Record<'_>) {}
    fn record_follows_from(&self, _: &Id, _: &Id) {}
    fn event(&self, e: &Event<'_>) {
        if self.enabled(e.metadata()) {
            e.record(&mut &*self)
        }
    }
    fn enter(&self, _: &Id) {}
    fn exit(&self, _: &Id) {}
}
