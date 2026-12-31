use hickory_proto::{
    op::{Message, MessageType, Query, ResponseCode},
    rr::{RData, RecordType},
};
use std::{
    collections::HashMap,
    net::IpAddr,
    sync::Mutex,
    time::{Duration, Instant},
};

#[derive(Default)]
pub(super) struct Names {
    entries: Mutex<HashMap<IpAddr, (Option<String>, Instant)>>,
}

#[derive(Default)]
pub(super) struct Questions(HashMap<u16, (Query, Instant)>);

impl Questions {
    pub fn sent(&mut self, bytes: &[u8]) {
        let Ok(m) = Message::from_vec(bytes) else {
            return;
        };
        let [q] = &m.queries[..] else { return };
        if m.metadata.message_type != MessageType::Query
            || !matches!(q.query_type, RecordType::A | RecordType::AAAA)
        {
            return;
        }
        let now = Instant::now();
        self.0.retain(|_, (_, until)| *until > now);
        if self.0.len() < 64 {
            self.0
                .insert(m.metadata.id, (q.clone(), now + Duration::from_secs(15)));
        }
    }

    pub fn received(&mut self, bytes: &[u8], names: &Names) {
        let Ok(m) = Message::from_vec(bytes) else {
            return;
        };
        let now = Instant::now();
        let Some((q, until)) = self.0.get(&m.metadata.id) else {
            return;
        };
        if m.metadata.message_type != MessageType::Response
            || m.metadata.truncation
            || m.metadata.response_code != ResponseCode::NoError
            || *until <= now
            || m.queries.as_slice() != std::slice::from_ref(q)
        {
            return;
        }
        let host = q.name.to_ascii().trim_end_matches('.').to_ascii_lowercase();
        if host.is_empty() {
            return;
        }
        let mut owner = &q.name;
        let mut ttl = 300;
        for _ in 0..12 {
            let Some((alias, lifetime)) = m.answers.iter().find_map(|r| match &r.data {
                RData::CNAME(name) if &r.name == owner => Some((&name.0, r.ttl)),
                _ => None,
            }) else {
                break;
            };
            owner = alias;
            ttl = ttl.min(lifetime);
        }
        for r in &m.answers {
            if &r.name != owner || r.data.record_type() != q.query_type || ttl.min(r.ttl) == 0 {
                continue;
            }
            if let Some(ip) = r.data.ip_addr() {
                names.remember(
                    ip,
                    &host,
                    now,
                    now + Duration::from_secs(ttl.min(r.ttl) as u64),
                );
            }
        }
        self.0.remove(&m.metadata.id);
    }
}

impl Names {
    fn remember(&self, ip: IpAddr, host: &str, now: Instant, until: Instant) {
        let Ok(mut entries) = self.entries.lock() else {
            return;
        };
        if entries.len() >= 4096 && !entries.contains_key(&ip) {
            entries.retain(|_, (_, expiry)| *expiry > now);
            if entries.len() >= 4096 {
                return;
            }
        }
        // Shared CDN addresses cannot identify a single hostname.
        if let Some((name, expiry)) = entries.get_mut(&ip) {
            if *expiry > now && name.as_deref() != Some(host) {
                *name = None;
                *expiry = (*expiry).max(until);
                return;
            }
        }
        entries.insert(ip, (Some(host.to_owned()), until));
    }

    pub fn lookup(&self, ip: IpAddr) -> Option<String> {
        let entries = self.entries.lock().ok()?;
        let (name, expiry) = entries.get(&ip)?;
        if *expiry <= Instant::now() {
            return None;
        }
        name.clone()
    }
}
