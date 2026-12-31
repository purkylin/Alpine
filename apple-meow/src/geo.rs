// Main process builds an immutable index. Only the tunnel maps the published file.
// Header: KPG1, LE catalog length, JSON name -> [start,end] relative to payload.
// IP blocks contain disjoint inclusive ranges in network byte order.
// Site blocks contain sorted, length-delimited strings with a u32 offset table.
use anyhow::{Context, Result, ensure};
use memmap2::Mmap;
use meow_common::{Metadata, Rule, RuleMatchHelper, RuleType};
use prost::Message;
use std::{
    collections::{BTreeMap, HashMap},
    net::IpAddr,
    sync::Arc,
};

#[derive(Message)]
struct Group {
    #[prost(string, tag = "1")]
    name: String,
    #[prost(bytes = "vec", repeated, tag = "2")]
    entries: Vec<Vec<u8>>,
    #[prost(bool, tag = "3")]
    inverse: bool,
}
#[derive(Message)]
struct Cidr {
    #[prost(bytes = "vec", tag = "1")]
    address: Vec<u8>,
    #[prost(uint32, tag = "2")]
    prefix: u32,
}
#[derive(Message)]
struct Domain {
    #[prost(uint32, tag = "1")]
    kind: u32,
    #[prost(string, tag = "2")]
    value: String,
    #[prost(message, repeated, tag = "3")]
    attrs: Vec<Attr>,
}
#[derive(Message)]
struct Attr {
    #[prost(string, tag = "1")]
    name: String,
}

fn put(out: &mut Vec<u8>, n: usize) {
    out.extend_from_slice(&(n as u32).to_le_bytes())
}
fn ip_block(entries: Vec<Vec<u8>>, out: &mut Vec<u8>) -> Result<()> {
    let mut ranges = Vec::with_capacity(entries.len());
    for data in entries {
        let c = Cidr::decode(data.as_slice())?;
        let (addr, bits) = match c.address.len() {
            4 => (
                u32::from_be_bytes(c.address.try_into().unwrap()) as u128,
                32,
            ),
            16 => (u128::from_be_bytes(c.address.try_into().unwrap()), 128),
            _ => anyhow::bail!("invalid IP"),
        };
        ensure!(c.prefix <= bits);
        let mask = u128::MAX.checked_shr(128 - bits + c.prefix).unwrap_or(0);
        ranges.push((bits, addr & !mask, addr | mask));
    }
    ranges.sort_unstable();
    let mut merged: Vec<(u32, u128, u128)> = Vec::new();
    for (bits, a, b) in ranges {
        if let Some((size, _, end)) = merged.last_mut() {
            if *size == bits && a <= end.saturating_add(1) {
                *end = (*end).max(b);
                continue;
            }
        }
        merged.push((bits, a, b));
    }
    put(out, merged.partition_point(|r| r.0 == 32));
    for (bits, a, b) in merged {
        let skip = 16 - bits as usize / 8;
        out.extend_from_slice(&a.to_be_bytes()[skip..]);
        out.extend_from_slice(&b.to_be_bytes()[skip..]);
    }
    Ok(())
}

type Catalog = BTreeMap<String, [usize; 2]>;
fn index(mut raw: &[u8], site: bool) -> Result<Vec<u8>> {
    let mut catalog = Catalog::new();
    let mut out = Vec::new();
    while !raw.is_empty() {
        ensure!(raw[0] == 10);
        raw = &raw[1..];
        let len = prost::decode_length_delimiter(&mut raw)?;
        ensure!(len <= raw.len());
        let g = Group::decode(&raw[..len])?;
        raw = &raw[len..];
        let name = g.name.to_ascii_lowercase();
        ensure!(!name.is_empty() && name.len() <= 128 && !g.inverse);
        if g.entries.is_empty() {
            continue;
        }
        if !site {
            let begin = out.len();
            ip_block(g.entries, &mut out)?;
            ensure!(catalog.insert(name, [begin, out.len()]).is_none());
        } else {
            let mut groups: BTreeMap<String, Vec<Vec<u8>>> = BTreeMap::new();
            for entry in g.entries {
                let d = Domain::decode(entry.as_slice())?;
                ensure!(
                    d.kind <= 3
                        && !d.value.is_empty()
                        && d.value.len() < 4096
                        && d.attrs.len() <= 32
                );
                let mut key = vec![d.kind as u8];
                key.extend(d.value.as_bytes());
                if d.kind != 1 {
                    key.make_ascii_lowercase()
                }
                for a in d.attrs {
                    ensure!(a.name.len() <= 128);
                    groups
                        .entry(format!("{name}@{}", a.name.to_ascii_lowercase()))
                        .or_default()
                        .push(key.clone());
                }
                groups.entry(name.clone()).or_default().push(key);
            }
            for (key, mut values) in groups {
                values.sort_unstable();
                values.dedup();
                let start = out.len();
                put(&mut out, values.len());
                let mut pos = 4 + 4 * (values.len() + 1);
                for v in &values {
                    put(&mut out, pos);
                    pos += v.len()
                }
                put(&mut out, pos);
                for v in values {
                    out.extend(v)
                }
                ensure!(catalog.insert(key, [start, out.len()]).is_none());
            }
        }
        ensure!(out.len() < 192 * 1024 * 1024 && catalog.len() <= 50000);
    }
    ensure!(!catalog.is_empty());
    let json = serde_json::to_vec(&catalog)?;
    ensure!(json.len() <= 4 * 1024 * 1024);
    let mut result = Vec::with_capacity(8 + json.len() + out.len());
    result.extend_from_slice(if site { b"KPS1" } else { b"KPI1" });
    put(&mut result, json.len());
    result.extend(json);
    result.extend(out);
    Ok(result)
}

/// # Safety
/// Swift owns the input buffer for this call and supplies a valid C path to a new temporary file.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn alpine_index_geo(
    data: *const u8,
    len: usize,
    site: bool,
    path: *const std::ffi::c_char,
) -> bool {
    if data.is_null() || path.is_null() || !(1..=67108864).contains(&len) {
        return false;
    }
    std::panic::catch_unwind(|| -> Result<()> {
        let bytes = unsafe { std::slice::from_raw_parts(data, len) };
        let name = unsafe { std::ffi::CStr::from_ptr(path) }.to_str()?;
        let compiled = index(bytes, site)?;
        use std::io::Write;
        std::fs::File::create_new(name)?.write_all(&compiled)?;
        Ok(())
    })
    .is_ok_and(|r| r.is_ok())
}

fn word(bytes: &[u8], at: usize) -> Option<usize> {
    Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?) as usize)
}
struct Database {
    file: Arc<Mmap>,
    base: usize,
    catalog: Catalog,
}
impl Database {
    fn open(path: &str, site: bool) -> Result<Self> {
        let f = std::fs::File::open(path)?;
        // The app publishes only by atomic rename. In-use inodes are never modified.
        let file = Arc::new(unsafe { Mmap::map(&f)? });
        let len = word(&file, 4).context("header")?;
        ensure!(&file[..4] == if site { b"KPS1" } else { b"KPI1" } && len <= 4 * 1024 * 1024);
        let catalog = serde_json::from_slice(file.get(8..8 + len).context("catalog")?)?;
        Ok(Self {
            file,
            base: 8 + len,
            catalog,
        })
    }
}
struct Block {
    file: Arc<Mmap>,
    range: std::ops::Range<usize>,
    count: usize,
    keywords: Vec<String>,
    patterns: Option<regex::RegexSet>,
}
impl Block {
    fn data(&self) -> &[u8] {
        &self.file[self.range.clone()]
    }
    fn item(&self, i: usize) -> Option<&[u8]> {
        let d = self.data();
        d.get(word(d, 4 + i * 4)?..word(d, 8 + i * 4)?)
    }
    fn new(db: &Database, name: &str, site: bool) -> Result<Self> {
        let &[a, b] = db.catalog.get(name).context("unknown Geo category")?;
        let range = db.base + a..db.base + b;
        let d = db.file.get(range.clone()).context("range")?;
        let n = word(d, 0).context("count")?;
        let mut block = Self {
            file: db.file.clone(),
            range,
            count: n,
            keywords: vec![],
            patterns: None,
        };
        if site {
            ensure!(n > 0 && 8 + 4 * n <= d.len());
            let mut patterns = vec![];
            for i in 0..n {
                let (kind, text) = block
                    .item(i)
                    .and_then(|b| b.split_first())
                    .context("record")?;
                if *kind > 1 {
                    break;
                }
                let value = std::str::from_utf8(text)?.to_owned();
                if *kind == 0 {
                    block.keywords.push(value)
                } else {
                    patterns.push(value)
                }
            }
            if !patterns.is_empty() {
                block.patterns = Some(
                    regex::RegexSetBuilder::new(patterns)
                        .size_limit(2 << 20)
                        .dfa_size_limit(128 << 10)
                        .build()?,
                );
            }
        } else {
            ensure!(4 + 8 * n <= d.len() && (d.len() - 4 - 8 * n) % 32 == 0);
        }
        Ok(block)
    }
    fn contains(&self, kind: u8, s: &str) -> bool {
        let (mut lo, mut hi) = (0, self.count);
        while lo < hi {
            let mid = (lo + hi) / 2;
            let Some((&t, key)) = self.item(mid).and_then(|b| b.split_first()) else {
                return false;
            };
            match (t, key).cmp(&(kind, s.as_bytes())) {
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
                _ => return true,
            }
        }
        false
    }
    fn domain(&self, host: &str) -> bool {
        let host = host.trim_end_matches('.');
        if host.is_empty() || host.len() > 253 {
            return false;
        }
        let lower = host.to_ascii_lowercase();
        let mut part = lower.as_str();
        if self.contains(3, part) {
            return true;
        }
        loop {
            if self.contains(2, part) {
                return true;
            }
            let Some((_, suffix)) = part.split_once('.') else {
                break;
            };
            part = suffix;
        }
        self.keywords.iter().any(|v| lower.contains(v))
            || self.patterns.as_ref().is_some_and(|r| r.is_match(&lower))
    }
    fn ip(&self, ip: IpAddr) -> bool {
        fn lookup(bytes: &[u8], key: &[u8]) -> bool {
            let size = key.len() * 2;
            let (mut lo, mut hi) = (0, bytes.len() / size);
            while lo < hi {
                let mid = (lo + hi) / 2;
                let (a, b) = bytes[mid * size..(mid + 1) * size].split_at(key.len());
                if key < a {
                    hi = mid
                } else if key > b {
                    lo = mid + 1
                } else {
                    return true;
                }
            }
            false
        }
        let (v4, v6) = self.data()[4..].split_at(self.count * 8);
        match ip {
            IpAddr::V4(a) => lookup(v4, &a.octets()),
            IpAddr::V6(a) => lookup(v6, &a.octets()),
        }
    }
}

#[derive(Default)]
pub struct Loader {
    db: HashMap<bool, Database>,
    blocks: HashMap<(bool, String), Arc<Block>>,
}
impl Loader {
    pub fn rule(
        &mut self,
        path: &str,
        site: bool,
        name: &str,
        action: &str,
    ) -> Result<Box<dyn Rule>> {
        let name = name.to_ascii_lowercase();
        let key = (site, name.clone());
        if !self.blocks.contains_key(&key) {
            if let std::collections::hash_map::Entry::Vacant(entry) = self.db.entry(site) {
                entry.insert(Database::open(path, site)?);
            }
            self.blocks.insert(
                key.clone(),
                Arc::new(Block::new(&self.db[&site], &name, site)?),
            );
        }
        Ok(Box::new(GeoRule {
            site,
            name,
            action: action.into(),
            block: self.blocks[&key].clone(),
        }))
    }
}
struct GeoRule {
    site: bool,
    name: String,
    action: String,
    block: Arc<Block>,
}
impl Rule for GeoRule {
    fn rule_type(&self) -> RuleType {
        if self.site {
            RuleType::GeoSite
        } else {
            RuleType::GeoIp
        }
    }
    fn adapter(&self) -> &str {
        &self.action
    }
    fn payload(&self) -> &str {
        &self.name
    }
    fn match_metadata(&self, m: &Metadata, _: &RuleMatchHelper) -> bool {
        if self.site {
            self.block.domain(m.rule_host())
        } else {
            m.dst_ip.is_some_and(|ip| self.block.ip(ip))
        }
    }
    fn match_domain(&self, host: &str) -> Option<bool> {
        self.site.then(|| self.block.domain(host))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn site_and_ip() {
        let temp = std::env::temp_dir().join(format!("geo-{}", std::process::id()));
        let build = |group: Group, site: bool| {
            let mut raw = vec![10];
            group.encode_length_delimited(&mut raw).unwrap();
            let bytes = index(&raw, site).unwrap();
            assert!(index(&raw[..raw.len() - 1], site).is_err());
            std::fs::write(&temp, bytes).unwrap();
            let db = Database::open(temp.to_str().unwrap(), site).unwrap();
            std::fs::remove_file(&temp).unwrap();
            db
        };
        let g = Group {
            name: "CN".into(),
            entries: [("192.0.2.0", 24), ("192.0.2.4", 32), ("2001:db8::", 32)]
                .into_iter()
                .map(|(ip, prefix)| {
                    let address = match ip.parse().unwrap() {
                        IpAddr::V4(a) => a.octets().to_vec(),
                        IpAddr::V6(a) => a.octets().to_vec(),
                    };
                    Cidr { address, prefix }.encode_to_vec()
                })
                .collect(),
            inverse: false,
        };
        let ip = Block::new(&build(g, false), "cn", false).unwrap();
        for addr in ["192.0.2.0", "192.0.2.255", "2001:db8::1"] {
            assert!(ip.ip(addr.parse().unwrap()))
        }
        assert!(!ip.ip("192.0.3.1".parse().unwrap()));
        let g = Group {
            name: "test".into(),
            entries: [
                (0, "keyphrase"),
                (1, "^ad[0-9]+[.]net$"),
                (2, "foo.com"),
                (3, "bar.net"),
            ]
            .into_iter()
            .map(|(kind, value)| {
                Domain {
                    kind,
                    value: value.into(),
                    attrs: vec![Attr { name: "cn".into() }],
                }
                .encode_to_vec()
            })
            .collect(),
            inverse: false,
        };
        let db = build(g, true);
        assert!(Block::new(&db, "bad", true).is_err());
        for category in ["test", "test@cn"] {
            let site = Block::new(&db, category, true).unwrap();
            for host in ["www.FOO.com.", "bar.net", "ad12.net", "xkeyphrase.org"] {
                assert!(site.domain(host))
            }
            for host in ["notfoo.com", "x.bar.net", ""] {
                assert!(!site.domain(host))
            }
        }
    }
    #[test]
    #[ignore = "local V2Fly samples"]
    fn samples() {
        for (key, site) in [("GEOSITE_DAT", true), ("GEOIP_DAT", false)] {
            let path = std::env::var(key).unwrap();
            let raw = std::fs::read(&path).unwrap();
            let index = index(&raw, site).unwrap();
            let dest = std::env::temp_dir().join(format!("geo-sample-{}", std::process::id()));
            std::fs::write(&dest, index).unwrap();
            let d = Database::open(dest.to_str().unwrap(), site).unwrap();
            std::fs::remove_file(dest).unwrap();
            println!(
                "{path} categories {} bytes {}",
                d.catalog.len(),
                d.file.len()
            );
            if site {
                assert!(
                    Block::new(&d, "google", true)
                        .unwrap()
                        .domain("www.google.com")
                );
                for key in d.catalog.keys() {
                    Block::new(&d, key, true).unwrap();
                }
            } else {
                assert!(
                    Block::new(&d, "cn", false)
                        .unwrap()
                        .ip("114.114.114.114".parse().unwrap())
                );
            }
        }
    }
}

#[cfg(test)]
pub(crate) fn fixture() -> (std::path::PathBuf, std::path::PathBuf) {
    let write = |name: &str, entry: Vec<u8>, site: bool| {
        let mut raw = vec![10];
        Group {
            name: name.into(),
            entries: vec![entry],
            inverse: false,
        }
        .encode_length_delimited(&mut raw)
        .unwrap();
        let path = std::env::temp_dir().join(format!("geo-{}-{}", std::process::id(), name));
        std::fs::write(&path, index(&raw, site).unwrap()).unwrap();
        path
    };
    (
        write(
            "CN",
            Cidr {
                address: vec![192, 0, 2, 0],
                prefix: 24,
            }
            .encode_to_vec(),
            false,
        ),
        write(
            "search",
            Domain {
                kind: 2,
                value: "example.org".into(),
                attrs: vec![],
            }
            .encode_to_vec(),
            true,
        ),
    )
}
