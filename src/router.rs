//! Ordered, first-match policy. Domain rules never trigger speculative DNS.
use crate::{
    dns::{Dns, DnsConfig},
    proxy::{Engine, Outbound, Target},
};
use ipnet::IpNet;
use serde::Deserialize;
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
};

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Settings {
    pub outbound: Option<Outbound>,
    pub outbounds: HashMap<String, Outbound>,
    pub rules: Vec<String>,
    pub geoip: HashMap<String, Vec<String>>,
    pub geosite: HashMap<String, Vec<String>>,
    pub dns: Option<DnsConfig>,
}
pub(crate) struct Policy {
    rules: Vec<(Matcher, String)>,
    exits: HashMap<String, Engine>,
    pub dns: Option<Dns>,
}
enum Matcher {
    Exact(String),
    Suffix(String),
    Keyword(String),
    Net(IpNet),
    IpSet(Arc<Vec<IpNet>>),
    Sites(Arc<Vec<String>>),
    Port(u16),
    Tcp(bool),
    Final,
}
fn bad(s: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, s)
}
fn suffix(host: &str, s: &str) -> bool {
    host == s || host.strip_suffix(s).is_some_and(|base| base.ends_with('.'))
}
fn domain(s: &str) -> io::Result<String> {
    let name = s.trim_end_matches('.').to_ascii_lowercase();
    if name.is_empty()
        || name.split('.').any(|l| {
            l.is_empty()
                || l.len() > 63
                || !l
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
        })
    {
        return Err(bad("invalid domain"));
    }
    Ok(name)
}
fn net(s: &str) -> io::Result<IpNet> {
    s.parse().map_err(|_| bad("invalid CIDR"))
}
impl Policy {
    pub fn build(cfg: Settings) -> io::Result<Self> {
        let mut exits = HashMap::new();
        for (k, v) in cfg.outbounds {
            if k.trim() != k || k.is_empty() || k.contains(',') {
                return Err(bad("invalid outbound name"));
            }
            exits.insert(k, Engine::new(v)?);
        }
        let mut lines = cfg.rules;
        if let Some(out) = cfg.outbound {
            if !exits.is_empty() || !lines.is_empty() {
                return Err(bad("choose outbound or outbounds with rules"));
            }
            exits.insert("default".into(), Engine::new(out)?);
            lines.push("FINAL,default".into());
        }
        let mut geo = HashMap::new();
        for (name, cidrs) in cfg.geoip {
            geo.insert(
                name,
                Arc::new(
                    cidrs
                        .iter()
                        .map(|s| net(s))
                        .collect::<io::Result<Vec<_>>>()?,
                ),
            );
        }
        let mut sites = HashMap::new();
        for (name, items) in cfg.geosite {
            sites.insert(
                name,
                Arc::new(
                    items
                        .iter()
                        .map(|s| domain(s))
                        .collect::<io::Result<Vec<_>>>()?,
                ),
            );
        }
        let mut rules = Vec::new();
        for line in lines {
            if matches!(rules.last(), Some((Matcher::Final, _))) {
                return Err(bad("FINAL must be last"));
            }
            let parts: Vec<_> = line.split(',').map(str::trim).collect();
            let (m, key) = match parts.as_slice() {
                ["FINAL", k] => (Matcher::Final, *k),
                [k, v, d] if !v.is_empty() => (
                    match *k {
                        "DOMAIN" => Matcher::Exact(domain(v)?),
                        "DOMAIN-SUFFIX" => Matcher::Suffix(domain(v)?),
                        "DOMAIN-KEYWORD" => Matcher::Keyword(v.to_ascii_lowercase()),
                        "IP-CIDR" | "IP-CIDR6" => {
                            let n = net(v)?;
                            if n.addr().is_ipv6() != (*k == "IP-CIDR6") {
                                return Err(bad("wrong CIDR family"));
                            }
                            Matcher::Net(n)
                        }
                        "GEOIP" => Matcher::IpSet(
                            geo.get(*v).ok_or_else(|| bad("unknown GEOIP set"))?.clone(),
                        ),
                        "GEOSITE" => Matcher::Sites(
                            sites
                                .get(*v)
                                .ok_or_else(|| bad("unknown GEOSITE set"))?
                                .clone(),
                        ),
                        "DST-PORT" => Matcher::Port(
                            v.parse()
                                .ok()
                                .filter(|n| *n != 0)
                                .ok_or_else(|| bad("invalid port"))?,
                        ),
                        "NETWORK" => Matcher::Tcp(match v.to_ascii_lowercase().as_str() {
                            "tcp" => true,
                            "udp" => false,
                            _ => return Err(bad("invalid network")),
                        }),
                        _ => return Err(bad("unknown rule")),
                    },
                    *d,
                ),
                _ => return Err(bad("invalid rule format")),
            };
            if !exits.contains_key(key) {
                return Err(bad("rule references unknown outbound"));
            }
            rules.push((m, key.to_owned()))
        }
        if !matches!(rules.last(), Some((Matcher::Final, _))) {
            return Err(bad("missing FINAL"));
        }
        Ok(Self {
            rules,
            exits,
            dns: cfg.dns.map(Dns::new).transpose()?,
        })
    }
    fn choose(&self, t: &Target, tcp: bool) -> &str {
        let name = t.0.trim_end_matches('.').to_ascii_lowercase();
        let ip = name.parse::<IpAddr>().ok().map(|a| a.to_canonical());
        for (m, key) in &self.rules {
            if match m {
                Matcher::Exact(s) => ip.is_none() && name == *s,
                Matcher::Suffix(s) => ip.is_none() && suffix(&name, s),
                Matcher::Keyword(s) => ip.is_none() && name.contains(s),
                Matcher::Net(n) => ip.is_some_and(|a| n.contains(&a)),
                Matcher::IpSet(set) => ip.is_some_and(|a| set.iter().any(|n| n.contains(&a))),
                Matcher::Sites(set) => ip.is_none() && set.iter().any(|s| suffix(&name, s)),
                Matcher::Port(p) => t.1 == *p,
                Matcher::Tcp(v) => *v == tcp,
                Matcher::Final => true,
            } {
                return key;
            }
        }
        unreachable!("validated FINAL")
    }
    pub fn select(&self, t: &Target, tcp: bool) -> io::Result<(&Engine, Target)> {
        let mut t = t.clone();
        if let Some(dns) = &self.dns
            && let Ok(ip) = t.0.parse()
            && let Some(name) = dns.reverse(ip)?
        {
            t.0 = name
        }
        Ok((&self.exits[self.choose(&t, tcp)], t))
    }
}
#[derive(Deserialize)]
pub struct FileConfig {
    pub listen: SocketAddr,
    #[serde(flatten)]
    pub settings: Settings,
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ordered() {
        let c: FileConfig = serde_json::from_str(include_str!("../examples/rules.json")).unwrap();
        let p = Policy::build(c.settings).unwrap();
        for (s, port, tcp, expected) in [
            ("ALLOWED.blocked.example.", 25, false, "local"),
            ("other.blocked.example", 80, true, "deny"),
            ("a.example.org", 80, true, "deny"),
            ("notexample.org", 80, true, "local"),
            ("TRACKER.test", 80, true, "deny"),
            ("::1", 25, false, "local"),
            ("192.0.2.34", 80, true, "deny"),
            ("2001:db8::1", 80, true, "deny"),
            ("example.net", 25, true, "deny"),
            ("example.net", 123, false, "deny"),
            ("example.net", 80, true, "local"),
        ] {
            assert_eq!(p.choose(&Target(s.into(), port), tcp), expected)
        }
    }
    #[test]
    fn invalid_configs() {
        for rules in [
            vec!["DOMAIN,a,x"],
            vec!["FINAL,unknown"],
            vec!["FINAL,x", "FINAL,x"],
            vec!["GEOSITE,none,x", "FINAL,x"],
            vec!["IP-CIDR6,10.0.0.0/8,x", "FINAL,x"],
        ] {
            assert!(
                Policy::build(Settings {
                    outbounds: HashMap::from([("x".into(), Outbound::Direct)]),
                    rules: rules.into_iter().map(String::from).collect(),
                    ..Default::default()
                })
                .is_err()
            )
        }
    }
}
