use crate::{
    router::{Outbound, Settings},
    stack::Route,
};
use meow_common::{ConnType, Metadata, Network};
use std::{sync::Arc, time::Duration};
use tokio::sync::mpsc::{self, Receiver, Sender};

#[path = "https.rs"]
pub(crate) mod https;
#[path = "rewrite.rs"]
pub(crate) mod rewrite;
#[path = "route_names.rs"]
mod route_names;

fn valid_domain(host: &str) -> bool {
    host.len() <= 253
        && host.split('.').all(|l| (1..=63).contains(&l.len())
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-'))
}

pub struct Engine(
    meow_tunnel::Tunnel,
    Option<std::net::IpAddr>,
    std::collections::HashSet<String>,
    Option<Vec<u16>>,
    bool, // Inspect untagged TCP only when global rules need a host.
    Vec<rewrite::Compiled>,
    Option<https::Https>,
    Option<(std::net::IpAddr, route_names::Names)>,
);
impl Engine {
    pub fn configured(cfg: Settings) -> anyhow::Result<Self> {
        let mut ss = std::collections::HashSet::new();
        let mut sniff = None;
        let mut global_sniff = false;
        let mut loader = crate::geo::Loader::default();
        let mut geo = Vec::new();
        let yaml = match &cfg.outbound {
            Outbound::Apps {
                proxies,
                rules,
                sniff: ids,
                ..
            } => {
                sniff = Some(ids.clone());
                for proxy in proxies {
                    if proxy["type"] == "ss" {
                        ss.insert(proxy["name"].as_str().unwrap_or_default().to_owned());
                    }
                }
                serde_json::json!({"proxies":proxies,"rules":rules}).to_string()
            }
            Outbound::Direct => "rules: [\"MATCH,DIRECT\"]".to_owned(),
            Outbound::Reject => "rules: [\"MATCH,REJECT\"]".to_owned(),
            Outbound::Socks5 { rules, .. } | Outbound::Node { rules, .. } => {
                use crate::router::Action;
                let mut routes = Vec::new();
                for rule in rules {
                    let action = match rule.action {
                        Action::Direct => "DIRECT",
                        Action::Proxy => "upstream",
                        Action::Reject => "REJECT",
                    };
                    if matches!(rule.kind.as_str(), "GEOIP" | "GEOSITE") {
                        let site = rule.kind == "GEOSITE";
                        global_sniff |= site;
                        let path = rule
                            .geo_path
                            .as_deref()
                            .ok_or_else(|| anyhow::anyhow!("missing Geo file"))?;
                        geo.push((routes.len(), loader.rule(path, site, &rule.cidr, action)?));
                        continue;
                    }
                    if rule.kind == "MATCH" {
                        routes.push(format!("MATCH,{action}"));
                        break;
                    }
                    if matches!(rule.kind.as_str(), "DOMAIN" | "DOMAIN-SUFFIX") {
                        let host = &rule.cidr;
                        anyhow::ensure!(valid_domain(host));
                        global_sniff = true;
                        routes.push(format!("{},{host},{action}", rule.kind));
                        continue;
                    }
                    anyhow::ensure!(rule.kind.is_empty() || rule.kind == "IP-CIDR");
                    let (ip, bits) = rule
                        .cidr
                        .split_once('/')
                        .ok_or_else(|| anyhow::anyhow!("missing prefix"))?;
                    let ip = ip.parse::<std::net::IpAddr>()?;
                    let bits = bits.parse::<u8>()?;
                    anyhow::ensure!(bits <= if ip.is_ipv4() { 32 } else { 128 });
                    routes.push(format!("IP-CIDR,{ip}/{bits},{action},no-resolve"));
                }
                if !routes.last().is_some_and(|r| r.starts_with("MATCH,")) {
                    routes.push("MATCH,upstream".to_owned());
                }
                let mut proxy = match &cfg.outbound {
                    Outbound::Socks5 { server, .. } => {
                        serde_json::json!({"type":"socks5","server":server.ip().to_string(),"port":server.port()})
                    }
                    Outbound::Node { proxy, .. } => proxy.clone(),
                    _ => unreachable!(),
                };
                anyhow::ensure!(matches!(
                    proxy["type"].as_str(),
                    Some("socks5" | "ss" | "trojan" | "vless" | "vmess" | "hysteria2" | "wireguard")
                ));
                anyhow::ensure!(
                    proxy["port"]
                        .as_u64()
                        .is_some_and(|p| (1..=65535).contains(&p))
                );
                anyhow::ensure!(proxy["server"].as_str().is_some_and(|s| !s.is_empty()));
                proxy["name"] = "upstream".into();
                proxy["udp"] = true.into();
                serde_json::json!({"proxies":[proxy],"rules":routes}).to_string()
            }
        };
        let raw = meow_config::parse_raw_yaml(&yaml)?;
        let mut c = meow_config::rebuild_from_raw(&raw)?;
        // Merge native matchers with the parsed rules in original first-match order.
        if !geo.is_empty() {
            let mut parsed = c.rules.into_iter().enumerate();
            let mut combined = Vec::with_capacity(parsed.len() + geo.len());
            let mut next = parsed.next();
            for (position, rule) in geo {
                while next.as_ref().is_some_and(|(i, _)| *i < position) {
                    combined.push(next.take().unwrap().1);
                    next = parsed.next();
                }
                combined.push(rule);
            }
            combined.extend(next.into_iter().chain(parsed).map(|(_, rule)| rule));
            c.rules = combined;
        }
        if matches!(
            cfg.outbound,
            Outbound::Socks5 { .. } | Outbound::Node { .. }
        ) {
            anyhow::ensure!(c.proxies.contains_key("upstream"));
        }
        if let Outbound::Apps { proxies, rules, .. } = &cfg.outbound {
            anyhow::ensure!(c.rules.len() == rules.len());
            for proxy in proxies {
                anyhow::ensure!(
                    c.proxies
                        .contains_key(proxy["name"].as_str().unwrap_or_default())
                );
            }
        }
        let resolver = meow_dns::Resolver::new_system(meow_trie::DomainTrie::new(), false, true);
        let t = meow_tunnel::Tunnel::new(Arc::new(resolver));
        t.update_routing(c.proxies, c.rules, c.sub_rules, c.dialer_registry);
        let names = match &cfg.outbound {
            Outbound::Node { dns_tcp: Some(ip), .. } if global_sniff => Some((*ip, route_names::Names::default())),
            _ => None,
        };
        let dns_tcp = match cfg.outbound {
            Outbound::Node { dns_tcp, proxy, .. } if proxy["type"] == "ss" => {
                ss.insert("upstream".into());
                dns_tcp
            }
            Outbound::Apps { dns_tcp, .. } => Some(dns_tcp),
            _ => None,
        };
        Ok(Self(t, dns_tcp, ss, sniff, global_sniff, rewrite::compile(cfg.rewrites)?,
            cfg.https.map(https::Https::new).transpose()?, names))
    }
}
pub(crate) fn metadata(r: Route, network: Network) -> Metadata {
    Metadata {
        network,
        conn_type: ConnType::Tun,
        // Only addresses assigned by PacketTunnelProvider are local.
        local_origin: matches!(r.source.ip(), std::net::IpAddr::V4(ip) if ip.octets()==[10,77,0,2])
            || matches!(r.source.ip(), std::net::IpAddr::V6(ip) if ip.segments()==[0xfd77,0,0,0,0,0,0,2]),
        src_ip: Some(r.source.ip()),
        src_port: r.source.port(),
        dst_ip: Some(r.target.ip()),
        dst_port: r.target.port(),
        ..Default::default()
    }
}
async fn udp(
    e: Arc<Engine>,
    tag: u16,
    r: Route,
    mut input: Receiver<Vec<u8>>,
    out: Arc<lwip::UdpSendHalf>,
) {
    let mut m = metadata(r, Network::Udp);
    if tag != 0 {
        m.in_name = format!("app{tag}").into();
    }
    let resolver = e.7.as_ref().filter(|(ip,_)| *ip == r.target.ip() && r.target.port() == 53);
    let mut questions = route_names::Questions::default();
    if r.target.port() != 53 {
        if let Some(host) = e.7.as_ref().and_then(|(_,names)| names.lookup(r.target.ip())) {
            m.sniff_host = host.into();
        }
    }
    let Some(p) = e.0.inner().resolve_proxy_flow(&mut m).await else {
        return;
    };
    #[cfg(target_os="macos")]
    if crate::route_log::enabled() {
        let source = if m.sniff_host.is_empty() { "unknown" } else { "DNS" };
        crate::route_log::Flow::new("UDP", &m, source).route(&p.rule_name, p.adapter.name());
    }
    // Keep the original route decision. Only the configured resolver on the
    // Shadowsocks path uses TCP framing; DIRECT, REJECT and other UDP are unchanged.
    if e.1 == Some(r.target.ip()) && r.target.port() == 53 && e.2.contains(p.adapter.name()) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        m.network = Network::Tcp;
        while let Ok(Some(query)) =
            tokio::time::timeout(Duration::from_secs(15), input.recv()).await
        {
            if query.len() < 12 || query[2] & 0x80 != 0 {
                continue;
            }
            let exchange = async {
                let mut conn = p.adapter.dial_tcp(&m).await.ok()?;
                conn.write_u16(query.len() as u16).await.ok()?;
                conn.write_all(&query).await.ok()?;
                conn.flush().await.ok()?;
                let len = conn.read_u16().await.ok()? as usize;
                if !(12..=16384).contains(&len) {
                    return None;
                }
                let mut reply = vec![0; len];
                conn.read_exact(&mut reply).await.ok()?;
                if reply[..2] != query[..2] || reply[2] & 0x80 == 0 {
                    return None;
                }
                if len > if r.target.is_ipv4() { 1472 } else { 1452 } {
                    // Signal truncation so the stub resolver retries over TCP.
                    reply.truncate(12);
                    reply[2] |= 0x02;
                    reply[4..].fill(0);
                }
                Some(reply)
            };
            if let Ok(Some(answer)) = tokio::time::timeout(Duration::from_secs(6), exchange).await {
                if let Some((_,names)) = resolver {
                    questions.sent(&query);
                    questions.received(&answer, names);
                }
                let _ = out.send_to(&answer, &r.target, &r.source);
            }
        }
        return;
    }
    let Ok(Ok(conn)) = tokio::time::timeout(
        Duration::from_secs(15),
        e.0.inner()
            .dial_udp_routed(p.adapter.as_ref(), &m, &p.rule_name, &p.rule_payload),
    )
    .await
    else {
        return;
    };
    let mut buf = [0; 2048];

    loop {
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(60)) => break,
            data = input.recv() => {
                let Some(data) = data else { break };
                if resolver.is_some() { questions.sent(&data); }
                if conn.write_packet(&data, &r.target).await.is_err() { break }
            }
            result = conn.read_packet(&mut buf) => {
                let Ok((n, peer)) = result else { break };
                if peer == r.target || peer.ip().is_unspecified() {
                    if let Some((_,names)) = resolver { questions.received(&buf[..n], names); }
                    let _ = out.send_to(&buf[..n], &r.target, &r.source);
                }
            }
        }
    }
}
#[path = "driver.rs"]
mod driver;
pub(crate) use driver::apple_forward;

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
