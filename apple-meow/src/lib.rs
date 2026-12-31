#[path = "../../src/apple.rs"]
mod apple;
mod proxy;
#[cfg(target_os = "macos")]
mod route_log;
mod stack;
use proxy::apple_forward;
mod router {
    use serde::Deserialize;
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Settings {
        pub outbound: Outbound,
        #[serde(default)]
        pub https: Option<crate::proxy::https::Settings>,
        #[serde(default)]
        pub rewrites: Vec<crate::proxy::rewrite::Rule>,
    }
    #[derive(Deserialize)]
    #[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
    pub enum Outbound {
        Apps {
            proxies: Vec<serde_json::Value>,
            rules: Vec<String>,
            dns_tcp: std::net::IpAddr,
            sniff: Vec<u16>,
        },
        Direct,
        Reject,
        Node {
            proxy: serde_json::Value,
            #[serde(default)]
            dns_tcp: Option<std::net::IpAddr>,
            #[serde(default)]
            rules: Vec<RouteRule>,
        },
        Socks5 {
            server: std::net::SocketAddr,
            #[serde(default)]
            rules: Vec<RouteRule>,
        },
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct RouteRule {
        #[serde(default)]
        pub kind: String,
        #[serde(default)]
        pub geo_path: Option<String>,
        pub cidr: String,
        pub action: Action,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "lowercase")]
    pub enum Action {
        Direct,
        Proxy,
        Reject,
    }
}

mod imports;
mod geo;
