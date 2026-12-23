use std::ffi::{CString, c_char};
#[path = "vendor/provider_payload.rs"]
mod links;

fn parse(text: &str) -> Option<Vec<u8>> {
    let text = text.trim_start_matches('\u{feff}').trim();
    let proxies = if links::looks_like_share_link_list(text) {
        links::parse_share_links(text).ok()?
    } else {
        meow_config::subscription::parse_subscription_yaml(text, false)
            .ok()?
            .proxies
    };
    if proxies.is_empty() || proxies.len() > 4096 {
        return None;
    }
    serde_json::to_vec(&proxies).ok()
}

/// # Safety
/// data must point to len readable bytes. Release the returned buffer with alpine_free_nodes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn alpine_parse_nodes(data: *const u8, len: usize) -> *mut c_char {
    unsafe { parse_buffer(data, len, parse) }
}

fn clash(text: &str) -> Option<Vec<u8>> {
    let raw = meow_config::parse_raw_yaml(text.trim_start_matches('\u{feff}')).ok()?;
    let proxies = raw.proxies.unwrap_or_default();
    let rules = raw.rules.unwrap_or_default();
    if proxies.len() > 4096 || rules.len() > 20000 {
        return None;
    }
    serde_json::to_vec(&serde_json::json!({"proxies":proxies,"rules":rules})).ok()
}

/// # Safety
/// Same buffer and ownership requirements as alpine_parse_nodes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn alpine_parse_clash(data: *const u8, len: usize) -> *mut c_char {
    unsafe { parse_buffer(data, len, clash) }
}
unsafe fn parse_buffer(
    data: *const u8,
    len: usize,
    parse: fn(&str) -> Option<Vec<u8>>,
) -> *mut c_char {
    if data.is_null() || len == 0 || len > 1048576 {
        return std::ptr::null_mut();
    }
    let bytes = unsafe { std::slice::from_raw_parts(data, len) };
    std::panic::catch_unwind(|| {
        let json = parse(std::str::from_utf8(bytes).ok()?)?;
        Some(CString::new(json).ok()?.into_raw())
    })
    .ok()
    .flatten()
    .unwrap_or(std::ptr::null_mut())
}

/// # Safety
/// Pass only a live pointer returned by alpine_parse_nodes, at most once.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn alpine_free_nodes(data: *mut c_char) {
    if !data.is_null() {
        drop(unsafe { CString::from_raw(data) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    #[test]
    fn mixed_links_and_yaml() {
        let txt = "socks5://[2001:db8::1]:1080#Home\ntrojan://pass%23word@[::1]:443?sni=example.com#test\nvless://70324165-0a44-4b19-b22f-6b67e67cf7cf@[::1]:443?security=tls&type=tcp#VL";
        let a: serde_json::Value = serde_json::from_slice(&parse(txt).unwrap()).unwrap();
        assert_eq!(a[0]["server"], "2001:db8::1");
        assert_eq!(a[1]["password"], "pass#word");
        assert_eq!(a[2]["type"], "vless");
        let encoded = base64::engine::general_purpose::STANDARD.encode(txt);
        let b: serde_json::Value = serde_json::from_slice(&parse(&encoded).unwrap()).unwrap();
        assert_eq!(a, b);
        assert!(
            parse("proxies:\n - {name: Local, type: socks5, server: '::1', port: 1080}").is_some()
        );
        assert!(parse("not a node").is_none());
    }
}

#[test]
fn clash_sections() {
    let data = clash("proxies:\n - {name: home, type: socks5, server: '::1', port: 1080}\nproxy-groups:\n - {name: Auto, type: select, proxies: [home]}\nrules:\n - DOMAIN-SUFFIX,example.org,DIRECT\n - MATCH,Auto").unwrap();
    let v: serde_json::Value = serde_json::from_slice(&data).unwrap();
    assert_eq!(v["proxies"][0]["server"], "::1");
    assert_eq!(v["rules"][1], "MATCH,Auto");
    assert!(v.get("proxy-groups").is_none());
    assert!(clash("rules: [\"MATCH,DIRECT\"]").is_some());
}
