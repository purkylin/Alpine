# KingProxy Apple core

Apple builds use this crate. The root Cargo project remains a separate experimental CLI.
Run `bash scripts/apple.sh` from the Alpine root to produce the XCFramework for arm64 iOS, Simulator and macOS.
Run `cargo test --manifest-path apple-meow/Cargo.toml --locked` for the macOS bridge and proxy tests.

The shared Apple FFI and meow-lwip stack adapt Network Extension packet batches to streams
and datagrams. meow-config 0.33.1 constructs the proxy table and MATCH rule.
meow-tunnel handles TCP relay and UDP policy selection and dialing. UDP replies return through lwIP. Only one stack can run in a process. Stop waits for core teardown before allowing restart. It does not open a system TUN or start a dashboard.

The Swift entry point accepts a single outbound. Supported forms are
`{"outbound":{"type":"socks5","server":"127.0.0.1:7890"}}`,
`{"outbound":{"type":"direct"}}` and `{"outbound":{"type":"reject"}}`.
Use an IP literal for the server. Arbitrary Clash profiles and DNS interception
are outside this bridge's current configuration interface.

## Provider imports

The Apple bridge also accepts a single `node` outbound with a structured `proxy` map
and optional CIDR rules. The map may use a hostname, an IPv4 literal, or an unbracketed
IPv6 literal with a separate numeric port. SOCKS5, Shadowsocks, Trojan, VMess and VLESS
are enabled. Only pass validated proxy fields to the engine.

`AlpineEngine.parseNodes` accepts at most 1 MiB and returns JSON node maps (including
credentials) for the host to validate. Do not log or persist the raw result. YAML is
parsed through meow-config's public subscription API. Its link parser is crate-private.
The copy in `src/vendor/provider_payload.rs` is pinned to meow-config 0.33.1 with the
local changes documented in the file header. Review it alongside the upstream source
when upgrading. See `src/vendor/meow-rs.LICENSE`.
