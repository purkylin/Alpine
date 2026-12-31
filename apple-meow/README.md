# Alpine for Apple platforms

This crate implements the packet engine used by the [Alpine Swift package](../README.md).
The [Swift wrapper](../Sources/Alpine/AlpineEngine.swift) calls the
[C interface](../include/AlpineFFI.h). The host supplies raw IP packets
and writes replies back to the tunnel. Inside the engine, meow-lwIP handles
the IP stack and meow-tunnel forwards TCP streams and UDP datagrams.

## Packet flow and lifetime

1. Start one engine per process. Serialize startup, input, and shutdown on one queue.
2. Use `AlpineEngine.frame(_:)` to encode a batch. Each packet starts with a
   two-byte, big-endian length. The helper skips empty packets and packets
   larger than 1,500 bytes.
3. Call `push(_:)` with the framed bytes. If the engine consumes only a prefix,
   keep the suffix and retry it later. A zero return means no progress.
4. The writer receives decoded packets synchronously on a Rust worker thread.
   Return promptly. Calling `stop()` from the writer can deadlock because
   shutdown waits for that worker to exit.
5. Stop the engine on its owning queue before starting another session.

## Routing examples

Pass UTF-8 JSON to `AlpineEngine(configuration:write:)`. The following example
sends traffic through a local SOCKS5 proxy, except for two private networks.

```json
{
  "outbound": {
    "type": "socks5",
    "server": "127.0.0.1:1080",
    "rules": [
      { "cidr": "192.168.0.0/16", "action": "direct" },
      { "cidr": "10.0.0.0/8", "action": "reject" }
    ]
  }
}
```

For a single policy without a proxy, use `{"outbound":{"type":"direct"}}`
or `{"outbound":{"type":"reject"}}`.

## Provider imports

`AlpineEngine.parseNodes(_:)` returns optional JSON data containing node maps.
Validate each map before passing it as the `proxy` field of a `node` outbound.
Use a hostname, IPv4 address, or unbracketed IPv6 address in `server` and a
separate numeric `port`. Imported maps may contain credentials. Keep raw
results out of logs and persistent storage.

YAML parsing uses the public subscription API in meow-config. The
[vendored link parser](src/vendor/provider_payload.rs) tracks meow-config
0.33.1. Review the local changes described in its header when upgrading.
See the [upstream license](src/vendor/meow-rs.LICENSE).
