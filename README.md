# Alpine

KingProxy 的 Apple 构建使用 [apple-meow](apple-meow/README.md)。原始 IP 包由 meow-lwip 处理，规则和转发由 meow-rs 负责。下文中的 smoltcp 说明仅适用于旧实验项目。

面向 iOS 的 Rust 代理内核，首个宿主为 KingProxy。当前提供原始 IP 包接口和 macOS 本地代理 CLI。KingProxy 的 PacketTunnel 扩展通过本地 Swift Package 接入 Alpine。

## KingProxy iOS 与 macOS 集成

仓库与 KingProxy 平级。首次检出或修改 Rust 代码、C 头文件后，在 Alpine 目录运行以下命令重新生成本地二进制依赖。需要 Apple Silicon、Xcode、Rust、CMake 与 Python 3。

```sh
rustup target add aarch64-apple-darwin aarch64-apple-ios aarch64-apple-ios-sim
bash scripts/apple.sh
```

Artifacts/AlpineFFI.xcframework 不提交到 Git。Swift Package 对外提供 AlpineEngine。一个串行队列拥有引擎，启动时传入 Settings JSON。每个包以大端 UInt16 长度开头。push 返回已接收的字节数，调用方保留未消费的后缀并暂停读取新包。输出回调在 Rust 工作线程同步执行，stop 等待工作线程结束，禁止在输出回调内直接停止。

当前扩展使用系统 VPN 配置传递单个无认证 SOCKS5 节点和 DNS IPv4 地址，未存储密码。IPv4 和 IPv6 默认路由进入隧道，DNS 通过 SOCKS5 出站。节点需支持 UDP ASSOCIATE。连接状态来自系统，不能证明节点可达。网络切换时重建内核，已有会话可能中断。模拟器仅验证编译、嵌入和应用界面。真机需为宿主和扩展启用 Packet Tunnel 权限并签名，验证授权、DNS、TCP/UDP、切网和停止恢复。

### macOS 原生调试

在 KingProxy 工程选择 KingProxy scheme 和 My Mac。macOS 和 iOS 共用 PacketTunnel App Extension。AlpineBridge scheme 可在 Mac 和 iOS 模拟器上测试 Swift 至 Rust 的 SYN/ACK 往返，不写入 VPN 设置。系统隧道测试另需一个可信且支持 UDP ASSOCIATE 的 SOCKS5 节点与 DNS IPv4 地址。点击连接并批准系统授权后会接管默认路由，结束测试后断开。当前未实现 Developer ID 分发所需的独立 System Extension。

## 在 Apple Silicon Mac 运行

```sh
cargo test --locked
cargo run --locked --bin alpine -- examples/direct.json
```

CLI 仅绑定回环地址，在同一端口识别 SOCKS5 CONNECT（免认证）和 HTTP CONNECT。示例默认直连。下列命令访问自己已运行的本地 HTTP 测试服务。

```sh
curl --noproxy '' --socks5-hostname 127.0.0.1:1080 http://127.0.0.1:8000/
curl --noproxy '' --proxytunnel -x http://127.0.0.1:1080 http://127.0.0.1:8000/
```

配置包含 listen 和一个 outbound。替换 examples/direct.json 中的 outbound 对象即可切换出口。示例地址仅作占位，含密码的配置应保存在仓库外。

| outbound | TCP | 原始 IP 入口的 UDP |
| --- | --- | --- |
| `{"type":"direct"}` | 系统连接 | 按源和目标复用 socket |
| `{"type":"reject"}` | 拒绝 | 丢弃 |
| `{"type":"socks5","server":"127.0.0.1:1081"}` | 无认证 CONNECT | UDP ASSOCIATE，不处理分片 |
| `{"type":"http","server":"127.0.0.1:8080"}` | 无认证 HTTP CONNECT | 不支持，丢弃 |
| `{"type":"shadowsocks","server":"example.org:8388","method":"aes-128-gcm","password":"CHANGE_ME"}` | AEAD | AEAD |
| `{"type":"trojan","server":"example.org:443","server_name":"example.org","password":"CHANGE_ME"}` | TLS | TLS 数据报封装 |

Shadowsocks 支持 aes-128-gcm、aes-256-gcm、chacha20-ietf-poly1305。Trojan 使用 WebPKI 根证书和 server_name 验证，未提供跳过验证的选项。CLI 不接管系统路由，未实现 SOCKS5 UDP 入站和普通 HTTP 请求代理。

## VLESS 与 WebSocket

[examples/vless-wss.json](examples/vless-wss.json) 展示 VLESS v0 + WSS。示例地址和 UUID 为占位值，请替换为节点参数。此配置适用于 Alpine CLI 和引擎的单出口或规则出口，KingProxy 连接页目前仍只提供 SOCKS5。

| 参数 | 含义 |
| --- | --- |
| server | TCP 连接地址，带端口。IPv6 使用方括号 |
| uuid | VLESS 用户 ID，不能全零 |
| tls | VLESS 必填。建议使用 true。false 会明文传输用户 ID 和数据，仅用于隔离测试 |
| server_name | 启用 TLS 时必填，用于服务端证书验证。关闭 TLS 时省略 |
| transport | 省略时为 TCP。WebSocket 使用 type 为 websocket 的对象，path 必须以 / 开头。host 可覆盖 HTTP Host，默认使用 server |

Trojan 保持 TLS 必选，可复用相同的 transport 对象。VLESS 支持 TCP 和原始 IP 入口的普通 UDP，UDP 每个目的地址独立建流。WebSocket 只接受二进制消息，单条最大 1 MiB。未实现 XUDP、Mux、Early Data、Reality 和 Vision。协议参考 [Xray VLESS 编码](https://github.com/XTLS/Xray-core/blob/main/proxy/vless/encoding/encoding.go)。

## VMess 与 gRPC

[examples/vmess-grpc.json](examples/vmess-grpc.json) 展示 VMess AEAD + TLS + gRPC。请替换示例地址和 UUID。可将 outbound 对象放入规则配置的 outbounds 中。KingProxy 的节点表单仍仅支持 SOCKS5。

- VMess 采用 [marmo-proto](https://docs.rs/marmo-proto/0.0.4/marmo_proto/vmess/) 的 AEAD 编解码器，仅支持 alter_id 为 0 或省略。security 默认为 aes-128-gcm，可选 chacha20-poly1305。需要正确的系统时间。支持 TCP 和原始 IP 入口的 UDP，每个 UDP 目标使用独立连接。单方向达到编解码器的 65536 个数据块上限后连接结束。
- VMess 和 VLESS 都要求显式指定 tls。启用时必须填写 server_name，关闭时省略该字段。Trojan 始终使用 TLS。三种协议均可设置 transport，省略时使用 TCP。
- gRPC 采用 [Xray 双向流消息](https://github.com/XTLS/Xray-core/blob/main/transport/internet/grpc/encoding/stream.proto)。transport.type 为 grpc，service_name 使用字母、数字、下划线、点或短横线。multi 默认为 false，对应 /服务名/Tun，true 对应 /服务名/TunMulti。authority 可覆盖 HTTP/2 的 :authority，默认依次取 server_name 或 server。
- 使用 TLS 时必须协商 h2。未启用时使用明文 HTTP/2。每条连接单独建立 HTTP/2 会话，接收单条消息上限为 1 MiB，暂不支持压缩、任意方法路径或跨连接复用。

## 原始 IP 接口

在 Tokio 运行时中调用 stack::Tunnel::start，向 input 发送无链路层头的完整 IPv4/IPv6 包，从 output 读取响应。incoming 交付保留源和目标地址的 TCP DuplexStream 或 UDP 载荷。调用 proxy::forward 可自动接入指定 Engine，返回输入和输出通道。关闭输出接收端取消转发任务。

MTU 为 1500。当前处理无分片、无扩展头的 TCP/UDP。TCP 以 SYN 创建指定目标的 socket，收发缓冲各 4 KiB，最多 1024 个流。UDP 最多 512 个映射，队列满时丢包。独立 CLI 测试不经过 IP 栈。下文的长期架构规划与当前 iOS 接入范围有区别。

## 规则与 DNS

运行 `cargo run --locked --bin alpine -- examples/rules.json`。原有单出口 outbound 仍有效。多出口使用 outbounds 和 rules，不能混用。规则按顺序首条命中，最后必须是 FINAL。无效出口、未知集合或错误 CIDR 会阻止启动。参见 [完整示例](examples/rules.json)。

- DOMAIN 精确匹配，DOMAIN-SUFFIX 按域名标签匹配，DOMAIN-KEYWORD 匹配子串。使用 ASCII 或 Punycode，忽略大小写与末尾句点。
- IP-CIDR、IP-CIDR6 分别匹配 IPv4、IPv6。GEOIP 引用配置中的 CIDR 集合，GEOSITE 引用域名后缀集合。未捆绑地区数据，也不解析外部 .dat 文件。
- DST-PORT 匹配目标端口，NETWORK 匹配 tcp 或 udp。域名请求只按域名、端口和网络规则选择，不为 IP 规则提前解析。真实 IP 请求无域名时跳过域名规则。

可选顶层字段如下。示例配置使用本地 DNS 服务，端口需与自行运行的上游一致。

```json
{
  "dns": {
    "upstream": "127.0.0.1:5353",
    "intercept": "10.1.0.1:53",
    "fake_ip": true
  }
}
```

upstream 必须为 IP 加端口。普通上游使用 UDP/TCP。要使用 DoH，将 upstream 改为对应服务器的 IP 和 HTTPS 端口，并在 dns 中加入 tls_name 指定证书域名，使用 HTTP/2 和 /dns-query。Hickory 按 TTL 缓存，容量 512。上游连接直接发起，不经过业务分流。未配置 dns 时保留系统解析。代理节点自身的域名始终由系统引导解析。

intercept 只接收原始 IP 入口中目标完全一致的 TCP/UDP DNS 查询，并不会在本机绑定 53 端口。支持 A、AAAA，其他类型返回 NOTIMP。UDP 超过 512 字节设置截断标志。CLI 的直连域名也使用已配置的解析器。

fake_ip 默认关闭，开启后必须设置 intercept。使用 198.18.0.0/15 和 fd00:198:18::/64，避免与真实路由重叠。每个引擎保留最多 8192 个域名，映射不复用，满时返回 SERVFAIL，重启后不保留。回查后先按域名选择出口。TCP 代理传递原域名，直连和 UDP 经配置的解析器查询真实地址。UDP 使用首个地址。未知合成地址拒绝转发。

## 先验证的两个问题

1. Apple 对隧道的用途有限制。[TN3120](https://developer.apple.com/documentation/technotes/tn3120-expected-use-cases-for-network-extension-packet-tunnel-providers) 要求隧道流量送往远端网络，明确反对选择性接管后将其余流量转交其他代理。将 IP 流量转换为多个代理连接、逐流 DIRECT 都需要单独评估。首轮只把受控测试网段送到单一远端，其他流量由系统路由。这个实验不能证明多出口设计符合发布要求。扩展范围前先向 Apple DTS 确认，有冲突时保留远端 IP 隧道，将逐流策略放到网关，并重新评估第三方节点兼容性。
2. 普通 SOCKS5 节点接受连接和数据报，无法直接消费 IP 包。流代理模式采用 smoltcp。首轮验证任意目标地址的 TCP 接入、回包、内存和吞吐。纯 IP 隧道直接封装 IP，无须拆成连接。

## 边界与数据流

    KingProxy 主应用 ── NETunnelProviderManager ── PacketTunnel 扩展
          │                                         │
          └── App Group 版本化配置快照 ───────────────┘
                                                    │
                              NEPacketTunnelFlow ↔ Swift 适配层
                                                    ↕ 批量 IP
                                              Alpine FFI
                                                    ↕
                              ┌─────────────── IP 入口 ──────────────┐
                              ↓                                    ↓
                       远端 IP 隧道模式                    流代理模式（待验证）
                                                           用户态 TCP / UDP
                                                                  ↓
                                                       目标元数据 → 有序规则
                                                                  ↓
                                                        策略组 → 出站适配器

两种模式独立选择。第一阶段用桌面测试程序验证流代理，用 iOS 真机验证隧道边界。主应用退出后扩展必须能独立启动、重连和停止。

- KingProxy 管理授权、节点订阅、外部格式导入、用户选择和 UI。App Group 保存原子替换的配置及凭据引用，密码保存在共享 Keychain。配置带 schema 版本与修订号，扩展启动时重新验证。
- Swift 扩展设置地址、路由、MTU 和 DNS，操作 [packetFlow](https://developer.apple.com/documentation/networkextension/nepackettunnelflow)，监听路径变化。禁止依赖私有文件描述符。控制消息仅用于重载、查询状态与统计。
- Alpine 管理会话、规则、解析、出站和计数器。核心只认识 IP 字节、地址族、单调时钟和网络事件。平台提供底层连接工厂，远端域名引导解析与业务 DNS 隔离，真机抓包验证无回环。

## 技术选型

| 范围 | 初选 | 决策依据及验证条件 |
| --- | --- | --- |
| 工程 | Rust stable、Cargo workspace | 初期只建 alpine-core、alpine-ffi 两个 crate，协议和路由先作为模块。锁定工具链及 Cargo.lock |
| 运行时 | Tokio 单线程运行时，独立于 Swift 主线程 | 每个引擎一个运行时。限制每轮包数和任务数，避免长期占用事件循环。实测瓶颈后再考虑多线程 |
| IP 转流 | [smoltcp](https://github.com/smoltcp-rs/smoltcp) | Alpine 封装 IP 包与 TCP 流、UDP 数据报之间的转换。路由和出站模块不依赖底层 Socket 类型 |
| 缓冲 | bytes、有界队列 | 同时限制包数和字节数，按需分配 TCP 窗口。队列满暂停下一批读取，记录 UDP 丢包，禁止无限排队 |
| 配置与路由 | serde_json、ipnet、Arc 快照 | 先线性匹配作为正确性基准。大规则集按需增加反向域名树和前缀树，跨索引仍取最早命中 |
| DNS | 系统解析用于引导，按需引入 Hickory DNS 报文库 | 优先使用远端 DNS。域名可见性需要单独验证，第一版不引入 Fake IP |
| TLS 与协议 | rustls、[shadowsocks](https://github.com/shadowsocks/shadowsocks-rust) 库候选 | 验证证书链、主机名、加密后端、依赖许可证和 arm64 链接。禁止自制加密算法或忽略证书错误 |
| Apple 集成 | staticlib + C 头文件 + XCFramework + 本地 Swift Package | 仅 Apple Silicon Mac、ARM64 iPhone/iPad 与 ARM64 模拟器。Swift 封装 AlpineEngine，NetworkExtension 留在宿主。iOS 编译用 Xcode MCP |

## 关键接口与生命周期

- 控制面使用不透明引擎句柄，提供 validate、start、reload、stats、stop、destroy。跨 ABI 使用明确长度和错误码，不允许 Rust panic 穿越边界。
- 数据面使用 pushBatch 和 drainBatch。Swift 输入只在调用期有效，Rust 同步复制到受限缓冲。输出批次由 Rust 持有，Swift 复制后释放。空队列变为非空时合并通知，排空后再次检查避免漏唤醒。先测复制成本，再考虑共享缓冲。
- start 先校验配置并准备远端，再应用网络设置，成功后启动读循环。失败逆序清理。stop 可重复调用，先停止接收，取消任务并等待回调退出，再释放句柄。用代次标识丢弃迟到回调。
- reload 完整校验并编译新快照后一次替换，失败保留旧版本。存量连接保留原出口，新流使用新策略。路由、MTU、DNS 变化交给扩展重新应用，初期要求重启隧道。
- 路径变化时重新检查远端可达性，清理旧 UDP 映射，失效 TCP 交给应用重连。退避重试可取消。默认只记录计数、耗时和脱敏错误。

## 流代理模式的规则与协议

TCP 按五元组建流，处理反压、半关闭和复位。UDP 按源与目的维护有超时的映射，保留数据报边界。出站分别声明 connectStream 和 openDatagram 能力。缺少 UDP 支持时明确报错，禁止静默直连。

规则采用从上到下首条命中。支持 DOMAIN、DOMAIN-SUFFIX、IP-CIDR、IP-CIDR6、端口、网络类型及必需的 FINAL。后缀按标签边界匹配。策略先支持固定节点和手选组，随后考虑故障切换。校验拒绝循环引用和缺失节点。

    DOMAIN-SUFFIX  example.org      → work
    IP-CIDR        192.0.2.0/24     → lab
    FINAL                           → default

IP 包通常只有目标 IP。只有可靠的域名信息才参与域名匹配。DNS 缓存遵守 TTL，多个域名共用 IP 时避免误判，遇到加密 DNS 或未知域名继续匹配 IP 和 FINAL。首版不承诺按应用分流、解密 HTTPS 或完整域名覆盖。系统排除路由在进入内核前生效，无法被上述规则覆盖。

| 顺序 | 协议 | 验收重点 |
| --- | --- | --- |
| 1 | SOCKS5、HTTP CONNECT | 先测 TCP、认证、远端解析和错误传播，再测 SOCKS5 UDP ASSOCIATE。明文代理只用于受控实验 |
| 2 | Shadowsocks AEAD、Trojan TLS | 与独立服务端互通，逐项验证 TCP、UDP、认证失败和证书错误 |
| 3 | Hysteria 2、TUIC | 按需求逐个评估。分别列出传输层、TLS、扩展和 UDP 兼容矩阵，QUIC 先测内存与耗电 |

## macOS 日常开发与 iOS 内存验收

在 Apple Silicon 上使用 aarch64-apple-darwin 构建开发用 Rust 测试程序，放在 alpine-core/examples 下，不随 iOS 扩展发布。初期无需安装 VPN 配置或更改系统路由。测试程序与扩展共用协议栈、路由、出站、队列和资源预算。

| macOS 入口 | 验证范围 |
| --- | --- |
| 仅监听 127.0.0.1 的 SOCKS5 测试入口 | 用 curl 等客户端验证路由和出站。直接进入连接调度层，跳过 IP 栈 |
| 内存虚拟网卡 | 用受控对端驱动双向握手、收发、丢包和慢读，检查包队列、TCP 窗口和资源释放 |
| 低预算压力测试 | 固定总预算，逐步增加并发，检查拒绝新流、缓存淘汰和负载回落后的恢复。记录峰值与拒绝次数 |

首轮先用内存虚拟网卡驱动 smoltcp，验证同一端口、不同目标 IP 的并发 SYN 能独立建连并保留原始目的地址。记录每条连接的收发缓冲容量，覆盖半关闭、超时和资源回收。仅通过本地 SOCKS5 测试不能证明该路径可用。

[netstack-smoltcp](https://github.com/cavivie/netstack-smoltcp) 是可选的适配层，先审查队列上限、每连接分配和 IPv6 支持，再决定是否引入。首轮不并行实现 hev 或 lwIP 后端。

### 扩展内存预算

[Apple DTS 的说明](https://developer.apple.com/forums/thread/73148?page=2) 指出限额可能变化。不要把某个系统版本的上限写入核心。iOS 扩展内的 Swift、Rust、TLS、网络框架和配置切换峰值共享进程额度。

- 首先在真机测空载扩展和启用各组件后的进程内存占用（physical footprint）。根据目标设备余量预留突发空间，再分配核心预算。Mac 上的进程常驻内存和 Rust 堆统计不能直接换算为扩展余量。
- 核心统一核算可控资源。按实际分配容量计费，共享缓冲只计一次。分配前申请额度，释放时归还。为收发队列、连接窗口、DNS 缓存、日志和并发握手分别限额，保留控制包空间。第三方库内部开销另用进程指标校验。
- 压力升高时先淘汰可回收缓存、减少并行握手并暂停新流接入，保持存量连接继续收发。余量恢复后逐步放开。长连接只保留已选出口，避免多次重载长期持有整份历史规则。重载预算不足时保留旧配置。
- 真机以相同流量复测，叠加 TLS 握手突发、大规则重载和网络切换。记录进程峰值、可控资源峰值、吞吐与系统终止记录。首个可运行版本就开始真机采样。

## 验证顺序

1. macOS 回放 IPv4/IPv6 包，建立两条不同目标的并发 TCP 连接，经受控 SOCKS5 服务端完成回显。覆盖乱序、重传、半关闭、慢接收端和 UDP 超时。确认返回包地址与校验和。
2. iOS arm64 真机通过单一受控远端验证双向 IP 收发，检查系统排除路由、递归连接、DNS、MTU、锁屏、主应用退出、重复启停及 Wi-Fi 与蜂窝切换。无可用远端时先用测试网段回显端点，不能据此宣称公网可用。
3. 记录机型、系统、空闲与负载下的扩展内存峰值、CPU、吞吐、首包延迟、队列深度和丢包。按 1、10、100 并发逐级测试，持续运行 30 分钟，检查停止后资源回收。根据设备实测确定预算。
4. 平台用途确认后再整合规则和多协议。用固定用例验证规则优先级、共享 IP、双栈、无可用出口和配置回滚。发布前核对 [App Store 审核指南 5.4](https://developer.apple.com/app-store/review/guidelines/#vpn-apps) 中的组织开发者、隐私披露和地区要求。

## macOS TCP 基准

在 Apple M4 Pro 上用 smoltcp 0.12.0 和 Rust 1.100.1 Release 测试。运行以下命令复现。

```sh
cargo build --locked --release --example bench
python3 measure.py
target/release/examples/bench 1000 8 32 10
```

参数依次为连接数、单个收发缓冲 KiB、每轮总回显 MiB、轮数。每条连接至少传输两倍缓冲容量。[结果表](RESULTS.md) 每组独立运行 5 次取中位数，每次 128 MiB。峰值 RSS 来自 macOS time -l，释放后 RSS 来自 ps。[十轮内存记录](memory.txt) 另以每轮 32 MiB 采集，heap_used 为 malloc_zone_statistics 的在用字节。

两端均在同一线程，内存 IPv4 链路 MTU 1500。预建指定目标地址的监听 socket，最多 250 个目标 IP，共用 443 端口。未实现任意 SYN 动态建流。禁用 Nagle 和延迟 ACK，无外部网络延迟或丢包。回显吞吐只计一次有效载荷，含逐字节校验，不计建连及关闭。客户端到 TIME_WAIT、服务端到 CLOSED 后销毁整个测试实例。RSS 包含两端和包队列，不能直接推算 iOS 扩展占用或公网速度。

## Swift Package releases

Push main, then run `git tag build-1.0.0 && git push origin build-1.0.0`
with a fresh semantic version. GitHub Actions builds the three arm64 slices,
strips debug and local symbols, and publishes a checksummed ZIP. Wait for
the release to finish before selecting version `1.0.0` in Xcode. Use the
repository URL and the Alpine product. Do not select the build tag or main.

The version tag points to a generated manifest commit. The main branch
keeps the local artifact path for development with `bash scripts/apple.sh`.
Only run `scripts/package-release.sh` in a disposable checkout.
