# warpgen

一个用 Rust 写的轻量 WARP 配置生成服务：本地生成 X25519 密钥，模拟官方 WARP 客户端注册设备，把 Cloudflare 返回的设备身份转换成 sing-box WireGuard outbound JSON。

**单二进制交付**：整个项目只产出一个可执行文件 `warpgen`，前端面板已编译进二进制，生成、扫描、隧道启停、配置管理全部在网页面板完成。运行期只需二进制 + 一个数据库文件，不产生任何配置/规则文件。默认监听 `0.0.0.0:8080`，默认免登录。仓库同时内嵌了自己的客户端运行时（见下）。

## 目录结构

```text
crates/warpgen-core/    注册、密钥、sing-box JSON 输出
crates/warpgen-scan/    真实 WireGuard 握手端点探测
crates/warpgen-bin/      axum Web 服务、鉴权、SQLite、SSE；编译产物 warpgen
crates/warpgen-netstack/ 隧道内用户态 TCP/IP 栈（smoltcp），WG / MASQUE 共用
crates/warpgen-wg/      WireGuard 出站（boringtun，WARP reserved/client_id 写入包头）
crates/warpgen-masque/  MASQUE（CONNECT-IP）出站（quiche + tokio，Cloudflare
                        私有 `cf-connect-ip`，TLS 客户端证书 + 对端公钥 pin）
crates/warpgen-client/  客户端运行时：mixed / tproxy 入站、warp / direct 出站
                        （tunnel_protocol: wireguard / masque）、
                        路由（含 frsp 规则集）、DNS、协议嗅探（TLS/HTTP/QUIC SNI）
migrations/             SQLite 表结构
deploy/                 Caddyfile 与 docker-compose
```

## 客户端运行时（面板「隧道」区）

面板「隧道」区域基于已生成的配置一键启停，所有参数（mixed/tproxy 监听、默认出站、分流规则、DNS 上游、DNS 劫持、协议嗅探）都在网页表单里配置并存入数据库，启动时统一从库读取，**不依赖任何外部配置文件**。

- **入站**：mixed（HTTP CONNECT + SOCKS4/4a/5 + SOCKS5 UDP ASSOCIATE）；Linux tproxy（TCP `SO_ORIGINAL_DST`，UDP `IP_RECVORIGDSTADDR` + raw socket 伪造回源，需 `CAP_NET_ADMIN`/`CAP_NET_RAW` 并配合 iptables TPROXY 规则）
- **出站**：warp（隧道底层协议在面板选择：wireguard = warpgen-wg，MTU 1420 / keepalive 25s；masque = warpgen-masque，CONNECT-IP over QUIC/443，MTU 1280）与 direct 直连；默认出站在面板里选择
- **MASQUE 协议要点**（对齐官方客户端逆向结果，参考 usque）：HTTP/3 Extended CONNECT 伪头 `:protocol: cf-connect-ip`（Cloudflare 私有，非 RFC 9484）；客户端认证 = enroll 换出的 ECDSA P-256 私钥签发的 24h 自签证书；服务端按注册返回的 SPKI 逐字节 pin；datagram 载荷 = `varint(flow_id)` + `varint(0)` + 裸 IP 包
- **自启动恢复**：隧道启动参数随启动写库（`settings.tunnel_last_config_id` / `tunnel_last_server`），手动停止时清除；进程重启（含 systemd/docker 自启动）后自动按上次配置拉起隧道，失败只记日志不阻塞面板
- **路由**：`DOMAIN` / `DOMAIN-SUFFIX` / `DOMAIN-KEYWORD` / `IP-CIDR` / `IP-CIDR6` / `RULE-SET,<file>,<policy>` / `MATCH`；规则集用 [frsp](https://crates.io/crates/frsp)（与 ant 二进制规则集同源，FST 索引 `.frs`，也支持文本 / mihomo YAML / sing-box JSON 自动探测）。文本规则集可直接喂给 `RULE-SET`（运行时自动编译）；大规则集（geosite 等）建议先转 `.frs` 二进制，启动免编译、mmap 零拷贝加载：

  ```bash
  warpgen ruleset-convert -i geosite-cn.yaml              # 输出 geosite-cn.frs
  warpgen ruleset-convert -i geosite-cn.json -o out.frs   # 指定输出路径
  ```

  输入格式按内容自动探测：sing-box JSON（`{` 开头）/ mihomo YAML（含 `payload:`）/ key:value 文本（`domain: a.com`、`domain-suffix: b.com`、`ip-cidr: 1.2.3.0/24`、`port: 443`）。注意 ant 的 `ruleset-convert` 产的是 `.ars`（ARST），与 `.frs` 格式不互通。
- **嗅探**：TLS ClientHello SNI、HTTP Host、QUIC Initial SNI（IP 直连目标参与分流）
- **DNS（与出站绑定）**：直连出站的域名用「直连 DNS」解析（本地 socket 发查询）；warp 出站的域名用「代理 DNS」解析（查询经 WARP 隧道发出）；block 出站的域名在 53 劫持下返回空 NOERROR（`rcode://success` 语义）；上游全挂回落系统解析，53 劫持按路由规则选上游转发

Web API 新增：

```text
POST /api/tunnel/start    { config_id, server? }   # 客户端参数从 /api/settings 读取；成功即记录自启动恢复点
POST /api/tunnel/stop                              # 同时清除自启动恢复点
GET  /api/tunnel/status
```

**每次生成同时产出两份配置**（WireGuard 与 MASQUE 来自两台设备——Cloudflare 一台设备 enroll 后 tunnel_type 会切换，二者不能在同一设备并存），在网页分别查看/下载（`/api/configs/:id/download?type=wg` / `?type=masque`）。MASQUE 示例：

```json
{
  "type": "masque",
  "tag": "warp",
  "server": "162.159.198.1",
  "server_port": 443,
  "private_key": "<ECDSA P-256 PKCS8 DER base64>",
  "peer_public_key": "<SPKI DER base64，TLS pin 用>",
  "address": ["100.96.x.x/32", "2606:4700:.../128"],
  "mtu": 1280,
  "tls": { "enabled": true, "server_name": "client-masque.cloudflareclient.com" }
}
```

## Web 服务

**默认免登录**：不设置 `WARPGEN_ADMIN_PASS` 即可直接启动，面板无需登录；数据加密密钥首次自动生成并写入数据库，之后运行只需 `warpgen.db`，零环境变量。

```bash
./target/release/warpgen       # 默认监听 0.0.0.0:8080，数据库 ./warpgen.db，免登录
```

若需要登录鉴权，首次启动时设置管理员密码。密码写入数据库后，**鉴权状态由库中是否有用户决定**——之后即使去掉该变量重启，也会继续保持鉴权（不会静默退回免登录）：

```bash
WARPGEN_ADMIN_PASS='a-strong-password' ./target/release/warpgen
```

全部环境变量：

| 变量 | 必需 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `WARPGEN_ADMIN_PASS` | 否 | 无 | 设置则启用登录鉴权；首次会创建管理员并写入数据库。不设即免登录 |
| `WARPGEN_ADMIN_USER` | 否 | `admin` | 初始管理员用户名（仅在启用鉴权且首次创建时用到） |
| `WARPGEN_DATA_KEY` | 否 | 自动生成 | 兼容旧部署的 64 位十六进制密钥；仅当库中没有 key 时读取并写入数据库 |
| `WARPGEN_BIND` | 否 | `0.0.0.0:8080` | 监听地址 |
| `WARPGEN_DB` | 否 | `sqlite://warpgen.db` | SQLite 连接 URL |
| `WARPGEN_SECURE_COOKIE` | 否 | `false` | HTTPS 部署时设为 `true`，给 Cookie 加 `Secure` |

编译与启动：

```bash
cargo build --release           # default-members = warpgen-bin，只产出一个二进制 warpgen
./target/release/warpgen
```

### musl 静态编译（CI）

quiche 的 vendored BoringSSL 是 C++ 代码库，musl 目标必须提供 musl 版 `g++`（Ubuntu 的 `musl-tools` 只有 gcc）。CI（`.github/workflows/x64.yml`、`arm64.yml`）使用 `rust:alpine` 容器：Alpine 自带 musl libc，`apk add build-base` 提供的 `g++` 正好是基于 musl 的 C++ 编译器，无需外部工具链下载。本地构建同理：

```bash
docker run --rm -v "$PWD":/src -w /src rust:alpine sh -c \
  'apk add --no-cache build-base cmake perl && cargo build --release --target x86_64-unknown-linux-musl'
```

打开 `http://<主机>:8080`（默认免登录；启用鉴权时需先登录）可以：

- 生成配置并下载 sing-box JSON
- 用真实 WireGuard 握手扫描 Cloudflare WARP 端点
- 查看和保存代理、API 主机、扫描端口、并发数设置
- 通过 SSE 查看任务进度

生产环境请设置 `WARPGEN_SECURE_COOKIE=true`，并通过 HTTPS 反向代理暴露。`deploy/Caddyfile` 和 `deploy/docker-compose.yml` 是一个最小示例。

## API

```text
POST /api/login
POST /api/logout
POST /api/generate              -> { "job_id": "..." }   # 同时产出 wg + masque 两份配置
GET  /api/configs
GET  /api/configs/:id/download  ?type=wg|masque
DELETE /api/configs/:id
POST /api/scan                  -> { "job_id": "..." }
GET  /api/endpoints
GET  /api/settings
PUT  /api/settings
GET  /api/events                SSE
```

## 端点探测

`warpgen-scan` 按官方 WireGuard 协议构造 Handshake Initiation：

- Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s
- Cloudflare 的 3 字节 `reserved` 写入 32 位 type 字段的高 3 字节
- 收到 92 字节、type=2 的 Handshake Response 即判定端点可用
- 默认扫描 `162.159.192.0/24`、`162.159.193.0/24`、`162.159.195.0/24`、`188.114.96.0/22` 和少量 IPv6 地址
- 默认端口 `2408/500/1701/4500`，并发 64，单目标超时 800ms

扫描规模较大，可以根据网络环境在面板里调整端口和并发数。

## 安全说明

- 私钥在服务端生成，只把公钥发给 Cloudflare。
- 数据库里的私钥、token、license 使用 AES-256-GCM 加密。
- **数据加密密钥默认首次生成后存入同一数据库的 `settings` 表**（旧部署可通过 `WARPGEN_DATA_KEY` 环境变量导入）。因此拿到数据库文件的人即可解出其中私钥与 token——这已不是静态加密，只是避免明文裸奔。若需要真正的密钥与数据分离，请自行在系统层面保护数据库文件，或改用外部 KMS/环境变量方案。
- 数据库文件丢失 = 一切丢失；`settings.data_key` 被删或改动 = 原有加密字段无法解开。
- 密码使用 Argon2 哈希；session token 只存 SHA-256。
- Cookie 带 `HttpOnly`、`SameSite=Strict`，HTTPS 部署时加 `Secure`。
- **默认监听 `0.0.0.0:8080` 且免登录**：任何能访问到端口的人都能操作面板（生成配置、启停隧道、删配置）。公网部署务必设置 `WARPGEN_ADMIN_PASS` 启用鉴权，并置于反向代理 / 防火墙之后。
- 代理环境若不能联网拉依赖，编译/生成时可给 cargo 或面板设置 HTTP 代理。

## 已知限制

- TLS ClientHello 分片尚未实现；面板里有开关，但当前版本需要靠前置代理完成。
- 标准 wg-quick 不支持 `reserved`，所以只输出 sing-box JSON。
- MASQUE 数据面为 Cloudflare 私有实现（`cf-connect-ip`），无标准兜底；官方若调整行为需跟进。
- MASQUE 扫描未实现（端点扫描仅 WireGuard 握手）；MASQUE 始终连默认端点 162.159.198.1:443。
- Cloudflare 可能改动注册 API 或限制频率，代码已处理 `429`，但不保证长期可用。
- 这属于非官方客户端用法，请自行评估 Cloudflare 服务条款与所在地法规风险。

## 验证

```bash
cargo test -p warpgen-core -p warpgen-scan
cargo build --release            # 验证只产出一个二进制：target/release/warpgen
```
