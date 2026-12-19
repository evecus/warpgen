//! warpgen-masque：Cloudflare WARP 的 MASQUE（CONNECT-IP）出站。
//!
//! 分层与 warpgen-wg 同构，只替换传输层：
//!
//! ```text
//! 应用 dial_tcp / dial_udp
//!   └─ warpgen-netstack（smoltcp 用户态栈，把会话封装成 IP 包）
//!        └─ wire task（[varint(flow_id)][varint(context_id)] 前缀 + 裸 IP 包，
//!            经 QUIC datagram 发往 CONNECT-IP 流）
//!             └─ endpoint UDP socket（QUIC / HTTP-3）
//! ```
//!
//! 协议要点（对齐官方客户端逆向结果，参考 usque / usque-rs）：
//! - 伪头 `:protocol` 用 Cloudflare 私有的 `cf-connect-ip`（非 RFC 9484 的
//!   `connect-ip`），服务端不通告 ExtendedConnect、不回路由，直接收发即通；
//! - 客户端认证 = TLS 客户端证书：注册 enroll 换出的 ECDSA P-256 私钥，
//!   每次连接动态签一张 24h 自签证书；
//! - 服务端 pin：把响应证书的 SPKI 与注册返回的 peer 公钥比对；
//! - datagram 载荷格式：`varint(request_stream_id / 4)` + `varint(0)` + IP 包。
//!
//! 本 crate 不含注册换密钥（warpgen-core）、入站路由 DNS（warpgen-client）。

mod tls;

use anyhow::{bail, Context, Result};
use quiche::h3::NameValue as _;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use tokio::sync::mpsc;
use warpgen_netstack::{IpStack, IpTcpStream, IpUdpSession, StackHandle, StackNudger};

pub use tls::TlsMaterial;
pub use tls::prepare_tls_material;
pub use tls::verify_endpoint_key;

/// QUIC 收发包上限（usque-rs 同款；>1200 保证隧道内可再跑 QUIC）。
const MAX_DATAGRAM_SIZE: usize = 1350;
/// 默认隧道 MTU（sing-box / Throne masque outbound 同款）。
pub const DEFAULT_MTU: u32 = 1280;
/// 默认 SNI。
pub const DEFAULT_SNI: &str = "client-masque.cloudflareclient.com";
/// 默认 MASQUE 端点（HTTP/3 走 UDP）。
pub const DEFAULT_ENDPOINT: &str = "162.159.198.1";
/// 默认端口。
pub const DEFAULT_PORT: u16 = 443;
/// QUIC 本端空闲超时（毫秒）。原先为 0（禁用），对端静默失效时连接永远不会被判死、
/// 也就永远不会重连；现在配合 PING 保活：对端 30s 内没有任何回包即视为会话失效。
const QUIC_IDLE_TIMEOUT_MS: u64 = 30_000;
/// 默认 QUIC PING 保活间隔（秒）：既保持 NAT 映射，也让空闲检测有包可收。
const DEFAULT_PING_SECS: u16 = 10;
/// 重连退避：起始 / 上限。
const RECONNECT_MIN: Duration = Duration::from_secs(1);
const RECONNECT_MAX: Duration = Duration::from_secs(30);
/// CONNECT 响应等待轮数上限（usque-rs 同款，每轮最多 100ms 超时）。
const CONNECT_WAIT_ROUNDS: usize = 100;

/// WARP MASQUE 身份参数（字段对齐 sing-box masque outbound）。
#[derive(Debug, Clone)]
pub struct MasqueConfig {
    /// base64（PKCS8 DER）ECDSA P-256 私钥，注册 enroll 换出。
    pub private_key: String,
    /// base64（SPKI DER）对端公钥，用于 pin 服务端证书。
    pub peer_public_key: String,
    pub server: String,
    pub server_port: u16,
    /// 候选端点列表（`host:port` / `[v6]:port`），按顺序尝试；断线重连时轮换。
    /// 为空时退回 `server:server_port`。IPv4 / IPv6 / 域名可混用。
    pub endpoints: Vec<String>,
    /// 隧道内本机地址（CIDR），如 `100.96.0.2/32`。
    pub local_address: Vec<String>,
    pub sni: Option<String>,
    /// 备用 SNI（主 SNI 之后依次尝试；全部端点都失败时轮换）。
    pub sni_candidates: Vec<String>,
    pub mtu: Option<u32>,
    /// 语义对齐 WG persistent keepalive：session task 的最小驱动间隔（秒）。
    pub keepalive: Option<u16>,
    /// endpoint UDP socket 的 SO_MARK（mark 防回环；None/0 = 不打标）。
    pub so_mark: Option<u32>,
}

impl MasqueConfig {
    /// 从 sing-box masque outbound JSON 构建。
    pub fn from_singbox(value: &serde_json::Value) -> Result<Self> {
        let get_str = |k: &str| -> Result<String> {
            value
                .get(k)
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .with_context(|| format!("masque config missing `{k}`"))
        };
        let local_address = value
            .get("address")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .collect::<Vec<_>>()
            })
            .with_context(|| "masque config missing `address`")?;
        let sni = value
            .get("tls")
            .and_then(|t| t.get("server_name"))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        let server = get_str("server")?;
        let server_port = value
            .get("server_port")
            .and_then(|v| v.as_u64())
            .context("masque config missing `server_port`")? as u16;
        let sni_candidates: Vec<String> = value
            .get("sni_candidates")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(|s| s.trim().to_string()))
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        let mut endpoints: Vec<String> = value
            .get("endpoints")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(|s| s.trim().to_string()))
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        if endpoints.is_empty() {
            endpoints.push(join_host_port(&server, server_port));
        }
        Ok(Self {
            private_key: get_str("private_key")?,
            peer_public_key: get_str("peer_public_key")?,
            server,
            server_port,
            endpoints,
            local_address,
            sni,
            sni_candidates,
            mtu: value.get("mtu").and_then(|v| v.as_u64()).map(|v| v as u32),
            keepalive: None,
            so_mark: None,
        })
    }
}

/// MASQUE 出站：一个实例 = 一条 CONNECT-IP 隧道。
pub struct MasqueOutbound {
    stack: StackHandle,
    local_v4: Option<IpAddr>,
    local_v6: Option<IpAddr>,
}

/// 创建 endpoint UDP socket；`so_mark` 非 0 时在 bind 前打 SO_MARK
/// （mark 防回环：打标须先于任何路由决策）。
fn bind_marked_udp(bind: SocketAddr, so_mark: Option<u32>) -> Result<tokio::net::UdpSocket> {
    let domain = if bind.is_ipv4() { socket2::Domain::IPV4 } else { socket2::Domain::IPV6 };
    let sock = socket2::Socket::new(domain, socket2::Type::DGRAM, None)?;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if let Some(mark) = so_mark.filter(|m| *m != 0) {
        sock.set_mark(mark).with_context(|| format!("SO_MARK {mark}"))?;
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let _ = so_mark;
    sock.set_nonblocking(true)?;
    sock.bind(&bind.into()).with_context(|| format!("udp bind {bind}"))?;
    Ok(tokio::net::UdpSocket::from_std(sock.into())?)
}

impl MasqueOutbound {
    pub async fn new(cfg: &MasqueConfig) -> Result<Self> {
        let (cidrs, local_v4, local_v6) =
            warpgen_netstack::local_cidrs(&cfg.local_address, "masque")?;

        let mtu = cfg.mtu.unwrap_or(DEFAULT_MTU);
        let keepalive = Duration::from_secs(cfg.keepalive.unwrap_or(DEFAULT_PING_SECS) as u64);

        // 隧道内协议栈；网关取值语义与 warpgen-wg 相同（Medium::Ip 仅查表用）。
        let v4_gw = local_v4.map(|ip| match ip {
            IpAddr::V4(v) => Ipv4Addr::from(u32::from(v).wrapping_add(1)),
            _ => unreachable!(),
        });
        let v6_gw = local_v6.map(|ip| match ip {
            IpAddr::V6(v) => Ipv6Addr::from(u128::from(v).wrapping_add(1)),
            _ => unreachable!(),
        });
        let (stack, tx_rx, rx_tx) = IpStack::spawn(mtu, &cidrs, v4_gw, v6_gw);

        // QUIC 握手 + CONNECT-IP 建链（阻塞式，完成后才有可用出站）。
        // 按候选端点顺序尝试，第一个成功的即用；全部失败才报错。
        let reconnect = ReconnectParams::from_cfg(cfg);
        let mut last_err = None;
        let mut up = None;
        // 主 SNI 轮询全部端点；都失败后，再用备选 SNI 试第一个端点。
        let mut plan: Vec<(usize, usize)> = (0..reconnect.endpoints.len()).map(|i| (i, 0)).collect();
        for si in 1..reconnect.snis.len() {
            plan.push((0, si));
        }
        for (i, si) in plan {
            let ep = &reconnect.endpoints[i];
            match dial_endpoint(ep, &reconnect, &reconnect.snis[si]).await {
                Ok(v) => {
                    up = Some((i, si, v));
                    break;
                }
                Err(e) => {
                    tracing::warn!("masque: endpoint {ep} (sni {}) failed: {e:#}", reconnect.snis[si]);
                    last_err = Some(e);
                }
            }
        }
        let Some((first_idx, first_sni, (udp, endpoint, session))) = up else {
            return Err(last_err
                .unwrap_or_else(|| anyhow::anyhow!("masque: no endpoint configured"))
                .context("masque: establish connect-ip session"));
        };

        tokio::spawn(wire_task(
            session, udp, endpoint, keepalive, reconnect, first_idx, first_sni, tx_rx, rx_tx, stack.nudger(),
        ));

        tracing::info!(
            "masque outbound ready (mtu={mtu}, endpoint={endpoint}, sni={})",
            ReconnectParams::from_cfg(cfg).snis[first_sni]
        );
        Ok(Self {
            stack,
            local_v4,
            local_v6,
        })
    }

    /// 隧道内 dial 一条 TCP 连接。
    pub async fn dial_tcp(&self, addr: SocketAddr) -> std::io::Result<IpTcpStream> {
        let local_ip = warpgen_netstack::pick_local_ip(self.local_v4, self.local_v6, addr.ip())?;
        self.stack.connect_tcp(SocketAddr::new(local_ip, 0), addr).await
    }

    /// 隧道内绑定一个 UDP 会话。
    pub async fn dial_udp(&self) -> std::io::Result<IpUdpSession> {
        let local_ip = warpgen_netstack::pick_local_ip(
            self.local_v4,
            self.local_v6,
            self.local_v4.or(self.local_v6).expect("local-address checked non-empty"),
        )?;
        self.stack.bind_udp(SocketAddr::new(local_ip, 0)).await
    }
}

/// 拼 `host:port`；IPv6 字面量自动加方括号。
fn join_host_port(host: &str, port: u16) -> String {
    let host = host.trim_matches(|c| c == '[' || c == ']');
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// 解析候选端点字符串：`1.2.3.4`、`1.2.3.4:443`、`[2606:4700:103::]:443`、
/// 裸 IPv6、`host:443`、`host`（缺省端口 443）。域名走系统解析，取第一个地址。
async fn resolve_endpoint(ep: &str) -> Result<SocketAddr> {
    let ep = ep.trim();
    if let Ok(sa) = ep.parse::<SocketAddr>() {
        return Ok(sa);
    }
    if let Ok(ip) = ep.trim_matches(|c| c == '[' || c == ']').parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, DEFAULT_PORT));
    }
    let target = match ep.rsplit_once(':') {
        Some((h, p)) if p.parse::<u16>().is_ok() => format!("{h}:{p}"),
        _ => format!("{ep}:{DEFAULT_PORT}"),
    };
    let mut addrs = tokio::net::lookup_host(target.as_str()).await?;
    addrs.next().context("no address for endpoint host")
}

/// 对单个候选端点：解析 → 建 socket → QUIC + CONNECT-IP。
/// 每次调用都重新建 socket（IPv4 / IPv6 端点族不同，重连换端点必须换 socket）。
async fn dial_endpoint(
    ep: &str,
    params: &ReconnectParams,
    sni: &str,
) -> Result<(tokio::net::UdpSocket, SocketAddr, MasqueSession)> {
    let endpoint = resolve_endpoint(ep)
        .await
        .with_context(|| format!("masque: resolve endpoint {ep}"))?;
    let bind: SocketAddr = if endpoint.is_ipv4() {
        SocketAddr::from(([0, 0, 0, 0], 0))
    } else {
        SocketAddr::from(([0u16; 8], 0))
    };
    let udp = bind_marked_udp(bind, params.so_mark).context("masque: bind endpoint udp socket")?;
    udp.connect(endpoint).await.context("masque: connect endpoint")?;
    let tls_material = tls::prepare_tls_material(&params.private_key, &params.peer_public_key)
        .context("masque: prepare tls material")?;
    let session = connect_session(&udp, endpoint, tls_material, sni).await?;
    Ok((udp, endpoint, session))
}

/// 探测结果：从发起握手到收到 CONNECT-IP 2xx 的耗时。
/// 用于端点 / SNI 测速：会真实走完 QUIC + 证书 pin + CONNECT，能通过才算可用。
pub async fn probe(
    cfg: &MasqueConfig,
    endpoint: &str,
    sni: &str,
    timeout: Duration,
) -> Result<Duration> {
    let params = ReconnectParams::from_cfg(cfg);
    let started = tokio::time::Instant::now();
    let (udp, _ep, mut session) =
        match tokio::time::timeout(timeout, dial_endpoint(endpoint, &params, sni)).await {
            Ok(r) => r?,
            Err(_) => bail!("probe timed out after {timeout:?}"),
        };
    let rtt = started.elapsed();
    // 礼貌关闭，让服务端尽早释放会话。
    let _ = session.conn.close(true, 0, b"probe");
    let mut out = vec![0u8; MAX_DATAGRAM_SIZE];
    let _ = flush_conn(&mut session.conn, &udp, &mut out).await;
    Ok(rtt)
}

// ── CONNECT-IP 会话建立 ──────────────────────────────────────────────────────

/// 已建立的 CONNECT-IP 会话（QUIC 连接 + H3 连接）。
pub struct MasqueSession {
    conn: quiche::Connection,
    h3: quiche::h3::Connection,
    flow_id: u64,
}

/// 完成 QUIC 握手、pin 校验、CONNECT-IP 请求与 2xx 确认。
async fn connect_session(
    udp: &tokio::net::UdpSocket,
    endpoint: SocketAddr,
    tls_material: TlsMaterial,
    sni: &str,
) -> Result<MasqueSession> {
    let local_addr = udp.local_addr()?;

    let mut quic_config = quiche::Config::new(quiche::PROTOCOL_VERSION)
        .context("masque: quiche config")?;
    quic_config.verify_peer(false);
    quic_config
        .set_application_protos(quiche::h3::APPLICATION_PROTOCOL)
        .context("masque: set ALPN")?;
    quic_config
        .load_cert_chain_from_pem_file(
            tls_material.cert_pem_file.path().to_str().context("cert path")?,
        )
        .context("masque: load cert")?;
    quic_config
        .load_priv_key_from_pem_file(
            tls_material.key_pem_file.path().to_str().context("key path")?,
        )
        .context("masque: load key")?;
    quic_config.set_max_idle_timeout(QUIC_IDLE_TIMEOUT_MS);
    quic_config.set_max_recv_udp_payload_size(MAX_DATAGRAM_SIZE);
    quic_config.set_max_send_udp_payload_size(MAX_DATAGRAM_SIZE);
    quic_config.set_initial_max_data(10_000_000);
    quic_config.set_initial_max_stream_data_bidi_local(1_000_000);
    quic_config.set_initial_max_stream_data_bidi_remote(1_000_000);
    quic_config.set_initial_max_stream_data_uni(1_000_000);
    quic_config.set_initial_max_streams_bidi(100);
    quic_config.set_initial_max_streams_uni(100);
    quic_config.set_disable_active_migration(true);
    quic_config.enable_dgram(true, 1000, 1000);

    let mut scid = [0u8; quiche::MAX_CONN_ID_LEN];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut scid);
    let scid = quiche::ConnectionId::from_ref(&scid);

    let mut conn = quiche::connect(Some(sni), &scid, local_addr, endpoint, &mut quic_config)
        .context("masque: quiche connect")?;

    let mut out = vec![0u8; MAX_DATAGRAM_SIZE];
    let mut buf = vec![0u8; 65535];

    // ── 握手循环（usque-rs 同款 poll 模型）──────────────────────────────────
    let (write, send_info) = conn.send(&mut out).context("masque: initial send")?;
    udp.send_to(&out[..write], send_info.to).await?;

    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while !conn.is_established() {
        if tokio::time::Instant::now() > deadline || conn.is_closed() {
            tracing::warn!(
                "masque: quic handshake not established (closed={}, timed_out={})",
                conn.is_closed(),
                tokio::time::Instant::now() > deadline
            );
            bail!("masque: quic handshake failed or timed out");
        }
        let timeout = conn.timeout().unwrap_or(Duration::from_millis(100));
        tokio::select! {
            r = udp.recv(&mut buf) => {
                let len = r.context("masque: udp recv during handshake")?;
                let recv_info = quiche::RecvInfo { to: local_addr, from: endpoint };
                let _ = conn.recv(&mut buf[..len], recv_info);
            }
            () = tokio::time::sleep(timeout) => conn.on_timeout(),
        }
        flush_conn(&mut conn, udp, &mut out).await?;
    }

    // 服务端证书 pin。
    if let Some(peer_cert) = conn.peer_cert() {
        if !tls::verify_endpoint_key(peer_cert, &tls_material.endpoint_pub_key_spki_der) {
            bail!("masque: peer certificate does not match pinned endpoint key");
        }
    } else {
        tracing::warn!("masque: no peer certificate received; skipping key pinning");
    }

    // ── CONNECT-IP ──────────────────────────────────────────────────────────
    let mut h3_config = quiche::h3::Config::new().context("masque: h3 config")?;
    h3_config.enable_extended_connect(true);
    let mut h3 = quiche::h3::Connection::with_transport(&mut conn, &h3_config)
        .context("masque: h3 connection")?;

    let req = vec![
        quiche::h3::Header::new(b":method", b"CONNECT"),
        quiche::h3::Header::new(b":protocol", b"cf-connect-ip"),
        quiche::h3::Header::new(b":scheme", b"https"),
        quiche::h3::Header::new(b":authority", b"cloudflareaccess.com"),
        quiche::h3::Header::new(b":path", b"/"),
        quiche::h3::Header::new(b"capsule-protocol", b"?1"),
        quiche::h3::Header::new(b"user-agent", b""),
    ];
    let stream_id = h3.send_request(&mut conn, &req, false).context("masque: send CONNECT")?;
    flush_conn(&mut conn, udp, &mut out).await?;

    // 等 2xx 响应。
    let mut established = false;
    for _ in 0..CONNECT_WAIT_ROUNDS {
        if tokio::time::Instant::now() > deadline || conn.is_closed() {
            break;
        }
        let timeout = conn.timeout().unwrap_or(Duration::from_millis(100));
        tokio::select! {
            r = udp.recv(&mut buf) => {
                let len = match r {
                    Ok(n) => n,
                    Err(e) => bail!("masque: udp recv during CONNECT: {e}"),
                };
                let recv_info = quiche::RecvInfo { to: local_addr, from: endpoint };
                let _ = conn.recv(&mut buf[..len], recv_info);
            }
            () = tokio::time::sleep(timeout) => conn.on_timeout(),
        }

        loop {
            match h3.poll(&mut conn) {
                Ok((sid, quiche::h3::Event::Headers { list, .. })) if sid == stream_id => {
                    for h in &list {
                        if h.name() == b":status" {
                            let status = std::str::from_utf8(h.value()).unwrap_or("?");
                            if status.starts_with('2') {
                                established = true;
                            } else {
                                bail!("masque: CONNECT rejected with status {status}");
                            }
                        }
                    }
                }
                Ok(_) => {}
                Err(quiche::h3::Error::Done) => break,
                Err(e) => bail!("masque: h3 poll error: {e}"),
            }
        }
        flush_conn(&mut conn, udp, &mut out).await?;
        if established {
            break;
        }
    }
    if !established {
        tracing::warn!(
            "masque: no 2xx CONNECT response within window (closed={}, peer_cert={})",
            conn.is_closed(),
            conn.peer_cert().is_some()
        );
        bail!("masque: timed out waiting for CONNECT response");
    }

    Ok(MasqueSession {
        conn,
        h3,
        flow_id: stream_id / 4,
    })
}

/// 把 quiche 输出队列全部冲到 socket。
async fn flush_conn(
    conn: &mut quiche::Connection,
    udp: &tokio::net::UdpSocket,
    out: &mut [u8],
) -> Result<()> {
    loop {
        match conn.send(out) {
            Ok((write, send_info)) => {
                udp.send_to(&out[..write], send_info.to).await?;
            }
            Err(quiche::Error::Done) => break,
            Err(e) => bail!("masque: quic send: {e}"),
        }
    }
    Ok(())
}

// ── wire task：CONNECT-IP 数据面 IO ──────────────────────────────────────────

/// 解析入站 datagram：`varint(flow_id)` + `varint(context_id)` + IP 包。
/// flow_id 不匹配或 context_id 非 0 时忽略。
fn parse_datagram(dgram: &[u8], expected_flow_id: u64) -> Option<&[u8]> {
    let mut b = octets::Octets::with_slice(dgram);
    let fid = b.get_varint().ok()?;
    if fid != expected_flow_id {
        return None;
    }
    let ctx = b.get_varint().ok()?;
    if ctx != 0 {
        return None;
    }
    let off = b.off();
    if off >= dgram.len() {
        return None;
    }
    Some(&dgram[off..])
}

/// 编码出站 datagram 前缀：`varint(flow_id)` + `varint(0)`。
fn flow_prefix(flow_id: u64) -> Vec<u8> {
    let mut tmp = [0u8; 8];
    let off = {
        let mut b = octets::OctetsMut::with_slice(&mut tmp);
        b.put_varint(flow_id).expect("8 bytes is enough for a varint");
        b.off()
    };
    let mut out = Vec::with_capacity(16);
    out.extend_from_slice(&tmp[..off]);
    out.push(0x00);
    out
}

/// 会话断开后重建 CONNECT-IP 所需的参数。
struct ReconnectParams {
    private_key: String,
    peer_public_key: String,
    /// SNI 列表：第 0 个为主 SNI，其余为轮换备选。
    snis: Vec<String>,
    endpoints: Vec<String>,
    so_mark: Option<u32>,
}

impl ReconnectParams {
    fn from_cfg(cfg: &MasqueConfig) -> Self {
        let mut snis = vec![cfg.sni.clone().unwrap_or_else(|| DEFAULT_SNI.to_string())];
        for s in &cfg.sni_candidates {
            if !snis.contains(s) {
                snis.push(s.clone());
            }
        }
        Self {
            private_key: cfg.private_key.clone(),
            peer_public_key: cfg.peer_public_key.clone(),
            snis,
            endpoints: cfg.endpoints.clone(),
            so_mark: cfg.so_mark,
        }
    }
}

/// 一轮 `run_session` 的结束原因。
enum SessionEnd {
    /// QUIC 连接已关闭 / 对端静默失效 / CONNECT 流被对端终止：需要重连。
    Closed,
    /// 栈（出站）已被 drop：整个 wire task 应退出。
    StackGone,
}

/// 重连等待期间继续排空栈的发包队列（丢弃，UDP 语义），避免队列写满把栈卡死。
/// 返回 false 表示栈已关闭。
async fn sleep_draining(tx_rx: &mut mpsc::Receiver<Vec<u8>>, dur: Duration) -> bool {
    let sleep = tokio::time::sleep(dur);
    tokio::pin!(sleep);
    loop {
        tokio::select! {
            () = &mut sleep => return true,
            p = tx_rx.recv() => if p.is_none() { return false; },
        }
    }
}

/// 数据面主循环：断线后自动重连（指数退避），直到栈被 drop。
#[allow(clippy::too_many_arguments)]
async fn wire_task(
    mut session: MasqueSession,
    mut udp: tokio::net::UdpSocket,
    mut endpoint: SocketAddr,
    keepalive: Duration,
    reconnect: ReconnectParams,
    first_idx: usize,
    first_sni: usize,
    mut tx_rx: mpsc::Receiver<Vec<u8>>,
    rx_tx: mpsc::UnboundedSender<Vec<u8>>,
    stack: StackNudger,
) {
    let n = reconnect.endpoints.len().max(1);
    let mut idx = first_idx;
    let mut sni_idx = first_sni;
    loop {
        match run_session(&mut session, &udp, endpoint, keepalive, &mut tx_rx, &rx_tx, &stack).await {
            SessionEnd::StackGone => return,
            SessionEnd::Closed => {}
        }
        tracing::warn!("masque: session lost, reconnecting");

        // 先重试当前端点，失败后依次轮换候选端点；轮完一圈再退避。
        let mut backoff = RECONNECT_MIN;
        let mut failures = 0usize;
        loop {
            let ep = &reconnect.endpoints[idx % n];
            let sni = reconnect.snis[sni_idx % reconnect.snis.len()].clone();
            let attempt = dial_endpoint(ep, &reconnect, &sni);
            tokio::pin!(attempt);
            // 握手期间同样排空栈发包队列。
            let result = loop {
                tokio::select! {
                    r = &mut attempt => break Some(r),
                    p = tx_rx.recv() => if p.is_none() { break None; },
                }
            };
            match result {
                None => return,
                Some(Ok((new_udp, new_endpoint, new_session))) => {
                    tracing::info!("masque: session re-established via {new_endpoint} (sni {sni})");
                    udp = new_udp;
                    endpoint = new_endpoint;
                    session = new_session;
                    break;
                }
                Some(Err(e)) => {
                    failures += 1;
                    idx = (idx + 1) % n;
                    let wait = if failures % n == 0 {
                        // 轮完一圈端点仍失败：换下一个 SNI 再来（SNI 被针对时常见）。
                        sni_idx = (sni_idx + 1) % reconnect.snis.len();
                        let w = backoff;
                        backoff = (backoff * 2).min(RECONNECT_MAX);
                        w
                    } else {
                        Duration::from_millis(200)
                    };
                    tracing::warn!("masque: reconnect via {ep} failed: {e:#}; next try in {wait:?}");
                    if !sleep_draining(&mut tx_rx, wait).await {
                        return;
                    }
                }
            }
        }
    }
}

/// 驱动一条已建立的会话：收发 datagram + QUIC PING 保活，直到会话失效。
async fn run_session(
    session: &mut MasqueSession,
    udp: &tokio::net::UdpSocket,
    endpoint: SocketAddr,
    keepalive: Duration,
    tx_rx: &mut mpsc::Receiver<Vec<u8>>,
    rx_tx: &mpsc::UnboundedSender<Vec<u8>>,
    stack: &StackNudger,
) -> SessionEnd {
    let local_addr = match udp.local_addr() {
        Ok(a) => a,
        Err(e) => {
            tracing::warn!("masque: udp local_addr: {e}");
            return SessionEnd::Closed;
        }
    };
    let prefix = flow_prefix(session.flow_id);
    let request_stream = session.flow_id * 4;
    let mut out = vec![0u8; MAX_DATAGRAM_SIZE];
    let mut buf = vec![0u8; 65535];
    let mut next_ping = tokio::time::Instant::now() + keepalive;

    loop {
        let until_ping = next_ping.saturating_duration_since(tokio::time::Instant::now());
        let timeout = session.conn.timeout().unwrap_or(keepalive).min(until_ping);

        tokio::select! {
            r = udp.recv(&mut buf) => match r {
                Ok(n) if n > 0 => {
                    let recv_info = quiche::RecvInfo { to: local_addr, from: endpoint };
                    if let Err(e) = session.conn.recv(&mut buf[..n], recv_info) {
                        tracing::debug!("masque: quic recv: {e}");
                    }
                }
                Ok(_) => {}
                Err(e) => {
                    tracing::warn!("masque: endpoint recv: {e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            },
            pkt = tx_rx.recv() => {
                let Some(pkt) = pkt else {
                    // 栈已关闭（出站生命周期结束）。
                    return SessionEnd::StackGone;
                };
                let mut dgram = Vec::with_capacity(prefix.len() + pkt.len());
                dgram.extend_from_slice(&prefix);
                dgram.extend_from_slice(&pkt);
                match session.conn.dgram_send_vec(dgram.clone()) {
                    Ok(()) => {}
                    Err(quiche::Error::Done) => {
                        // 发送队列满：UDP 语义允许丢弃，丢最旧的腾位再试一次。
                        let _ = session.conn.dgram_recv_vec();
                        let _ = session.conn.dgram_send_vec(dgram.clone());
                    }
                    Err(e) => tracing::debug!("masque: dgram send: {e}"),
                }
                stack.nudge();
            }
            () = tokio::time::sleep(timeout) => session.conn.on_timeout(),
        }

        // 冲 socket 收包队列，避免陈旧 ACK 造成多余重传。
        while let Ok(n) = udp.try_recv(&mut buf) {
            if n > 0 {
                let recv_info = quiche::RecvInfo { to: local_addr, from: endpoint };
                let _ = session.conn.recv(&mut buf[..n], recv_info);
            }
        }

        // QUIC PING 保活：保持 NAT 映射，并让本端空闲超时有依据地判定对端失效。
        if tokio::time::Instant::now() >= next_ping {
            let _ = session.conn.send_ack_eliciting();
            next_ping = tokio::time::Instant::now() + keepalive;
        }

        // H3 事件：CONNECT 流被对端终止 = 隧道已被服务端撤销，必须重连。
        let mut request_ended = false;
        loop {
            match session.h3.poll(&mut session.conn) {
                Ok((sid, quiche::h3::Event::Reset(_) | quiche::h3::Event::Finished))
                    if sid == request_stream =>
                {
                    request_ended = true;
                }
                Ok(_) => {}
                Err(quiche::h3::Error::Done) => break,
                Err(e) => {
                    tracing::debug!("masque: h3 poll: {e}");
                    break;
                }
            }
        }

        // 收 datagram → 注入栈。
        loop {
            match session.conn.dgram_recv_vec() {
                Ok(dgram) => {
                    if let Some(ip_pkt) = parse_datagram(&dgram, session.flow_id) {
                        if rx_tx.send(ip_pkt.to_vec()).is_err() {
                            return SessionEnd::StackGone;
                        }
                        stack.nudge();
                    }
                }
                Err(quiche::Error::Done) => break,
                Err(e) => {
                    tracing::debug!("masque: dgram recv: {e}");
                    break;
                }
            }
        }

        if request_ended {
            tracing::info!("masque: CONNECT-IP stream terminated by peer");
            let _ = session.conn.close(true, 0x100, b"reconnect");
        }

        if let Err(e) = flush_conn(&mut session.conn, udp, &mut out).await {
            tracing::debug!("masque: flush: {e:#}");
        }

        if request_ended || session.conn.is_draining() || session.conn.is_closed() {
            tracing::info!(
                "masque: session ended (idle_timeout={}, closed={})",
                session.conn.is_timed_out(),
                session.conn.is_closed()
            );
            return SessionEnd::Closed;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_varint(val: u64) -> Vec<u8> {
        let mut tmp = [0u8; 8];
        let off = {
            let mut b = octets::OctetsMut::with_slice(&mut tmp);
            b.put_varint(val).unwrap();
            b.off()
        };
        tmp[..off].to_vec()
    }

    fn make_datagram(flow_id: u64, context_id: u64, payload: &[u8]) -> Vec<u8> {
        let mut dgram = encode_varint(flow_id);
        dgram.extend(encode_varint(context_id));
        dgram.extend_from_slice(payload);
        dgram
    }

    #[test]
    fn parse_datagram_valid() {
        let payload = b"hello world";
        let dgram = make_datagram(0, 0, payload);
        assert_eq!(parse_datagram(&dgram, 0), Some(payload.as_ref()));
    }

    #[test]
    fn parse_datagram_flow_id_mismatch() {
        let dgram = make_datagram(1, 0, b"data");
        assert_eq!(parse_datagram(&dgram, 0), None);
    }

    #[test]
    fn parse_datagram_nonzero_context() {
        let dgram = make_datagram(0, 1, b"data");
        assert_eq!(parse_datagram(&dgram, 0), None);
    }

    #[test]
    fn parse_datagram_large_flow_id() {
        let flow_id = 16384u64;
        let payload = vec![0xABu8; 1300];
        let dgram = make_datagram(flow_id, 0, &payload);
        assert_eq!(parse_datagram(&dgram, flow_id), Some(payload.as_ref()));
    }

    #[test]
    fn parse_datagram_truncated() {
        assert_eq!(parse_datagram(&[0xFF], 0), None);
    }

    #[test]
    fn flow_prefix_roundtrip() {
        let prefix = flow_prefix(16384);
        let mut dgram = prefix.clone();
        dgram.extend_from_slice(b"payload");
        assert_eq!(parse_datagram(&dgram, 16384), Some(&b"payload"[..]));
    }

    #[test]
    fn from_singbox_parses_throne_style() {
        let v: serde_json::Value = serde_json::json!({
            "type": "masque",
            "tag": "warp",
            "server": "162.159.198.1",
            "server_port": 443,
            "private_key": "MHgA",
            "peer_public_key": "MFkwA",
            "address": ["100.96.0.2/32"],
            "mtu": 1280,
            "tls": { "enabled": true, "server_name": "client-masque.cloudflareclient.com" },
        });
        let cfg = MasqueConfig::from_singbox(&v).unwrap();
        assert_eq!(cfg.server, "162.159.198.1");
        assert_eq!(cfg.server_port, 443);
        assert_eq!(cfg.local_address, vec!["100.96.0.2/32".to_string()]);
        assert_eq!(cfg.sni.as_deref(), Some("client-masque.cloudflareclient.com"));
        assert_eq!(cfg.mtu, Some(1280));
        assert_eq!(cfg.endpoints, vec!["162.159.198.1:443".to_string()]);
    }

    #[test]
    fn from_singbox_endpoints_list() {
        let v: serde_json::Value = serde_json::json!({
            "server": "162.159.198.1", "server_port": 443,
            "private_key": "a", "peer_public_key": "b", "address": ["100.96.0.2/32"],
            "endpoints": ["[2606:4700:103::]:443", "162.159.198.2:443"],
        });
        let cfg = MasqueConfig::from_singbox(&v).unwrap();
        assert_eq!(cfg.endpoints.len(), 2);
        assert_eq!(cfg.endpoints[0], "[2606:4700:103::]:443");
    }

    #[tokio::test]
    async fn resolve_endpoint_forms() {
        assert_eq!(resolve_endpoint("1.2.3.4").await.unwrap(), "1.2.3.4:443".parse().unwrap());
        assert_eq!(resolve_endpoint("1.2.3.4:4443").await.unwrap(), "1.2.3.4:4443".parse().unwrap());
        assert_eq!(
            resolve_endpoint("2606:4700:103::").await.unwrap(),
            "[2606:4700:103::]:443".parse().unwrap()
        );
        assert_eq!(
            resolve_endpoint("[2606:4700:103::]:8443").await.unwrap(),
            "[2606:4700:103::]:8443".parse().unwrap()
        );
    }
}
