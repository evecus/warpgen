//! warpgen-wg：独立的 WARP WireGuard 出站。
//!
//! 分层（对齐 sing-box wireguard endpoint + 用户态协议栈方案）：
//!
//! ```text
//! 应用 dial_tcp / dial_udp
//!   └─ wg_stack（smoltcp 用户态栈，把会话封装成 IP 包）
//!        └─ wire task（boringtun Tunn 封装成 WG 包，包头写入 Cloudflare
//!            的 3 字节 reserved / client_id）
//!             └─ endpoint UDP socket
//! ```
//!
//! 本 crate 不含入站、路由、DNS——那是 warpgen-client 的事；它只负责
//! 「给定 WireGuard 身份，在隧道内 dial TCP/UDP 会话」。
//!
//! 协议参数对齐 wireguard-go：MTU 1420、持久保活 25s、boringtun 定时器 250ms tick。

mod wg_stack;

use anyhow::{bail, Context, Result};
use base64::{Engine, prelude::BASE64_STANDARD};
use smoltcp::wire::{IpAddress, IpCidr};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use tokio::sync::mpsc;

pub use wg_stack::{StackHandle, WgTcpStream, WgUdpSession};
use wg_stack::StackNudger;

/// 默认隧道 MTU（wireguard-go 同款）。
pub const DEFAULT_MTU: u32 = 1420;
/// 默认持久保活（秒）（wireguard-go `defaultPersistentKeepaliveInterval`）。
pub const DEFAULT_KEEPALIVE: u16 = 25;
/// endpoint UDP datagram / 加解密缓冲上限（WG 单包最大 65535）。
const WIRE_BUF: usize = 65535;
/// boringtun 定时器 tick（对齐 boringtun device 的 250ms）。
const TIMER_TICK: Duration = Duration::from_millis(250);
/// Tunn 实例序号（单 peer，固定 1；boringtun 内部左移 8 位作 sender index 基址）。
const TUNN_INDEX: u32 = 1;

/// WARP WireGuard 身份参数（字段与 sing-box wireguard outbound 对齐）。
#[derive(Debug, Clone)]
pub struct WgConfig {
    /// base64 私钥。
    pub private_key: String,
    /// base64 对端公钥（Cloudflare peer public key）。
    pub peer_public_key: String,
    /// endpoint 主机（IP 或域名）。
    pub server: String,
    pub server_port: u16,
    /// 隧道内本机地址，如 `100.96.0.2/32`、`2606:4700:xx/128`。
    pub local_address: Vec<String>,
    /// Cloudflare client_id 解出的 3 字节 reserved，写入每个 WG 包头。
    pub reserved: Option<Vec<u8>>,
    pub mtu: Option<u32>,
    pub persistent_keepalive: Option<u16>,
}

impl WgConfig {
    /// 从 sing-box wireguard outbound JSON 构建。
    pub fn from_singbox(value: &serde_json::Value) -> Result<Self> {
        let get_str = |k: &str| -> Result<String> {
            value
                .get(k)
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .with_context(|| format!("warp config missing `{k}`"))
        };
        let local_address = value
            .get("local_address")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .collect::<Vec<_>>()
            })
            .with_context(|| "warp config missing `local_address`")?;
        let reserved = value.get("reserved").and_then(|v| {
            v.as_array().map(|a| {
                a.iter()
                    .filter_map(|v| v.as_u64().map(|n| n as u8))
                    .collect::<Vec<u8>>()
            })
        });
        Ok(Self {
            private_key: get_str("private_key")?,
            peer_public_key: get_str("peer_public_key")?,
            server: get_str("server")?,
            server_port: value
                .get("server_port")
                .and_then(|v| v.as_u64())
                .context("warp config missing `server_port`")? as u16,
            local_address,
            reserved,
            mtu: value.get("mtu").and_then(|v| v.as_u64()).map(|v| v as u32),
            persistent_keepalive: None,
        })
    }

    fn reserved_bytes(&self) -> [u8; 3] {
        let mut out = [0u8; 3];
        if let Some(r) = &self.reserved {
            for (i, b) in r.iter().take(3).enumerate() {
                out[i] = *b;
            }
        }
        out
    }
}

fn decode_key(field: &str, s: &str) -> Result<[u8; 32]> {
    let bytes = BASE64_STANDARD
        .decode(s.trim())
        .with_context(|| format!("wireguard: {field} base64 decode failed"))?;
    bytes
        .try_into()
        .map_err(|v: Vec<u8>| anyhow::anyhow!("wireguard: {field} must be 32 bytes, got {}", v.len()))
}

/// WireGuard 出站：一个实例 = 一条 WARP 隧道（单 peer）。
pub struct WgOutbound {
    stack: StackHandle,
    local_v4: Option<IpAddr>,
    local_v6: Option<IpAddr>,
}

impl WgOutbound {
    pub async fn new(cfg: &WgConfig) -> Result<Self> {
        let private = decode_key("private-key", &cfg.private_key)?;
        let peer_public = decode_key("peer-public-key", &cfg.peer_public_key)?;
        let reserved = cfg.reserved_bytes();

        // 本机隧道地址 → smoltcp CIDR + 源地址族记录。
        let mut cidrs: Vec<IpCidr> = Vec::new();
        let mut local_v4 = None;
        let mut local_v6 = None;
        for s in &cfg.local_address {
            let net: ipnet::IpNet = s
                .trim()
                .parse()
                .with_context(|| format!("wireguard: local-address `{s}`"))?;
            cidrs.push(IpCidr::new(IpAddress::from(net.addr()), net.prefix_len()));
            match net.addr() {
                IpAddr::V4(ip) => local_v4.get_or_insert(IpAddr::V4(ip)),
                IpAddr::V6(ip) => local_v6.get_or_insert(IpAddr::V6(ip)),
            };
        }
        if local_v4.is_none() && local_v6.is_none() {
            bail!("wireguard: local-address is empty");
        }

        let mtu = cfg.mtu.unwrap_or(DEFAULT_MTU);
        let keepalive = cfg.persistent_keepalive.unwrap_or(DEFAULT_KEEPALIVE);

        // endpoint 解析：IP 直用；域名走系统解析。
        let endpoint = resolve_endpoint(&cfg.server, cfg.server_port)
            .await
            .context("wireguard: resolve endpoint")?;

        let bind: SocketAddr = if endpoint.is_ipv4() {
            SocketAddr::from(([0, 0, 0, 0], 0))
        } else {
            SocketAddr::from(([0u16; 8], 0))
        };
        let udp = tokio::net::UdpSocket::bind(bind)
            .await
            .context("wireguard: bind endpoint udp socket")?;
        udp.connect(endpoint).await.context("wireguard: connect endpoint")?;

        // 隧道内协议栈。default route 网关取值只用于路由查表（Medium::Ip 无 ARP），
        // 惯例取本机地址 +1（wireguard-go 客户端配置的 peer 隧道地址位置）。
        let v4_gw = local_v4.map(|ip| match ip {
            IpAddr::V4(v) => Ipv4Addr::from(u32::from(v).wrapping_add(1)),
            _ => unreachable!(),
        });
        let v6_gw = local_v6.map(|ip| match ip {
            IpAddr::V6(v) => Ipv6Addr::from(u128::from(v).wrapping_add(1)),
            _ => unreachable!(),
        });
        let (stack, tx_rx, rx_tx) = wg_stack::WgStack::spawn(mtu, &cidrs, v4_gw, v6_gw);

        let tunn = boringtun::noise::Tunn::new(
            boringtun::x25519::StaticSecret::from(private),
            boringtun::x25519::PublicKey::from(peer_public),
            None,
            Some(keepalive),
            TUNN_INDEX,
            None,
        );
        tokio::spawn(wire_task(tunn, udp, endpoint, reserved, tx_rx, rx_tx, stack.nudger()));

        tracing::info!(
            "wireguard outbound ready (mtu={mtu}, keepalive={keepalive}s, reserved={:?})",
            reserved
        );
        Ok(Self {
            stack,
            local_v4,
            local_v6,
        })
    }

    /// 隧道内 dial 一条 TCP 连接。
    pub async fn dial_tcp(&self, addr: SocketAddr) -> std::io::Result<WgTcpStream> {
        let local_ip = pick_local_ip(self.local_v4, self.local_v6, addr.ip())?;
        self.stack.connect_tcp(SocketAddr::new(local_ip, 0), addr).await
    }

    /// 隧道内绑定一个 UDP 会话。
    pub async fn dial_udp(&self) -> std::io::Result<WgUdpSession> {
        let local_ip = pick_local_ip(self.local_v4, self.local_v6, preferred_family(self.local_v4, self.local_v6))?;
        self.stack.bind_udp(SocketAddr::new(local_ip, 0)).await
    }
}

fn preferred_family(v4: Option<IpAddr>, v6: Option<IpAddr>) -> IpAddr {
    v4.or(v6).expect("local-address checked non-empty")
}

async fn resolve_endpoint(host: &str, port: u16) -> Result<SocketAddr> {
    let host = host.trim_matches(|c| c == '[' || c == ']');
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    let mut addrs = tokio::net::lookup_host((host, port)).await?;
    addrs.next().context("no address for endpoint host")
}

// ── wire task：WG 数据面 IO ──────────────────────────────────────────────────

/// 把 Cloudflare 的 3 字节 reserved 写进 WG 包头第 1..4 字节（出站方向）。
/// 标准 WG 中这段必须为 0，WARP 用它携带 client_id 做路由；boringtun 解析
/// 整个 32 位 type 字段，所以入站方向必须先清零这 3 字节（见 on_endpoint_packet）。
fn stamp_reserved(pkt: &mut [u8], reserved: &[u8; 3]) {
    if pkt.len() >= 4 {
        pkt[1..4].copy_from_slice(reserved);
    }
}

#[allow(clippy::too_many_arguments)]
async fn wire_task(
    mut tunn: boringtun::noise::Tunn,
    udp: tokio::net::UdpSocket,
    endpoint: SocketAddr,
    reserved: [u8; 3],
    mut tx_rx: mpsc::Receiver<Vec<u8>>,
    rx_tx: mpsc::UnboundedSender<Vec<u8>>,
    stack: StackNudger,
) {
    let mut rx_buf = vec![0u8; WIRE_BUF];
    let mut enc_buf = vec![0u8; WIRE_BUF + 64];
    let mut tick = tokio::time::interval(TIMER_TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            r = udp.recv(&mut rx_buf) => match r {
                Ok(n) if n > 0 => {
                    if let Err(e) = on_endpoint_packet(
                        &mut tunn, &udp, endpoint, &rx_buf[..n],
                        WgIoCtx { enc_buf: &mut enc_buf, rx_tx: &rx_tx, stack: &stack, reserved: &reserved },
                    ).await {
                        tracing::debug!("wireguard: endpoint packet io: {e:#}");
                    }
                }
                Ok(_) => {}
                Err(e) => {
                    tracing::warn!("wireguard: endpoint recv: {e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            },
            pkt = tx_rx.recv() => {
                let Some(pkt) = pkt else {
                    // 栈已关闭（出站生命周期结束）。
                    break;
                };
                if let Err(e) = encapsulate_send(&mut tunn, &udp, &pkt, &mut enc_buf, &reserved).await {
                    tracing::debug!("wireguard: encapsulate: {e:#}");
                }
            }
            _ = tick.tick() => {
                // 保活 / 重传 / 会话轮换全部由 boringtun 定时器驱动。
                match tunn.update_timers(&mut enc_buf) {
                    boringtun::noise::TunnResult::Done => {}
                    boringtun::noise::TunnResult::WriteToNetwork(p) => {
                        stamp_reserved(p, &reserved);
                        if let Err(e) = udp.send(p).await {
                            tracing::warn!("wireguard: timer send: {e}");
                        }
                    }
                    boringtun::noise::TunnResult::Err(e) => {
                        tracing::debug!("wireguard: timer: {e:?}");
                    }
                    _ => {}
                }
            }
        }
    }
}

/// wire loop 的共享 IO 上下文。
struct WgIoCtx<'a> {
    enc_buf: &'a mut [u8],
    rx_tx: &'a mpsc::UnboundedSender<Vec<u8>>,
    stack: &'a StackNudger,
    reserved: &'a [u8; 3],
}

/// 处理 endpoint 来的一个 WG 包，冲完 decapsulate 队列（对齐 boringtun device
/// 的 flush 模式：`WriteToNetwork` / 握手完成后继续 `decapsulate(None, &[])`）。
async fn on_endpoint_packet(
    tunn: &mut boringtun::noise::Tunn,
    udp: &tokio::net::UdpSocket,
    endpoint: SocketAddr,
    datagram: &[u8],
    io: WgIoCtx<'_>,
) -> Result<()> {
    use boringtun::noise::TunnResult;
    // WARP 端点回包在 WireGuard 头的 bytes 1..4（标准规定必须为 0）里携带
    // client_id/reserved。boringtun 的 parse_incoming_packet 会把整个 32 位
    // type 字段与常量比对，非零 reserved 直接判 InvalidPacket。因此入站必须先
    // 清零这 3 字节再交给 boringtun（出站由 stamp_reserved 负责写回）。
    let mut cleaned = datagram.to_vec();
    if cleaned.len() >= 4 {
        cleaned[1..4].fill(0);
    }
    let mut result = tunn.decapsulate(Some(endpoint.ip()), &cleaned, io.enc_buf);
    loop {
        match result {
            TunnResult::Done => break,
            TunnResult::Err(e) => {
                tracing::debug!("wireguard: decapsulate: {e:?}");
                break;
            }
            TunnResult::WriteToNetwork(p) => {
                // 握手响应 / cookie reply / 重传包：回发 endpoint。
                stamp_reserved(p, io.reserved);
                udp.send(p).await?;
                result = tunn.decapsulate(None, &[], io.enc_buf);
            }
            TunnResult::WriteToTunnelV4(p, _src) => {
                // 隧道内明文 IPv4 包 → 注入 smoltcp 栈。
                if io.rx_tx.send(p.to_vec()).is_err() {
                    bail!("wg stack closed");
                }
                io.stack.nudge();
                result = tunn.decapsulate(None, &[], io.enc_buf);
            }
            TunnResult::WriteToTunnelV6(p, _src) => {
                if io.rx_tx.send(p.to_vec()).is_err() {
                    bail!("wg stack closed");
                }
                io.stack.nudge();
                result = tunn.decapsulate(None, &[], io.enc_buf);
            }
        }
    }
    Ok(())
}

/// 栈 IP 包 → WG 包 → endpoint。
async fn encapsulate_send(
    tunn: &mut boringtun::noise::Tunn,
    udp: &tokio::net::UdpSocket,
    pkt: &[u8],
    enc_buf: &mut [u8],
    reserved: &[u8; 3],
) -> Result<()> {
    use boringtun::noise::TunnResult;
    match tunn.encapsulate(pkt, enc_buf) {
        TunnResult::Done => Ok(()),
        TunnResult::WriteToNetwork(p) => {
            stamp_reserved(p, reserved);
            udp.send(p).await?;
            Ok(())
        }
        TunnResult::Err(e) => bail!("wg encapsulate: {e:?}"),
        // encapsulate 不会产生隧道方向的结果
        _ => Ok(()),
    }
}

// ── 地址辅助 ─────────────────────────────────────────────────────────────────

/// 从目标地址族选本地源地址；无对应族地址时 fail-fast。
pub fn pick_local_ip(
    local_v4: Option<IpAddr>,
    local_v6: Option<IpAddr>,
    dst: IpAddr,
) -> std::io::Result<IpAddr> {
    match (dst, local_v4, local_v6) {
        (IpAddr::V4(_), Some(v4), _) => Ok(v4),
        (IpAddr::V6(_), _, Some(v6)) => Ok(v6),
        (IpAddr::V4(_), None, _) => Err(std::io::Error::new(
            std::io::ErrorKind::AddrNotAvailable,
            "wireguard: no local-address for IPv4",
        )),
        (IpAddr::V6(_), _, None) => Err(std::io::Error::new(
            std::io::ErrorKind::AddrNotAvailable,
            "wireguard: no local-address for IPv6",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_cfg() -> WgConfig {
        // 随机但合法的 32 字节密钥；端点指向本机一个无人监听的 UDP 端口，不会真正握手成功。
        WgConfig {
            private_key: BASE64_STANDARD.encode([5u8; 32]),
            peer_public_key: BASE64_STANDARD.encode([9u8; 32]),
            server: "127.0.0.1".into(),
            server_port: 9,
            local_address: vec!["100.96.0.2/32".into()],
            reserved: Some(vec![1, 2, 3]),
            mtu: None,
            persistent_keepalive: None,
        }
    }

    /// 扫描会反复创建临时隧道：WgOutbound 被 drop 后，栈 poll task 与 wire task 必须退出，
    /// 否则每个候选端点都会永久残留两个 task + 一个 UDP socket，并持续向 Cloudflare 发保活。
    #[tokio::test]
    async fn dropping_outbound_stops_background_tasks() {
        let metrics = tokio::runtime::Handle::current().metrics();
        let baseline = metrics.num_alive_tasks();
        let out = WgOutbound::new(&dummy_cfg()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(metrics.num_alive_tasks() > baseline, "tunnel tasks should be running");
        drop(out);
        for _ in 0..40 {
            if metrics.num_alive_tasks() == baseline {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!(
            "tunnel tasks leaked after drop: {} alive, baseline {}",
            metrics.num_alive_tasks(),
            baseline
        );
    }
}
