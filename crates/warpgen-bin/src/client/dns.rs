//! DNS：UDP 上游解析器（A/AAAA + 缓存）与 53 端口劫持转发。
//!
//! 仅支持 UDP 明文上游（`1.1.1.1` / `8.8.8.8:53` 形式），够 tproxy/mixed
//! 场景使用；DoT/DoH 不在本 crate 范围。
//!
//! 上游与出站绑定：
//! - 直连出站的域名 → 直连 DNS（本地 socket 发查询）；
//! - warp 出站的域名 → 代理 DNS（查询经 WARP 隧道发出）；
//! - block 出站的域名（53 劫持收到查询时）→ 返回空 NOERROR 响应（`rcode://success` 语义）。

use crate::client::outbound::OutboundDialer;
use crate::client::Policy;
use anyhow::{Context, Result};
use rand::Rng;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{watch, Mutex};
use tokio::time::timeout;

const QUERY_TIMEOUT: Duration = Duration::from_secs(3);
/// 客户端场景简化 TTL：统一 120s。
const CACHE_TTL: Duration = Duration::from_secs(120);
const CACHE_MAX: usize = 1024;

/// 精简 DNS 解析器：UDP 上游轮询 + TTL 缓存。可选经某个出站（如 WARP 隧道）发查询。
pub struct DnsResolver {
    servers: Vec<SocketAddr>,
    cache: Mutex<HashMap<String, (IpAddr, Instant)>>,
    /// Some(dialer) 时所有查询经该出站发出（如 WARP 隧道）；None 时本地 socket 直发。
    via: Option<Arc<dyn OutboundDialer>>,
}

impl DnsResolver {
    /// `servers` 形如 `1.1.1.1` / `2606:4700:4700::1111` / `8.8.8.8:53`，缺省端口 53。
    /// 为空时使用系统解析器（tokio lookup_host）。
    pub fn new(servers: &[String]) -> Self {
        Self {
            servers: parse_servers(servers),
            cache: Mutex::new(HashMap::new()),
            via: None,
        }
    }

    /// 同 [`DnsResolver::new`]，但查询经指定出站发出（代理 DNS 走 WARP 隧道）。
    pub fn new_via(servers: &[String], dialer: Arc<dyn OutboundDialer>) -> Self {
        Self {
            servers: parse_servers(servers),
            cache: Mutex::new(HashMap::new()),
            via: Some(dialer),
        }
    }

    /// 已配置的上游地址（53 劫持转发用）。
    pub fn servers(&self) -> &[SocketAddr] {
        &self.servers
    }

    pub(crate) fn is_empty_upstream(&self) -> bool {
        self.servers.is_empty()
    }

    /// 解析域名 → 首个可用地址。IP 字面量直过；无上游时走系统解析。
    pub async fn resolve(&self, host: &str) -> Option<IpAddr> {
        let host = host.trim_matches(|c| c == '[' || c == ']');
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Some(ip);
        }

        {
            let cache = self.cache.lock().await;
            if let Some((ip, at)) = cache.get(host) {
                if at.elapsed() < CACHE_TTL {
                    return Some(*ip);
                }
            }
        }

        let ip = if self.servers.is_empty() {
            tokio::net::lookup_host((host, 0))
                .await
                .ok()
                .and_then(|mut it| it.next())
                .map(|a| a.ip())
        } else {
            match self.query_upstreams(host).await {
                Some(ip) => Some(ip),
                None => {
                    // 上游全部失败时回落系统解析器，避免配置了坏上游后无法出站。
                    tracing::debug!("dns: upstreams failed for {host}, falling back to system resolver");
                    tokio::net::lookup_host((host, 0))
                        .await
                        .ok()
                        .and_then(|mut it| it.next())
                        .map(|a| a.ip())
                }
            }
        };

        if let Some(ip) = ip {
            let mut cache = self.cache.lock().await;
            if cache.len() >= CACHE_MAX {
                cache.clear();
            }
            cache.insert(host.to_string(), (ip, Instant::now()));
        }
        ip
    }

    async fn query_upstreams(&self, host: &str) -> Option<IpAddr> {
        // 先 A 后 AAAA（地址族均衡交给调用方；v4 优先保证可达性）。
        for qtype in [1u16, 28] {
            for server in &self.servers {
                let result = match &self.via {
                    Some(dialer) => query_via_once(dialer, *server, host, qtype).await,
                    None => query_once(*server, host, qtype).await,
                };
                match result {
                    Ok(Some(ip)) => return Some(ip),
                    Ok(None) => continue,
                    Err(e) => tracing::debug!("dns query {host} @{server} type={qtype}: {e:#}"),
                }
            }
        }
        None
    }
}

fn parse_servers(servers: &[String]) -> Vec<SocketAddr> {
    let mut parsed = Vec::new();
    for s in servers {
        let s = s.trim();
        if s.is_empty() {
            continue;
        }
        let addr = if let Ok(ip) = s.parse::<IpAddr>() {
            SocketAddr::new(ip, 53)
        } else if let Ok(a) = s.parse::<SocketAddr>() {
            a
        } else if let Some((h, p)) = s.rsplit_once(':') {
            if let (Ok(ip), Ok(port)) = (h.trim_matches(|c| c == '[' || c == ']').parse::<IpAddr>(), p.parse::<u16>()) {
                SocketAddr::new(ip, port)
            } else {
                tracing::warn!("dns: skip bad upstream `{s}`");
                continue;
            }
        } else {
            tracing::warn!("dns: skip bad upstream `{s}`");
            continue;
        };
        parsed.push(addr);
    }
    parsed
}

// ── 报文构造 / 解析（最小实现）───────────────────────────────────────────────

fn build_query(host: &str, qtype: u16) -> Result<Vec<u8>> {
    let mut id = [0u8; 2];
    rand::thread_rng().fill(&mut id);
    let mut msg = Vec::with_capacity(64);
    msg.extend_from_slice(&id);
    msg.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]); // RD=1, QDCOUNT=1
    for label in host.trim_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            anyhow::bail!("bad dns label in `{host}`");
        }
        msg.push(label.len() as u8);
        msg.extend_from_slice(label.as_bytes());
    }
    msg.push(0);
    msg.extend_from_slice(&qtype.to_be_bytes());
    msg.extend_from_slice(&[0, 1]); // IN
    Ok(msg)
}

/// 从响应里抽第一个 A/AAAA 记录（跳过 CNAME，用指针/线性扫描答案段）。
fn parse_answer(msg: &[u8], qtype: u16) -> Option<IpAddr> {
    if msg.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([msg[4], msg[5]]);
    let ancount = u16::from_be_bytes([msg[6], msg[7]]);
    if ancount == 0 {
        return None;
    }
    let mut i = 12usize;
    // 问题段：跳过 QDCOUNT 个（名字 + 4 字节）。
    for _ in 0..qdcount {
        i = skip_name(msg, i)?;
        i += 4;
    }
    // 答案段：name + type/class/ttl/rdlength/rdata。
    for _ in 0..ancount {
        i = skip_name(msg, i)?;
        if i + 10 > msg.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([msg[i], msg[i + 1]]);
        let rdlength = u16::from_be_bytes([msg[i + 8], msg[i + 9]]) as usize;
        let rdata_start = i + 10;
        if rdata_start + rdlength > msg.len() {
            return None;
        }
        if rtype == qtype {
            let rdata = &msg[rdata_start..rdata_start + rdlength];
            if qtype == 1 && rdlength == 4 {
                return Some(IpAddr::V4(std::net::Ipv4Addr::new(
                    rdata[0], rdata[1], rdata[2], rdata[3],
                )));
            }
            if qtype == 28 && rdlength == 16 {
                let mut a = [0u8; 16];
                a.copy_from_slice(rdata);
                return Some(IpAddr::V6(std::net::Ipv6Addr::from(a)));
            }
        }
        i = rdata_start + rdlength;
    }
    None
}

/// 跳过一个（可能压缩的）域名；返回下一位置。
fn skip_name(msg: &[u8], mut i: usize) -> Option<usize> {
    let mut jumps = 0;
    loop {
        if i >= msg.len() {
            return None;
        }
        let len = msg[i];
        if len & 0xC0 == 0xC0 {
            // 压缩指针：2 字节，跳转一次即结束（只处理一次跳转足够跳过）。
            return Some(i + 2);
        }
        if len == 0 {
            return Some(i + 1);
        }
        i += 1 + len as usize;
        jumps += 1;
        if jumps > 64 {
            return None;
        }
    }
}

/// 从查询报文里抽第一个 question 的域名字符串（供劫持路由决策）。
fn parse_question_host(msg: &[u8]) -> Option<String> {
    if msg.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([msg[4], msg[5]]);
    if qdcount == 0 {
        return None;
    }
    let mut i = 12usize;
    let mut labels = Vec::new();
    loop {
        let len = *msg.get(i)? as usize;
        if len & 0xC0 == 0xC0 {
            break; // 压缩指针：域名到此为止（正常查询不该出现）。
        }
        if len == 0 {
            break;
        }
        if len > 63 {
            return None;
        }
        let s = msg.get(i + 1..i + 1 + len)?;
        labels.push(String::from_utf8_lossy(s).to_string());
        i += 1 + len;
    }
    (!labels.is_empty()).then(|| labels.join("."))
}

/// 第一个 question 的类型（1=A，28=AAAA）。
fn parse_question_qtype(msg: &[u8]) -> Option<u16> {
    if msg.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([msg[4], msg[5]]);
    if qdcount == 0 {
        return None;
    }
    let mut i = 12usize;
    loop {
        let len = *msg.get(i)? as usize;
        if len & 0xC0 == 0xC0 {
            break;
        }
        if len == 0 {
            break;
        }
        i += 1 + len;
    }
    i += 1; // 结尾 0
    if i + 2 > msg.len() {
        return None;
    }
    Some(u16::from_be_bytes([msg[i], msg[i + 1]]))
}

/// `rcode://success` 语义：复制原查询，置 QR + RA，RCODE=0，答案段为空。
fn build_empty_success(query: &[u8]) -> Vec<u8> {
    let mut out = query.to_vec();
    if out.len() >= 4 {
        out[2] |= 0x80; // QR = response
        out[3] = (out[3] & 0x7F) | 0x80; // RA = 1，RCODE 保持 0
    }
    out
}

/// 地址族 → 查询类型（A=1 / AAAA=28）。
fn ip_qtype(ip: &IpAddr) -> u16 {
    match ip {
        IpAddr::V4(_) => 1,
        IpAddr::V6(_) => 28,
    }
}

/// Fake-IP 应答：保留 header + question，追加一条 A/AAAA 记录指向假地址
fn build_fakeip_response(query: &[u8], ip: IpAddr) -> Vec<u8> {
    // 找到 question 段结束位置（域名 + 4 字节 type/class）。
    let end = {
        let mut i = 12usize;
        loop {
            match query.get(i) {
                None => return build_empty_success(query),
                Some(0) => {
                    i += 1;
                    break;
                }
                Some(len) if len & 0xC0 == 0xC0 => {
                    i += 2;
                    break;
                }
                Some(len) => i += 1 + *len as usize,
            }
        }
        i + 4
    };
    if end > query.len() {
        return build_empty_success(query);
    }
    let mut out = query[..end.min(query.len())].to_vec();
    if out.len() < 12 {
        return build_empty_success(query);
    }
    // QR + RA + RD，RCODE=0。
    out[2] |= 0x80;
    out[3] = (out[3] & 0x7F) | 0x80;
    out[5] = 1; // QDCOUNT = 1
    out[6] = 0;
    out[7] = 1; // ANCOUNT = 1
    out[8] = 0;
    out[9] = 0; // NSCOUNT = 0
    out[10] = 0;
    out[11] = 0; // ARCOUNT = 0

    let (rtype, rdata): (u16, Vec<u8>) = match ip {
        IpAddr::V4(v) => (1, v.octets().to_vec()),
        IpAddr::V6(v) => (28, v.octets().to_vec()),
    };
    out.extend_from_slice(&[0xC0, 0x0C]); // name 指针 → question
    out.extend_from_slice(&rtype.to_be_bytes());
    out.extend_from_slice(&[0, 1]); // class IN
    out.extend_from_slice(&60u32.to_be_bytes()); // TTL
    out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    out.extend_from_slice(&rdata);
    out
}

async fn query_once(server: SocketAddr, host: &str, qtype: u16) -> Result<Option<IpAddr>> {
    let query = build_query(host, qtype)?;
    let bind = if server.is_ipv4() {
        SocketAddr::from(([0, 0, 0, 0], 0))
    } else {
        SocketAddr::from(([0u16; 8], 0))
    };
    let sock = crate::client::sockopt::bind_udp(bind).await?;
    sock.connect(server).await?;
    sock.send(&query).await?;
    let mut buf = vec![0u8; 4096];
    let n = timeout(QUERY_TIMEOUT, sock.recv(&mut buf))
        .await
        .context("dns udp timeout")??;
    Ok(parse_answer(&buf[..n], qtype))
}

/// 经出站（如 WARP 隧道）向上游发一次查询。每个查询新建一个 UDP 会话。
async fn query_via_once(
    dialer: &Arc<dyn OutboundDialer>,
    server: SocketAddr,
    host: &str,
    qtype: u16,
) -> Result<Option<IpAddr>> {
    let query = build_query(host, qtype)?;
    let sess = dialer.dial_udp(None).await?;
    sess.send_to(&query, server, None).await?;
    let (resp, _) = timeout(QUERY_TIMEOUT, sess.recv_from())
        .await
        .context("dns udp timeout")??;
    Ok(parse_answer(&resp, qtype))
}

// ── 53 端口劫持转发 ──────────────────────────────────────────────────────────

/// 53 劫持依赖：上游与路由绑定。收到查询后按域名路由决策选路径：
/// direct → 直连 DNS；warp → Fake-IP（启用时分配假地址，查询经 WARP 隧道
/// 真实解析延迟到出站阶段）；block → 返回空 NOERROR 响应（`rcode://success` 语义）。
#[derive(Clone)]
pub struct DnsHijackDeps {
    pub router: Arc<crate::client::router::Router>,
    pub direct: Arc<DnsResolver>,
    pub warp: Arc<DnsResolver>,
    /// warp 上游查询的出站（经 WARP 隧道发查询）；None 时 warp 上游也走本地 socket。
    pub warp_dialer: Option<Arc<dyn OutboundDialer>>,
    /// Fake-IP 池（启用 fakeip 时）：warp 出站域名返回假地址。
    pub fakeip: Option<Arc<crate::client::fakeip::FakeIpPool>>,
}

/// UDP DNS 劫持：按路由决策转发原始查询（不解包重建，保真 EDNS）。
/// 单条 DNS 查询的劫持应答（UDP 劫持监听 / TCP 劫持 / tproxy 兜底共用）：
/// 按域名路由决策选路径 —— direct 转发直连上游；warp 优先 Fake-IP 应答
/// （按 qtype 选地址族），否则经 WARP 隧道转发；block 返回空 NOERROR。
pub(crate) async fn hijack_answer(deps: &DnsHijackDeps, default: Policy, query: &[u8]) -> Option<Vec<u8>> {
    let host = parse_question_host(query);
    let policy = match &host {
        Some(h) => deps.router.decide_domain(h).await.unwrap_or(default),
        None => default,
    };
    match policy {
        // block 出站：空 NOERROR（RCODE=0，无记录）。
        Policy::Block => Some(build_empty_success(query)),
        Policy::Direct => forward_first(deps.direct.servers(), query).await,
        Policy::Warp => {
            // Fake-IP：warp 出站域名返回假地址（按 qtype 选地址族）。
            let fake = match (&deps.fakeip, &host) {
                (Some(pool), Some(h)) => {
                    let qtype = parse_question_qtype(query);
                    let v6 = qtype == Some(28);
                    pool.allocate(h, v6).map(|ip| (ip, qtype))
                }
                _ => None,
            };
            match fake {
                // AAAA 查询但没有 v6 池：返回空 NOERROR，客户端回落 A。
                Some((ip, Some(qt))) if qt == ip_qtype(&ip) => {
                    Some(build_fakeip_response(query, ip))
                }
                Some((_, Some(_))) => Some(build_empty_success(query)),
                Some((ip, None)) => Some(build_fakeip_response(query, ip)),
                None => match &deps.warp_dialer {
                    Some(dialer) => forward_via_first(dialer, deps.warp.servers(), query).await,
                    None => forward_first(deps.warp.servers(), query).await,
                },
            }
        }
    }
}

/// UDP DNS 劫持监听：按路由决策转发原始查询（不解包重建，保真 EDNS）。
pub async fn run_hijack_udp(
    bind: SocketAddr,
    deps: DnsHijackDeps,
    mut shutdown: watch::Receiver<bool>,
) -> Result<()> {
    if deps.direct.is_empty_upstream() && deps.warp.is_empty_upstream() {
        anyhow::bail!("dns hijack requires at least one dns upstream (direct or warp)");
    }
    let sock = Arc::new(tokio::net::UdpSocket::bind(bind).await?);
    tracing::info!("dns hijack udp listening on {bind}");

    let default = deps.router.default();
    let mut buf = vec![0u8; 65535];
    loop {
        tokio::select! {
            _ = shutdown.changed() => return Ok(()),
            r = sock.recv_from(&mut buf) => {
                let (n, peer) = match r {
                    Ok(v) => v,
                    Err(e) => {
                        tracing::debug!("dns hijack recv: {e}");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                let payload = buf[..n].to_vec();
                let sock2 = sock.clone();
                let deps2 = deps.clone();
                tokio::spawn(async move {
                    if let Some(resp) = hijack_answer(&deps2, default, &payload).await {
                        let _ = sock2.send_to(&resp, peer).await;
                    }
                });
            }
        }
    }
}

/// TCP DNS 劫持监听（nft 把 TCP 53 一并 redirect 进来；RFC 1035 §4.2.2
/// 2 字节长度前缀帧）。每连接一个 task，连接内可承载多条查询。
pub async fn run_hijack_tcp(
    bind: SocketAddr,
    deps: DnsHijackDeps,
    mut shutdown: watch::Receiver<bool>,
) -> Result<()> {
    if deps.direct.is_empty_upstream() && deps.warp.is_empty_upstream() {
        anyhow::bail!("dns hijack requires at least one dns upstream (direct or warp)");
    }
    let listener = TcpListener::bind(bind).await?;
    tracing::info!("dns hijack tcp listening on {bind}");
    let default = deps.router.default();
    loop {
        tokio::select! {
            _ = shutdown.changed() => return Ok(()),
            r = listener.accept() => {
                let (mut stream, _peer) = match r {
                    Ok(v) => v,
                    Err(e) => {
                        tracing::debug!("dns hijack tcp accept: {e}");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                let deps2 = deps.clone();
                tokio::spawn(async move {
                    loop {
                        // 读取 2 字节长度前缀 + 查询报文。
                        let mut len_buf = [0u8; 2];
                        if stream.read_exact(&mut len_buf).await.is_err() {
                            return; // EOF / 连接错误
                        }
                        let len = u16::from_be_bytes(len_buf) as usize;
                        if len == 0 {
                            return;
                        }
                        let mut query = vec![0u8; len];
                        if stream.read_exact(&mut query).await.is_err() {
                            return;
                        }
                        match hijack_answer(&deps2, default, &query).await {
                            Some(resp) => {
                                let frame = (resp.len() as u16).to_be_bytes();
                                if stream.write_all(&frame).await.is_err()
                                    || stream.write_all(&resp).await.is_err()
                                {
                                    return;
                                }
                            }
                            None => return, // 上游全失败：断开让客户端重试
                        }
                    }
                });
            }
        }
    }
}

/// 依次尝试每个上游，取首个成功转发的响应。
async fn forward_first(servers: &[SocketAddr], query: &[u8]) -> Option<Vec<u8>> {
    for server in servers {
        if let Ok(resp) = forward_once(*server, query).await {
            return Some(resp);
        }
    }
    None
}

/// 经出站依次尝试每个上游（代理 DNS 查询走 WARP 隧道）。
async fn forward_via_first(
    dialer: &Arc<dyn OutboundDialer>,
    servers: &[SocketAddr],
    query: &[u8],
) -> Option<Vec<u8>> {
    for server in servers {
        let attempt = async {
            let sess = dialer.dial_udp(None).await?;
            sess.send_to(query, *server, None).await?;
            let (resp, _) = timeout(QUERY_TIMEOUT, sess.recv_from()).await??;
            Ok::<Vec<u8>, anyhow::Error>(resp)
        };
        if let Ok(resp) = attempt.await {
            return Some(resp);
        }
    }
    None
}

async fn forward_once(server: SocketAddr, query: &[u8]) -> Result<Vec<u8>> {
    let bind = if server.is_ipv4() {
        SocketAddr::from(([0, 0, 0, 0], 0))
    } else {
        SocketAddr::from(([0u16; 8], 0))
    };
    let sock = crate::client::sockopt::bind_udp(bind).await?;
    sock.connect(server).await?;
    sock.send(query).await?;
    let mut buf = vec![0u8; 65535];
    let n = timeout(QUERY_TIMEOUT, sock.recv(&mut buf))
        .await
        .context("dns forward timeout")??;
    Ok(buf[..n].to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 本地 mock 上游 + UDP/TCP 劫持往返：劫持监听把查询原样转发给 mock
    /// 上游并回写应答（UDP send_to；TCP 2 字节长度帧）。
    #[tokio::test]
    async fn hijack_udp_and_tcp_roundtrip() {
        // mock DNS 上游：置 QR + RA 原样回显。
        let upstream = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let up_addr = upstream.local_addr().unwrap();
        let up2 = upstream.clone();
        tokio::spawn(async move {
            let mut b = vec![0u8; 65535];
            loop {
                if let Ok((n, peer)) = up2.recv_from(&mut b).await {
                    let mut r = b[..n].to_vec();
                    r[2] |= 0x80;
                    r[3] |= 0x80;
                    let _ = up2.send_to(&r, peer).await;
                }
            }
        });

        let deps = DnsHijackDeps {
            router: Arc::new(crate::client::router::Router::new(&[], None, Policy::Direct).unwrap()),
            direct: Arc::new(DnsResolver::new(&[up_addr.to_string()])),
            warp: Arc::new(DnsResolver::new(&[])),
            warp_dialer: None,
            fakeip: None,
        };

        let query = build_query("hijack.test", 1).unwrap();

        // UDP 劫持
        let (udp_tx, mut udp_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
        let udp_query = query.clone();
        tokio::spawn(async move {
            let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            sock.send_to(&udp_query, "127.0.0.1:35353").await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = sock.recv(&mut buf).await.unwrap();
            let _ = udp_tx.send(buf[..n].to_vec()).await;
        });
        let deps_udp = deps.clone();
        tokio::spawn(async move {
            let _ = run_hijack_udp(
                "127.0.0.1:35353".parse().unwrap(),
                deps_udp,
                tokio::sync::watch::channel(false).1,
            )
            .await;
        });
        let resp = tokio::time::timeout(std::time::Duration::from_secs(3), udp_rx.recv())
            .await
            .expect("udp hijack reply timeout")
            .expect("udp hijack reply empty");
        assert_eq!(resp[3] & 0x80, 0x80, "QR must be set");
        assert_eq!(&resp[0..2], &query[0..2], "transaction id preserved");

        // TCP 劫持（DNS over TCP）
        let deps_tcp = deps.clone();
        tokio::spawn(async move {
            let _ = run_hijack_tcp(
                "127.0.0.1:35354".parse().unwrap(),
                deps_tcp,
                tokio::sync::watch::channel(false).1,
            )
            .await;
        });
        // 等监听就绪
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let mut stream = tokio::net::TcpStream::connect("127.0.0.1:35354").await.unwrap();
        stream.write_all(&(query.len() as u16).to_be_bytes()).await.unwrap();
        stream.write_all(&query).await.unwrap();
        let mut len_buf = [0u8; 2];
        stream.read_exact(&mut len_buf).await.expect("tcp hijack reply timeout");
        let n = u16::from_be_bytes(len_buf) as usize;
        let mut resp = vec![0u8; n];
        stream.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp[3] & 0x80, 0x80, "QR must be set");
        assert_eq!(&resp[0..2], &query[0..2], "transaction id preserved");
    }


    #[test]
    fn query_roundtrip_shape() {
        let q = build_query("example.com", 1).unwrap();
        assert_eq!(&q[2..4], &[0x01, 0x00]); // RD set
        // name ends with 0, then type/class
        let tail = &q[q.len() - 4..];
        assert_eq!(tail, &[0, 1, 0, 1]);
    }

    #[test]
    fn question_host_extraction() {
        let q = build_query("www.example.com", 1).unwrap();
        assert_eq!(parse_question_host(&q).as_deref(), Some("www.example.com"));
        let mut no_question = vec![0u8; 12];
        no_question[4..6].copy_from_slice(&0u16.to_be_bytes());
        assert_eq!(parse_question_host(&no_question), None);
    }

    #[test]
    fn empty_success_preserves_question_and_sets_qr() {
        let q = build_query("ads.example.com", 1).unwrap();
        let resp = build_empty_success(&q);
        assert_eq!(resp.len(), q.len());
        assert_ne!(resp[2] & 0x80, 0); // QR
        assert_ne!(resp[3] & 0x80, 0); // RA
        assert_eq!(resp[3] & 0x0F, 0); // RCODE = 0
        assert_eq!(&resp[6..8], &[0, 0]); // ANCOUNT = 0
        assert_eq!(parse_question_host(&resp).as_deref(), Some("ads.example.com"));
    }

    #[test]
    fn parse_simple_answer() {
        // 手搓一个最小响应：header + 1 question + 1 A answer（无压缩）。
        let mut msg = vec![0u8; 12];
        msg[4..6].copy_from_slice(&1u16.to_be_bytes()); // qd=1
        msg[6..8].copy_from_slice(&1u16.to_be_bytes()); // an=1
        // question: example.com A IN
        msg.extend_from_slice(&[7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0]);
        msg.extend_from_slice(&[0, 1, 0, 1]);
        // answer: same name, type A, class IN, ttl, rd=4
        msg.extend_from_slice(&[7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0]);
        msg.extend_from_slice(&[0, 1, 0, 1]);
        msg.extend_from_slice(&[0, 0, 0, 60]);
        msg.extend_from_slice(&[0, 4]);
        msg.extend_from_slice(&[1, 2, 3, 4]);
        assert_eq!(
            parse_answer(&msg, 1),
            Some("1.2.3.4".parse::<IpAddr>().unwrap())
        );
    }

    #[test]
    fn parse_compressed_answer() {
        // 压缩指针答案：answer name 用 0xC00C 指向 question 名。
        let mut msg = vec![0u8; 12];
        msg[4..6].copy_from_slice(&1u16.to_be_bytes());
        msg[6..8].copy_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&[1, b'a', 0]);
        msg.extend_from_slice(&[0, 1, 0, 1]);
        msg.extend_from_slice(&[0xC0, 0x0C]);
        msg.extend_from_slice(&[0, 28, 0, 1]);
        msg.extend_from_slice(&[0, 0, 0, 60]);
        msg.extend_from_slice(&[0, 16]);
        msg.extend_from_slice(&[0u8; 16]);
        let got = parse_answer(&msg, 28).expect("parse AAAA");
        assert!(matches!(got, IpAddr::V6(_)));
    }

    #[test]
    fn fakeip_response_v4() {
        let q = build_query("example.com", 1).unwrap();
        let ip: IpAddr = "198.18.0.1".parse().unwrap();
        let resp = build_fakeip_response(&q, ip);
        assert_eq!(parse_question_host(&resp).as_deref(), Some("example.com"));
        assert_ne!(resp[2] & 0x80, 0); // QR
        assert_eq!(parse_answer(&resp, 1), Some(ip));
        assert_eq!(parse_answer(&resp, 28), None); // 没有 AAAA
    }

    #[test]
    fn fakeip_response_v6() {
        let q = build_query("example.com", 28).unwrap();
        let ip: IpAddr = "fc00::1".parse().unwrap();
        let resp = build_fakeip_response(&q, ip);
        assert_eq!(parse_question_host(&resp).as_deref(), Some("example.com"));
        assert_eq!(parse_answer(&resp, 28), Some(ip));
    }

    #[test]
    fn question_qtype_extraction() {
        assert_eq!(parse_question_qtype(&build_query("a.com", 1).unwrap()), Some(1));
        assert_eq!(parse_question_qtype(&build_query("a.com", 28).unwrap()), Some(28));
        assert_eq!(parse_question_qtype(&[0u8; 12]), None);
    }

    #[test]
    fn ip_qtype_mapping() {
        assert_eq!(ip_qtype(&"1.2.3.4".parse().unwrap()), 1);
        assert_eq!(ip_qtype(&"::1".parse().unwrap()), 28);
    }
}
