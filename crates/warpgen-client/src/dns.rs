//! DNS：UDP 上游解析器（A/AAAA + 缓存）与 53 端口劫持转发。
//!
//! 仅支持 UDP 明文上游（`1.1.1.1` / `8.8.8.8:53` 形式），够 tproxy/mixed
//! 场景使用；DoT/DoH 不在本 crate 范围。

use anyhow::{Context, Result};
use rand::Rng;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{watch, Mutex};
use tokio::time::timeout;

const QUERY_TIMEOUT: Duration = Duration::from_secs(3);
/// 客户端场景简化 TTL：统一 120s。
const CACHE_TTL: Duration = Duration::from_secs(120);
const CACHE_MAX: usize = 1024;

/// 精简 DNS 解析器：UDP 上游轮询 + TTL 缓存。
pub struct DnsResolver {
    servers: Vec<SocketAddr>,
    cache: Mutex<HashMap<String, (IpAddr, Instant)>>,
}

impl DnsResolver {
    /// `servers` 形如 `1.1.1.1` / `2606:4700:4700::1111` / `8.8.8.8:53`，缺省端口 53。
    /// 为空时使用系统解析器（tokio lookup_host）。
    pub fn new(servers: &[String]) -> Self {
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
        Self {
            servers: parsed,
            cache: Mutex::new(HashMap::new()),
        }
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
                match query_once(*server, host, qtype).await {
                    Ok(Some(ip)) => return Some(ip),
                    Ok(None) => continue,
                    Err(e) => tracing::debug!("dns query {host} @{server} type={qtype}: {e:#}"),
                }
            }
        }
        None
    }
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

async fn query_once(server: SocketAddr, host: &str, qtype: u16) -> Result<Option<IpAddr>> {
    let query = build_query(host, qtype)?;
    let bind = if server.is_ipv4() {
        SocketAddr::from(([0, 0, 0, 0], 0))
    } else {
        SocketAddr::from(([0u16; 8], 0))
    };
    let sock = tokio::net::UdpSocket::bind(bind).await?;
    sock.connect(server).await?;
    sock.send(&query).await?;
    let mut buf = vec![0u8; 4096];
    let n = timeout(QUERY_TIMEOUT, sock.recv(&mut buf))
        .await
        .context("dns udp timeout")??;
    Ok(parse_answer(&buf[..n], qtype))
}

// ── 53 端口劫持转发 ──────────────────────────────────────────────────────────

/// UDP DNS 转发：收到原始查询原样发上游，把响应原样回给客户端。
///（不解包重建，保真 EDNS；上游按 `dns_servers`，为空时用系统解析无法转发，
/// 因此无上游时直接报错。）
pub async fn run_hijack_udp(
    bind: SocketAddr,
    resolver: Arc<DnsResolver>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<()> {
    if resolver.servers.is_empty() {
        anyhow::bail!("dns hijack requires dns_servers");
    }
    let sock = tokio::net::UdpSocket::bind(bind).await?;
    let sock = Arc::new(sock);
    tracing::info!("dns hijack udp listening on {bind}");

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
                let resolver2 = resolver.clone();
                tokio::spawn(async move {
                    let mut reply = None;
                    for server in &resolver2.servers {
                        if let Ok(resp) = forward_once(*server, &payload).await {
                            reply = Some(resp);
                            break;
                        }
                    }
                    if let Some(resp) = reply {
                        let _ = sock2.send_to(&resp, peer).await;
                    }
                });
            }
        }
    }
}

async fn forward_once(server: SocketAddr, query: &[u8]) -> Result<Vec<u8>> {
    let bind = if server.is_ipv4() {
        SocketAddr::from(([0, 0, 0, 0], 0))
    } else {
        SocketAddr::from(([0u16; 8], 0))
    };
    let sock = tokio::net::UdpSocket::bind(bind).await?;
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

    #[test]
    fn query_roundtrip_shape() {
        let q = build_query("example.com", 1).unwrap();
        assert_eq!(&q[2..4], &[0x01, 0x00]); // RD set
        // name ends with 0, then type/class
        let tail = &q[q.len() - 4..];
        assert_eq!(tail, &[0, 1, 0, 1]);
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
}
