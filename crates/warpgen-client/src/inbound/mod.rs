//! 入站：mixed（HTTP CONNECT + SOCKS4/4a/5，TCP + UDP ASSOCIATE）与
//! Linux tproxy（TCP SO_ORIGINAL_DST + UDP IP_RECVORIGDSTADDR + raw socket 回源）。

pub mod mixed;
#[cfg(target_os = "linux")]
pub mod tproxy;

#[cfg(target_os = "linux")]
pub use tproxy::run_tproxy;
pub use mixed::run_mixed;

use crate::outbound::OutboundManager;
use crate::router::Router;
use anyhow::Result;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

/// 域名 / IP 解析：IP 字面量直过；有 DNS 上游走本 resolver，否则系统解析。
pub async fn resolve_or_ip(
    dns: &Arc<crate::dns::DnsResolver>,
    host: &str,
    port: u16,
    known_ip: Option<IpAddr>,
) -> Result<SocketAddr> {
    if let Some(ip) = known_ip {
        return Ok(SocketAddr::new(ip, port));
    }
    let host = host.trim_matches(|c| c == '[' || c == ']');
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    let ip = dns
        .resolve(host)
        .await
        .ok_or_else(|| anyhow::anyhow!("resolve failed for {host}"))?;
    Ok(SocketAddr::new(ip, port))
}

/// 入站共享上下文。
#[derive(Clone)]
pub struct Ctx {
    pub manager: Arc<OutboundManager>,
    pub router: Arc<Router>,
    pub dns: Arc<crate::dns::DnsResolver>,
    /// 协议嗅探开关（TLS SNI / HTTP Host / QUIC SNI）。
    pub sniff: bool,
}

/// TCP 首包嗅探（200ms 内 peek，失败/超时返回 None）。
pub async fn peek_sniff_tcp(stream: &mut tokio::net::TcpStream, sniff: bool) -> Option<String> {
    if !sniff {
        return None;
    }
    let mut buf = vec![0u8; 2048];
    let n = tokio::time::timeout(std::time::Duration::from_millis(200), stream.peek(&mut buf))
        .await
        .ok()?
        .ok()?;
    crate::sniff::sniff_tcp_ex(&buf[..n], true, false).domain
}

/// 非 Linux 平台的 tproxy 占位：直接报错。
#[cfg(not(target_os = "linux"))]
pub async fn run_tproxy(
    bind: std::net::SocketAddr,
    _ctx: Ctx,
    _shutdown: tokio::sync::watch::Receiver<bool>,
) -> Result<()> {
    anyhow::bail!("tproxy inbound is only available on Linux (bind {bind})")
}
