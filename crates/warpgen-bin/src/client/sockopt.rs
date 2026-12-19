//! 出站 socket 统一创建 + SO_MARK 打标（参考 ant 的 `app/sockopt.rs`）。
//!
//! 进程自身的所有出站流量（direct 出站、DNS 上游查询、隧道 endpoint）统一
//! 经由本模块创建 socket：全局 [`fwmark`] 非 0 时，socket 在 bind / connect
//! 之前打上 `SO_MARK`。这样 ip-auto-route 的 mark 防回环（nft output 链
//! `meta mark == SO_MARK` 放行）才能生效；cgroup / gid 防回环下打标同样
//! 无害（SO_MARK 默认 255，落在劫持 fwmark 位窗 0x80/0xff 之外），并兜底
//! apply 时 cgroup 不可用自动降级 mark 的场景。
//!
//! **顺序约束**：[`set_fwmark`] 必须在任何出站 socket 创建之前调用——
//! SO_MARK 影响策略路由的初始路由查找，晚了就可能出现首包回环。

use anyhow::{Context, Result};
use socket2::{Domain, Socket, Type};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use tokio::net::{TcpStream, UdpSocket};

static MARK: AtomicU32 = AtomicU32::new(0);

/// 设置全局出站 fwmark（0 = 不打标）。必须在任何出站 socket 创建前调用。
pub fn set_fwmark(mark: u32) {
    MARK.store(mark, Ordering::Relaxed);
    if mark != 0 {
        tracing::info!("outbound fwmark={mark:#x}");
    }
}

/// 当前全局出站 fwmark。
pub fn fwmark() -> u32 {
    MARK.load(Ordering::Relaxed)
}

/// 当前 fwmark 非 0 时的取值（供隧道出站透传，如 wg / masque endpoint）。
pub fn fwmark_nonzero() -> Option<u32> {
    let m = fwmark();
    (m != 0).then_some(m)
}

/// bind / connect 之前打 SO_MARK。非 Linux 平台为 no-op。
fn apply_mark(sock: &Socket) {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let mark = fwmark();
        if mark != 0 {
            if let Err(e) = sock.set_mark(mark) {
                tracing::warn!("SO_MARK {mark}: {e}");
            }
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let _ = sock;
}

/// 创建出站 TCP 连接：先打 SO_MARK，再非阻塞 connect 并等待完成。
pub async fn connect_tcp(addr: SocketAddr) -> Result<TcpStream> {
    let domain = if addr.is_ipv4() { Domain::IPV4 } else { Domain::IPV6 };
    let sock = Socket::new(domain, Type::STREAM, None).context("tcp socket")?;
    apply_mark(&sock);
    sock.set_nonblocking(true)?;
    match sock.connect(&addr.into()) {
        Ok(()) => {}
        // 非阻塞 connect 的正常路径：EINPROGRESS，用 writable().await 等完成。
        // Windows 的非阻塞 connect 返回 WSAEWOULDBLOCK（ErrorKind::WouldBlock）。
        Err(e) if e.raw_os_error() == Some(libc::EINPROGRESS) || e.kind() == std::io::ErrorKind::WouldBlock => {}
        Err(e) => return Err(e).with_context(|| format!("tcp connect {addr}")),
    }
    let stream = TcpStream::from_std(sock.into())?;
    stream.writable().await?;
    if let Some(e) = stream.take_error()? {
        return Err(e).with_context(|| format!("tcp connect {addr}"));
    }
    Ok(stream)
}

/// 创建出站 UDP socket：先打 SO_MARK，再 bind。
pub async fn bind_udp(bind: SocketAddr) -> Result<UdpSocket> {
    let domain = if bind.is_ipv4() { Domain::IPV4 } else { Domain::IPV6 };
    let sock = Socket::new(domain, Type::DGRAM, None).context("udp socket")?;
    apply_mark(&sock);
    sock.set_nonblocking(true)?;
    sock.bind(&bind.into()).with_context(|| format!("udp bind {bind}"))?;
    Ok(UdpSocket::from_std(sock.into())?)
}

// ── 监听助手（ant `sockopt.rs` 同款语义） ────────────────────────────────────

/// `::` 通配 = 双栈（IPV6_V6ONLY=0）。
pub fn is_dual_stack(addr: &SocketAddr) -> bool {
    matches!(addr, SocketAddr::V6(a) if a.ip().is_unspecified())
}

/// IPv4-mapped IPv6（`::ffff:a.b.c.d`，双栈 socket 上常见）归一化为 v4。
pub fn canonical(addr: SocketAddr) -> SocketAddr {
    if let SocketAddr::V6(a) = addr {
        if let Some(v4) = a.ip().to_ipv4_mapped() {
            return SocketAddr::new(v4.into(), a.port());
        }
    }
    addr
}

/// 双栈地址在 IPv6 不可用时的 `0.0.0.0` 回退。
pub fn v4_fallback(addr: &SocketAddr) -> Option<SocketAddr> {
    is_dual_stack(addr).then(|| SocketAddr::from(([0, 0, 0, 0], addr.port())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fwmark_toggle() {
        assert_eq!(fwmark(), 0);
        assert_eq!(fwmark_nonzero(), None);
        set_fwmark(0xff);
        assert_eq!(fwmark(), 0xff);
        assert_eq!(fwmark_nonzero(), Some(0xff));
        set_fwmark(0);
        assert_eq!(fwmark(), 0);
    }

    #[tokio::test]
    async fn bind_udp_loopback() {
        let s = bind_udp("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let local = s.local_addr().unwrap();
        assert!(local.port() != 0);
    }
}
