//! Linux TProxy TCP + UDP 入站（IPv4 + IPv6）。
//!
//! TCP：`IP_TRANSPARENT` 监听 + `SO_ORIGINAL_DST` 取真实目的地址；
//! UDP：`IP_RECVORIGDSTADDR` 取原目的地址 + raw socket（`IP_HDRINCL`，
//! etherparse 构包）以原目的地址为源伪造回包。
//! 需要 `CAP_NET_ADMIN` / `CAP_NET_RAW`，并配合 iptables/nftables 的
//! TPROXY 规则把流量转进来。

use super::{dns_hijack_deps, Ctx};
use crate::client::dns::hijack_answer;
use crate::client::outbound::relay;
use crate::client::sockopt;
use crate::client::Policy;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use anyhow::{Context, Result};
use etherparse::PacketBuilder;
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::HashMap;
use std::io;
use std::net::{SocketAddr, TcpListener as StdTcpListener, UdpSocket as StdUdpSocket};
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, watch, Mutex};

const UDP_IDLE: Duration = Duration::from_secs(60);

pub async fn run_tproxy(bind: SocketAddr, ctx: Ctx, shutdown: watch::Receiver<bool>) -> Result<()> {
    let tcp_ctx = ctx.clone();
    let tcp_shutdown = shutdown.clone();
    let tcp = tokio::spawn(async move {
        if let Err(e) = run_tcp(bind, tcp_ctx, tcp_shutdown).await {
            tracing::error!("tproxy tcp: {e:#}");
        }
    });
    let udp_ctx = ctx.clone();
    let udp_shutdown = shutdown;
    let udp = tokio::spawn(async move {
        if let Err(e) = run_udp(bind, udp_ctx, udp_shutdown).await {
            tracing::error!("tproxy udp: {e:#}");
        }
    });
    let _ = tokio::join!(tcp, udp);
    Ok(())
}

// ── TCP ──────────────────────────────────────────────────────────────────────

async fn run_tcp(bind: SocketAddr, ctx: Ctx, mut shutdown: watch::Receiver<bool>) -> Result<()> {
    // `::` 双栈在 IPv6 不可用时回退 0.0.0.0（ant 同款）。
    let std_listener = match bind_tproxy_tcp(bind) {
        Ok(l) => l,
        Err(e) => match sockopt::v4_fallback(&bind) {
            Some(v4) => {
                tracing::warn!("tproxy tcp bind {bind}: {e}; falling back to {v4}");
                bind_tproxy_tcp(v4)?
            }
            None => return Err(e),
        },
    };
    let listener = TcpListener::from_std(std_listener)?;
    tracing::info!("tproxy TCP listening on {bind}");
    loop {
        tokio::select! {
            _ = shutdown.changed() => return Ok(()),
            r = listener.accept() => {
                let (stream, peer) = match r {
                    Ok((s, p)) => (s, sockopt::canonical(p)),
                    Err(e) => {
                        tracing::warn!("tproxy accept: {e}");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                };
                let ctx = ctx.clone();
                tokio::spawn(async move {
                    if let Err(e) = handle_tcp(stream, peer, ctx).await {
                        tracing::debug!("tproxy tcp {peer}: {e:#}");
                    }
                });
            }
        }
    }
}

fn bind_tproxy_tcp(addr: SocketAddr) -> Result<StdTcpListener> {
    let domain = if addr.is_ipv4() { Domain::IPV4 } else { Domain::IPV6 };
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    socket.set_reuse_address(true)?;
    if addr.is_ipv6() {
        let dual = sockopt::is_dual_stack(&addr);
        // `::` = 单个双栈 socket 同时服务 v4/v6；显式 only_v6，不依赖内核默认。
        socket.set_only_v6(!dual)?;
        set_ip_transparent_v6(socket.as_raw_fd())?;
        if dual {
            set_ip_transparent_v4(socket.as_raw_fd())?;
        }
    } else {
        set_ip_transparent_v4(socket.as_raw_fd())?;
    }
    socket.bind(&addr.into())?;
    socket.listen(1024)?;
    let std_listener: StdTcpListener = socket.into();
    std_listener.set_nonblocking(true)?;
    Ok(std_listener)
}

async fn handle_tcp(mut stream: TcpStream, peer: SocketAddr, ctx: Ctx) -> Result<()> {
    stream.set_nodelay(true)?;
    // 透明代理场景 local_addr 即原目的地址；兼容 REDIRECT 时回退 SO_ORIGINAL_DST。
    let dest = stream
        .local_addr()
        .ok()
        .map(sockopt::canonical)
        .filter(|a| a.port() != 0)
        .or_else(|| {
            if peer.is_ipv4() {
                original_dst_tcp_v4(stream.as_raw_fd())
            } else {
                original_dst_tcp_v6(stream.as_raw_fd())
            }
        })
        .unwrap_or(peer);
    tracing::debug!("tproxy tcp {} -> {}", peer, dest);

    // 53 端口兜底劫持（nft dns_hijack 未配置时生效，对齐 ant hijack_dns_tcp）：
    // DNS-over-TCP 直接本地应答，不经代理出站。
    if dest.port() == 53 {
        if let Some(deps) = dns_hijack_deps(&ctx) {
            tracing::debug!("tproxy tcp hijack dns {peer} -> {dest}");
            let default = deps.router.default();
            return hijack_dns_tcp(stream, deps, default).await;
        }
    }

    // Fake-IP 目标：反查域名，强制 warp 出站（真实 IP 经代理 DNS 解析）。
    // 先判断 fakeip 再嗅探：命中时域名已知，不必等首包（避免服务端先发的协议白等 200ms）。
    let fakeip_hit = ctx
        .fakeip
        .as_ref()
        .map(|p| p.contains(dest.ip().to_canonical()))
        .unwrap_or(false);
    let domain;
    let dest = if fakeip_hit {
        match super::resolve_fakeip(&ctx, dest).await {
            Some((real, d)) => {
                domain = Some(d);
                real
            }
            None => {
                // 假地址无映射或代理 DNS 解析失败：拒绝，不拨号到假地址（黑洞，只能等超时）。
                tracing::debug!("tproxy tcp fakeip {dest} unresolved, reject");
                return Ok(());
            }
        }
    } else {
        // 目标是 IP：嗅探首包拿域名（TLS SNI / HTTP Host）参与分流。
        domain = super::peek_sniff_tcp(&mut stream, ctx.sniff).await;
        if let Some(d) = &domain {
            tracing::debug!("tproxy tcp sniff {dest} -> {d}");
        }
        dest
    };
    let policy = if fakeip_hit {
        Policy::Warp
    } else {
        ctx.router
            .decide(domain.as_deref(), dest.ip().to_canonical())
            .await
    };
    if policy == Policy::Block {
        tracing::debug!("tproxy tcp block {dest} ({:?})", domain);
        return Ok(());
    }
    let remote = ctx
        .manager
        .dial_tcp(policy, dest, domain.as_deref())
        .await
        .with_context(|| format!("dial tcp {dest}"))?;
    relay(Box::new(stream), remote).await?;
    Ok(())
}

/// TCP DNS 劫持（RFC 1035 §4.2.2：2 字节长度前缀帧，连接内多条查询）。
async fn hijack_dns_tcp(
    mut stream: TcpStream,
    deps: crate::client::dns::DnsHijackDeps,
    default: Policy,
) -> Result<()> {
    loop {
        let mut len_buf = [0u8; 2];
        match stream.read_exact(&mut len_buf).await {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => return Err(e.into()),
        }
        let len = u16::from_be_bytes(len_buf) as usize;
        if len == 0 {
            anyhow::bail!("bad dns tcp length 0");
        }
        let mut query = vec![0u8; len];
        stream.read_exact(&mut query).await?;
        match hijack_answer(&deps, default, &query).await {
            Some(resp) => {
                stream.write_all(&(resp.len() as u16).to_be_bytes()).await?;
                stream.write_all(&resp).await?;
            }
            None => anyhow::bail!("dns upstream failed"),
        }
    }
}

// ── UDP ──────────────────────────────────────────────────────────────────────

type UdpNatKey = (SocketAddr, SocketAddr);

async fn run_udp(bind: SocketAddr, ctx: Ctx, mut shutdown: watch::Receiver<bool>) -> Result<()> {
    let (sock, bind) = match bind_tproxy_udp(bind) {
        Ok(s) => (s, bind),
        Err(e) => match sockopt::v4_fallback(&bind) {
            Some(v4) => {
                tracing::warn!("tproxy udp bind {bind}: {e}; falling back to {v4}");
                (bind_tproxy_udp(v4)?, v4)
            }
            None => return Err(e),
        },
    };
    let sock = Arc::new(sock);
    let raw = Arc::new(RawSockets::new(bind).context("create raw socket (need CAP_NET_RAW)")?);
    tracing::info!("tproxy UDP listening on {bind}");

    let nat: Arc<Mutex<HashMap<UdpNatKey, mpsc::Sender<Vec<u8>>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let mut buf = vec![0u8; 65535];

    loop {
        let (n, peer, dest) = tokio::select! {
            _ = shutdown.changed() => return Ok(()),
            r = recv_tproxy_udp(&sock, &mut buf) => match r {
                Ok((n, p, d)) => (n, sockopt::canonical(p), sockopt::canonical(d)),
                Err(e) => {
                    tracing::debug!("tproxy udp recv: {e:#}");
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    continue;
                }
            },
        };
        let data = buf[..n].to_vec();

        if dest.ip().is_multicast()
            || matches!(dest.ip(), std::net::IpAddr::V4(ip) if ip.is_broadcast())
        {
            continue;
        }

        let key = (peer, dest);
        let mut map = nat.lock().await;
        if let Some(tx) = map.get(&key) {
            match tx.try_send(data) {
                Ok(()) => continue,
                Err(mpsc::error::TrySendError::Full(_)) => continue,
                Err(mpsc::error::TrySendError::Closed(d)) => {
                    map.remove(&key);
                    let (tx, rx) = mpsc::channel::<Vec<u8>>(64);
                    let _ = tx.try_send(d);
                    map.insert(key, tx);
                    drop(map);
                    spawn_udp_session(raw.clone(), ctx.clone(), nat.clone(), peer, dest, rx);
                    continue;
                }
            }
        }

        let (tx, rx) = mpsc::channel::<Vec<u8>>(64);
        let _ = tx.try_send(data);
        map.insert(key, tx);
        drop(map);
        spawn_udp_session(raw.clone(), ctx.clone(), nat.clone(), peer, dest, rx);
    }
}

fn spawn_udp_session(
    raw: Arc<RawSockets>,
    ctx: Ctx,
    nat: Arc<Mutex<HashMap<UdpNatKey, mpsc::Sender<Vec<u8>>>>>,
    peer: SocketAddr,
    dest: SocketAddr,
    rx: mpsc::Receiver<Vec<u8>>,
) {
    tokio::spawn(async move {
        if let Err(e) = udp_session_worker(raw, ctx, peer, dest, rx).await {
            tracing::debug!("tproxy udp session {peer} -> {dest}: {e:#}");
        }
        nat.lock().await.remove(&(peer, dest));
    });
}

async fn udp_session_worker(
    raw: Arc<RawSockets>,
    ctx: Ctx,
    peer: SocketAddr,
    dest: SocketAddr,
    mut rx: mpsc::Receiver<Vec<u8>>,
) -> Result<()> {
    let first = match rx.recv().await {
        Some(d) => d,
        None => return Ok(()),
    };
    // UDP 嗅探：QUIC Initial SNI 用于分流；DNS 查询在 53 端口 / 内容命中时兜底劫持
    // （nft dns_hijack 未配置时生效，对齐 ant hijack_dns_udp）。
    let sniffed = crate::client::sniff::sniff_udp_ex(&first, ctx.sniff, true);
    let mut domain = sniffed.domain;
    if sniffed.dns || dest.port() == 53 {
        if let Some(deps) = dns_hijack_deps(&ctx) {
            tracing::debug!("tproxy udp hijack dns {peer} -> {dest}");
            return hijack_dns_udp(&raw, peer, dest, first, rx, deps).await;
        }
        tracing::debug!("tproxy udp dns {peer} -> {dest} ({:?})", domain);
    }
    // Fake-IP 目标：反查域名，强制 warp 出站（真实 IP 经代理 DNS 解析）。
    let fakeip_hit = ctx
        .fakeip
        .as_ref()
        .map(|p| p.contains(dest.ip().to_canonical()))
        .unwrap_or(false);
    let dest = if fakeip_hit {
        match super::resolve_fakeip(&ctx, dest).await {
            Some((real, d)) => {
                domain = Some(d);
                real
            }
            None => {
                tracing::debug!("tproxy udp fakeip {dest} unresolved, drop");
                return Ok(());
            }
        }
    } else {
        dest
    };
    let policy = if fakeip_hit {
        Policy::Warp
    } else {
        ctx.router
            .decide(domain.as_deref(), dest.ip().to_canonical())
            .await
    };
    if policy == Policy::Block {
        tracing::debug!("tproxy udp block {dest} ({:?})", domain);
        return Ok(());
    }
    let host = domain.clone().unwrap_or_else(|| dest.ip().to_canonical().to_string());
    let sess = ctx.manager.dial_udp(policy, Some(peer)).await?;

    if let Err(e) = sess.send_to(&first, dest, Some(&host)).await {
        tracing::debug!("tproxy udp send first: {e}");
        return Ok(());
    }

    // 空闲 deadline 只在真实流量上刷新。
    let mut deadline = tokio::time::Instant::now() + UDP_IDLE;
    loop {
        tokio::select! {
            pkt = rx.recv() => {
                match pkt {
                    Some(data) => {
                        if sess.send_to(&data, dest, Some(&host)).await.is_err() {
                            break;
                        }
                        deadline = tokio::time::Instant::now() + UDP_IDLE;
                    }
                    None => break,
                }
            }
            resp = sess.recv_from() => {
                match resp {
                    Ok((data, src)) => {
                        let reply_src = if src.is_ipv4() == peer.is_ipv4() { src } else { dest };
                        if let Err(e) = sendto_with_src(&raw, &data, peer, reply_src) {
                            tracing::debug!("tproxy udp reply: {e}");
                        }
                        deadline = tokio::time::Instant::now() + UDP_IDLE;
                    }
                    Err(_) => break,
                }
            }
            _ = tokio::time::sleep_until(deadline) => break,
        }
    }
    Ok(())
}

/// UDP DNS 劫持：收 50ms 内的后续查询后逐条本地应答，回包以原目的地址
/// 为源经 raw socket 伪造发回（ant hijack_dns_udp 同款）。
async fn hijack_dns_udp(
    raw: &RawSockets,
    peer: SocketAddr,
    dest: SocketAddr,
    first: Vec<u8>,
    mut rx: mpsc::Receiver<Vec<u8>>,
    deps: crate::client::dns::DnsHijackDeps,
) -> Result<()> {
    let default = deps.router.default();
    let mut queries = vec![first];
    while let Ok(Some(q)) = tokio::time::timeout(Duration::from_millis(50), rx.recv()).await {
        queries.push(q);
    }
    for query in queries {
        match hijack_answer(&deps, default, &query).await {
            Some(resp) => {
                if let Err(e) = sendto_with_src(raw, &resp, peer, dest) {
                    tracing::debug!("tproxy udp hijack dns reply: {e}");
                }
            }
            None => tracing::debug!("tproxy udp hijack dns upstream failed"),
        }
    }
    Ok(())
}

fn bind_tproxy_udp(addr: SocketAddr) -> Result<UdpSocket> {
    let domain = if addr.is_ipv4() { Domain::IPV4 } else { Domain::IPV6 };
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_reuse_address(true)?;
    let _ = socket.set_reuse_port(true);
    if addr.is_ipv6() {
        let dual = sockopt::is_dual_stack(&addr);
        socket.set_only_v6(!dual)?;
        set_ip_transparent_v6(socket.as_raw_fd())?;
        set_recv_origdst_v6(socket.as_raw_fd())?;
        if dual {
            // 双栈 socket 上到达的 IPv4 包经 IPv4 cmsg 携带原目的地址。
            set_ip_transparent_v4(socket.as_raw_fd())?;
            set_recv_origdst_v4(socket.as_raw_fd())?;
        }
    } else {
        set_ip_transparent_v4(socket.as_raw_fd())?;
        set_recv_origdst_v4(socket.as_raw_fd())?;
    }
    socket.bind(&addr.into())?;
    let std_sock: StdUdpSocket = socket.into();
    std_sock.set_nonblocking(true)?;
    Ok(UdpSocket::from_std(std_sock)?)
}

async fn recv_tproxy_udp(
    sock: &UdpSocket,
    buf: &mut [u8],
) -> Result<(usize, SocketAddr, SocketAddr)> {
    // 必须用 try_io：WouldBlock 清掉 readiness，否则 readable().await 永远立即返回空转。
    use tokio::io::Interest;
    loop {
        let ready = sock.ready(Interest::READABLE).await?;
        if !ready.is_readable() {
            continue;
        }
        match sock.try_io(Interest::READABLE, || recvmsg_origdst(sock.as_raw_fd(), buf)) {
            Ok(v) => return Ok(v),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
            Err(e) => return Err(e.into()),
        }
    }
}

fn recvmsg_origdst(fd: i32, buf: &mut [u8]) -> io::Result<(usize, SocketAddr, SocketAddr)> {
    unsafe {
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr() as *mut _,
            iov_len: buf.len(),
        };
        let mut cmsg_buf = [0u8; 256];
        let mut src_storage: libc::sockaddr_storage = std::mem::zeroed();
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_name = &mut src_storage as *mut _ as *mut _;
        msg.msg_namelen = std::mem::size_of_val(&src_storage) as u32;
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cmsg_buf.as_mut_ptr() as *mut _;
        msg.msg_controllen = cmsg_buf.len() as _;

        let n = libc::recvmsg(fd, &mut msg, 0);
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        let peer = sockaddr_to_socket_addr(&src_storage, msg.msg_namelen)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "bad peer addr"))?;

        let mut dest = peer;
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_IP && (*cmsg).cmsg_type == libc::IP_RECVORIGDSTADDR {
                let sa = libc::CMSG_DATA(cmsg) as *const libc::sockaddr_in;
                dest = SocketAddr::new(
                    std::net::Ipv4Addr::from(u32::from_be(std::ptr::addr_of!((*sa).sin_addr.s_addr).read_unaligned())).into(),
                    u16::from_be(std::ptr::addr_of!((*sa).sin_port).read_unaligned()),
                );
                break;
            }
            if (*cmsg).cmsg_level == libc::IPPROTO_IPV6 && (*cmsg).cmsg_type == 74 {
                let sa = libc::CMSG_DATA(cmsg) as *const libc::sockaddr_in6;
                dest = SocketAddr::new(
                    std::net::Ipv6Addr::from(std::ptr::addr_of!((*sa).sin6_addr.s6_addr).read_unaligned()).into(),
                    u16::from_be(std::ptr::addr_of!((*sa).sin6_port).read_unaligned()),
                );
                break;
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
        Ok((n as usize, peer, dest))
    }
}

fn sockaddr_to_socket_addr(ss: &libc::sockaddr_storage, len: u32) -> Option<SocketAddr> {
    unsafe {
        match ss.ss_family as i32 {
            libc::AF_INET if len as usize >= std::mem::size_of::<libc::sockaddr_in>() => {
                let sa = &*(ss as *const _ as *const libc::sockaddr_in);
                Some(SocketAddr::new(
                    std::net::Ipv4Addr::from(u32::from_be(sa.sin_addr.s_addr)).into(),
                    u16::from_be(sa.sin_port),
                ))
            }
            libc::AF_INET6 if len as usize >= std::mem::size_of::<libc::sockaddr_in6>() => {
                let sa = &*(ss as *const _ as *const libc::sockaddr_in6);
                Some(SocketAddr::new(
                    std::net::Ipv6Addr::from(sa.sin6_addr.s6_addr).into(),
                    u16::from_be(sa.sin6_port),
                ))
            }
            _ => None,
        }
    }
}

fn new_raw_socket(v6: bool) -> io::Result<Socket> {
    let domain = if v6 { Domain::IPV6 } else { Domain::IPV4 };
    let socket = Socket::new(domain, Type::RAW, Some(Protocol::from(libc::IPPROTO_RAW)))?;
    socket.set_nonblocking(true)?;
    if v6 {
        unsafe {
            let opt: libc::c_int = 1;
            let _ = libc::setsockopt(
                socket.as_raw_fd(),
                libc::IPPROTO_IPV6,
                36, // IPV6_HDRINCL
                &opt as *const _ as *const libc::c_void,
                std::mem::size_of_val(&opt) as libc::socklen_t,
            );
        }
    }
    Ok(socket)
}

/// raw socket：伪造回包源地址（以原目的地址为源发回客户端）。
struct RawSockets {
    v4: Option<Socket>,
    v6: Option<Socket>,
}

impl RawSockets {
    fn new(bind: SocketAddr) -> io::Result<Self> {
        if bind.is_ipv4() {
            return Ok(Self { v4: Some(new_raw_socket(false)?), v6: None });
        }
        // v6 通配（双栈）需要两个族的 raw socket；v4 失败不致命（仅影响 v4 回包）。
        let v6 = new_raw_socket(true)?;
        let v4 = new_raw_socket(false).ok();
        Ok(Self { v4, v6: Some(v6) })
    }
}

fn sendto_with_src(raw: &RawSockets, buf: &[u8], dst: SocketAddr, src: SocketAddr) -> Result<()> {
    let socket = match dst {
        SocketAddr::V4(_) => raw.v4.as_ref(),
        SocketAddr::V6(_) => raw.v6.as_ref(),
    }
    .context("no raw socket for this address family")?;
    match (src, dst) {
        (SocketAddr::V4(s), SocketAddr::V4(d)) => {
            let builder = PacketBuilder::ipv4(s.ip().octets(), d.ip().octets(), 64)
                .udp(s.port(), d.port());
            let mut packet = Vec::with_capacity(builder.size(buf.len()));
            builder.write(&mut packet, buf).map_err(|e| anyhow::anyhow!("build udp v4 packet: {e}"))?;
            sendto_raw(socket, &packet, dst)
        }
        (SocketAddr::V6(s), SocketAddr::V6(d)) => {
            let builder = PacketBuilder::ipv6(s.ip().octets(), d.ip().octets(), 64)
                .udp(s.port(), d.port());
            let mut packet = Vec::with_capacity(builder.size(buf.len()));
            builder.write(&mut packet, buf).map_err(|e| anyhow::anyhow!("build udp v6 packet: {e}"))?;
            sendto_raw(socket, &packet, dst)
        }
        _ => anyhow::bail!("tproxy udp reply family mismatch src={src} dst={dst}"),
    }
}

fn sendto_raw(socket: &Socket, packet: &[u8], dst: SocketAddr) -> Result<()> {
    let dst_sa = socket2::SockAddr::from(dst);
    let fd = socket.as_raw_fd();
    let ret = unsafe {
        libc::sendto(
            fd,
            packet.as_ptr() as *const libc::c_void,
            packet.len(),
            0,
            dst_sa.as_ptr(),
            dst_sa.len(),
        )
    };
    if ret < 0 {
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::WouldBlock {
            return Err(err.into());
        }
    }
    Ok(())
}

fn set_recv_origdst_v4(fd: i32) -> Result<()> {
    unsafe {
        let opt: libc::c_int = 1;
        let ret = libc::setsockopt(
            fd,
            libc::SOL_IP,
            libc::IP_RECVORIGDSTADDR,
            &opt as *const _ as *const libc::c_void,
            std::mem::size_of_val(&opt) as libc::socklen_t,
        );
        if ret != 0 {
            tracing::warn!("IP_RECVORIGDSTADDR failed: {}", std::io::Error::last_os_error());
        }
    }
    Ok(())
}

fn set_recv_origdst_v6(fd: i32) -> Result<()> {
    unsafe {
        let opt: libc::c_int = 1;
        let ret = libc::setsockopt(
            fd,
            libc::IPPROTO_IPV6,
            74, // IPV6_RECVORIGDSTADDR
            &opt as *const _ as *const libc::c_void,
            std::mem::size_of_val(&opt) as libc::socklen_t,
        );
        if ret != 0 {
            tracing::warn!("IPV6_RECVORIGDSTADDR failed: {}", std::io::Error::last_os_error());
        }
    }
    Ok(())
}

fn set_ip_transparent_v4(fd: i32) -> Result<()> {
    unsafe {
        let opt: libc::c_int = 1;
        let ret = libc::setsockopt(
            fd,
            libc::SOL_IP,
            libc::IP_TRANSPARENT,
            &opt as *const _ as *const libc::c_void,
            std::mem::size_of_val(&opt) as libc::socklen_t,
        );
        if ret != 0 {
            tracing::warn!("IP_TRANSPARENT failed (need CAP_NET_ADMIN): {}", std::io::Error::last_os_error());
        }
    }
    Ok(())
}

fn set_ip_transparent_v6(fd: i32) -> Result<()> {
    unsafe {
        let opt: libc::c_int = 1;
        let ret = libc::setsockopt(
            fd,
            libc::IPPROTO_IPV6,
            libc::IPV6_TRANSPARENT,
            &opt as *const _ as *const libc::c_void,
            std::mem::size_of_val(&opt) as libc::socklen_t,
        );
        if ret != 0 {
            tracing::warn!("IPV6_TRANSPARENT failed: {}", std::io::Error::last_os_error());
        }
    }
    Ok(())
}

fn original_dst_tcp_v4(fd: i32) -> Option<SocketAddr> {
    unsafe {
        let mut addr: libc::sockaddr_in = std::mem::zeroed();
        let mut len = std::mem::size_of_val(&addr) as libc::socklen_t;
        let ret = libc::getsockopt(
            fd,
            libc::SOL_IP,
            libc::SO_ORIGINAL_DST,
            &mut addr as *mut _ as *mut libc::c_void,
            &mut len,
        );
        if ret != 0 {
            return None;
        }
        Some(SocketAddr::new(
            std::net::Ipv4Addr::from(u32::from_be(addr.sin_addr.s_addr)).into(),
            u16::from_be(addr.sin_port),
        ))
    }
}

fn original_dst_tcp_v6(fd: i32) -> Option<SocketAddr> {
    unsafe {
        let mut addr: libc::sockaddr_in6 = std::mem::zeroed();
        let mut len = std::mem::size_of_val(&addr) as libc::socklen_t;
        const IP6T_SO_ORIGINAL_DST: libc::c_int = 80;
        let ret = libc::getsockopt(
            fd,
            libc::IPPROTO_IPV6,
            IP6T_SO_ORIGINAL_DST,
            &mut addr as *mut _ as *mut libc::c_void,
            &mut len,
        );
        if ret != 0 {
            return None;
        }
        Some(SocketAddr::new(
            std::net::Ipv6Addr::from(addr.sin6_addr.s6_addr).into(),
            u16::from_be(addr.sin6_port),
        ))
    }
}
