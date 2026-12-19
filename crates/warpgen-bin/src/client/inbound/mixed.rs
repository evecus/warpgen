//! mixed 入站：自动探测 HTTP CONNECT + SOCKS4/4a/5（TCP + SOCKS5 UDP ASSOCIATE）。

use super::{decide_and_resolve, peek_sniff_tcp, Ctx};
use crate::client::outbound::{relay, UdpSession};
use crate::client::Policy;
use anyhow::{bail, Context, Result};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{watch, Mutex};

/// 启动 mixed 监听。IPv4 地址只绑 v4；IPv6 通配 `::` 绑双栈。
pub async fn run_mixed(bind: SocketAddr, ctx: Ctx, mut shutdown: watch::Receiver<bool>) -> Result<()> {
    let listener = tokio::net::TcpListener::bind(bind).await?;
    tracing::info!("mixed TCP listening on {bind}");
    loop {
        tokio::select! {
            _ = shutdown.changed() => return Ok(()),
            r = listener.accept() => {
                let (stream, peer) = match r {
                    Ok(v) => v,
                    Err(e) => {
                        tracing::warn!("mixed accept: {e}");
                        continue;
                    }
                };
                let ctx = ctx.clone();
                tokio::spawn(async move {
                    if let Err(e) = handle_client(stream, peer, ctx).await {
                        tracing::debug!("mixed client {peer}: {e:#}");
                    }
                });
            }
        }
    }
}

async fn handle_client(stream: TcpStream, peer: SocketAddr, ctx: Ctx) -> Result<()> {
    stream.set_nodelay(true)?;
    let mut peek = [0u8; 1];
    let n = stream.peek(&mut peek).await?;
    if n == 0 {
        return Ok(());
    }
    if peek[0] == 0x05 {
        handle_socks5(stream, peer, ctx).await
    } else if peek[0] == 0x04 {
        handle_socks4(stream, peer, ctx).await
    } else {
        handle_http(stream, ctx).await
    }
}

// ── SOCKS5 ───────────────────────────────────────────────────────────────────

async fn handle_socks5(mut stream: TcpStream, peer: SocketAddr, ctx: Ctx) -> Result<()> {
    let mut buf = [0u8; 2];
    stream.read_exact(&mut buf).await?;
    if buf[0] != 0x05 {
        bail!("not socks5");
    }
    let nmethods = buf[1] as usize;
    let mut methods = vec![0u8; nmethods];
    stream.read_exact(&mut methods).await?;
    stream.write_all(&[0x05, 0x00]).await?; // no auth

    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).await?;
    if hdr[0] != 0x05 {
        bail!("bad socks ver");
    }
    let cmd = hdr[1];
    let atyp = hdr[3];
    let (host, port, dest_ip) = read_socks_addr(&mut stream, atyp).await?;

    match cmd {
        0x01 => {
            stream
                .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await?;
            serve_connect(stream, ctx, host, port, dest_ip).await
        }
        0x03 => {
            let bind = if peer.is_ipv6() {
                SocketAddr::from(([0u16; 8], 0))
            } else {
                SocketAddr::from(([0, 0, 0, 0], 0))
            };
            let udp = Arc::new(UdpSocket::bind(bind).await?);
            let relay_addr = udp.local_addr()?;
            let port_be = relay_addr.port().to_be_bytes();
            stream
                .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, port_be[0], port_be[1]])
                .await?;
            tracing::debug!("socks5 UDP ASSOCIATE for {} relay={}", peer, relay_addr);

            let ctx2 = ctx.clone();
            let udp2 = udp.clone();
            let udp_task = tokio::spawn(async move { socks5_udp_relay(udp2, ctx2).await });
            // 控制连接关闭即结束 relay。
            let mut sink = [0u8; 16];
            loop {
                match stream.read(&mut sink).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
            udp_task.abort();
            Ok(())
        }
        _ => {
            stream
                .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await?;
            bail!("socks5 cmd {} not supported", cmd);
        }
    }
}

/// SOCKS CONNECT 的公共尾部：嗅探 → 路由决策 → 出站 dial → 双向搬运。
async fn serve_connect(
    mut stream: TcpStream,
    ctx: Ctx,
    host: String,
    port: u16,
    dest_ip: Option<IpAddr>,
) -> Result<()> {
    let (policy, dest, domain) = decide_with_sniff(&ctx, &mut stream, &host, port, dest_ip).await?;
    if policy == Policy::Block {
        tracing::debug!("mixed TCP block {} ({:?})", host, domain);
        return Ok(());
    }
    let dest = dest.expect("non-block decision always carries dest");
    let remote = ctx
        .manager
        .dial_tcp(policy, dest, domain.as_deref())
        .await?;
    relay(Box::new(stream), remote).await?;
    Ok(())
}

/// 统一决策：IP 目标先嗅探 SNI/host 再走 IP 规则；域名目标由
/// [`decide_and_resolve`] 按出站绑定的 DNS 解析。
async fn decide_with_sniff(
    ctx: &Ctx,
    stream: &mut TcpStream,
    host: &str,
    port: u16,
    dest_ip: Option<IpAddr>,
) -> Result<(Policy, Option<SocketAddr>, Option<String>)> {
    let h = host.trim_matches(|c| c == '[' || c == ']');
    let ip = match dest_ip.or_else(|| h.parse::<IpAddr>().ok()) {
        Some(ip) => ip,
        None => return decide_and_resolve(ctx, host, port, None).await,
    };
    // Fake-IP 目标：反查域名，强制 warp 出站（真实 IP 经代理 DNS 解析）。
    let fakeip_hit = ctx
        .fakeip
        .as_ref()
        .map(|p| p.contains(ip.to_canonical()))
        .unwrap_or(false);
    if fakeip_hit {
        return match super::resolve_fakeip(ctx, SocketAddr::new(ip, port)).await {
            Some((dest, domain)) => Ok((Policy::Warp, Some(dest), Some(domain))),
            // 无映射 / 代理 DNS 解析失败：按 block 处理，不拨号到假地址。
            None => Ok((Policy::Block, None, None)),
        };
    }
    // IP 直连目标：嗅探首包拿域名（TLS SNI / HTTP Host）参与分流。
    let mut domain = None;
    if let Some(sniffed) = peek_sniff_tcp(stream, ctx.sniff).await {
        tracing::debug!("sniff {} -> {sniffed}", ip);
        domain = Some(sniffed);
    }
    let policy = if fakeip_hit {
        Policy::Warp
    } else {
        ctx.router.decide(domain.as_deref(), ip.to_canonical()).await
    };
    let dest = SocketAddr::new(ip, port);
    Ok((policy, (policy != Policy::Block).then_some(dest), domain))
}

// ── SOCKS5 UDP ASSOCIATE ─────────────────────────────────────────────────────

async fn socks5_udp_relay(udp: Arc<UdpSocket>, ctx: Ctx) -> Result<()> {
    let sessions: Arc<Mutex<HashMap<SocketAddr, Arc<dyn UdpSession>>>> =
        Arc::new(Mutex::new(HashMap::new()));

    let mut buf = vec![0u8; 65535];
    loop {
        let (n, client) = udp.recv_from(&mut buf).await?;
        if n < 4 || buf[2] != 0 {
            continue;
        }
        let atyp = buf[3];
        let (dst_host, dst_port, dst_ip, hdr_len) = match atyp {
            0x01 if n >= 10 => {
                let ip = IpAddr::from([buf[4], buf[5], buf[6], buf[7]]);
                let port = u16::from_be_bytes([buf[8], buf[9]]);
                (ip.to_string(), port, Some(ip), 10usize)
            }
            0x03 if n >= 7 => {
                let len = buf[4] as usize;
                if n < 5 + len + 2 {
                    continue;
                }
                let host = String::from_utf8_lossy(&buf[5..5 + len]).to_string();
                let port = u16::from_be_bytes([buf[5 + len], buf[6 + len]]);
                (host, port, None, 5 + len + 2)
            }
            0x04 if n >= 22 => {
                let mut a = [0u8; 16];
                a.copy_from_slice(&buf[4..20]);
                let ip = IpAddr::from(a);
                let port = u16::from_be_bytes([buf[20], buf[21]]);
                (ip.to_string(), port, Some(ip), 22usize)
            }
            _ => continue,
        };
        let payload = buf[hdr_len..n].to_vec();
        let Ok((policy, dest, _)) = decide_and_resolve(&ctx, &dst_host, dst_port, dst_ip).await
        else {
            continue;
        };
        if policy == Policy::Block {
            continue;
        }
        let dest = dest.expect("non-block decision always carries dest");

        let sess = {
            let mut map = sessions.lock().await;
            if let Some(s) = map.get(&client) {
                s.clone()
            } else {
                let Ok(s) = ctx.manager.dial_udp(policy, Some(client)).await else {
                    continue;
                };
                let s: Arc<dyn UdpSession> = Arc::from(s);
                map.insert(client, s.clone());
                let udp2 = udp.clone();
                let s2 = s.clone();
                let sessions2 = sessions.clone();
                tokio::spawn(async move {
                    while let Ok(Ok((data, src))) =
                        tokio::time::timeout(std::time::Duration::from_secs(60), s2.recv_from()).await
                    {
                        if send_socks5_udp_reply(&udp2, client, src, &data).await.is_err() {
                            break;
                        }
                    }
                    sessions2.lock().await.remove(&client);
                });
                s
            }
        };
        let _ = sess.send_to(&payload, dest, None).await;
    }
}

async fn send_socks5_udp_reply(
    udp: &UdpSocket,
    client: SocketAddr,
    src: SocketAddr,
    data: &[u8],
) -> Result<()> {
    let mut pkt = Vec::with_capacity(10 + data.len());
    pkt.extend_from_slice(&[0, 0, 0]);
    match src {
        SocketAddr::V4(v4) => {
            pkt.push(0x01);
            pkt.extend_from_slice(&v4.ip().octets());
            pkt.extend_from_slice(&v4.port().to_be_bytes());
        }
        SocketAddr::V6(v6) => {
            pkt.push(0x04);
            pkt.extend_from_slice(&v6.ip().octets());
            pkt.extend_from_slice(&v6.port().to_be_bytes());
        }
    }
    pkt.extend_from_slice(data);
    udp.send_to(&pkt, client).await?;
    Ok(())
}

async fn read_socks_addr(
    stream: &mut TcpStream,
    atyp: u8,
) -> Result<(String, u16, Option<IpAddr>)> {
    match atyp {
        0x01 => {
            let mut ip = [0u8; 4];
            stream.read_exact(&mut ip).await?;
            let mut p = [0u8; 2];
            stream.read_exact(&mut p).await?;
            let ip = IpAddr::from(ip);
            Ok((ip.to_string(), u16::from_be_bytes(p), Some(ip)))
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut name = vec![0u8; len[0] as usize];
            stream.read_exact(&mut name).await?;
            let mut p = [0u8; 2];
            stream.read_exact(&mut p).await?;
            Ok((String::from_utf8(name)?, u16::from_be_bytes(p), None))
        }
        0x04 => {
            let mut ip = [0u8; 16];
            stream.read_exact(&mut ip).await?;
            let mut p = [0u8; 2];
            stream.read_exact(&mut p).await?;
            let ip = IpAddr::from(ip);
            Ok((ip.to_string(), u16::from_be_bytes(p), Some(ip)))
        }
        _ => bail!("bad atyp"),
    }
}

// ── SOCKS4 / 4a ──────────────────────────────────────────────────────────────

const S4_VER: u8 = 0x04;
const S4_CMD_CONNECT: u8 = 0x01;
const S4_GRANTED: u8 = 0x5A;
const S4_REJECTED: u8 = 0x5B;
const S4_MAX_FIELD: usize = 255;

struct Socks4Req {
    cmd: u8,
    port: u16,
    ip: Ipv4Addr,
    /// SOCKS4a hostname（DSTIP = 0.0.0.x, x != 0）。
    domain: Option<String>,
}

async fn read_cstr<R: AsyncRead + Unpin>(r: &mut R) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let b = r.read_u8().await?;
        if b == 0 {
            return Ok(out);
        }
        if out.len() >= S4_MAX_FIELD {
            bail!("socks4: field too long");
        }
        out.push(b);
    }
}

async fn read_socks4_request<R: AsyncRead + Unpin>(r: &mut R) -> Result<Socks4Req> {
    let mut hdr = [0u8; 8];
    r.read_exact(&mut hdr).await?;
    if hdr[0] != S4_VER {
        bail!("not socks4");
    }
    let port = u16::from_be_bytes([hdr[2], hdr[3]]);
    let ip = Ipv4Addr::new(hdr[4], hdr[5], hdr[6], hdr[7]);
    let _userid = read_cstr(r).await?;
    let o = ip.octets();
    let domain = if o[0] == 0 && o[1] == 0 && o[2] == 0 && o[3] != 0 {
        let d = read_cstr(r).await?;
        if d.is_empty() {
            bail!("socks4a: empty hostname");
        }
        Some(String::from_utf8(d).context("socks4a: hostname is not utf-8")?)
    } else {
        None
    };
    Ok(Socks4Req { cmd: hdr[1], port, ip, domain })
}

async fn handle_socks4(mut stream: TcpStream, _peer: SocketAddr, ctx: Ctx) -> Result<()> {
    let req = read_socks4_request(&mut stream).await?;
    if req.cmd != S4_CMD_CONNECT {
        stream.write_all(&[0, S4_REJECTED, 0, 0, 0, 0, 0, 0]).await?;
        bail!("socks4 cmd {} not supported", req.cmd);
    }
    stream.write_all(&[0, S4_GRANTED, 0, 0, 0, 0, 0, 0]).await?;
    let (host, dest_ip) = match req.domain {
        Some(d) => (d, None),
        None => (req.ip.to_string(), Some(IpAddr::V4(req.ip))),
    };
    serve_connect(stream, ctx, host, req.port, dest_ip).await
}

// ── HTTP 代理（CONNECT + absolute-URI）───────────────────────────────────────

async fn handle_http(stream: TcpStream, ctx: Ctx) -> Result<()> {
    let mut stream = stream;
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 1024];
    loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
        if buf.len() > 64 * 1024 {
            bail!("http header too large");
        }
    }

    let header = String::from_utf8_lossy(&buf);
    let first_line = header.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");

    if method.eq_ignore_ascii_case("CONNECT") {
        let (host, port) = parse_host_port(target)?;
        stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        serve_connect(stream, ctx, host, port, None).await
    } else {
        // absolute-URI 明文 HTTP 代理：重写请求行后转发。
        let url = target.to_string();
        let host = header
            .lines()
            .find_map(|l| {
                l.strip_prefix("Host:")
                    .or_else(|| l.strip_prefix("host:"))
                    .map(|s| s.trim().to_string())
            })
            .or_else(|| {
                url.strip_prefix("http://")
                    .and_then(|r| r.split('/').next())
                    .map(|s| s.to_string())
            })
            .context("no host")?;
        let (h, port) = if let Some((a, b)) = host.rsplit_once(':') {
            (a.to_string(), b.parse::<u16>().unwrap_or(80))
        } else {
            (host.clone(), 80)
        };

        let (policy, dest, _) = decide_and_resolve(&ctx, &h, port, None).await?;
        if policy == Policy::Block {
            stream
                .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                .await?;
            return Ok(());
        }
        let dest = dest.expect("non-block decision always carries dest");
        let mut remote = ctx.manager.dial_tcp(policy, dest, Some(&h)).await?;

        let path = if let Some(rest) = url.strip_prefix("http://") {
            rest.find('/').map(|i| &rest[i..]).unwrap_or("/").to_string()
        } else {
            url
        };
        let mut new_req = format!("{} {} HTTP/1.1\r\n", method, path);
        for line in header.lines().skip(1) {
            if line.is_empty() {
                break;
            }
            if line.to_lowercase().starts_with("proxy-connection") {
                continue;
            }
            new_req.push_str(line);
            new_req.push_str("\r\n");
        }
        new_req.push_str("\r\n");
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let body = &buf[pos + 4..];
            remote.write_all(new_req.as_bytes()).await?;
            if !body.is_empty() {
                remote.write_all(body).await?;
            }
        } else {
            remote.write_all(new_req.as_bytes()).await?;
        }

        relay(Box::new(stream), remote).await?;
        Ok(())
    }
}

fn parse_host_port(s: &str) -> Result<(String, u16)> {
    if let Some((h, p)) = s.rsplit_once(':') {
        Ok((
            h.trim_matches(|c| c == '[' || c == ']').to_string(),
            p.parse()?,
        ))
    } else {
        Ok((s.to_string(), 443))
    }
}
