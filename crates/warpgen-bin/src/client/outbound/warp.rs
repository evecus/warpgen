//! WARP 出站：按 tunnel_protocol 分发 warpgen-wg（WireGuard）或 warpgen-masque
//! （CONNECT-IP），统一适配 OutboundDialer。

use super::{BoxedStream, OutboundDialer, UdpSession};
use anyhow::{Context, Result};
use async_trait::async_trait;
use std::net::SocketAddr;
use std::sync::Arc;
use warpgen_masque::MasqueOutbound;
use warpgen_netstack::IpUdpSession;
use warpgen_wg::WgOutbound;

/// 隧道底层协议。默认 wireguard，向后兼容既有配置。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TunnelProtocol {
    #[default]
    WireGuard,
    Masque,
}

impl TunnelProtocol {
    pub fn parse(s: &str) -> Result<Self> {
        match s.to_ascii_lowercase().as_str() {
            "wireguard" | "wg" | "" => Ok(Self::WireGuard),
            "masque" => Ok(Self::Masque),
            other => Err(anyhow::anyhow!("unknown tunnel protocol `{other}`")),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::WireGuard => "wireguard",
            Self::Masque => "masque",
        }
    }
}

enum WarpInner {
    Wg(Arc<WgOutbound>),
    Masque(Arc<MasqueOutbound>),
}

pub struct WarpOutbound {
    inner: WarpInner,
    protocol: TunnelProtocol,
}

impl WarpOutbound {
    /// `value` 为对应协议的 sing-box outbound JSON。
    pub async fn new(protocol: TunnelProtocol, value: &serde_json::Value) -> Result<Self> {
        // mark 防回环：全局 fwmark（sockopt::set_fwmark 已在启动前设置）透传给
        // 隧道 endpoint socket；cgroup / gid 模式下 fwmark=0 → 不打标。
        let so_mark = crate::client::sockopt::fwmark_nonzero();
        let inner = match protocol {
            TunnelProtocol::WireGuard => {
                let mut cfg =
                    warpgen_wg::WgConfig::from_singbox(value).context("parse wireguard config")?;
                cfg.so_mark = so_mark;
                WarpInner::Wg(Arc::new(WgOutbound::new(&cfg).await?))
            }
            TunnelProtocol::Masque => {
                let mut cfg = warpgen_masque::MasqueConfig::from_singbox(value)
                    .context("parse masque config")?;
                cfg.so_mark = so_mark;
                WarpInner::Masque(Arc::new(MasqueOutbound::new(&cfg).await?))
            }
        };
        Ok(Self { inner, protocol })
    }

    pub fn protocol(&self) -> TunnelProtocol {
        self.protocol
    }
}

#[async_trait]
impl OutboundDialer for WarpOutbound {
    async fn dial_tcp(&self, addr: SocketAddr, _host_hint: Option<&str>) -> Result<BoxedStream> {
        let stream = match &self.inner {
            WarpInner::Wg(wg) => wg.dial_tcp(addr).await?,
            WarpInner::Masque(m) => m.dial_tcp(addr).await?,
        };
        Ok(Box::new(stream))
    }

    async fn dial_udp(&self, _local_hint: Option<SocketAddr>) -> Result<Box<dyn UdpSession>> {
        match &self.inner {
            WarpInner::Wg(wg) => {
                let session = wg.dial_udp().await?;
                Ok(Box::new(WarpUdpSession(session)))
            }
            WarpInner::Masque(m) => {
                let session = m.dial_udp().await?;
                Ok(Box::new(WarpUdpSession(session)))
            }
        }
    }
}

struct WarpUdpSession(IpUdpSession);

#[async_trait]
impl UdpSession for WarpUdpSession {
    async fn send_to(&self, data: &[u8], dst: SocketAddr, _dst_host: Option<&str>) -> Result<()> {
        self.0.send_to(data, dst).await
    }

    async fn recv_from(&self) -> Result<(Vec<u8>, SocketAddr)> {
        self.0.recv_from().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_parse() {
        assert_eq!(TunnelProtocol::parse("").unwrap(), TunnelProtocol::WireGuard);
        assert_eq!(
            TunnelProtocol::parse("wireguard").unwrap(),
            TunnelProtocol::WireGuard
        );
        assert_eq!(TunnelProtocol::parse("WG").unwrap(), TunnelProtocol::WireGuard);
        assert_eq!(TunnelProtocol::parse("masque").unwrap(), TunnelProtocol::Masque);
        assert!(TunnelProtocol::parse("quic").is_err());
    }

    #[test]
    fn protocol_str() {
        assert_eq!(TunnelProtocol::WireGuard.as_str(), "wireguard");
        assert_eq!(TunnelProtocol::Masque.as_str(), "masque");
    }
}
