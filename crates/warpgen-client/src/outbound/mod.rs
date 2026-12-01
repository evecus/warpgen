//! 出站抽象与实现：direct（直连）与 warp（warpgen-wg 隧道）。

pub mod direct;
pub mod warp;

use crate::dns::DnsResolver;
use crate::Policy;
use anyhow::Result;
use async_trait::async_trait;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::RwLock;

pub type BoxedStream = Box<dyn AsyncStream + Send + Unpin>;

pub trait AsyncStream: AsyncRead + AsyncWrite {}
impl<T: AsyncRead + AsyncWrite + ?Sized> AsyncStream for T {}

#[async_trait]
pub trait UdpSession: Send + Sync {
    async fn send_to(&self, data: &[u8], dst: SocketAddr, dst_host: Option<&str>) -> Result<()>;
    async fn recv_from(&self) -> Result<(Vec<u8>, SocketAddr)>;
}

#[async_trait]
pub trait OutboundDialer: Send + Sync {
    async fn dial_tcp(&self, addr: SocketAddr, host_hint: Option<&str>) -> Result<BoxedStream>;
    async fn dial_udp(&self, local_hint: Option<SocketAddr>) -> Result<Box<dyn UdpSession>>;
}

/// 全局出站管理器：warp / direct 二选一（全局切换，无按连接选择）。
pub struct OutboundManager {
    warp: Option<Arc<dyn OutboundDialer>>,
    direct: Arc<direct::DirectOutbound>,
    default: RwLock<Policy>,
}

impl OutboundManager {
    pub async fn new(wg_cfg: warpgen_wg::WgConfig, _dns: Arc<DnsResolver>) -> Result<Self> {
        let warp: Arc<dyn OutboundDialer> = Arc::new(warp::WarpOutbound::new(wg_cfg).await?);
        Ok(Self {
            warp: Some(warp),
            direct: Arc::new(direct::DirectOutbound),
            default: RwLock::new(Policy::Warp),
        })
    }

    pub fn new_direct_only() -> Self {
        Self {
            warp: None,
            direct: Arc::new(direct::DirectOutbound),
            default: RwLock::new(Policy::Direct),
        }
    }

    pub fn has_warp(&self) -> bool {
        self.warp.is_some()
    }

    pub async fn set_default(&self, policy: Policy) {
        *self.default.write().await = policy;
    }

    fn select(&self, policy: Policy) -> Option<Arc<dyn OutboundDialer>> {
        match policy {
            Policy::Warp => self.warp.clone(),
            Policy::Direct => Some(self.direct.clone() as Arc<dyn OutboundDialer>),
            Policy::Block => None,
        }
    }

    pub async fn dial_tcp(&self, policy: Policy, addr: SocketAddr, host_hint: Option<&str>) -> Result<BoxedStream> {
        let dialer = self
            .select(policy)
            .ok_or_else(|| anyhow::anyhow!("blocked by policy"))?;
        dialer.dial_tcp(addr, host_hint).await
    }

    pub async fn dial_udp(&self, policy: Policy, local_hint: Option<SocketAddr>) -> Result<Box<dyn UdpSession>> {
        let dialer = self
            .select(policy)
            .ok_or_else(|| anyhow::anyhow!("blocked by policy"))?;
        dialer.dial_udp(local_hint).await
    }
}

/// 双向搬运，任一侧 EOF / 错误即结束。
pub async fn relay(mut a: BoxedStream, mut b: BoxedStream) -> Result<()> {
    match tokio::io::copy_bidirectional(&mut a, &mut b).await {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(()),
        Err(e) => Err(e.into()),
    }
}
