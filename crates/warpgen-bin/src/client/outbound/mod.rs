//! 出站抽象与实现：direct（直连）与 warp（warpgen-wg 隧道）。

pub mod direct;
pub mod fragment;
pub mod warp;

use crate::client::Policy;
use anyhow::Result;
use async_trait::async_trait;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};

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

/// 全局出站管理器：warp / direct 二选一（无按连接选择）。
pub struct OutboundManager {
    warp: Option<Arc<dyn OutboundDialer>>,
    direct: Arc<direct::DirectOutbound>,
}

impl OutboundManager {
    /// `fragment`：直连出站对首个 TLS ClientHello 做分片（None = 关闭）。
    pub fn new(warp: Option<Arc<dyn OutboundDialer>>, fragment: Option<fragment::FragmentConfig>) -> Self {
        Self {
            warp,
            direct: Arc::new(direct::DirectOutbound { fragment }),
        }
    }

    pub fn has_warp(&self) -> bool {
        self.warp.is_some()
    }

    /// warp 出站（代理 DNS 查询 / tproxy 内 DNS 兜底劫持复用同一条隧道）。
    pub fn warp_dialer(&self) -> Option<Arc<dyn OutboundDialer>> {
        self.warp.clone()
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
