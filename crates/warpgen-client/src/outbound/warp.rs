//! WARP 出站：薄封装 warpgen-wg 的 WgOutbound，适配 OutboundDialer。

use super::{BoxedStream, OutboundDialer, UdpSession};
use anyhow::Result;
use async_trait::async_trait;
use std::net::SocketAddr;
use std::sync::Arc;
use warpgen_wg::WgOutbound;

pub struct WarpOutbound {
    wg: Arc<WgOutbound>,
}

impl WarpOutbound {
    pub async fn new(cfg: warpgen_wg::WgConfig) -> Result<Self> {
        Ok(Self {
            wg: Arc::new(WgOutbound::new(&cfg).await?),
        })
    }
}

#[async_trait]
impl OutboundDialer for WarpOutbound {
    async fn dial_tcp(&self, addr: SocketAddr, _host_hint: Option<&str>) -> Result<BoxedStream> {
        let stream = self.wg.dial_tcp(addr).await?;
        Ok(Box::new(stream))
    }

    async fn dial_udp(&self, _local_hint: Option<SocketAddr>) -> Result<Box<dyn UdpSession>> {
        let session = self.wg.dial_udp().await?;
        Ok(Box::new(WarpUdpSession(session)))
    }
}

struct WarpUdpSession(warpgen_wg::WgUdpSession);

#[async_trait]
impl UdpSession for WarpUdpSession {
    async fn send_to(&self, data: &[u8], dst: SocketAddr, _dst_host: Option<&str>) -> Result<()> {
        self.0.send_to(data, dst).await
    }

    async fn recv_from(&self) -> Result<(Vec<u8>, SocketAddr)> {
        self.0.recv_from().await
    }
}
