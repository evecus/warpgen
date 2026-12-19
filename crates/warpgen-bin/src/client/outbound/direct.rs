//! 直连出站：原生 TcpStream / UdpSocket（经 [`crate::client::sockopt`] 统一创建，
//! mark 防回环时打 SO_MARK）。

use super::fragment::{FragmentConfig, FragmentStream};
use super::{BoxedStream, OutboundDialer, UdpSession};
use crate::client::sockopt;
use anyhow::Result;
use async_trait::async_trait;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::UdpSocket;

pub struct DirectOutbound {
    /// TLS 分片参数（None = 不分片）。
    pub fragment: Option<FragmentConfig>,
}

#[async_trait]
impl OutboundDialer for DirectOutbound {
    async fn dial_tcp(&self, addr: SocketAddr, _host_hint: Option<&str>) -> Result<BoxedStream> {
        let s = sockopt::connect_tcp(addr).await?;
        s.set_nodelay(true)?;
        match self.fragment {
            Some(cfg) => Ok(Box::new(FragmentStream::new(s, cfg))),
            None => Ok(Box::new(s)),
        }
    }

    async fn dial_udp(&self, _local_hint: Option<SocketAddr>) -> Result<Box<dyn UdpSession>> {
        let sock = Arc::new(sockopt::bind_udp("0.0.0.0:0".parse().unwrap()).await?);
        Ok(Box::new(DirectUdpSession { sock }))
    }
}

struct DirectUdpSession {
    sock: Arc<UdpSocket>,
}

#[async_trait]
impl UdpSession for DirectUdpSession {
    async fn send_to(&self, data: &[u8], dst: SocketAddr, _dst_host: Option<&str>) -> Result<()> {
        self.sock.send_to(data, dst).await?;
        Ok(())
    }

    async fn recv_from(&self) -> Result<(Vec<u8>, SocketAddr)> {
        let mut buf = vec![0u8; 65535];
        let (n, src) = self.sock.recv_from(&mut buf).await?;
        buf.truncate(n);
        Ok((buf, src))
    }
}
