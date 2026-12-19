//! TLS 分片（直连出站）：把首个 TLS ClientHello 在 TCP 字节流上切成多段，
//! 段间插入短延迟，使只看单个报文的 SNI 阻断设备拼不出完整的 ClientHello。
//!
//! 仅作用于 direct 出站：warp 出站的流量在 WireGuard / MASQUE 隧道内，
//! 外层看不到 SNI，分片没有意义。
//!
//! 实现为 `AsyncWrite` 包装：第一次 `poll_write` 若数据是 ClientHello
//! （`0x16 0x03 _ _ _ 0x01`）就按随机长度切片依次写出，其后原样透传。

use rand::Rng;
use std::io;
use std::future::Future;
use std::pin::Pin;
use std::task::{ready, Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{sleep, Sleep};

/// 分片参数：每片字节数范围、片间延迟范围（毫秒），均为闭区间。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FragmentConfig {
    pub len: (usize, usize),
    pub interval_ms: (u64, u64),
}

impl FragmentConfig {
    pub const DEFAULT_LEN: &'static str = "100-200";
    pub const DEFAULT_INTERVAL: &'static str = "10-20";

    /// 解析 `"min-max"` 或单个数字；空串走默认值。
    pub fn parse(len: &str, interval_ms: &str) -> Result<Self, String> {
        let len = parse_range::<usize>(or_default(len, Self::DEFAULT_LEN))
            .ok_or_else(|| format!("TLS 分片长度 `{len}` 无效，应为 `最小-最大`（字节），如 100-200"))?;
        let interval_ms = parse_range::<u64>(or_default(interval_ms, Self::DEFAULT_INTERVAL))
            .ok_or_else(|| format!("TLS 分片间隔 `{interval_ms}` 无效，应为 `最小-最大`（毫秒），如 10-20"))?;
        if len.0 == 0 {
            return Err("TLS 分片长度最小值必须 ≥ 1".into());
        }
        Ok(Self { len, interval_ms })
    }
}

fn or_default<'a>(v: &'a str, d: &'a str) -> &'a str {
    if v.trim().is_empty() {
        d
    } else {
        v.trim()
    }
}

fn parse_range<T: std::str::FromStr + PartialOrd + Copy>(s: &str) -> Option<(T, T)> {
    let (a, b) = match s.split_once('-') {
        Some((a, b)) => (a.trim().parse().ok()?, b.trim().parse().ok()?),
        None => {
            let v: T = s.trim().parse().ok()?;
            (v, v)
        }
    };
    (a <= b).then_some((a, b))
}

/// 数据是否以 TLS ClientHello 开头（记录头 + handshake type=1）。
fn is_client_hello(buf: &[u8]) -> bool {
    buf.len() >= 6 && buf[0] == 0x16 && buf[1] == 0x03 && buf[5] == 0x01
}

/// 把 `total` 字节切成若干片，返回每片的结束偏移。
fn plan_cuts(total: usize, (lo, hi): (usize, usize)) -> Vec<usize> {
    let mut rng = rand::thread_rng();
    let mut cuts = Vec::new();
    let mut pos = 0;
    while pos < total {
        let n = rng.gen_range(lo..=hi.max(lo)).min(total - pos);
        pos += n;
        cuts.push(pos);
    }
    cuts
}

enum State {
    /// 尚未写过任何数据。
    Fresh,
    /// 正在分片写出首包。
    Writing {
        data: Vec<u8>,
        cuts: Vec<usize>,
        idx: usize,
        /// 当前片内已写出的字节数。
        off: usize,
        wait: Option<Pin<Box<Sleep>>>,
    },
    /// 之后原样透传。
    Done,
}

pub struct FragmentStream<S> {
    inner: S,
    cfg: FragmentConfig,
    state: State,
}

impl<S> FragmentStream<S> {
    pub fn new(inner: S, cfg: FragmentConfig) -> Self {
        Self { inner, cfg, state: State::Fresh }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for FragmentStream<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for FragmentStream<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if matches!(this.state, State::Fresh) {
            if is_client_hello(buf) && !buf.is_empty() {
                this.state = State::Writing {
                    cuts: plan_cuts(buf.len(), this.cfg.len),
                    data: buf.to_vec(),
                    idx: 0,
                    off: 0,
                    wait: None,
                };
            } else {
                this.state = State::Done;
            }
        }
        loop {
            match &mut this.state {
                State::Done | State::Fresh => return Pin::new(&mut this.inner).poll_write(cx, buf),
                State::Writing { data, cuts, idx, off, wait } => {
                    if let Some(w) = wait {
                        ready!(w.as_mut().poll(cx));
                        *wait = None;
                    }
                    let start = if *idx == 0 { 0 } else { cuts[*idx - 1] };
                    let end = cuts[*idx];
                    let n = ready!(Pin::new(&mut this.inner).poll_write(cx, &data[start + *off..end]))?;
                    if n == 0 {
                        return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                    }
                    *off += n;
                    if start + *off < end {
                        continue;
                    }
                    *idx += 1;
                    *off = 0;
                    if *idx == cuts.len() {
                        let total = data.len();
                        this.state = State::Done;
                        return Poll::Ready(Ok(total));
                    }
                    let (lo, hi) = this.cfg.interval_ms;
                    let ms = rand::thread_rng().gen_range(lo..=hi.max(lo));
                    *wait = Some(Box::pin(sleep(Duration::from_millis(ms))));
                }
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn hello(n: usize) -> Vec<u8> {
        let mut v = vec![0x16, 0x03, 0x01, 0x02, 0x00, 0x01];
        v.extend((0..n.saturating_sub(6)).map(|i| i as u8));
        v
    }

    #[test]
    fn parse_ranges() {
        let c = FragmentConfig::parse("", "").unwrap();
        assert_eq!((c.len, c.interval_ms), ((100, 200), (10, 20)));
        assert_eq!(FragmentConfig::parse("5", "0").unwrap().len, (5, 5));
        assert!(FragmentConfig::parse("200-100", "1").is_err());
        assert!(FragmentConfig::parse("0-10", "1").is_err());
        assert!(FragmentConfig::parse("abc", "1").is_err());
    }

    #[test]
    fn cuts_cover_all() {
        let cuts = plan_cuts(517, (100, 200));
        assert_eq!(*cuts.last().unwrap(), 517);
        assert!(cuts.windows(2).all(|w| w[1] > w[0]));
    }

    #[tokio::test]
    async fn fragments_hello_preserves_bytes() {
        let (a, mut b) = tokio::io::duplex(64 * 1024);
        let cfg = FragmentConfig { len: (50, 80), interval_ms: (1, 2) };
        let mut s = FragmentStream::new(a, cfg);
        let data = hello(517);
        s.write_all(&data).await.unwrap();
        s.write_all(b"second").await.unwrap(); // 之后透传
        drop(s);
        let mut got = Vec::new();
        b.read_to_end(&mut got).await.unwrap();
        assert_eq!([&data[..], b"second"].concat(), got);
    }

    #[tokio::test]
    async fn non_tls_passthrough() {
        let (a, mut b) = tokio::io::duplex(1024);
        let mut s = FragmentStream::new(a, FragmentConfig { len: (1, 1), interval_ms: (50, 50) });
        let t = std::time::Instant::now();
        s.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
        assert!(t.elapsed() < Duration::from_millis(40), "非 TLS 不应被延迟");
        drop(s);
        let mut got = Vec::new();
        b.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"GET / HTTP/1.1\r\n\r\n");
    }
}
