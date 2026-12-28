pub mod anytls;
pub mod dial;
pub mod direct;
pub mod dns;
pub mod http;
pub mod hysteria2;
pub mod pool;
pub mod selector;
pub mod shadowquic;
pub mod shadowsocks;
pub mod socks5;
pub mod speedtest;
pub mod squic;
pub mod sunnyquic;
pub mod trojan;
pub mod vmess;

use crate::utils::error::Context;
use anyhow::bail;
use anytls::AnytlsOutbound;
use async_trait::async_trait;
use dashmap::DashMap;
use dial::DialOptions;
use direct::DirectOutbound;
use dns::DnsOutbound;
use hysteria2::Hysteria2Outbound;
use selector::SelectorOutbound;
use serde::Serialize;
use shadowquic::ShadowQuicOutbound;
use shadowsocks::ShadowsocksOutbound;
use socks5::Socks5Outbound;
use speedtest::SpeedtestOutbound;
use std::io;
use std::io::IoSlice;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
use std::task::Poll;
use std::time::Duration;
use sunnyquic::SunnyQuicOutbound;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::Mutex;
use tokio::sync::broadcast::{self, error::RecvError};
use tokio::sync::mpsc::{Receiver, Sender};
use tokio::task::JoinSet;
use tracing::debug;
use tracing::{info, warn};
use trojan::TrojanOutbound;
use vmess::VmessOutbound;

use crate::config::Config;
use crate::dns::resolve_target;
use crate::proxy::observe::get_observer;
use crate::proxy::{SessionCloser, TargetAddr};
use crate::utils::interface::{InterfaceInfo, InterfaceManager, resolve_iface};
use crate::utils::shutdown;
use crate::utils::socket::socket_helpers::{new_tcp_stream, new_udp_socket};

use bytes::Bytes;

use super::SourceAddr;

pub static OUTBOUNDS_MAP: LazyLock<DashMap<String, Arc<dyn AnyOutbound>>> =
    LazyLock::new(DashMap::new);

pub fn init_outbounds(cfg: &Config) -> anyhow::Result<()> {
    let servers = &cfg.outbounds.servers;

    fn get_priority(protocol: &str) -> u8 {
        match protocol {
            "selector" => 2,
            "urltest" => 1,
            _ => 0,
        }
    }

    let mut sorted_servers: Vec<_> = servers.iter().collect();
    sorted_servers.sort_by_key(|(_, cfg)| get_priority(cfg.protocol_type.as_str()));

    for (name, item) in sorted_servers {
        let protocol = item.protocol_type.clone().to_lowercase();
        let name_str = name.clone();

        let out_result: Arc<dyn AnyOutbound> = match protocol.as_str() {
            "direct" => DirectOutbound::new(name_str, item)?,
            "shadowquic" => ShadowQuicOutbound::new(name_str, item)?,
            "sunnyquic" => SunnyQuicOutbound::new(name_str, item)?,
            "trojan" => TrojanOutbound::new(name_str, item)?,
            "anytls" => AnytlsOutbound::new(name_str, item)?,
            "hysteria2" | "hy2" => Hysteria2Outbound::new(name_str, item)?,
            "socks5" => Socks5Outbound::new(name_str, item)?,
            "shadowsocks" => ShadowsocksOutbound::new(name_str, item)?,
            "vmess" => VmessOutbound::new(name_str, item)?,
            "dns" => DnsOutbound::new(name_str, item)?,
            "speedtest" => SpeedtestOutbound::new(name_str, item)?,
            "selector" => SelectorOutbound::new(name_str, item)?,
            "urltest" => SelectorOutbound::new(name_str, item)?,
            _ => bail!("Unknown outbound type: {}", protocol),
        };

        OUTBOUNDS_MAP.insert(name.clone(), out_result.clone());

        if let Some(observer) = get_observer() {
            observer.register_outbound(name, out_result.protocol());
        }
    }

    let final_tag: String = match &cfg.outbounds.final_outbound {
        Some(tag) => tag.clone(),
        None => OUTBOUNDS_MAP
            .iter()
            .next()
            .map(|entry| entry.key().clone())
            .with_context(
                || "at least one outbound must be registered before setting default_server",
            )?,
    };

    // 先 clone 再 drop Ref（释放 DashMap 读锁），避免 insert 时获取写锁死锁
    let default_outbound = match OUTBOUNDS_MAP.get(&final_tag) {
        Some(o) => o.clone(),
        None => {
            bail!(
                "Final outbound tag '{}' not found in servers config",
                final_tag
            );
        }
    };
    OUTBOUNDS_MAP.insert("default_server".to_string(), default_outbound);
    Ok(())
}

/// Release all outbound instances before closing shared cache databases.
/// Selectors may own persistent cache handles.
pub fn shutdown_outbounds() {
    OUTBOUNDS_MAP.clear();
}

/// Minimum gap between selector re-tests forced by outbound failures: a burst of
/// failing requests must not each start a full latency test round.
const FORCED_TEST_DEBOUNCE: Duration = Duration::from_secs(5);

static LAST_FORCED_TEST: LazyLock<DashMap<String, tokio::time::Instant>> =
    LazyLock::new(DashMap::new);

/// Called when an outbound turned out to be unusable (dead QUIC path, failed
/// handshake, ...). Marks it as unreachable for the UI and asks every selector
/// owning it to re-test, so a urltest switches to a working node right away
/// instead of at the next periodic test.
pub fn report_outbound_unhealthy(outbound: &Arc<dyn AnyOutbound>) {
    let tag = outbound.tag().to_string();

    if let Some(observer) = get_observer() {
        observer.update_outbound_trace(outbound.clone(), -1, "", "", None, None);
    }

    let now = tokio::time::Instant::now();
    let tested_recently = LAST_FORCED_TEST
        .get(&tag)
        .map(|last| now.duration_since(*last) < FORCED_TEST_DEBOUNCE)
        .unwrap_or(false);
    if tested_recently {
        return;
    }
    LAST_FORCED_TEST.insert(tag.clone(), now);

    let selectors: Vec<Arc<dyn AnyOutbound>> = OUTBOUNDS_MAP
        .iter()
        .filter(|entry| {
            entry
                .value()
                .as_selector()
                .map(|selector| {
                    selector
                        .get_outbound_tags()
                        .iter()
                        .any(|child| child == &tag)
                })
                .unwrap_or(false)
        })
        .map(|entry| entry.value().clone())
        .collect();

    if selectors.is_empty() {
        return;
    }

    debug!(
        "outbound [{}] reported unhealthy, re-testing {} selector(s)",
        tag,
        selectors.len()
    );

    shutdown::spawn(async move {
        for outbound in selectors {
            if let Some(selector) = outbound.as_selector() {
                selector.check_all().await;
            }
        }
    });
}

const NETWORK_CHANGE_DEBOUNCE: Duration = Duration::from_secs(3);

/// Waits for a network change, then until no further change arrives for
/// `quiet`, so a burst of events counts once. Returns false once the channel
/// is closed with nothing pending.
async fn next_settled_change(rx: &mut broadcast::Receiver<()>, quiet: Duration) -> bool {
    match rx.recv().await {
        Ok(()) | Err(RecvError::Lagged(_)) => {}
        Err(RecvError::Closed) => return false,
    }
    loop {
        match tokio::time::timeout(quiet, rx.recv()).await {
            Ok(Ok(())) | Ok(Err(RecvError::Lagged(_))) => {}
            Ok(Err(RecvError::Closed)) | Err(_) => return true,
        }
    }
}

async fn retest_on_network_change(
    mut rx: broadcast::Receiver<()>,
    selectors: Vec<Arc<dyn AnyOutbound>>,
) {
    while next_settled_change(&mut rx, NETWORK_CHANGE_DEBOUNCE).await {
        info!(
            "network changed, re-testing {} selector(s)",
            selectors.len()
        );
        for outbound in &selectors {
            if let Some(selector) = outbound.as_selector() {
                selector.check_all().await;
            }
        }
    }
}

/// 在后台执行所有 selector 的首次测速，再进入周期测速，不阻塞应用启动。
pub fn start_outbound_tests() {
    let selectors: Vec<_> = OUTBOUNDS_MAP
        .iter()
        .filter(|entry| entry.key().as_str() == entry.value().tag())
        .filter(|entry| entry.value().as_selector().is_some())
        .map(|entry| entry.value().clone())
        .collect();

    if !selectors.is_empty()
        && let Some(rx) = InterfaceManager::subscribe()
    {
        shutdown::spawn(retest_on_network_change(rx, selectors.clone()));
    }

    shutdown::spawn(async move {
        let mut initial_tests = JoinSet::new();
        for outbound in &selectors {
            let outbound = outbound.clone();
            initial_tests.spawn(async move {
                if let Some(selector) = outbound.as_selector() {
                    selector.check_all().await;
                }
            });
        }

        while let Some(result) = initial_tests.join_next().await {
            if let Err(err) = result {
                warn!("selector initial latency test task failed: {}", err);
            }
        }

        let mut periodic_tests = JoinSet::new();
        for outbound in selectors {
            let Some(selector) = outbound.as_selector() else {
                continue;
            };
            let interval = selector.test_interval();
            let protocol = outbound.protocol().to_string();
            let tag = outbound.tag().to_string();

            info!(
                "{} [{}] started latency test loop with interval {:?}",
                protocol, tag, interval
            );
            periodic_tests.spawn(async move {
                loop {
                    tokio::time::sleep(interval).await;
                    let Some(selector) = outbound.as_selector() else {
                        return;
                    };
                    selector.check_all().await;
                }
            });
        }

        while let Some(result) = periodic_tests.join_next().await {
            if let Err(err) = result {
                warn!("selector periodic latency test task failed: {}", err);
            }
        }
    });
}

pub fn try_get_outbound_by_tag(tag: &str) -> Arc<dyn AnyOutbound> {
    match OUTBOUNDS_MAP.get(tag) {
        Some(r) => return r.clone(),
        // Falling back to the default can only fail before init_outbounds has
        // run, which is a startup-ordering invariant violation.
        None => get_default_outbound().expect("default outbound must be registered before lookups"),
    }
}

pub fn get_outbound_by_tag(tag: &str) -> anyhow::Result<Arc<dyn AnyOutbound>> {
    OUTBOUNDS_MAP
        .get(tag)
        .map(|r| r.clone())
        .with_context(|| format!("can not find outbound: {}", tag))
}

pub fn get_default_outbound() -> anyhow::Result<Arc<dyn AnyOutbound>> {
    get_outbound_by_tag("default_server".as_ref())
}

fn select_outbound_interface(
    bind_interface: Option<&str>,
    connect_to: Option<SocketAddr>,
) -> Option<Arc<InterfaceInfo>> {
    // Mobile VPN runtimes already keep the proxy process/provider outside the
    // tunnel. Binding sockets to the current physical interface would pin them
    // to Wi-Fi or cellular and break subsequent network handoffs.
    if crate::utils::os::is_mobile() {
        return None;
    }

    let mut used_interface = bind_interface.and_then(|name| resolve_iface(name, None).ok());

    let is_loopback = connect_to.map(|a| a.ip().is_loopback()).unwrap_or(false);

    if used_interface.is_none() && !is_loopback {
        used_interface = InterfaceManager::selected_iface();
    }

    used_interface
}

/// Statistics for a packet session
#[derive(Debug, Default)]
pub struct PacketStats {
    sent_bytes: AtomicU64,
    recv_bytes: AtomicU64,
}

impl PacketStats {
    pub fn add_sent(&self, bytes: u64) {
        self.sent_bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn add_recv(&self, bytes: u64) {
        self.recv_bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn get_sent(&self) -> u64 {
        self.sent_bytes.load(Ordering::Relaxed)
    }

    pub fn get_recv(&self) -> u64 {
        self.recv_bytes.load(Ordering::Relaxed)
    }
}

/// A trait alias for streams that implement AsyncRead, AsyncWrite, Unpin, Send.
pub trait ReadWrite: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send + ?Sized> ReadWrite for T {}

/// A boxed trait object for any stream that implements ReadWrite.
pub type AnyStream = Box<dyn ReadWrite>;
pub type PacketInfo = (SourceAddr, TargetAddr, Bytes);

pub struct LazyHandshakeStream {
    stream: AnyStream,
    handshake: Option<Vec<u8>>,
}

impl LazyHandshakeStream {
    pub fn new(stream: AnyStream, handshake: Vec<u8>) -> Self {
        Self {
            stream,
            handshake: Some(handshake),
        }
    }
}

impl AsyncRead for LazyHandshakeStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for LazyHandshakeStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();

        if let Some(handshake_data) = &mut this.handshake {
            let slices = [IoSlice::new(handshake_data), IoSlice::new(buf)];

            match Pin::new(&mut this.stream).poll_write_vectored(cx, &slices) {
                Poll::Ready(Ok(n)) => {
                    if n == 0 {
                        return Poll::Ready(Ok(0));
                    }

                    let handshake_len = handshake_data.len();
                    if n >= handshake_len {
                        this.handshake = None;

                        let written_user = n - handshake_len;
                        if written_user == 0 && !buf.is_empty() {
                            return Pin::new(&mut this.stream).poll_write(cx, buf);
                        }
                        Poll::Ready(Ok(written_user))
                    } else {
                        handshake_data.drain(0..n);
                        cx.waker().wake_by_ref();
                        Poll::Pending
                    }
                }
                Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                Poll::Pending => Poll::Pending,
            }
        } else {
            Pin::new(&mut this.stream).poll_write(cx, buf)
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_flush(cx)
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_shutdown(cx)
    }
}

#[async_trait]
pub trait AnyPacket: Send + Sync {
    async fn send_to(
        &self,
        _buf: Bytes,
        _from: &SourceAddr,
        _target: &TargetAddr,
    ) -> anyhow::Result<usize> {
        bail!("Not supported")
    }

    async fn recv_from(&self) -> anyhow::Result<PacketInfo> {
        bail!("Not supported")
    }

    async fn send_many(&self, items: &[PacketInfo]) -> anyhow::Result<usize> {
        let mut r = 0;
        for (from, target, buf) in items {
            r += self.send_to(buf.clone(), from, target).await?;
        }
        Ok(r)
    }

    async fn recv_many(&self, packets: &mut Vec<PacketInfo>) -> anyhow::Result<()> {
        packets.clear();
        packets.push(self.recv_from().await?);
        Ok(())
    }

    fn closer(&self) -> Option<Arc<SessionCloser>> {
        None
    }

    fn get_udp_stats(&self) -> Option<(u64, u64, u64)> {
        None
    }
}

#[async_trait]
impl AnyPacket for tokio::net::UdpSocket {
    async fn send_to(
        &self,
        buf: Bytes,
        _from: &SourceAddr,
        target: &TargetAddr,
    ) -> anyhow::Result<usize> {
        match target {
            TargetAddr::Ip(addr) => self.send_to(&buf, *addr).await.context("send_to failed"),
            _ => bail!("Domain address not supported for direct UDP"),
        }
    }

    async fn recv_from(&self) -> anyhow::Result<PacketInfo> {
        let (data, addr) = crate::utils::socket::udp_recv::recv_from(self).await?;
        let target = TargetAddr::Ip(std::net::SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(0, 0, 0, 0)),
            0,
        ));
        Ok((TargetAddr::Ip(addr), target, data))
    }
}

#[async_trait]
pub trait AnyOutbound: Send + Sync {
    fn tag(&self) -> &str;
    fn protocol(&self) -> &str;
    fn dns_server_name(&self) -> Option<&str>;

    fn as_selector(&self) -> Option<&SelectorOutbound> {
        None
    }

    fn bind_interface(&self) -> Option<&str> {
        None
    }

    async fn connect_packet(&self, final_target: &TargetAddr)
    -> anyhow::Result<Arc<dyn AnyPacket>>;

    fn connect_timeout(&self) -> Duration;

    async fn connect_stream_base(&self) -> anyhow::Result<AnyStream>;

    async fn connect_stream_with(
        &self,
        _target: &TargetAddr,
        _stream: AnyStream,
    ) -> anyhow::Result<AnyStream>;

    async fn connect_stream(&self, target: &TargetAddr) -> anyhow::Result<AnyStream> {
        let s = self.connect_stream_base().await?;
        self.connect_stream_with(target, s).await
    }

    async fn retry_connect_stream(&self, _target: &TargetAddr) -> anyhow::Result<AnyStream> {
        bail!("not implemented")
    }

    fn is_pool(&self) -> bool {
        false
    }

    async fn resolve(&self, _domain: &str) -> anyhow::Result<Option<IpAddr>> {
        Ok(None)
    }

    async fn resolve_addr(&self, address: &TargetAddr) -> anyhow::Result<SocketAddr> {
        resolve_target(address, self.dns_server_name()).await
    }

    fn dial_options(&self) -> DialOptions {
        DialOptions::default()
    }

    /// Opens a TCP connection to `address`, trying each address its domain resolves to.
    async fn connect_tcp(&self, address: &TargetAddr) -> anyhow::Result<TcpStream> {
        dial::connect_tcp_target(
            address,
            self.dns_server_name(),
            self.bind_interface(),
            self.connect_timeout(),
            self.dial_options(),
        )
        .await
    }

    async fn new_tcp_stream(&self, connect_to: SocketAddr) -> anyhow::Result<TcpStream> {
        let used_interface = select_outbound_interface(self.bind_interface(), Some(connect_to));

        Ok(tokio::time::timeout(
            self.connect_timeout(),
            new_tcp_stream(connect_to, used_interface, None),
        )
        .await
        .context("connect timeout")??)
    }

    async fn new_udp_socket(&self, connect_to: SocketAddr) -> io::Result<UdpSocket> {
        let used_interface = select_outbound_interface(self.bind_interface(), Some(connect_to));

        new_udp_socket(None, used_interface, Some(connect_to), None).await
    }
    async fn get_uplink_state(&self) -> Option<PathState> {
        None
    }
    async fn get_downlink_state(&self) -> Option<PathState> {
        None
    }
}
#[derive(Debug, Clone, Serialize)]
pub struct PathState {
    pub lost_packets: u64,
    pub sent_packets: u64,
    pub mtu: u16,
    pub rtt: f32,
}

#[derive(Clone, Copy, Debug)]
pub enum UdpMode {
    OverStream,
    OverDatagram,
}

pub type SessionKey = (SourceAddr, TargetAddr);
pub type SessionMap = Arc<DashMap<Arc<SessionKey>, Sender<Bytes>>>;

pub struct UdpHandler {
    udp_tx: Arc<dyn AnyPacket>,
    udp_rx: Mutex<Receiver<Bytes>>,
    session_key: Arc<SessionKey>,
}

impl UdpHandler {
    pub fn new(
        udp_tx: Arc<dyn AnyPacket>,
        udp_rx: Receiver<Bytes>,
        session_key: Arc<SessionKey>,
    ) -> Self {
        UdpHandler {
            udp_tx,
            udp_rx: Mutex::new(udp_rx),
            session_key,
        }
    }
}

#[async_trait]
impl AnyPacket for UdpHandler {
    async fn send_to(
        &self,
        buf: Bytes,
        from: &SourceAddr,
        target: &TargetAddr,
    ) -> anyhow::Result<usize> {
        self.udp_tx.send_to(buf, from, target).await
    }

    async fn recv_from(&self) -> anyhow::Result<PacketInfo> {
        let mut rx = self.udp_rx.lock().await;
        match rx.recv().await {
            Some(data) => Ok((self.session_key.0.clone(), self.session_key.1.clone(), data)),
            None => bail!("UDP session channel closed"),
        }
    }

    async fn recv_many(&self, packets: &mut Vec<PacketInfo>) -> anyhow::Result<()> {
        let mut rx = self.udp_rx.lock().await;
        let first = match rx.recv().await {
            Some(data) => data,
            None => bail!("recv channel closed"),
        };
        packets.clear();
        packets.push((
            self.session_key.0.clone(),
            self.session_key.1.clone(),
            first,
        ));
        while let Result::Ok(data) = rx.try_recv() {
            packets.push((self.session_key.0.clone(), self.session_key.1.clone(), data));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn burst_of_network_changes_settles_once() {
        let (tx, mut rx) = broadcast::channel(8);
        tx.send(()).unwrap();
        tokio::spawn({
            let tx = tx.clone();
            async move {
                tokio::time::sleep(Duration::from_secs(1)).await;
                tx.send(()).unwrap();
                tokio::time::sleep(Duration::from_secs(2)).await;
                tx.send(()).unwrap();
            }
        });

        let start = tokio::time::Instant::now();
        assert!(next_settled_change(&mut rx, NETWORK_CHANGE_DEBOUNCE).await);
        assert_eq!(start.elapsed(), Duration::from_secs(6));
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn separate_network_changes_settle_separately() {
        let (tx, mut rx) = broadcast::channel(8);
        tx.send(()).unwrap();
        assert!(next_settled_change(&mut rx, NETWORK_CHANGE_DEBOUNCE).await);

        tx.send(()).unwrap();
        assert!(next_settled_change(&mut rx, NETWORK_CHANGE_DEBOUNCE).await);
    }

    #[tokio::test(start_paused = true)]
    async fn closed_channel_stops_waiting() {
        let (tx, mut rx) = broadcast::channel::<()>(8);
        drop(tx);
        assert!(!next_settled_change(&mut rx, NETWORK_CHANGE_DEBOUNCE).await);
    }

    #[test]
    fn get_outbound_by_tag_returns_error_for_unknown_tag() {
        let tag = "definitely-not-registered-outbound";
        let err = match get_outbound_by_tag(tag) {
            Ok(_) => panic!("unknown tag must be an error"),
            Err(e) => e,
        };
        assert!(
            err.to_string().contains(tag),
            "error should name the missing tag: {err}"
        );
    }
}
