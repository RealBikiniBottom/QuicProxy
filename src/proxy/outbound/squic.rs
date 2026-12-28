use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Poll, ready};
use std::time::Duration;

use anyhow::{Result, bail};
use async_trait::async_trait;
use bytes::Bytes;
use futures::future::{BoxFuture, FutureExt};
use shadowquic::SEncode;
use shadowquic::msgs::squic::SQReq;
use shadowquic::squic::outbound::{
    apply_client_fec_negotiation, associate_udp, get_peer_conn_stats,
};
use shadowquic::squic::{SQConn, auth_sunny, handle_udp_packet_recv};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::Mutex;
use tokio::sync::SetOnce;
use tokio::sync::broadcast::error::RecvError;
use tokio::sync::mpsc::{Receiver, Sender};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use crate::config::{ExtraPathConfig, OutboundConfig};
use crate::proxy::outbound::{
    AnyOutbound, AnyStream, LazyHandshakeStream, UdpMode, get_outbound_by_tag,
    report_outbound_unhealthy, select_outbound_interface,
};
use crate::proxy::squic_bridge::conn::StackConn;
use crate::proxy::squic_bridge::endpoint::{
    ClientParams, PreparedClient, StackClient, bind_extra_path_sockets,
};
use crate::proxy::squic_bridge::{
    QuicStack, SquicProtocol, port_hopping_interval, target_to_socks, to_upstream_fec,
    validate_stack_combo, warn_ignored_fec,
};
use crate::proxy::{TargetAddr, TlsConfig};
use crate::utils::error::Context;
use crate::utils::format_duration;
use crate::utils::interface::InterfaceManager;
use crate::utils::socket::socket_helpers::new_udp_socket;

use super::AnyPacket;

const DOWNLINK_STATS_TIMEOUT: Duration = Duration::from_secs(3);
const LIVENESS_PROBE_TIMEOUT: Duration = Duration::from_millis(800);
const LIVENESS_PROBE_MAX_TIMEOUT: Duration = Duration::from_secs(3);
const CONN_UNHEALTHY_CLOSE_CODE: u64 = 1;
const CONN_UNHEALTHY_REASON: &[u8] = b"connection unhealthy";
const NETWORK_CHANGED_REASON: &[u8] = b"network changed";
const ZERO_RTT_REJECTED_REASON: &[u8] = b"0-rtt rejected";
const ZERO_RTT_REPLAY_LIMIT: usize = 64 * 1024;

struct CachedClient {
    conn: StackConn,
    sq: SQConn<StackConn>,
    client: StackClient,
    zero_rtt_rejected: Arc<std::sync::atomic::AtomicBool>,
}

pub struct SquicOutbound {
    tag: String,
    protocol: SquicProtocol,
    address: TargetAddr,
    username: String,
    password: String,
    dns_server_name: Option<String>,
    bind_interface: Option<String>,
    connect_timeout: Duration,
    udp_mod: UdpMode,
    prepared: PreparedClient,
    zero_rtt: bool,
    liveness_probe: bool,
    stack: QuicStack,
    fec: Option<shadowquic::config::FecCfg>,
    extra_paths: Vec<ExtraPathConfig>,
    cached_client: Arc<Mutex<Option<CachedClient>>>,
    iface_reset_task: Option<JoinHandle<()>>,
    hop_task: Option<JoinHandle<()>>,
}

async fn encode_req(req: &SQReq) -> anyhow::Result<Vec<u8>> {
    struct Buf(Vec<u8>);
    impl AsyncWrite for Buf {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.0.extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(
            self: Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(
            self: Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    let mut buf = Buf(Vec::new());
    req.encode(&mut buf)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    Ok(buf.0)
}

async fn migrate_cached_conn(
    cache: &Mutex<Option<CachedClient>>,
    rebind_lock: &Mutex<()>,
    tag: &str,
    bind_interface: Option<&str>,
) {
    let _guard = rebind_lock.lock().await;
    let mut lock = cache.lock().await;
    let Some(cached) = lock.as_ref() else {
        return;
    };
    let remote = cached.conn.remote_address();
    let iface = select_outbound_interface(bind_interface, Some(remote));
    let rebound = match new_udp_socket(None, iface, Some(remote), None).await {
        Ok(socket) => socket
            .into_std()
            .and_then(|socket| cached.client.rebind(socket)),
        Err(e) => Err(e),
    };
    match rebound {
        Ok(()) => info!(
            "[{}] migrated quic connection {} to the new network",
            tag,
            cached.conn.peer_id()
        ),
        Err(e) => {
            warn!(
                "[{}] failed to migrate quic connection {}, resetting it: {}",
                tag,
                cached.conn.peer_id(),
                e
            );
            cached
                .conn
                .close(CONN_UNHEALTHY_CLOSE_CODE, NETWORK_CHANGED_REASON);
            *lock = None;
        }
    }
}

impl SquicOutbound {
    pub fn new(
        tag: String,
        cfg: &OutboundConfig,
        protocol: SquicProtocol,
    ) -> Result<Arc<dyn AnyOutbound>> {
        let connect_timeout = cfg.connect_timeout();
        let mut tls = TlsConfig::from_outbound(cfg)?;
        tls.zero_rtt = cfg.tls.as_ref().and_then(|t| t.zero_rtt).unwrap_or(true);
        let stack = QuicStack::parse(cfg.stack.as_deref(), protocol)?;
        validate_stack_combo(protocol, stack, None, Some(cfg))?;
        warn_ignored_fec(stack, cfg.fec.as_ref());
        let fec = to_upstream_fec(cfg.fec.as_ref(), stack);
        if let Some(fec) = fec.as_ref() {
            fec.validate().map_err(|e| anyhow::anyhow!("{e}"))?;
        }

        let (username, password) = match protocol {
            SquicProtocol::ShadowQuic => {
                if !tls.enable_jls {
                    bail!(
                        "shadowquic outbound '{}' requires tls.enable_jls; use type sunnyquic for username/password",
                        tag
                    );
                }
                (tls.jls_username.clone(), tls.jls_password.clone())
            }
            SquicProtocol::SunnyQuic => {
                if tls.enable_jls {
                    bail!("sunnyquic outbound '{}' does not support JLS", tag);
                }
                let (u, p) = cfg.credentials(&tag)?;
                (u.to_string(), p.to_string())
            }
        };

        let udp_mod = match cfg.udp_mode_or("stream") {
            "datagram" => UdpMode::OverDatagram,
            _ => UdpMode::OverStream,
        };
        let extra_paths = cfg.extra_paths.clone().unwrap_or_default();
        let prepared = PreparedClient::build(
            stack,
            ClientParams {
                idle_timeout: cfg.idle_timeout(),
                verify_peer: !tls.insecure,
                zero_rtt: tls.zero_rtt,
                ca_cert_path: tls.cert.as_deref(),
                sni: tls.sni.clone(),
                alpn: tls.alpns.clone(),
                congestion_controller: cfg.congestion_controller.clone(),
                username: username.clone(),
                password: password.clone(),
                is_jls: tls.enable_jls,
                enable_gso: cfg.gso,
                enable_mtudis: cfg.mtu_discoveriy,
                initial_mtu: cfg.initial_mtu,
                min_mtu: cfg.min_mtu,
                fec: cfg.fec.as_ref(),
                max_path_num: cfg.max_path_num.unwrap_or(12),
            },
            extra_paths.clone(),
        )?;

        let cached_client = Arc::new(Mutex::new(None));
        let rebind_lock = Arc::new(Mutex::new(()));
        let iface_reset_task = InterfaceManager::subscribe().map(|mut rx| {
            let cache = cached_client.clone();
            let rebind_lock = rebind_lock.clone();
            let tag = tag.clone();
            let bind_interface = cfg.bind_interface.clone();
            tokio::spawn(async move {
                loop {
                    match rx.recv().await {
                        Ok(()) => {
                            migrate_cached_conn(
                                &cache,
                                &rebind_lock,
                                &tag,
                                bind_interface.as_deref(),
                            )
                            .await;
                        }
                        Err(RecvError::Lagged(n)) => {
                            debug!("[{}] iface change watcher lagged by {} events", tag, n);
                        }
                        Err(RecvError::Closed) => break,
                    }
                }
            })
        });

        let hop_task = cfg.port_hopping.as_ref().filter(|h| h.enable).map(|hop| {
            let cache = cached_client.clone();
            let rebind_lock = rebind_lock.clone();
            let tag = tag.clone();
            let bind_interface = cfg.bind_interface.clone();
            let interval = hop.interval;
            let jitter = hop.interval_jitter;
            tokio::spawn(async move {
                loop {
                    let wait = port_hopping_interval(interval, jitter);
                    tokio::time::sleep(Duration::from_millis(wait)).await;
                    migrate_cached_conn(&cache, &rebind_lock, &tag, bind_interface.as_deref())
                        .await;
                }
            })
        });

        let address = cfg.endpoint(&tag)?;
        Ok(Arc::new(Self {
            tag,
            protocol,
            address,
            username,
            password,
            dns_server_name: cfg.dns.clone(),
            bind_interface: cfg.bind_interface.clone(),
            connect_timeout,
            udp_mod,
            prepared,
            zero_rtt: tls.zero_rtt,
            liveness_probe: cfg.liveness_probe,
            stack,
            fec,
            extra_paths,
            cached_client,
            iface_reset_task,
            hop_task,
        }))
    }

    fn report_unhealthy(&self) {
        match get_outbound_by_tag(self.tag()) {
            Ok(outbound) => report_outbound_unhealthy(&outbound),
            Err(e) => warn!(
                "[{}] failed to report unhealthy outbound: {}",
                self.tag(),
                e
            ),
        }
    }

    async fn probe_connection(&self, sq: &SQConn<StackConn>, conn: &StackConn) -> bool {
        let timeout = (conn.rtt() * 4)
            .clamp(LIVENESS_PROBE_TIMEOUT, LIVENESS_PROBE_MAX_TIMEOUT)
            .min(self.connect_timeout);
        let probe = async {
            match get_peer_conn_stats(sq).await {
                Ok(_) => true,
                Err(e) => {
                    debug!("[{}] liveness probe failed: {e}", self.tag());
                    false
                }
            }
        };
        tokio::time::timeout(timeout, probe).await.unwrap_or(false)
    }

    async fn ensure_connection(&self) -> anyhow::Result<(StackConn, SQConn<StackConn>)> {
        let mut lock = self.cached_client.lock().await;
        if let Some(cached) = lock.as_ref()
            && cached
                .zero_rtt_rejected
                .load(std::sync::atomic::Ordering::Relaxed)
        {
            cached
                .conn
                .close(CONN_UNHEALTHY_CLOSE_CODE, ZERO_RTT_REJECTED_REASON);
            *lock = None;
        }

        if let Some(cached) = lock.as_ref() {
            if !cached.conn.close_reason_is_some() {
                if !self.liveness_probe || self.probe_connection(&cached.sq, &cached.conn).await {
                    debug!(
                        "[{}] reuse quic connection {}",
                        self.tag(),
                        cached.conn.peer_id()
                    );
                    return Ok((cached.conn.clone(), cached.sq.clone()));
                }
                warn!(
                    "[{}] quic connection {} stopped receiving traffic, closing it",
                    self.tag(),
                    cached.conn.peer_id()
                );
                cached
                    .conn
                    .close(CONN_UNHEALTHY_CLOSE_CODE, CONN_UNHEALTHY_REASON);
                *lock = None;
                self.report_unhealthy();
                bail!("[{}] connection is not responding", self.tag());
            }
        }

        match self.establish_connection().await {
            Ok(cached) => {
                info!(
                    "[{}] new quic connection {} to {}",
                    self.tag(),
                    cached.conn.peer_id(),
                    cached.conn.remote_address()
                );
                let result = (cached.conn.clone(), cached.sq.clone());
                *lock = Some(cached);
                Ok(result)
            }
            Err(e) => {
                *lock = None;
                self.report_unhealthy();
                Err(e)
            }
        }
    }

    async fn establish_connection(&self) -> anyhow::Result<CachedClient> {
        let remote_addr = self.resolve_addr(&self.address).await?;
        let socket = self.new_udp_socket(remote_addr).await?.into_std()?;
        let extra = if self.extra_paths.is_empty() {
            Vec::new()
        } else {
            bind_extra_path_sockets(&self.extra_paths).await?
        };
        let client = self.prepared.bind(socket, extra).await?;
        let conn = tokio::time::timeout(self.connect_timeout, client.connect(remote_addr))
            .await
            .with_context(|| {
                format!(
                    "connect timeout after {:?} to {}",
                    self.connect_timeout, remote_addr
                )
            })??;

        #[cfg(feature = "quic-noq")]
        if self.stack == QuicStack::Noq && !self.extra_paths.is_empty() {
            let bound = client.bound_addrs();
            for (path, local) in self.extra_paths.iter().zip(bound.iter().skip(1)) {
                if let Ok(dst) = path.addr.parse::<std::net::SocketAddr>() {
                    if let Err(e) = conn.add_extra_path(*local, dst).await {
                        warn!(
                            "[{}] failed to add extra path {}: {e}",
                            self.tag(),
                            path.addr
                        );
                    }
                }
            }
        }

        let authed = match self.protocol {
            SquicProtocol::ShadowQuic => SetOnce::new_with(Some(Ok(self.username.clone()))),
            SquicProtocol::SunnyQuic => SetOnce::new(),
        };
        let sq = SQConn::new(conn.clone(), authed);
        if self.protocol == SquicProtocol::SunnyQuic {
            let hash = shadowquic::sunnyquic::gen_sunny_user_hash(&self.username, &self.password);
            auth_sunny(&sq, &self.username, hash)
                .await
                .map_err(|e| anyhow::anyhow!("{e}"))?;
        }
        if let Some(fec) = self.fec.as_ref() {
            sq.start_initial_adaptive_fec(fec.tx);
        }
        let sq_udp = sq.clone();
        tokio::spawn(async move {
            let _ = handle_udp_packet_recv(sq_udp).await;
        });
        if let Some(fec) = self.fec.as_ref().filter(|f| f.needs_client_negotiation()) {
            let sq_fec = sq.clone();
            let fec = fec.clone();
            let conn_wait = conn.clone();
            tokio::spawn(async move {
                if conn_wait.authenticated().await {
                    let _ = apply_client_fec_negotiation(&sq_fec, &fec).await;
                }
            });
        }

        Ok(CachedClient {
            conn,
            sq,
            client,
            zero_rtt_rejected: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        })
    }

    fn watch_zero_rtt(
        &self,
        conn: &StackConn,
        flag: Arc<std::sync::atomic::AtomicBool>,
        verdict: BoxFuture<'static, bool>,
    ) -> BoxFuture<'static, bool> {
        let cache = self.cached_client.clone();
        let conn = conn.clone();
        let tag = self.tag.clone();
        async move {
            let accepted = verdict.await;
            if !accepted && !flag.swap(true, std::sync::atomic::Ordering::Relaxed) {
                warn!(
                    "[{}] server rejected 0-RTT on quic connection {}, replaying on a new one",
                    tag,
                    conn.peer_id()
                );
                conn.close(CONN_UNHEALTHY_CLOSE_CODE, ZERO_RTT_REJECTED_REASON);
                let mut lock = cache.lock().await;
                if matches!(&*lock, Some(cached) if cached.conn.peer_id() == conn.peer_id()) {
                    *lock = None;
                }
            }
            accepted
        }
        .boxed()
    }
}

#[async_trait]
impl AnyOutbound for SquicOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn protocol(&self) -> &str {
        self.protocol.as_str()
    }

    fn dns_server_name(&self) -> Option<&str> {
        self.dns_server_name.as_deref()
    }

    fn bind_interface(&self) -> Option<&str> {
        self.bind_interface.as_deref()
    }

    fn connect_timeout(&self) -> Duration {
        self.connect_timeout
    }

    async fn connect_stream_base(&self) -> anyhow::Result<AnyStream> {
        let (conn, sq) = self.ensure_connection().await?;
        let (send, recv, verdict) = conn
            .open_bi_with_verdict()
            .await
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        if tracing::enabled!(tracing::Level::DEBUG)
            && let Some((lost, sent, mtu, rtt)) = conn.path_stats()
        {
            debug!(
                "[{}] lost_packets: {}, sent_packets: {}, rtt: {}, mtu: {}",
                self.tag(),
                lost,
                sent,
                format_duration(Duration::from_secs_f32(rtt / 1000.0)),
                mtu,
            );
        }
        let stream: AnyStream = Box::new(shadowquic::squic::inbound::Unsplit { s: send, r: recv });
        if self.zero_rtt {
            let flag = {
                let lock = self.cached_client.lock().await;
                lock.as_ref()
                    .map(|c| c.zero_rtt_rejected.clone())
                    .unwrap_or_else(|| Arc::new(std::sync::atomic::AtomicBool::new(false)))
            };
            Ok(Box::new(ZeroRttStream::new(
                stream,
                self.watch_zero_rtt(&conn, flag, verdict),
                self.tag.clone(),
            )))
        } else {
            let _ = sq;
            Ok(stream)
        }
    }

    async fn connect_stream_with(
        &self,
        target: &TargetAddr,
        stream: AnyStream,
    ) -> anyhow::Result<AnyStream> {
        let handshake = encode_req(&SQReq::SQConnect(target_to_socks(target))).await?;
        Ok(Box::new(LazyHandshakeStream::new(stream, handshake)))
    }

    async fn connect_packet(&self, target: &TargetAddr) -> anyhow::Result<Arc<dyn AnyPacket>> {
        let (_conn, sq) = self.ensure_connection().await?;
        if self.zero_rtt {
            let _ = sq.authenticated().await;
        }
        let over_stream = matches!(self.udp_mod, UdpMode::OverStream);
        let (send, recv) = associate_udp(&sq, target_to_socks(target), over_stream)
            .await
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        Ok(Arc::new(ClientPacket {
            send,
            recv: Mutex::new(recv),
        }))
    }

    async fn get_uplink_state(&self) -> Option<super::PathState> {
        let (conn, _) = self.ensure_connection().await.ok()?;
        let (lost, sent, mtu, rtt) = conn.path_stats()?;
        Some(super::PathState {
            lost_packets: lost,
            sent_packets: sent,
            mtu,
            rtt,
        })
    }

    async fn get_downlink_state(&self) -> Option<super::PathState> {
        let (_conn, sq) = self.ensure_connection().await.ok()?;
        let result = tokio::time::timeout(DOWNLINK_STATS_TIMEOUT, get_peer_conn_stats(&sq)).await;
        match result {
            Ok(Ok(Ok(stats))) => Some(super::PathState {
                lost_packets: stats.lost_packets,
                sent_packets: stats.sent_packets,
                mtu: stats.current_mtu,
                rtt: stats.rtt as f32,
            }),
            _ => None,
        }
    }
}

impl Drop for SquicOutbound {
    fn drop(&mut self) {
        if let Some(handle) = self.iface_reset_task.take() {
            handle.abort();
        }
        if let Some(handle) = self.hop_task.take() {
            handle.abort();
        }
    }
}

struct ClientPacket {
    send: Sender<(Bytes, shadowquic::msgs::socks5::SocksAddr)>,
    recv: Mutex<Receiver<(Bytes, shadowquic::msgs::socks5::SocksAddr)>>,
}

#[async_trait]
impl AnyPacket for ClientPacket {
    async fn send_to(
        &self,
        buf: Bytes,
        _from: &TargetAddr,
        target: &TargetAddr,
    ) -> anyhow::Result<usize> {
        let len = buf.len();
        self.send
            .send((buf, target_to_socks(target)))
            .await
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        Ok(len)
    }

    async fn recv_from(&self) -> anyhow::Result<super::PacketInfo> {
        let (data, addr) = self
            .recv
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| anyhow::anyhow!("udp association closed"))?;
        let target = crate::proxy::squic_bridge::socks_to_target(&addr);
        Ok((target.clone(), target, data))
    }
}

enum ZeroRttPhase {
    Early,
    Replaying(BoxFuture<'static, io::Result<AnyStream>>),
    Settled,
}

struct ZeroRttStream {
    inner: AnyStream,
    outcome: BoxFuture<'static, bool>,
    sent: Vec<u8>,
    shutdown: bool,
    tag: String,
    phase: ZeroRttPhase,
}

impl ZeroRttStream {
    fn new(inner: AnyStream, outcome: BoxFuture<'static, bool>, tag: String) -> Self {
        Self {
            inner,
            outcome,
            sent: Vec::new(),
            shutdown: false,
            tag,
            phase: ZeroRttPhase::Early,
        }
    }

    fn resolve(&mut self, accepted: bool) {
        let sent = std::mem::take(&mut self.sent);
        if accepted {
            self.phase = ZeroRttPhase::Settled;
            return;
        }
        let tag = self.tag.clone();
        let shutdown = self.shutdown;
        self.phase = ZeroRttPhase::Replaying(
            async move {
                debug!("[{}] replaying {} bytes rejected as 0-RTT", tag, sent.len());
                let outbound = get_outbound_by_tag(&tag).map_err(io::Error::other)?;
                let mut stream = outbound
                    .connect_stream_base()
                    .await
                    .map_err(io::Error::other)?;
                stream.write_all(&sent).await?;
                if shutdown {
                    stream.shutdown().await?;
                } else {
                    stream.flush().await?;
                }
                Ok(stream)
            }
            .boxed(),
        );
    }

    fn poll_settled(&mut self, cx: &mut std::task::Context<'_>) -> Poll<io::Result<()>> {
        loop {
            match &mut self.phase {
                ZeroRttPhase::Settled => return Poll::Ready(Ok(())),
                ZeroRttPhase::Early => {
                    let accepted = ready!(self.outcome.poll_unpin(cx));
                    self.resolve(accepted);
                }
                ZeroRttPhase::Replaying(replay) => {
                    let stream = ready!(replay.as_mut().poll(cx));
                    self.phase = ZeroRttPhase::Settled;
                    self.inner = stream?;
                }
            }
        }
    }

    fn poll_early(&mut self, cx: &mut std::task::Context<'_>) -> Poll<()> {
        if !matches!(self.phase, ZeroRttPhase::Early) {
            return Poll::Ready(());
        }
        let accepted = ready!(self.outcome.poll_unpin(cx));
        self.resolve(accepted);
        Poll::Ready(())
    }
}

impl AsyncRead for ZeroRttStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.poll_early(cx).is_pending() {
            return match Pin::new(&mut this.inner).poll_read(cx, buf) {
                Poll::Ready(Err(_)) => Poll::Pending,
                other => other,
            };
        }
        ready!(this.poll_settled(cx))?;
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for ZeroRttStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.poll_early(cx).is_pending() {
            if this.sent.len() + buf.len() > ZERO_RTT_REPLAY_LIMIT {
                return Poll::Pending;
            }
            return match Pin::new(&mut this.inner).poll_write(cx, buf) {
                Poll::Ready(Ok(n)) => {
                    this.sent.extend_from_slice(&buf[..n]);
                    Poll::Ready(Ok(n))
                }
                Poll::Ready(Err(_)) => Poll::Pending,
                Poll::Pending => Poll::Pending,
            };
        }
        ready!(this.poll_settled(cx))?;
        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.poll_early(cx).is_pending() {
            return match Pin::new(&mut this.inner).poll_flush(cx) {
                Poll::Ready(Err(_)) => Poll::Pending,
                other => other,
            };
        }
        ready!(this.poll_settled(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.poll_early(cx).is_pending() {
            return match Pin::new(&mut this.inner).poll_shutdown(cx) {
                Poll::Ready(Ok(())) => {
                    this.shutdown = true;
                    Poll::Ready(Ok(()))
                }
                Poll::Ready(Err(_)) => Poll::Pending,
                Poll::Pending => Poll::Pending,
            };
        }
        ready!(this.poll_settled(cx))?;
        if this.shutdown {
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod zero_rtt_stream_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn stream_with_outcome() -> (
        ZeroRttStream,
        tokio::io::DuplexStream,
        tokio::sync::oneshot::Sender<bool>,
    ) {
        let (local, remote) = tokio::io::duplex(4 * ZERO_RTT_REPLAY_LIMIT);
        let (tx, rx) = tokio::sync::oneshot::channel();
        let outcome = async move { rx.await.unwrap_or(false) }.boxed();
        let stream = ZeroRttStream::new(Box::new(local), outcome, "test".to_string());
        (stream, remote, tx)
    }

    #[tokio::test]
    async fn early_writes_are_kept_until_accepted() {
        let (mut stream, mut remote, tx) = stream_with_outcome();
        stream.write_all(b"hello").await.unwrap();
        assert_eq!(stream.sent, b"hello");
        tx.send(true).unwrap();
        stream.write_all(b" world").await.unwrap();
        assert!(stream.sent.is_empty());
        assert!(matches!(stream.phase, ZeroRttPhase::Settled));
        let mut buf = [0u8; 11];
        remote.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello world");
    }

    #[tokio::test]
    async fn writes_beyond_the_replay_limit_wait_for_the_outcome() {
        let (mut stream, _remote, tx) = stream_with_outcome();
        let big = vec![7u8; ZERO_RTT_REPLAY_LIMIT + 1];
        let blocked =
            tokio::time::timeout(Duration::from_millis(100), stream.write_all(&big)).await;
        assert!(blocked.is_err());
        assert!(stream.sent.is_empty());
        tx.send(true).unwrap();
        stream.write_all(&big).await.unwrap();
        assert!(stream.sent.is_empty());
    }
}
