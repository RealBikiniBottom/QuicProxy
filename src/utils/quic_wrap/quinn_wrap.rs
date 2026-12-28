use crate::utils::error::Context as _;
use anyhow::bail;
use arc_swap::ArcSwap;
use std::net::{IpAddr, SocketAddr};
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use futures::future::FutureExt;
use quinn::{
    ClientConfig, MtuDiscoveryConfig, RecvStream, SendStream, ServerConfig, TransportConfig, VarInt,
};
use std::io;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;

use tracing::{debug, error, info, trace, warn};

use crate::config::{AuthUser, FecConfig};
use crate::utils::socket::socket_helpers::{
    try_create_dualstack_udpsocket, tune_quic_socket_buffers,
};

use super::{QuicBistream, QuicConnection, QuicUnistream};

/// Resolves once the server answered a stream opened during 0-RTT: `true` when
/// it accepted the early data, `false` when it rejected it or the connection
/// failed before the handshake finished.
pub fn zero_rtt_verdict(
    conn: &quinn::Connection,
    send: &SendStream,
) -> impl Future<Output = bool> + Send + 'static {
    let conn = conn.clone();
    let stopped = send.stopped();
    async move {
        if conn.authenticated().await.is_err() {
            return false;
        }
        // After the handshake a rejected 0-RTT stream fails right away, while
        // an accepted one stays pending until the peer is done with it.
        !matches!(
            stopped.now_or_never(),
            Some(Err(quinn::StoppedError::ZeroRttRejected))
        )
    }
}

/// Synchronous form of [`zero_rtt_verdict`]: `true` only once the handshake
/// finished and the server rejected the 0-RTT data `send` was opened with.
pub fn zero_rtt_rejected(send: &SendStream) -> bool {
    matches!(
        send.stopped().now_or_never(),
        Some(Err(quinn::StoppedError::ZeroRttRejected))
    )
}

// 300Mbps has a bandwidth-delay product of about 3.75MB at 100ms RTT. These
// windows leave enough headroom for that workload while keeping each QUIC
// connection's stream buffering bounded under the Network Extension budget.
#[cfg(target_os = "ios")]
const STREAM_RECEIVE_WINDOW: u32 = 4 * 1024 * 1024;
#[cfg(target_os = "ios")]
const CONNECTION_RECEIVE_WINDOW: u32 = 8 * 1024 * 1024;
#[cfg(target_os = "ios")]
const SEND_WINDOW: u64 = 8 * 1024 * 1024;

#[cfg(target_os = "ios")]
const ACCEPT_CONNECTION_QUEUE_CAPACITY: usize = 64;
#[cfg(not(target_os = "ios"))]
const ACCEPT_CONNECTION_QUEUE_CAPACITY: usize = 200;

/// Advertised limit for concurrent QUIC streams (unidirectional and
/// bidirectional), on the client and the server alike. ShadowQUIC's
/// UDP-over-stream mode opens one uni-directional stream per distinct UDP peer
/// on a connection and keeps it cached, so the quinn default (100) is far too
/// small: Connection::open_uni then blocks forever once the peer's advertised
/// budget is exhausted, stalling the whole UDP session. A stream limit is only
/// a number advertised in the transport parameters -- memory is consumed per
/// actually-opened stream -- so it can be generous.
const DEFAULT_MAX_CONCURRENT_STREAMS: u32 = 1000;

/// Session tickets the server remembers for 0-RTT resumption. rustls only
/// accepts early data with its stateful store, and every handshake stores two
/// tickets, so the rustls default (256) is used up by the last 128 connections
/// of all users together. On a busy server a client's ticket was evicted
/// before it reconnected, 0-RTT was rejected and the request was replayed on
/// yet another connection.
const SERVER_SESSION_CACHE_SIZE: usize = 16 * 1024;

fn make_transport_config(
    idle_timeout: Duration,
    congestion_controller: Option<&str>,
    enable_gso: bool,
    enable_mtudis: bool,
    initial_mtu: u16,
    min_mtu: u16,
) -> TransportConfig {
    let mut transport_config = TransportConfig::default();

    if idle_timeout.is_zero() {
        transport_config.max_idle_timeout(None);
    } else {
        let timeout_ms = u32::try_from(idle_timeout.as_millis()).unwrap_or(u32::MAX);
        transport_config.max_idle_timeout(Some(VarInt::from_u32(timeout_ms).into()));
    }

    transport_config.enable_segmentation_offload(enable_gso);
    transport_config.initial_mtu(initial_mtu);
    transport_config.min_mtu(min_mtu);

    #[cfg(target_os = "ios")]
    {
        transport_config.stream_receive_window(VarInt::from_u32(STREAM_RECEIVE_WINDOW));
        transport_config.receive_window(VarInt::from_u32(CONNECTION_RECEIVE_WINDOW));
        transport_config.send_window(SEND_WINDOW);
    }

    transport_config.max_concurrent_bidi_streams(DEFAULT_MAX_CONCURRENT_STREAMS.into());
    transport_config.max_concurrent_uni_streams(DEFAULT_MAX_CONCURRENT_STREAMS.into());

    let mtudis = if enable_mtudis {
        let mut config = MtuDiscoveryConfig::default();
        config.black_hole_cooldown(Duration::from_secs(120));
        config.interval(Duration::from_secs(90));
        Some(config)
    } else {
        None
    };
    transport_config.mtu_discovery_config(mtudis);

    let cc_name = congestion_controller.unwrap_or("bbr").to_ascii_lowercase();
    let cc_factory: Arc<dyn quinn::congestion::ControllerFactory + Send + Sync> =
        match cc_name.as_str() {
            // "bbr" is BBRv1, the most mature of the three versions
            "bbr" | "bbr1" => Arc::new(quinn::congestion::Bbr1Config::default()),
            "bbr2" => Arc::new(quinn::congestion::Bbr2Config::default()),
            "bbr3" => Arc::new(quinn::congestion::Bbr3Config::default()),
            "cubic" => Arc::new(quinn::congestion::CubicConfig::default()),
            "newreno" => Arc::new(quinn::congestion::NewRenoConfig::default()),
            "copa" => Arc::new(quinn::congestion::CopaConfig::default()),
            "copa-nc" => Arc::new(quinn::congestion::CopaConfig::copa_nc()),
            "copa-auto-v4" | "copa-auto-v4-nc" => {
                let mut cfg = match cc_name.as_str() {
                    "copa-auto-v4" => quinn::congestion::CopaAutoV4Config::default(),
                    "copa-auto-v4-nc" => quinn::congestion::CopaAutoV4Config::copa_auto_v4_nc(),
                    _ => unreachable!(),
                };
                cfg.jitter_floor_ms(-1.0) // Negative values enable PROBE_EMPTY estimation. Nonnegative values fix the floor in ms.
                    .tradeoff(0.8); // Above 0.5 favors throughput over latency.
                Arc::new(cfg)
            }
            "copa-auto-v5" | "copa-auto-v5-nc" => {
                let mut cfg = match cc_name.as_str() {
                    "copa-auto-v5" => quinn::congestion::CopaAutoV5Config::default(),
                    "copa-auto-v5-nc" => quinn::congestion::CopaAutoV5Config::copa_auto_v5_nc(),
                    _ => unreachable!(),
                };
                cfg.jitter_floor_ms(-1.0) // Negative values enable PROBE_RTT estimation. Nonnegative values fix the floor in ms.
                    .tradeoff(0.9); // Above 0.5 favors throughput over latency.
                Arc::new(cfg)
            }
            other => {
                warn!(
                    "unknown congestion controller '{}', falling back to bbrv1",
                    other
                );
                Arc::new(quinn::congestion::Bbr1Config::default())
            }
        };
    transport_config.congestion_controller_factory(cc_factory);

    transport_config
}

fn apply_initial_fec(server: &mut ServerConfig, fec: Option<&FecConfig>) {
    let Some(fec) = crate::proxy::squic_bridge::to_upstream_fec(
        fec,
        crate::proxy::squic_bridge::QuicStack::Jimmy,
    ) else {
        return;
    };
    server
        .initial_fec_transmit(to_initial_fec(fec.tx))
        .initial_fec_receive(to_initial_fec(fec.rx));
}

fn apply_client_initial_fec(client: &mut ClientConfig, fec: Option<&FecConfig>) {
    let Some(fec) = crate::proxy::squic_bridge::to_upstream_fec(
        fec,
        crate::proxy::squic_bridge::QuicStack::Jimmy,
    ) else {
        return;
    };
    client
        .initial_fec_transmit(to_initial_fec(fec.tx))
        .initial_fec_receive(to_initial_fec(fec.rx));
}

fn to_initial_fec(dir: Option<shadowquic::config::FecDirectionCfg>) -> Option<quinn::FecConfig> {
    let dir = dir.filter(|d| d.is_initial())?;
    let (n, k) = dir.resolved_dimensions()?;
    quinn::FecConfig::new(n, k, Duration::from_millis(*dir.effective_flush_timeout())).ok()
}

pub struct QuinnUnistream {
    pub send: SendStream,
}

impl QuinnUnistream {
    pub fn new(send: SendStream) -> Self {
        QuinnUnistream { send }
    }
}

impl AsyncWrite for QuinnUnistream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, io::Error>> {
        pin!(&mut self.send).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), io::Error>> {
        pin!(&mut self.send).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), io::Error>> {
        pin!(&mut self.send).poll_shutdown(cx)
    }
}

#[async_trait]
impl QuicUnistream for QuinnUnistream {}

pub struct QuinnBistream {
    pub send: SendStream,
    pub recv: RecvStream,
}

impl QuinnBistream {
    pub fn new(send: SendStream, recv: RecvStream) -> Self {
        QuinnBistream { send, recv }
    }
}

impl AsyncRead for QuinnBistream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        Pin::new(&mut self.as_mut().recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for QuinnBistream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<Result<usize, std::io::Error>> {
        Pin::new(&mut self.as_mut().send)
            .poll_write(cx, buf)
            .map_err(io::Error::from)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        Pin::new(&mut self.as_mut().send).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        Pin::new(&mut self.as_mut().send).poll_shutdown(cx)
    }
}

#[async_trait]
impl QuicBistream for QuinnBistream {}

#[derive(Clone)]
pub struct QuinnConnection {
    pub connection: Box<quinn::Connection>,
}

impl QuinnConnection {
    pub fn new(connection: Box<quinn::Connection>) -> Self {
        QuinnConnection { connection }
    }
}

#[async_trait]
impl QuicConnection for QuinnConnection {
    async fn packet_loss_rate(&self) -> f32 {
        let stats = self.connection.stats();
        stats.path.lost_packets as f32 / (stats.path.sent_packets + 1) as f32
    }

    async fn rtt(&self) -> Option<Duration> {
        Some(self.connection.rtt())
    }

    async fn mtu(&self) -> u16 {
        let stats = self.connection.stats();
        stats.path.current_mtu
    }

    fn peer_addr(&self) -> SocketAddr {
        self.connection.remote_address()
    }

    fn local_ip(&self) -> Option<IpAddr> {
        self.connection.local_ip()
    }

    async fn shutdown(&self) -> io::Result<()> {
        self.connection.close(0u32.into(), b"");
        Ok(())
    }

    async fn is_closed(&self) -> io::Result<bool> {
        Ok(self.connection.close_reason().is_some())
    }

    async fn accept_unistream(&self) -> io::Result<Box<dyn QuicUnistream>> {
        let (send, _recv) = self.connection.accept_bi().await?;
        Ok(Box::new(QuinnUnistream::new(send)))
    }

    async fn open_unistream(&self) -> io::Result<Box<dyn QuicUnistream>> {
        let send = self.connection.open_uni().await?;
        Ok(Box::new(QuinnUnistream::new(send)))
    }

    async fn accept_bistream(&self) -> io::Result<Box<dyn QuicBistream>> {
        let (send, recv) = self.connection.accept_bi().await?;
        let bistream = QuinnBistream::new(send, recv);
        Ok(Box::new(bistream))
    }

    async fn open_bistream(&self) -> io::Result<Box<dyn QuicBistream>> {
        let (send, recv) = self.connection.open_bi().await?;
        let bistream = QuinnBistream::new(send, recv);
        Ok(Box::new(bistream))
    }

    async fn read_datagram(&self) -> io::Result<Bytes> {
        Ok(self.connection.read_datagram().await?)
    }

    async fn send_datagram(&self, data: Bytes) -> io::Result<bool> {
        self.connection
            .send_datagram(data)
            .map_err(io::Error::other)?;
        Ok(true)
    }
}

pub struct QuinnServer {
    accept_connection_rx: mpsc::Receiver<Arc<quinn::Connection>>,
    // The accept task holds its own endpoint clone; keeping one here lets Drop
    // close the endpoint, which stops the listener and ends the accept task.
    endpoint: quinn::Endpoint,
    updater: Arc<ServerConfigUpdater>,
}

/// Rebuilds the QUIC server configuration so JLS users can be added or removed
/// at runtime. Existing connections keep their old configuration; only new
/// handshakes see the updated user list, matching quinn's `set_server_config`.
pub struct ServerConfigUpdater {
    endpoint: quinn::Endpoint,
    crypto: ArcSwap<quinn::rustls::ServerConfig>,
    transport_config: Arc<TransportConfig>,
    server_name: String,
    fec: Option<FecConfig>,
}

impl ServerConfigUpdater {
    fn apply(&self, crypto: quinn::rustls::ServerConfig) -> anyhow::Result<()> {
        self.crypto.store(Arc::new(crypto.clone()));
        let quic = quinn::crypto::rustls::QuicServerConfig::try_from(crypto)
            .map_err(|e| anyhow::anyhow!("rebuild QUIC server config: {e}"))?;
        let mut config = ServerConfig::with_crypto(Arc::new(quic));
        config.transport_config(self.transport_config.clone());
        apply_initial_fec(&mut config, self.fec.as_ref());
        self.endpoint.set_server_config(Some(config));
        Ok(())
    }

    pub fn update_jls_users(&self, users: &[AuthUser]) -> anyhow::Result<()> {
        let base = self.crypto.load();
        let mut crypto = (**base).clone();
        let mut jls = quinn::rustls::jls::JlsServerConfig::default();
        for user in users {
            jls = jls.add_user(user.password.clone(), user.username.clone());
        }
        jls = jls.enable(true).with_server_name(self.server_name.clone());
        crypto.jls_config = jls.into();
        self.apply(crypto)
    }
}

impl QuinnServer {
    pub fn new(
        addr: SocketAddr,
        idle_timeout: Duration,
        cert_path: Option<&str>,
        key_path: Option<&str>,
        congestion_controller: Option<String>,
        sni: Option<String>,
        alpn: Option<Vec<String>>,
        zero_rtt: bool,
        jls_users: &[AuthUser],
        is_jls: bool,
        enable_gso: bool,
        enable_mtudis: bool,
        initial_mtu: u16,
        min_mtu: u16,
        fec: Option<FecConfig>,
    ) -> anyhow::Result<Self> {
        let server_name = sni.as_deref().unwrap_or("apple.com").to_string();

        let (cert_chain, private_key) = if is_jls {
            // JLS encrypts the handshake with a PSK, so the certificate only
            // satisfies rustls' structure and a self-signed one is fine.
            crate::utils::tls::self_signed_localhost()?
        } else if let (Some(cp), Some(kp)) = (cert_path, key_path) {
            (
                crate::utils::tls::load_certs(cp)?,
                crate::utils::tls::load_key(kp)?,
            )
        } else {
            tracing::info!(
                "No TLS cert configured for QUIC, generating default self-signed certificate"
            );
            crate::utils::tls::self_signed_localhost()?
        };

        let mut crypto = crate::utils::ntp::quic_tls::server_builder()
            .with_no_client_auth()
            .with_single_cert(cert_chain, private_key)?;

        if is_jls {
            let mut jls_config = quinn::rustls::jls::JlsServerConfig::default();
            for user in jls_users {
                jls_config = jls_config.add_user(user.password.clone(), user.username.clone());
            }
            jls_config = jls_config
                .enable(true)
                .with_server_name(server_name.clone());

            crypto.alpn_protocols = alpn
                .unwrap_or_default()
                .into_iter()
                .map(|s| s.into_bytes())
                .collect();
            crypto.jls_config = jls_config.into();
        }
        crypto.max_early_data_size = if zero_rtt { u32::MAX } else { 0 };
        crypto.send_half_rtt_data = zero_rtt;
        crypto.session_storage =
            quinn::rustls::server::ServerSessionMemoryCache::new(SERVER_SESSION_CACHE_SIZE);

        let transport_config = Arc::new(make_transport_config(
            idle_timeout,
            congestion_controller.as_deref(),
            enable_gso,
            enable_mtudis,
            initial_mtu,
            min_mtu,
        ));

        let quic_server_config = quinn::crypto::rustls::QuicServerConfig::try_from(crypto.clone())?;
        let mut server_config = ServerConfig::with_crypto(Arc::new(quic_server_config));
        server_config.transport_config(transport_config.clone());
        apply_initial_fec(&mut server_config, fec.as_ref());

        let socket = try_create_dualstack_udpsocket(addr)?;
        tune_quic_socket_buffers(&socket);
        let runtime =
            quinn::default_runtime().ok_or_else(|| io::Error::other("no async runtime found"))?;
        let endpoint = quinn::Endpoint::new(
            quinn::EndpointConfig::default(),
            Some(server_config),
            socket,
            runtime,
        )?;

        let updater = Arc::new(ServerConfigUpdater {
            endpoint: endpoint.clone(),
            crypto: ArcSwap::from_pointee(crypto),
            transport_config,
            server_name,
            fec,
        });

        let (tx, rx): (
            mpsc::Sender<Arc<quinn::Connection>>,
            mpsc::Receiver<Arc<quinn::Connection>>,
        ) = mpsc::channel(ACCEPT_CONNECTION_QUEUE_CAPACITY);

        let accept_endpoint = endpoint.clone();
        tokio::spawn(async move {
            while let Some(incoming) = accept_endpoint.accept().await {
                let tx = tx.clone();
                tokio::spawn(async move {
                    let connecting = match incoming.accept() {
                        Ok(connecting) => connecting,
                        Err(e) => {
                            debug!("incoming handshake failed: {}", e);
                            return;
                        }
                    };
                    // Hand the connection out before the client's Finished
                    // arrives, so streams sent as 0-RTT data are served now
                    // instead of one round trip later. JLS authentication
                    // already ran on the ClientHello inside `accept`.
                    let connection = match connecting.into_0rtt() {
                        Ok(connection) => connection,
                        Err(connecting) => match connecting.await {
                            Ok(connection) => connection,
                            Err(e) => {
                                debug!("incoming handshake failed: {}", e);
                                return;
                            }
                        },
                    };
                    let _ = tx.send(Arc::new(connection)).await;
                });
            }
            info!("quic server endpoint quit");
        });

        Ok(Self {
            accept_connection_rx: rx,
            endpoint,
            updater,
        })
    }

    // accept new connection.
    pub async fn accept(&mut self) -> anyhow::Result<Arc<quinn::Connection>> {
        self.accept_connection_rx
            .recv()
            .await
            .context("Listener closed")
    }

    pub fn updater(&self) -> Arc<ServerConfigUpdater> {
        self.updater.clone()
    }
}

impl Drop for QuinnServer {
    fn drop(&mut self) {
        self.endpoint.close(0u32.into(), b"");
    }
}

#[derive(Clone)]
pub struct QuinnClient {
    endpoint: quinn::Endpoint,
    is_jls: bool,
    zero_rtt: bool,
    sni: String,
}

impl QuinnClient {
    /// Build the crypto + transport client configuration.
    ///
    /// This is the expensive part of client creation (cert loading, rustls
    /// setup). It does not depend on the local UDP socket, so callers that
    /// reconnect repeatedly should build it once and reuse it across
    /// reconnects via [`QuinnClient::from_config`].
    ///
    /// Returns the config plus the resolved server name (SNI with the default
    /// fallback applied).
    pub fn build_client_config(
        idle_timeout: Duration,
        verify_peer: bool,
        zero_rtt: bool,
        ca_cert_path: Option<&str>,
        sni: Option<String>,
        alpn: Option<Vec<String>>,
        congestion_controller: Option<String>,
        username: String,
        password: String,
        is_jls: bool,
        enable_gso: bool,
        enable_mtudis: bool,
        initial_mtu: u16,
        min_mtu: u16,
        fec: Option<&FecConfig>,
    ) -> anyhow::Result<(Arc<ClientConfig>, String)> {
        let server_name = sni.unwrap_or_else(|| "apple.com".to_string());
        let mut client_crypto = if is_jls {
            let mut config = crate::utils::ntp::quic_tls::client_builder()
                .with_root_certificates(quinn::rustls::RootCertStore::empty())
                .with_no_client_auth();

            config.jls_config.enable = true;
            config.jls_config.user = quinn::rustls::jls::JlsUser::new(&password, &username);
            config
        } else {
            let mut root_store = quinn::rustls::RootCertStore::empty();
            if verify_peer {
                root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
                if let Some(cert_path) = ca_cert_path {
                    for cert in crate::utils::tls::load_certs(cert_path)
                        .with_context(|| format!("Failed to load CA cert from {}", cert_path))?
                    {
                        root_store
                            .add(cert)
                            .context("Failed to add CA cert to root store")?;
                    }
                }
            }

            let mut config = crate::utils::ntp::quic_tls::client_builder()
                .with_root_certificates(root_store)
                .with_no_client_auth();

            if !verify_peer {
                config
                    .dangerous()
                    .set_certificate_verifier(Arc::new(SkipServerVerification));
            }
            config
        };

        client_crypto.enable_early_data = zero_rtt;
        client_crypto.alpn_protocols = alpn
            .unwrap_or_default()
            .into_iter()
            .map(|s| s.into_bytes())
            .collect();

        let quic_client_config = quinn::crypto::rustls::QuicClientConfig::try_from(client_crypto)
            .context("Failed to build QUIC client TLS config")?;
        let mut client_config = ClientConfig::new(Arc::new(quic_client_config));
        let transport_config = make_transport_config(
            idle_timeout,
            congestion_controller.as_deref(),
            enable_gso,
            enable_mtudis,
            initial_mtu,
            min_mtu,
        );
        client_config.transport_config(Arc::new(transport_config));
        apply_client_initial_fec(&mut client_config, fec);

        Ok((Arc::new(client_config), server_name))
    }

    pub fn rebind(&self, socket: std::net::UdpSocket) -> io::Result<()> {
        tune_quic_socket_buffers(&socket);
        self.endpoint.rebind(socket)
    }

    /// Create a client on a fresh UDP socket from a config previously built by
    /// [`QuinnClient::build_client_config`].
    pub fn from_config(
        socket: std::net::UdpSocket,
        client_config: Arc<ClientConfig>,
        sni: String,
        zero_rtt: bool,
        is_jls: bool,
    ) -> anyhow::Result<Self> {
        tune_quic_socket_buffers(&socket);
        let runtime =
            quinn::default_runtime().ok_or_else(|| io::Error::other("no async runtime found"))?;
        let endpoint =
            quinn::Endpoint::new(quinn::EndpointConfig::default(), None, socket, runtime)
                .context("Failed to create QUIC endpoint")?;
        endpoint.set_default_client_config((*client_config).clone());

        Ok(Self {
            endpoint,
            is_jls,
            sni,
            zero_rtt,
        })
    }

    pub fn new(
        socket: std::net::UdpSocket,
        idle_timeout: Duration,
        verify_peer: bool,
        zero_rtt: bool,
        ca_cert_path: Option<&str>,
        sni: Option<String>,
        alpn: Option<Vec<String>>,
        congestion_controller: Option<String>,
        username: String,
        password: String,
        is_jls: bool,
        enable_gso: bool,
        enable_mtudis: bool,
        initial_mtu: u16,
        min_mtu: u16,
        fec: Option<&FecConfig>,
    ) -> anyhow::Result<Self> {
        let (client_config, server_name) = Self::build_client_config(
            idle_timeout,
            verify_peer,
            zero_rtt,
            ca_cert_path,
            sni,
            alpn,
            congestion_controller,
            username,
            password,
            is_jls,
            enable_gso,
            enable_mtudis,
            initial_mtu,
            min_mtu,
            fec,
        )?;
        Self::from_config(socket, client_config, server_name, zero_rtt, is_jls)
    }

    /// With 0-RTT the connection is returned before the handshake finished;
    /// whether the server accepted the early data is decided per stream, see
    /// [`zero_rtt_verdict`].
    pub async fn connect(&self, remote_addr: SocketAddr) -> anyhow::Result<Arc<quinn::Connection>> {
        let conn = self.endpoint.connect(remote_addr, &self.sni)?;
        let raw_conn = if self.zero_rtt {
            match conn.into_0rtt() {
                Ok(x) => {
                    let conn_clone = x.clone();
                    let is_jls_clone = self.is_jls;
                    tokio::spawn(async move {
                        if conn_clone.authenticated().await.is_err() {
                            return;
                        }
                        info!("0-rtt quic connection established");
                        if is_jls_clone && conn_clone.is_jls() == Some(false) {
                            error!("JLS hijacked or wrong pwd/iv");
                            conn_clone.close(0u8.into(), b"");
                        }
                    });
                    trace!("trying 0-rtt quic connection");
                    x
                }
                Err(e) => {
                    let x = e.await?;
                    info!("1-rtt quic connection established");
                    x
                }
            }
        } else {
            let x = conn.await?;
            info!("1-rtt quic connection established");
            x
        };

        if self.is_jls && raw_conn.is_jls() == Some(false) {
            raw_conn.close(0u8.into(), b"");
            bail!("JLS hijacked or wrong pwd/iv");
        }

        Ok(Arc::new(raw_conn))
    }
}

#[derive(Debug)]
struct SkipServerVerification;

impl quinn::rustls::client::danger::ServerCertVerifier for SkipServerVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &quinn::rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[quinn::rustls::pki_types::CertificateDer<'_>],
        _server_name: &quinn::rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: quinn::rustls::pki_types::UnixTime,
    ) -> Result<quinn::rustls::client::danger::ServerCertVerified, quinn::rustls::Error> {
        Ok(quinn::rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &quinn::rustls::pki_types::CertificateDer<'_>,
        _dss: &quinn::rustls::DigitallySignedStruct,
    ) -> Result<quinn::rustls::client::danger::HandshakeSignatureValid, quinn::rustls::Error> {
        Ok(quinn::rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &quinn::rustls::pki_types::CertificateDer<'_>,
        _signature: &quinn::rustls::DigitallySignedStruct,
    ) -> Result<quinn::rustls::client::danger::HandshakeSignatureValid, quinn::rustls::Error> {
        Ok(quinn::rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<quinn::rustls::SignatureScheme> {
        vec![
            quinn::rustls::SignatureScheme::RSA_PSS_SHA256,
            quinn::rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            quinn::rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
            quinn::rustls::SignatureScheme::ED25519,
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `forget_tickets` swaps in a fresh server session store before the client
    /// resumes, so the server can no longer accept its 0-RTT data.
    async fn resumed_connection_accepts_0rtt(is_jls: bool, forget_tickets: bool) -> bool {
        let users = [AuthUser {
            username: "user".to_string(),
            password: "password".to_string(),
        }];
        let mut server = QuinnServer::new(
            "127.0.0.1:0".parse().unwrap(),
            Duration::from_secs(30),
            None,
            None,
            None,
            Some("localhost".to_string()),
            None,
            true,
            &users,
            is_jls,
            false,
            false,
            1200,
            1200,
            None,
        )
        .unwrap();
        let server_addr = server.endpoint.local_addr().unwrap();
        let updater = server.updater();
        tokio::spawn(async move {
            while let Ok(conn) = server.accept().await {
                tokio::spawn(async move { conn.closed().await });
            }
        });

        let (config, sni) = QuinnClient::build_client_config(
            Duration::from_secs(30),
            false,
            true,
            None,
            Some("localhost".to_string()),
            None,
            None,
            "user".to_string(),
            "password".to_string(),
            is_jls,
            false,
            false,
            1200,
            1200,
            None,
        )
        .unwrap();
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_nonblocking(true).unwrap();
        let client = QuinnClient::from_config(socket, config, sni, true, is_jls).unwrap();

        let first = client.endpoint.connect(server_addr, &client.sni).unwrap();
        assert!(
            first.into_0rtt().is_err(),
            "a fresh client has no session ticket"
        );
        let first = client
            .endpoint
            .connect(server_addr, &client.sni)
            .unwrap()
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        first.close(0u32.into(), b"");

        if forget_tickets {
            let mut crypto = (**updater.crypto.load()).clone();
            crypto.session_storage =
                quinn::rustls::server::ServerSessionMemoryCache::new(SERVER_SESSION_CACHE_SIZE);
            updater.apply(crypto).unwrap();
        }

        let resumed = client
            .endpoint
            .connect(server_addr, &client.sni)
            .unwrap()
            .into_0rtt()
            .unwrap_or_else(|_| panic!("no session ticket to resume (jls={is_jls})"));
        let (mut send, recv) = resumed.open_bi().await.unwrap();
        assert!(recv.is_0rtt(), "a resumed stream is sent as 0-RTT");
        send.write_all(b"early").await.unwrap();
        let accepted = zero_rtt_verdict(&resumed, &send).await;
        assert_eq!(zero_rtt_rejected(&send), !accepted);
        accepted
    }

    #[tokio::test]
    async fn resumed_connection_accepts_0rtt_without_jls() {
        assert!(resumed_connection_accepts_0rtt(false, false).await);
    }

    #[tokio::test]
    async fn resumed_connection_accepts_0rtt_with_jls() {
        assert!(resumed_connection_accepts_0rtt(true, false).await);
    }

    #[tokio::test]
    async fn forgotten_ticket_rejects_0rtt_without_jls() {
        assert!(!resumed_connection_accepts_0rtt(false, true).await);
    }

    #[tokio::test]
    async fn forgotten_ticket_rejects_0rtt_with_jls() {
        assert!(!resumed_connection_accepts_0rtt(true, true).await);
    }
}
