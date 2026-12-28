#![cfg(feature = "quic-noq")]

use std::collections::HashMap;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::num::NonZeroUsize;
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::task::{Context, Poll};
use std::time::Duration;

use anyhow::Context as _;
use noq::rustls::{self, pki_types::CertificateDer};
use noq::{
    AsyncUdpSocket, ClientConfig, MtuDiscoveryConfig, Runtime, ServerConfig, TransportConfig,
    UdpSender, VarInt,
    congestion::{Bbr3Config, CubicConfig, NewRenoConfig},
    udp::{RecvMeta, Transmit},
};
use tokio::sync::mpsc;
use tracing::{debug, info};

use crate::proxy::squic_bridge::conn::{StackConn, socket_alias};
use crate::utils::socket::socket_helpers::{
    try_create_dualstack_udpsocket, tune_quic_socket_buffers,
};

const ACCEPT_QUEUE: usize = 200;
const MAX_STREAMS: u32 = 1000;
const ALIAS_PREFIX: u128 = 0xfd53_5155_4943_0000u128 << 64;
const IPV4_ALIAS_PREFIX: u128 = ALIAS_PREFIX | (1 << 64);

fn transport_config(
    idle_timeout: Duration,
    congestion_controller: Option<&str>,
    enable_gso: bool,
    enable_mtudis: bool,
    initial_mtu: u16,
    min_mtu: u16,
    max_path_num: u32,
) -> TransportConfig {
    let mut transport = TransportConfig::default();
    if idle_timeout.is_zero() {
        transport.max_idle_timeout(None);
    } else {
        let timeout_ms = u32::try_from(idle_timeout.as_millis()).unwrap_or(u32::MAX);
        transport.max_idle_timeout(Some(VarInt::from_u32(timeout_ms).into()));
    }
    transport.enable_segmentation_offload(enable_gso);
    transport.initial_mtu(initial_mtu);
    transport.min_mtu(min_mtu);
    transport.max_concurrent_bidi_streams(MAX_STREAMS.into());
    transport.max_concurrent_uni_streams(MAX_STREAMS.into());
    transport.datagram_send_buffer_size(shadowquic::quic::MAX_DATAGRAM_WINDOW as usize);
    transport.datagram_receive_buffer_size(Some(shadowquic::quic::MAX_DATAGRAM_WINDOW as usize));
    if max_path_num > 0 {
        transport.max_concurrent_multipath_paths(max_path_num);
    }
    let mtudis = if enable_mtudis {
        let mut config = MtuDiscoveryConfig::default();
        config.black_hole_cooldown(Duration::from_secs(120));
        config.interval(Duration::from_secs(90));
        Some(config)
    } else {
        None
    };
    transport.mtu_discovery_config(mtudis);
    let cc = congestion_controller.unwrap_or("bbr").to_ascii_lowercase();
    let factory: Arc<dyn noq::congestion::ControllerFactory + Send + Sync> = match cc.as_str() {
        "cubic" => Arc::new(CubicConfig::default()),
        "newreno" | "new-reno" => Arc::new(NewRenoConfig::default()),
        "bbr3" => Arc::new(Bbr3Config::default()),
        _ => Arc::new(Bbr3Config::default()),
    };
    transport.congestion_controller_factory(factory);
    transport
}

fn endpoint_with_sockets(
    mut sockets: Vec<UdpSocket>,
    config: Option<ServerConfig>,
) -> io::Result<(noq::Endpoint, Vec<SocketAddr>)> {
    let addrs = sockets
        .iter()
        .map(UdpSocket::local_addr)
        .collect::<io::Result<Vec<_>>>()?;
    let runtime =
        noq::default_runtime().ok_or_else(|| io::Error::other("no async runtime found"))?;
    let endpoint = if sockets.len() == 1 {
        noq::Endpoint::new(Default::default(), config, sockets.pop().unwrap(), runtime)?
    } else {
        let socket = MultiSocket::new(sockets, runtime.as_ref())?;
        noq::Endpoint::new_with_abstract_socket(
            Default::default(),
            config,
            Box::new(socket),
            runtime,
        )?
    };
    Ok((endpoint, addrs))
}

pub struct NoqServer {
    accept_rx: mpsc::Receiver<StackConn>,
    endpoint: noq::Endpoint,
    bound_addrs: Vec<SocketAddr>,
}

impl NoqServer {
    pub fn new(
        addr: SocketAddr,
        extra_bind_addrs: &[SocketAddr],
        idle_timeout: Duration,
        cert_path: Option<&str>,
        key_path: Option<&str>,
        congestion_controller: Option<String>,
        alpn: Option<Vec<String>>,
        zero_rtt: bool,
        enable_gso: bool,
        enable_mtudis: bool,
        initial_mtu: u16,
        min_mtu: u16,
        max_path_num: u32,
    ) -> anyhow::Result<Self> {
        let (certs, key) = if let (Some(cp), Some(kp)) = (cert_path, key_path) {
            (
                crate::utils::tls::load_certs(cp)?,
                crate::utils::tls::load_key(kp)?,
            )
        } else {
            crate::utils::tls::self_signed_localhost()?
        };
        let certs = certs
            .into_iter()
            .map(|c| CertificateDer::from(c.as_ref().to_vec()))
            .collect::<Vec<_>>();
        let key = rustls::pki_types::PrivateKeyDer::try_from(key.secret_der().to_vec())
            .map_err(|e| anyhow::anyhow!("invalid private key: {e}"))?;
        let mut crypto = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(certs, key)?;
        crypto.alpn_protocols = alpn
            .unwrap_or_default()
            .into_iter()
            .map(|s| s.into_bytes())
            .collect();
        crypto.max_early_data_size = if zero_rtt { u32::MAX } else { 0 };

        let transport = Arc::new(transport_config(
            idle_timeout,
            congestion_controller.as_deref(),
            enable_gso,
            enable_mtudis,
            initial_mtu,
            min_mtu,
            max_path_num,
        ));
        let quic = noq::crypto::rustls::QuicServerConfig::try_from(crypto)?;
        let mut server_config = ServerConfig::with_crypto(Arc::new(quic));
        server_config.transport_config(transport);

        let mut sockets = Vec::new();
        for bind in std::iter::once(addr).chain(extra_bind_addrs.iter().copied()) {
            let socket = try_create_dualstack_udpsocket(bind)?;
            tune_quic_socket_buffers(&socket);
            sockets.push(socket);
        }
        let (endpoint, bound_addrs) = endpoint_with_sockets(sockets, Some(server_config))?;

        let (tx, rx) = mpsc::channel(ACCEPT_QUEUE);
        let accept_endpoint = endpoint.clone();
        let bound = bound_addrs.clone();
        tokio::spawn(async move {
            while let Some(incoming) = accept_endpoint.accept().await {
                let tx = tx.clone();
                let bound = bound.clone();
                tokio::spawn(async move {
                    let connecting = match incoming.accept() {
                        Ok(connecting) => connecting,
                        Err(e) => {
                            debug!("incoming handshake failed: {e}");
                            return;
                        }
                    };
                    let connection = if zero_rtt {
                        match connecting.into_0rtt() {
                            Ok((connection, _)) => connection,
                            Err(connecting) => match connecting.await {
                                Ok(connection) => connection,
                                Err(e) => {
                                    debug!("incoming handshake failed: {e}");
                                    return;
                                }
                            },
                        }
                    } else {
                        match connecting.await {
                            Ok(connection) => connection,
                            Err(e) => {
                                debug!("incoming handshake failed: {e}");
                                return;
                            }
                        }
                    };
                    let _ = tx.send(StackConn::from_noq(connection, bound)).await;
                });
            }
        });

        Ok(Self {
            accept_rx: rx,
            endpoint,
            bound_addrs,
        })
    }

    pub async fn accept(&mut self) -> anyhow::Result<StackConn> {
        self.accept_rx.recv().await.context("Listener closed")
    }

    pub fn bound_addrs(&self) -> &[SocketAddr] {
        &self.bound_addrs
    }
}

impl Drop for NoqServer {
    fn drop(&mut self) {
        self.endpoint.close(0u32.into(), b"");
    }
}

#[derive(Clone)]
pub struct NoqClient {
    endpoint: noq::Endpoint,
    zero_rtt: bool,
    sni: String,
    bound_addrs: Vec<SocketAddr>,
}

impl NoqClient {
    pub fn build_client_config(
        idle_timeout: Duration,
        verify_peer: bool,
        zero_rtt: bool,
        ca_cert_path: Option<&str>,
        sni: Option<String>,
        alpn: Option<Vec<String>>,
        congestion_controller: Option<String>,
        enable_gso: bool,
        enable_mtudis: bool,
        initial_mtu: u16,
        min_mtu: u16,
        max_path_num: u32,
    ) -> anyhow::Result<(Arc<ClientConfig>, String)> {
        let server_name = sni.unwrap_or_else(|| "apple.com".to_string());
        let mut roots = rustls::RootCertStore::empty();
        if verify_peer {
            if let Some(path) = ca_cert_path {
                for cert in crate::utils::tls::load_certs(path)? {
                    roots.add(CertificateDer::from(cert.as_ref().to_vec()))?;
                }
            }
        }
        let mut crypto = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        if !verify_peer {
            crypto
                .dangerous()
                .set_certificate_verifier(Arc::new(SkipVerify));
        }
        crypto.enable_early_data = zero_rtt;
        crypto.alpn_protocols = alpn
            .unwrap_or_default()
            .into_iter()
            .map(|s| s.into_bytes())
            .collect();
        let quic = noq::crypto::rustls::QuicClientConfig::try_from(crypto)?;
        let mut client = ClientConfig::new(Arc::new(quic));
        client.transport_config(Arc::new(transport_config(
            idle_timeout,
            congestion_controller.as_deref(),
            enable_gso,
            enable_mtudis,
            initial_mtu,
            min_mtu,
            max_path_num,
        )));
        Ok((Arc::new(client), server_name))
    }

    pub fn from_sockets(
        sockets: Vec<UdpSocket>,
        client_config: Arc<ClientConfig>,
        sni: String,
        zero_rtt: bool,
    ) -> anyhow::Result<Self> {
        for socket in &sockets {
            tune_quic_socket_buffers(socket);
        }
        let (endpoint, bound_addrs) = endpoint_with_sockets(sockets, None)?;
        endpoint.set_default_client_config((*client_config).clone());
        Ok(Self {
            endpoint,
            zero_rtt,
            sni,
            bound_addrs,
        })
    }

    pub fn rebind(&self, socket: UdpSocket) -> io::Result<()> {
        tune_quic_socket_buffers(&socket);
        self.endpoint.rebind(socket)
    }

    pub fn bound_addrs(&self) -> &[SocketAddr] {
        &self.bound_addrs
    }

    pub async fn connect(&self, remote_addr: SocketAddr) -> anyhow::Result<StackConn> {
        let conn = self.endpoint.connect(remote_addr, &self.sni)?;
        let raw = if self.zero_rtt {
            match conn.into_0rtt() {
                Ok((conn, _)) => conn,
                Err(connecting) => connecting.await?,
            }
        } else {
            conn.await?
        };
        info!("noq quic connection established");
        Ok(StackConn::from_noq(raw, self.bound_addrs.clone()))
    }
}

#[derive(Debug)]
struct SkipVerify;

impl rustls::client::danger::ServerCertVerifier for SkipVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _signature: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![
            rustls::SignatureScheme::RSA_PSS_SHA256,
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
            rustls::SignatureScheme::ED25519,
        ]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct Route {
    socket: usize,
    source: Option<IpAddr>,
}

#[derive(Debug)]
struct Bindings {
    addrs: Vec<SocketAddr>,
    wildcard_routes: RwLock<Vec<Route>>,
}

impl Bindings {
    fn route(&self, src: Option<IpAddr>) -> io::Result<Route> {
        let index = match src {
            None => 0,
            Some(IpAddr::V6(ip)) if u128::from(ip) >> 64 == IPV4_ALIAS_PREFIX >> 64 => {
                let bits = u128::from(ip) as u64;
                let socket = (bits >> 32) as usize;
                if socket >= self.addrs.len() {
                    return Err(io::Error::other("unknown socket alias"));
                }
                return Ok(Route {
                    socket,
                    source: Some(Ipv4Addr::from(bits as u32).into()),
                });
            }
            Some(IpAddr::V6(ip)) if u128::from(ip) >> 64 == ALIAS_PREFIX >> 64 => {
                usize::try_from(u128::from(ip) as u64)
                    .map_err(|_| io::Error::other("invalid socket alias"))?
            }
            Some(_) => return Err(io::Error::other("invalid socket alias")),
        };
        if index < self.addrs.len() {
            return Ok(Route {
                socket: index,
                source: None,
            });
        }
        self.wildcard_routes
            .read()
            .unwrap()
            .get(index - self.addrs.len())
            .copied()
            .ok_or_else(|| io::Error::other("unknown socket alias"))
    }
}

fn address_family(addr: SocketAddr, ipv6: bool) -> SocketAddr {
    match addr {
        SocketAddr::V4(v4) if ipv6 => SocketAddr::new(v4.ip().to_ipv6_mapped().into(), v4.port()),
        SocketAddr::V6(v6) if !ipv6 => v6
            .ip()
            .to_ipv4_mapped()
            .map(|ip| SocketAddr::new(ip.into(), v6.port()))
            .unwrap_or(addr),
        _ => addr,
    }
}

#[derive(Debug)]
struct MultiSocket {
    sockets: Vec<Box<dyn AsyncUdpSocket>>,
    bindings: Arc<Bindings>,
    ipv6: bool,
    next_recv: usize,
    wildcard_aliases: HashMap<Route, IpAddr>,
}

impl MultiSocket {
    fn new(sockets: Vec<UdpSocket>, runtime: &dyn Runtime) -> io::Result<Self> {
        let addrs = sockets
            .iter()
            .map(UdpSocket::local_addr)
            .collect::<io::Result<Vec<_>>>()?;
        let ipv6 = addrs.iter().any(SocketAddr::is_ipv6);
        let sockets = sockets
            .into_iter()
            .map(|socket| runtime.wrap_udp_socket(socket))
            .collect::<io::Result<_>>()?;
        Ok(Self {
            sockets,
            bindings: Arc::new(Bindings {
                addrs,
                wildcard_routes: RwLock::new(Vec::new()),
            }),
            ipv6,
            next_recv: 0,
            wildcard_aliases: HashMap::new(),
        })
    }

    fn received_alias(&mut self, socket: usize, dst_ip: Option<IpAddr>) -> IpAddr {
        if !self.bindings.addrs[socket].ip().is_unspecified() || dst_ip.is_none() {
            return socket_alias(socket);
        }
        if let Some(IpAddr::V4(ip)) = dst_ip {
            let bits = IPV4_ALIAS_PREFIX | ((socket as u128) << 32) | u128::from(u32::from(ip));
            return Ipv6Addr::from(bits).into();
        }
        let route = Route {
            socket,
            source: dst_ip,
        };
        *self.wildcard_aliases.entry(route).or_insert_with(|| {
            let mut routes = self.bindings.wildcard_routes.write().unwrap();
            let alias = socket_alias(self.bindings.addrs.len() + routes.len());
            routes.push(route);
            alias
        })
    }
}

impl AsyncUdpSocket for MultiSocket {
    fn create_sender(&self) -> Pin<Box<dyn UdpSender>> {
        Box::pin(MultiSender {
            senders: self.sockets.iter().map(|s| s.create_sender()).collect(),
            bindings: self.bindings.clone(),
        })
    }

    fn poll_recv(
        &mut self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        metas: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut last_error = None;
        let mut pending = false;
        for _ in 0..self.sockets.len() {
            let i = self.next_recv;
            self.next_recv = (i + 1) % self.sockets.len();
            match self.sockets[i].poll_recv(cx, bufs, metas) {
                Poll::Pending => pending = true,
                Poll::Ready(Err(err)) => last_error = Some(err),
                Poll::Ready(Ok(n)) => {
                    for meta in &mut metas[..n] {
                        meta.addr = address_family(meta.addr, self.ipv6);
                        meta.dst_ip = Some(self.received_alias(i, meta.dst_ip));
                    }
                    return Poll::Ready(Ok(n));
                }
            }
        }
        if !pending && let Some(err) = last_error {
            return Poll::Ready(Err(err));
        }
        Poll::Pending
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(address_family(self.bindings.addrs[0], self.ipv6))
    }

    fn max_receive_segments(&self) -> NonZeroUsize {
        self.sockets
            .iter()
            .map(|s| s.max_receive_segments())
            .max()
            .unwrap()
    }

    fn may_fragment(&self) -> bool {
        self.sockets.iter().any(|s| s.may_fragment())
    }
}

#[derive(Debug)]
struct MultiSender {
    senders: Vec<Pin<Box<dyn UdpSender>>>,
    bindings: Arc<Bindings>,
}

impl UdpSender for MultiSender {
    fn poll_send(
        mut self: Pin<&mut Self>,
        transmit: &Transmit<'_>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        let route = self.bindings.route(transmit.src_ip)?;
        let transmit = Transmit {
            destination: address_family(
                transmit.destination,
                self.bindings.addrs[route.socket].is_ipv6(),
            ),
            src_ip: route.source,
            ..transmit.clone()
        };
        self.senders[route.socket].as_mut().poll_send(&transmit, cx)
    }

    fn max_transmit_segments(&self) -> NonZeroUsize {
        self.senders
            .iter()
            .map(|s| s.max_transmit_segments())
            .min()
            .unwrap()
    }
}
