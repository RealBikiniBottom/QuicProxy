#![cfg(feature = "quic-spongebob")]

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use arc_swap::ArcSwap;
use quinn_jls::rustls::{
    self,
    pki_types::{CertificateDer, PrivateKeyDer},
};
use quinn_jls::{
    ClientConfig, MtuDiscoveryConfig, ServerConfig, TransportConfig, VarInt,
    congestion::{BbrConfig, CubicConfig, NewRenoConfig},
};
use tokio::sync::mpsc;
use tracing::{debug, error, info};

use crate::config::{AuthUser, FecConfig};
use crate::proxy::squic_bridge::conn::StackConn;
use crate::proxy::squic_bridge::to_upstream_fec;
use crate::utils::socket::socket_helpers::{
    try_create_dualstack_udpsocket, tune_quic_socket_buffers,
};

const ACCEPT_QUEUE: usize = 200;
const MAX_STREAMS: u32 = 1000;

fn map_certs(
    certs: Vec<rustls_pki_types_alias::CertificateDer<'static>>,
) -> Vec<CertificateDer<'static>> {
    certs
        .into_iter()
        .map(|c| CertificateDer::from(c.as_ref().to_vec()))
        .collect()
}

mod rustls_pki_types_alias {
    pub use rustls::pki_types::CertificateDer;
}

fn load_server_identity(
    cert_path: Option<&str>,
    key_path: Option<&str>,
    jls: bool,
) -> anyhow::Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    let (certs, key) = if jls {
        crate::utils::tls::self_signed_localhost()?
    } else if let (Some(cp), Some(kp)) = (cert_path, key_path) {
        (
            crate::utils::tls::load_certs(cp)?,
            crate::utils::tls::load_key(kp)?,
        )
    } else {
        crate::utils::tls::self_signed_localhost()?
    };
    let key = PrivateKeyDer::try_from(key.secret_der().to_vec())
        .map_err(|e| anyhow::anyhow!("invalid private key: {e}"))?;
    Ok((map_certs(certs), key))
}

fn transport_config(
    idle_timeout: Duration,
    congestion_controller: Option<&str>,
    enable_gso: bool,
    enable_mtudis: bool,
    initial_mtu: u16,
    min_mtu: u16,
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
    let factory: Arc<dyn quinn_jls::congestion::ControllerFactory + Send + Sync> = match cc.as_str()
    {
        "cubic" => Arc::new(CubicConfig::default()),
        "newreno" | "new-reno" => Arc::new(NewRenoConfig::default()),
        _ => Arc::new(BbrConfig::default()),
    };
    transport.congestion_controller_factory(factory);
    transport
}

fn apply_initial_fec(server: &mut ServerConfig, fec: Option<&FecConfig>) {
    let Some(fec) = to_upstream_fec(fec, crate::proxy::squic_bridge::QuicStack::SpongeBob) else {
        return;
    };
    server
        .initial_fec_transmit(to_initial_fec(fec.tx))
        .initial_fec_receive(to_initial_fec(fec.rx));
}

fn apply_client_initial_fec(client: &mut ClientConfig, fec: Option<&FecConfig>) {
    let Some(fec) = to_upstream_fec(fec, crate::proxy::squic_bridge::QuicStack::SpongeBob) else {
        return;
    };
    client
        .initial_fec_transmit(to_initial_fec(fec.tx))
        .initial_fec_receive(to_initial_fec(fec.rx));
}

fn to_initial_fec(
    dir: Option<shadowquic::config::FecDirectionCfg>,
) -> Option<quinn_jls::FecConfig> {
    let dir = dir.filter(|d| d.is_initial())?;
    let (n, k) = dir.resolved_dimensions()?;
    quinn_jls::FecConfig::new(n, k, Duration::from_millis(*dir.effective_flush_timeout())).ok()
}

pub struct SpongeServer {
    accept_rx: mpsc::Receiver<StackConn>,
    endpoint: quinn_jls::Endpoint,
    updater: Arc<SpongeUpdater>,
}

pub struct SpongeUpdater {
    endpoint: quinn_jls::Endpoint,
    crypto: ArcSwap<rustls::ServerConfig>,
    transport: Arc<TransportConfig>,
    server_name: String,
    fec: Option<FecConfig>,
}

impl SpongeUpdater {
    pub fn update_jls_users(&self, users: &[AuthUser]) -> anyhow::Result<()> {
        let mut crypto = (**self.crypto.load()).clone();
        let mut jls = rustls::jls::JlsServerConfig::default();
        for user in users {
            jls = jls.add_user(user.password.clone(), user.username.clone());
        }
        jls = jls.enable(true).with_server_name(self.server_name.clone());
        crypto.jls_config = jls.into();
        self.crypto.store(Arc::new(crypto.clone()));
        let quic = quinn_jls::crypto::rustls::QuicServerConfig::try_from(crypto)
            .map_err(|e| anyhow::anyhow!("rebuild QUIC server config: {e}"))?;
        let mut config = ServerConfig::with_crypto(Arc::new(quic));
        config.transport_config(self.transport.clone());
        apply_initial_fec(&mut config, self.fec.as_ref());
        self.endpoint.set_server_config(Some(config));
        Ok(())
    }
}

impl SpongeServer {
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
        let server_name = sni.unwrap_or_else(|| "apple.com".to_string());
        let (cert_chain, private_key) = load_server_identity(cert_path, key_path, is_jls)?;
        let mut crypto = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(cert_chain, private_key)?;
        if is_jls {
            let mut jls = rustls::jls::JlsServerConfig::default();
            for user in jls_users {
                jls = jls.add_user(user.password.clone(), user.username.clone());
            }
            jls = jls.enable(true).with_server_name(server_name.clone());
            crypto.jls_config = jls.into();
        }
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
        ));
        let quic = quinn_jls::crypto::rustls::QuicServerConfig::try_from(crypto.clone())?;
        let mut server_config = ServerConfig::with_crypto(Arc::new(quic));
        server_config.transport_config(transport.clone());
        apply_initial_fec(&mut server_config, fec.as_ref());

        let socket = try_create_dualstack_udpsocket(addr)?;
        tune_quic_socket_buffers(&socket);
        let runtime = quinn_jls::default_runtime()
            .ok_or_else(|| io::Error::other("no async runtime found"))?;
        let endpoint = quinn_jls::Endpoint::new(
            quinn_jls::EndpointConfig::default(),
            Some(server_config),
            socket,
            runtime,
        )?;

        let updater = Arc::new(SpongeUpdater {
            endpoint: endpoint.clone(),
            crypto: ArcSwap::from_pointee(crypto),
            transport,
            server_name,
            fec,
        });

        let (tx, rx) = mpsc::channel(ACCEPT_QUEUE);
        let accept_endpoint = endpoint.clone();
        tokio::spawn(async move {
            while let Some(incoming) = accept_endpoint.accept().await {
                let tx = tx.clone();
                tokio::spawn(async move {
                    let connecting = match incoming.accept() {
                        Ok(connecting) => connecting,
                        Err(e) => {
                            debug!("incoming handshake failed: {e}");
                            return;
                        }
                    };
                    let connection = match connecting.into_0rtt() {
                        Ok(connection) => connection,
                        Err(connecting) => match connecting.await {
                            Ok(connection) => connection,
                            Err(e) => {
                                debug!("incoming handshake failed: {e}");
                                return;
                            }
                        },
                    };
                    let _ = tx.send(StackConn::from_sponge(connection)).await;
                });
            }
        });

        Ok(Self {
            accept_rx: rx,
            endpoint,
            updater,
        })
    }

    pub async fn accept(&mut self) -> anyhow::Result<StackConn> {
        self.accept_rx.recv().await.context("Listener closed")
    }

    pub fn updater(&self) -> Arc<SpongeUpdater> {
        self.updater.clone()
    }
}

impl Drop for SpongeServer {
    fn drop(&mut self) {
        self.endpoint.close(0u32.into(), b"");
    }
}

#[derive(Clone)]
pub struct SpongeClient {
    endpoint: quinn_jls::Endpoint,
    is_jls: bool,
    zero_rtt: bool,
    sni: String,
}

impl SpongeClient {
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
        let mut crypto = if is_jls {
            let mut config = rustls::ClientConfig::builder()
                .with_root_certificates(rustls::RootCertStore::empty())
                .with_no_client_auth();
            config.jls_config = rustls::jls::JlsClientConfig::new(&password, &username);
            config
        } else {
            let mut roots = rustls::RootCertStore::empty();
            if verify_peer {
                roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned().map(|ta| {
                    rustls::pki_types::TrustAnchor {
                        subject: ta.subject.as_ref().to_vec().into(),
                        subject_public_key_info: ta
                            .subject_public_key_info
                            .as_ref()
                            .to_vec()
                            .into(),
                        name_constraints: ta
                            .name_constraints
                            .as_ref()
                            .map(|n| n.as_ref().to_vec().into()),
                    }
                }));
                if let Some(path) = ca_cert_path {
                    for cert in crate::utils::tls::load_certs(path)? {
                        roots.add(CertificateDer::from(cert.as_ref().to_vec()))?;
                    }
                }
            }
            let mut config = rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth();
            if !verify_peer {
                config
                    .dangerous()
                    .set_certificate_verifier(Arc::new(SkipVerify));
            }
            config
        };
        crypto.enable_early_data = zero_rtt;
        crypto.alpn_protocols = alpn
            .unwrap_or_default()
            .into_iter()
            .map(|s| s.into_bytes())
            .collect();

        let quic = quinn_jls::crypto::rustls::QuicClientConfig::try_from(crypto)?;
        let mut client = ClientConfig::new(Arc::new(quic));
        client.transport_config(Arc::new(transport_config(
            idle_timeout,
            congestion_controller.as_deref(),
            enable_gso,
            enable_mtudis,
            initial_mtu,
            min_mtu,
        )));
        apply_client_initial_fec(&mut client, fec);
        Ok((Arc::new(client), server_name))
    }

    pub fn from_config(
        socket: std::net::UdpSocket,
        client_config: Arc<ClientConfig>,
        sni: String,
        zero_rtt: bool,
        is_jls: bool,
    ) -> anyhow::Result<Self> {
        tune_quic_socket_buffers(&socket);
        let runtime = quinn_jls::default_runtime()
            .ok_or_else(|| io::Error::other("no async runtime found"))?;
        let endpoint =
            quinn_jls::Endpoint::new(quinn_jls::EndpointConfig::default(), None, socket, runtime)?;
        endpoint.set_default_client_config((*client_config).clone());
        Ok(Self {
            endpoint,
            is_jls,
            zero_rtt,
            sni,
        })
    }

    pub fn rebind(&self, socket: std::net::UdpSocket) -> io::Result<()> {
        tune_quic_socket_buffers(&socket);
        self.endpoint.rebind(socket)
    }

    pub async fn connect(&self, remote_addr: SocketAddr) -> anyhow::Result<StackConn> {
        let conn = self.endpoint.connect(remote_addr, &self.sni)?;
        let raw = if self.zero_rtt {
            match conn.into_0rtt() {
                Ok(conn) => {
                    let clone = conn.clone();
                    let is_jls = self.is_jls;
                    tokio::spawn(async move {
                        if clone.authenticated().await.is_err() {
                            return;
                        }
                        if is_jls && clone.is_jls() == Some(false) {
                            error!("JLS hijacked or wrong pwd/iv");
                            clone.close(0u8.into(), b"");
                        }
                    });
                    conn
                }
                Err(connecting) => connecting.await?,
            }
        } else {
            conn.await?
        };
        if self.is_jls && raw.is_jls() == Some(false) {
            raw.close(0u8.into(), b"");
            anyhow::bail!("JLS hijacked or wrong pwd/iv");
        }
        info!("sponge quic connection established");
        Ok(StackConn::from_sponge(raw))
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
