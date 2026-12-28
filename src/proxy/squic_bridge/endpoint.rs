use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

use anyhow::bail;
use tokio::sync::Mutex;

use crate::config::{AuthUser, ExtraPathConfig, FecConfig};
use crate::proxy::squic_bridge::conn::StackConn;
use crate::proxy::squic_bridge::{QuicStack, extra_path_addrs};
use crate::utils::quic_wrap::quinn_wrap::{QuinnClient, QuinnServer, ServerConfigUpdater};
use crate::utils::socket::socket_helpers::new_udp_socket;

#[cfg(feature = "quic-spongebob")]
use super::sponge_wrap::{SpongeClient, SpongeServer, SpongeUpdater};
#[cfg(feature = "quic-noq")]
use super::noq_wrap::{NoqClient, NoqServer};

pub struct StackServer {
    inner: StackServerInner,
    jls_updater: Option<JlsUpdater>,
}

enum StackServerInner {
    Jimmy {
        server: Mutex<QuinnServer>,
    },
    #[cfg(feature = "quic-spongebob")]
    Sponge {
        server: Mutex<SpongeServer>,
    },
    #[cfg(feature = "quic-noq")]
    Noq {
        server: Mutex<NoqServer>,
    },
}

pub enum JlsUpdater {
    Jimmy(Arc<ServerConfigUpdater>),
    #[cfg(feature = "quic-spongebob")]
    Sponge(Arc<SpongeUpdater>),
}

impl JlsUpdater {
    pub fn update_jls_users(&self, users: &[AuthUser]) -> anyhow::Result<()> {
        match self {
            Self::Jimmy(updater) => updater.update_jls_users(users),
            #[cfg(feature = "quic-spongebob")]
            Self::Sponge(updater) => updater.update_jls_users(users),
        }
    }
}

pub struct ServerParams<'a> {
    pub addr: SocketAddr,
    pub extra_bind_addrs: &'a [SocketAddr],
    pub idle_timeout: Duration,
    pub cert_path: Option<&'a str>,
    pub key_path: Option<&'a str>,
    pub congestion_controller: Option<String>,
    pub sni: Option<String>,
    pub alpn: Option<Vec<String>>,
    pub zero_rtt: bool,
    pub jls_users: &'a [AuthUser],
    pub is_jls: bool,
    pub enable_gso: bool,
    pub enable_mtudis: bool,
    pub initial_mtu: u16,
    pub min_mtu: u16,
    pub fec: Option<FecConfig>,
    pub max_path_num: u32,
}

impl StackServer {
    pub fn new(stack: QuicStack, params: ServerParams<'_>) -> anyhow::Result<Self> {
        let mut jls_updater = None;
        let inner = match stack {
            QuicStack::Jimmy => {
                let server = QuinnServer::new(
                    params.addr,
                    params.idle_timeout,
                    params.cert_path,
                    params.key_path,
                    params.congestion_controller,
                    params.sni,
                    params.alpn,
                    params.zero_rtt,
                    params.jls_users,
                    params.is_jls,
                    params.enable_gso,
                    params.enable_mtudis,
                    params.initial_mtu,
                    params.min_mtu,
                    params.fec,
                )?;
                if params.is_jls {
                    jls_updater = Some(JlsUpdater::Jimmy(server.updater()));
                }
                StackServerInner::Jimmy {
                    server: Mutex::new(server),
                }
            }
            QuicStack::SpongeBob => {
                #[cfg(feature = "quic-spongebob")]
                {
                    let server = SpongeServer::new(
                        params.addr,
                        params.idle_timeout,
                        params.cert_path,
                        params.key_path,
                        params.congestion_controller,
                        params.sni,
                        params.alpn,
                        params.zero_rtt,
                        params.jls_users,
                        params.is_jls,
                        params.enable_gso,
                        params.enable_mtudis,
                        params.initial_mtu,
                        params.min_mtu,
                        params.fec,
                    )?;
                    if params.is_jls {
                        jls_updater = Some(JlsUpdater::Sponge(server.updater()));
                    }
                    StackServerInner::Sponge {
                        server: Mutex::new(server),
                    }
                }
                #[cfg(not(feature = "quic-spongebob"))]
                {
                    bail!("stack 'quinn-jls-spongebob' is not compiled in");
                }
            }
            QuicStack::Noq => {
                #[cfg(feature = "quic-noq")]
                {
                    if params.is_jls {
                        bail!("stack 'noq' does not support JLS");
                    }
                    let server = NoqServer::new(
                        params.addr,
                        params.extra_bind_addrs,
                        params.idle_timeout,
                        params.cert_path,
                        params.key_path,
                        params.congestion_controller,
                        params.alpn,
                        params.zero_rtt,
                        params.enable_gso,
                        params.enable_mtudis,
                        params.initial_mtu,
                        params.min_mtu,
                        params.max_path_num,
                    )?;
                    StackServerInner::Noq {
                        server: Mutex::new(server),
                    }
                }
                #[cfg(not(feature = "quic-noq"))]
                {
                    bail!("stack 'noq' is not compiled in");
                }
            }
        };
        Ok(Self { inner, jls_updater })
    }

    pub async fn accept(&self) -> anyhow::Result<StackConn> {
        match &self.inner {
            StackServerInner::Jimmy { server } => {
                let conn = server.lock().await.accept().await?;
                Ok(StackConn::from_jimmy((*conn).clone()))
            }
            #[cfg(feature = "quic-spongebob")]
            StackServerInner::Sponge { server } => server.lock().await.accept().await,
            #[cfg(feature = "quic-noq")]
            StackServerInner::Noq { server } => server.lock().await.accept().await,
        }
    }

    pub fn jls_updater(&self) -> Option<JlsUpdater> {
        match &self.jls_updater {
            Some(JlsUpdater::Jimmy(updater)) => Some(JlsUpdater::Jimmy(updater.clone())),
            #[cfg(feature = "quic-spongebob")]
            Some(JlsUpdater::Sponge(updater)) => Some(JlsUpdater::Sponge(updater.clone())),
            None => None,
        }
    }
}

#[derive(Clone)]
pub struct StackClient {
    inner: StackClientInner,
}

#[derive(Clone)]
enum StackClientInner {
    Jimmy(Arc<QuinnClient>),
    #[cfg(feature = "quic-spongebob")]
    Sponge(SpongeClient),
    #[cfg(feature = "quic-noq")]
    Noq(NoqClient),
}

pub struct ClientParams<'a> {
    pub idle_timeout: Duration,
    pub verify_peer: bool,
    pub zero_rtt: bool,
    pub ca_cert_path: Option<&'a str>,
    pub sni: Option<String>,
    pub alpn: Option<Vec<String>>,
    pub congestion_controller: Option<String>,
    pub username: String,
    pub password: String,
    pub is_jls: bool,
    pub enable_gso: bool,
    pub enable_mtudis: bool,
    pub initial_mtu: u16,
    pub min_mtu: u16,
    pub fec: Option<&'a FecConfig>,
    pub max_path_num: u32,
}

pub struct PreparedClient {
    pub stack: QuicStack,
    jimmy: Option<(Arc<quinn::ClientConfig>, String)>,
    #[cfg(feature = "quic-spongebob")]
    sponge: Option<(Arc<quinn_jls::ClientConfig>, String)>,
    #[cfg(feature = "quic-noq")]
    noq: Option<(Arc<noq::ClientConfig>, String)>,
    pub zero_rtt: bool,
    pub is_jls: bool,
    pub extra_paths: Vec<ExtraPathConfig>,
}

impl PreparedClient {
    pub fn build(stack: QuicStack, params: ClientParams<'_>, extra_paths: Vec<ExtraPathConfig>) -> anyhow::Result<Self> {
        match stack {
            QuicStack::Jimmy => {
                let (cfg, sni) = QuinnClient::build_client_config(
                    params.idle_timeout,
                    params.verify_peer,
                    params.zero_rtt,
                    params.ca_cert_path,
                    params.sni,
                    params.alpn,
                    params.congestion_controller,
                    params.username,
                    params.password,
                    params.is_jls,
                    params.enable_gso,
                    params.enable_mtudis,
                    params.initial_mtu,
                    params.min_mtu,
                    params.fec,
                )?;
                Ok(Self {
                    stack,
                    jimmy: Some((cfg, sni)),
                    #[cfg(feature = "quic-spongebob")]
                    sponge: None,
                    #[cfg(feature = "quic-noq")]
                    noq: None,
                    zero_rtt: params.zero_rtt,
                    is_jls: params.is_jls,
                    extra_paths,
                })
            }
            QuicStack::SpongeBob => {
                #[cfg(feature = "quic-spongebob")]
                {
                    let (cfg, sni) = SpongeClient::build_client_config(
                        params.idle_timeout,
                        params.verify_peer,
                        params.zero_rtt,
                        params.ca_cert_path,
                        params.sni,
                        params.alpn,
                        params.congestion_controller,
                        params.username,
                        params.password,
                        params.is_jls,
                        params.enable_gso,
                        params.enable_mtudis,
                        params.initial_mtu,
                        params.min_mtu,
                        params.fec,
                    )?;
                    Ok(Self {
                        stack,
                        jimmy: None,
                        sponge: Some((cfg, sni)),
                        #[cfg(feature = "quic-noq")]
                        noq: None,
                        zero_rtt: params.zero_rtt,
                        is_jls: params.is_jls,
                        extra_paths,
                    })
                }
                #[cfg(not(feature = "quic-spongebob"))]
                {
                    let _ = params;
                    bail!("stack 'quinn-jls-spongebob' is not compiled in");
                }
            }
            QuicStack::Noq => {
                #[cfg(feature = "quic-noq")]
                {
                    if params.is_jls {
                        bail!("stack 'noq' does not support JLS");
                    }
                    let (cfg, sni) = NoqClient::build_client_config(
                        params.idle_timeout,
                        params.verify_peer,
                        params.zero_rtt,
                        params.ca_cert_path,
                        params.sni,
                        params.alpn,
                        params.congestion_controller,
                        params.enable_gso,
                        params.enable_mtudis,
                        params.initial_mtu,
                        params.min_mtu,
                        params.max_path_num,
                    )?;
                    Ok(Self {
                        stack,
                        jimmy: None,
                        #[cfg(feature = "quic-spongebob")]
                        sponge: None,
                        noq: Some((cfg, sni)),
                        zero_rtt: params.zero_rtt,
                        is_jls: false,
                        extra_paths,
                    })
                }
                #[cfg(not(feature = "quic-noq"))]
                {
                    let _ = params;
                    bail!("stack 'noq' is not compiled in");
                }
            }
        }
    }

    pub async fn bind(
        &self,
        primary: UdpSocket,
        extra_sockets: Vec<UdpSocket>,
    ) -> anyhow::Result<StackClient> {
        let inner = match self.stack {
            QuicStack::Jimmy => {
                let (cfg, sni) = self.jimmy.clone().expect("jimmy client config");
                StackClientInner::Jimmy(Arc::new(QuinnClient::from_config(
                    primary,
                    cfg,
                    sni,
                    self.zero_rtt,
                    self.is_jls,
                )?))
            }
            QuicStack::SpongeBob => {
                #[cfg(feature = "quic-spongebob")]
                {
                    let (cfg, sni) = self.sponge.clone().expect("sponge client config");
                    StackClientInner::Sponge(SpongeClient::from_config(
                        primary,
                        cfg,
                        sni,
                        self.zero_rtt,
                        self.is_jls,
                    )?)
                }
                #[cfg(not(feature = "quic-spongebob"))]
                {
                    bail!("stack 'quinn-jls-spongebob' is not compiled in");
                }
            }
            QuicStack::Noq => {
                #[cfg(feature = "quic-noq")]
                {
                    let (cfg, sni) = self.noq.clone().expect("noq client config");
                    let mut sockets = vec![primary];
                    sockets.extend(extra_sockets);
                    StackClientInner::Noq(NoqClient::from_sockets(
                        sockets,
                        cfg,
                        sni,
                        self.zero_rtt,
                    )?)
                }
                #[cfg(not(feature = "quic-noq"))]
                {
                    let _ = extra_sockets;
                    bail!("stack 'noq' is not compiled in");
                }
            }
        };
        Ok(StackClient { inner })
    }
}

impl StackClient {
    pub async fn connect(&self, remote: SocketAddr) -> anyhow::Result<StackConn> {
        match &self.inner {
            StackClientInner::Jimmy(client) => {
                let conn = client.connect(remote).await?;
                Ok(StackConn::from_jimmy((*conn).clone()))
            }
            #[cfg(feature = "quic-spongebob")]
            StackClientInner::Sponge(client) => client.connect(remote).await,
            #[cfg(feature = "quic-noq")]
            StackClientInner::Noq(client) => client.connect(remote).await,
        }
    }

    pub fn rebind(&self, socket: UdpSocket) -> std::io::Result<()> {
        match &self.inner {
            StackClientInner::Jimmy(client) => client.rebind(socket),
            #[cfg(feature = "quic-spongebob")]
            StackClientInner::Sponge(client) => client.rebind(socket),
            #[cfg(feature = "quic-noq")]
            StackClientInner::Noq(client) => client.rebind(socket),
        }
    }

    #[cfg(feature = "quic-noq")]
    pub fn bound_addrs(&self) -> Vec<SocketAddr> {
        match &self.inner {
            StackClientInner::Noq(client) => client.bound_addrs().to_vec(),
            _ => Vec::new(),
        }
    }
}

pub async fn bind_extra_path_sockets(
    extra_paths: &[ExtraPathConfig],
) -> anyhow::Result<Vec<UdpSocket>> {
    let addrs = extra_path_addrs(extra_paths)?;
    let mut sockets = Vec::with_capacity(addrs.len());
    for (path, remote) in extra_paths.iter().zip(addrs) {
        let bind = path
            .bind
            .as_deref()
            .and_then(|b| b.parse().ok());
        let socket = new_udp_socket(bind, None, Some(remote), None).await?;
        sockets.push(socket.into_std()?);
    }
    Ok(sockets)
}
