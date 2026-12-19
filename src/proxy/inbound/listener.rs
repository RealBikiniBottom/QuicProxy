use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::bail;
use async_trait::async_trait;
use tokio::net::TcpStream;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;
use tracing::{debug, error, info};

use crate::config::InboundConfig;
use crate::proxy::TlsConfig;
use crate::proxy::inbound::context::{ConnMeta, InboundContext, InboundOutcome};
use crate::proxy::inbound::{create_tcp_listener, setup_system_proxy};
use crate::proxy::outbound::AnyStream;
use crate::proxy::router::get_router;
use crate::proxy::transport::TransportAcceptor;

pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsPolicy {
    Disabled,
    OptionalDefaultOff,
    OptionalDefaultOn,
    Required,
}

#[derive(Clone)]
pub struct TlsLayer {
    acceptor: TlsAcceptor,
    config: TlsConfig,
}

impl TlsLayer {
    pub fn from_config(
        cfg: &InboundConfig,
        policy: TlsPolicy,
        label: &str,
        default_alpns: Option<Vec<Vec<u8>>>,
    ) -> anyhow::Result<Option<Self>> {
        let enabled = match policy {
            TlsPolicy::Disabled => false,
            TlsPolicy::OptionalDefaultOff => cfg
                .tls
                .as_ref()
                .is_some_and(|t| t.enable || t.enable_jls),
            TlsPolicy::OptionalDefaultOn => cfg
                .tls
                .as_ref()
                .is_none_or(|t| t.enable || t.enable_jls),
            TlsPolicy::Required => {
                if cfg
                    .tls
                    .as_ref()
                    .is_some_and(|t| !t.enable && !t.enable_jls)
                {
                    bail!("{label} inbound requires TLS to be enabled");
                }
                true
            }
        };
        if !enabled {
            return Ok(None);
        }

        let mut tls = TlsConfig::from_inbound(cfg)?;
        tls.enable = true;
        let mut server_config = crate::utils::tls::server_config(&tls, label)?;
        if let Some(alpns) = &tls.alpns {
            server_config.alpn_protocols = alpns.iter().map(|a| a.as_bytes().to_vec()).collect();
        } else if let Some(alpns) = default_alpns {
            server_config.alpn_protocols = alpns;
        }
        Ok(Some(Self {
            acceptor: TlsAcceptor::from(Arc::new(server_config)),
            config: tls,
        }))
    }

    pub async fn accept(&self, socket: TcpStream) -> anyhow::Result<TlsStream<TcpStream>> {
        let stream = self.acceptor.accept(socket).await?;
        crate::proxy::verify_jls_connection(&self.config, stream.get_ref().1.jls_state())?;
        Ok(stream)
    }

    pub fn config(&self) -> &TlsConfig {
        &self.config
    }
}

#[derive(Clone)]
pub struct StreamAcceptor {
    tls: Option<TlsLayer>,
    transport: TransportAcceptor,
}

impl StreamAcceptor {
    pub fn from_config(
        cfg: &InboundConfig,
        policy: TlsPolicy,
        label: &str,
    ) -> anyhow::Result<Self> {
        let tls = TlsLayer::from_config(cfg, policy, label, None)?;
        let transport = TransportAcceptor::from_config(cfg.transport.as_ref())?;
        Ok(Self { tls, transport })
    }

    pub fn plain() -> Self {
        Self {
            tls: None,
            transport: TransportAcceptor::Tcp,
        }
    }

    pub async fn accept(&self, socket: TcpStream) -> anyhow::Result<AnyStream> {
        let base: AnyStream = match &self.tls {
            Some(tls) => Box::new(tls.accept(socket).await?),
            None => Box::new(socket),
        };
        self.transport.accept(base).await
    }

    pub fn tls_config(&self) -> Option<&TlsConfig> {
        self.tls.as_ref().map(TlsLayer::config)
    }

    pub fn transport(&self) -> &TransportAcceptor {
        &self.transport
    }
}

#[async_trait]
pub trait TcpProtocolHandler: Send + Sync + 'static {
    async fn accept(
        &self,
        stream: AnyStream,
        meta: ConnMeta,
        ctx: &InboundContext,
    ) -> anyhow::Result<InboundOutcome>;
}

pub struct TcpServerConfig {
    pub address: SocketAddr,
    pub tag: String,
    pub protocol: &'static str,
    pub idle_timeout: Duration,
    pub handshake_timeout: Duration,
    pub set_system_proxy: bool,
}

pub async fn serve_tcp(
    cfg: TcpServerConfig,
    acceptor: StreamAcceptor,
    handler: Arc<dyn TcpProtocolHandler>,
) -> anyhow::Result<()> {
    let listener = create_tcp_listener(cfg.address)?;
    let _proxy_guard = setup_system_proxy(
        cfg.set_system_proxy,
        &cfg.address.ip().to_string(),
        cfg.address.port(),
    )?;
    let router = get_router()?;
    let ctx = InboundContext::new(cfg.tag, cfg.protocol, cfg.idle_timeout, router);

    info!(
        "{} inbound '{}' listening on {}",
        ctx.protocol, ctx.tag, cfg.address
    );

    loop {
        let (socket, peer_addr) = match listener.accept().await {
            Ok(conn) => conn,
            Err(e) => {
                error!("{} inbound '{}' accept error: {}", ctx.protocol, ctx.tag, e);
                continue;
            }
        };
        let _ = socket.set_nodelay(true);
        let local_addr = socket.local_addr().ok();
        let acceptor = acceptor.clone();
        let handler = handler.clone();
        let ctx = ctx.clone();
        let handshake_timeout = cfg.handshake_timeout;

        tokio::spawn(async move {
            let meta = ConnMeta {
                peer_addr,
                local_addr,
            };
            let handshake = async {
                let stream = acceptor.accept(socket).await?;
                handler.accept(stream, meta, &ctx).await
            };
            let outcome = match tokio::time::timeout(handshake_timeout, handshake).await {
                Ok(Ok(outcome)) => outcome,
                Ok(Err(e)) => {
                    debug!(
                        "{} inbound '{}' handshake error from {}: {:#}",
                        ctx.protocol, ctx.tag, peer_addr, e
                    );
                    return;
                }
                Err(_) => {
                    debug!(
                        "{} inbound '{}' handshake timeout from {}",
                        ctx.protocol, ctx.tag, peer_addr
                    );
                    return;
                }
            };
            ctx.dispatch_outcome(outcome, peer_addr).await;
        });
    }
}
