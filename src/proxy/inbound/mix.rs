use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use bytes::BytesMut;
use tokio::io::AsyncReadExt;
use tracing::info;

use crate::config::{AuthUser, InboundConfig};
use crate::proxy::inbound::AnyInbound;
use crate::proxy::inbound::context::{ConnMeta, InboundContext, InboundOutcome};
use crate::proxy::inbound::http::{self, StreamHandler};
use crate::proxy::inbound::listener::{
    DEFAULT_HANDSHAKE_TIMEOUT, StreamAcceptor, TcpProtocolHandler, TcpServerConfig, serve_tcp,
};
use crate::proxy::inbound::socks5::{self, Socks5Handler};
use crate::proxy::outbound::AnyStream;
use crate::utils::PrefixedReadStream;

pub struct MixInbound {
    tag: String,
    idle_timeout: Duration,
    addr: SocketAddr,
    set_system_proxy: bool,
    users: Option<Arc<[AuthUser]>>,
}

impl MixInbound {
    pub fn new(tag: String, cfg: &InboundConfig) -> anyhow::Result<Self> {
        Ok(Self {
            tag,
            idle_timeout: cfg.idle_timeout(),
            addr: cfg.socket_addr()?,
            set_system_proxy: cfg.set_system_proxy,
            users: super::proxy_users(cfg),
        })
    }
}

struct MixProtocolHandler {
    users: Option<Arc<[AuthUser]>>,
}

#[async_trait]
impl TcpProtocolHandler for MixProtocolHandler {
    async fn accept(
        &self,
        mut stream: AnyStream,
        meta: ConnMeta,
        ctx: &InboundContext,
    ) -> anyhow::Result<InboundOutcome> {
        let mut first = [0u8; 1];
        if stream.read(&mut first).await? == 0 {
            return Ok(InboundOutcome::Handled);
        }
        let mut prefix = BytesMut::with_capacity(1);
        prefix.extend_from_slice(&first);
        let stream: AnyStream = Box::new(PrefixedReadStream::new(stream, prefix));

        if first[0] == 0x05 {
            match socks5::handle_client(stream, meta.peer_addr, meta.local_addr, self.users.clone())
                .await?
            {
                Some(Socks5Handler::Stream(stream, target, user)) => Ok(InboundOutcome::Tcp {
                    stream,
                    target,
                    user,
                }),
                Some(Socks5Handler::Packet(udp_socket, client_addr, tcp_socket, user)) => {
                    info!(
                        "Mix (SOCKS5) UDP ASSOCIATE from {}. Routing packets...",
                        meta.peer_addr
                    );
                    let router = ctx.router.clone();
                    let idle_timeout = ctx.idle_timeout;
                    let tag = ctx.tag.to_string();
                    Ok(InboundOutcome::Custom(Box::pin(async move {
                        socks5::start_udp_worker(
                            router,
                            udp_socket,
                            client_addr,
                            tcp_socket,
                            idle_timeout,
                            tag,
                            user,
                        )
                        .await;
                    })))
                }
                None => Ok(InboundOutcome::Handled),
            }
        } else {
            match http::handle_client(stream, self.users.clone()).await? {
                Some(StreamHandler {
                    stream,
                    target,
                    user,
                }) => Ok(InboundOutcome::Tcp {
                    stream: Box::new(stream),
                    target,
                    user,
                }),
                None => Ok(InboundOutcome::Handled),
            }
        }
    }
}

#[async_trait]
impl AnyInbound for MixInbound {
    fn protocol(&self) -> &str {
        "mix"
    }

    fn idle_timeout(&self) -> Duration {
        self.idle_timeout
    }

    async fn listen(&self) -> anyhow::Result<()> {
        let handler = Arc::new(MixProtocolHandler {
            users: self.users.clone(),
        });
        serve_tcp(
            TcpServerConfig {
                address: self.addr,
                tag: self.tag.clone(),
                protocol: "mix",
                idle_timeout: self.idle_timeout,
                handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
                set_system_proxy: self.set_system_proxy,
            },
            StreamAcceptor::plain(),
            handler,
        )
        .await
    }
}
