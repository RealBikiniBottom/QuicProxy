use crate::config::{AuthUser, InboundConfig};
use crate::proxy::TargetAddr;
use crate::proxy::inbound::AnyInbound;
use crate::proxy::inbound::http::{self, StreamHandler};
use crate::proxy::inbound::socks5::{self, Socks5Handler};
use crate::proxy::router::{Metadata, get_router};
use crate::utils::error::Context;
use crate::utils::{format_duration, now};
use anyhow::bail;
use async_trait::async_trait;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::time;
use tracing::{Instrument, error, field, info, info_span};

use super::{create_tcp_listener, setup_system_proxy};

pub struct MixInbound {
    tag: String,
    idle_timeout: Duration,
    addr: SocketAddr,
    set_system_proxy: bool,
    users: Option<Arc<[AuthUser]>>,
}

impl MixInbound {
    pub fn new(tag: String, cfg: &InboundConfig) -> anyhow::Result<Self> {
        let addr = cfg.socket_addr()?;

        Ok(Self {
            tag,
            idle_timeout: cfg.idle_timeout(),
            addr,
            set_system_proxy: cfg.set_system_proxy,
            users: super::proxy_users(cfg),
        })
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
        let listener = create_tcp_listener(self.addr)?;
        info!("Mix Inbound listening on {}", self.addr);

        let _proxy_guard = setup_system_proxy(
            self.set_system_proxy,
            &self.addr.ip().to_string(),
            self.addr.port(),
        )?;

        let tag = self.tag.clone();

        loop {
            let (socket, peer_addr) = listener.accept().await?;
            let local_addr = socket.local_addr().ok();
            let tag_clone = tag.clone();
            let start_time = now();
            let router = get_router()?;
            let users = self.users.clone();
            info!("Accepted proxy request from: {}", peer_addr.to_string());

            let timeout_duration = self.idle_timeout();
            tokio::spawn(async move {
                let result: anyhow::Result<()> = async {
                    let mut buf = [0u8; 1];

                    match time::timeout(timeout_duration, socket.peek(&mut buf)).await {
                        Ok(Ok(_)) => {}
                        Ok(Err(e)) => return Err(e.into()),
                        Err(_) => bail!("Mix peek timeout after {:?}", timeout_duration),
                    }

                    if buf[0] == 0x05 {
                        let result = time::timeout(
                            timeout_duration,
                            socks5::handle_client(socket, peer_addr, local_addr, users),
                        )
                        .await
                        .context("Mix (SOCKS5) handshake timeout")?
                        .context("Mix (SOCKS5) error")?;

                        match result {
                            Some(Socks5Handler::Stream(stream, target, user)) => {
                                let span = info_span!(
                                    "tcp",
                                    i = tag_clone,
                                    s = peer_addr.to_string(),
                                    d = field::Empty,
                                    r = field::Empty,
                                    o = field::Empty
                                );
                                info!(
                                    "Mix (SOCKS5) parsed dst: {} cost {}",
                                    target,
                                    format_duration(start_time.elapsed())
                                );

                                router
                                    .dispatch_stream(
                                        Box::new(stream),
                                        Metadata::tcp(&target, &tag_clone)
                                            .with_source(&TargetAddr::Ip(peer_addr))
                                            .with_user(user),
                                    )
                                    .instrument(span)
                                    .await
                                    .context("Routing stream error")?;
                            }
                            Some(Socks5Handler::Packet(
                                udp_socket,
                                client_addr,
                                tcp_socket,
                                user,
                            )) => {
                                info!(
                                    "Mix (SOCKS5) UDP ASSOCIATE from {}. Routing packets...",
                                    peer_addr
                                );

                                socks5::start_udp_worker(
                                    router.clone(),
                                    udp_socket,
                                    client_addr,
                                    tcp_socket,
                                    timeout_duration,
                                    tag_clone.clone(),
                                    user,
                                )
                                .await;
                            }
                            None => {}
                        }
                    } else {
                        let result =
                            time::timeout(timeout_duration, http::handle_client(socket, users))
                                .await
                                .context("Mix (HTTP) handshake timeout")?
                                .context("Mix (HTTP) error")?;

                        if let Some(StreamHandler {
                            stream,
                            target,
                            user,
                        }) = result
                        {
                            info!(
                                "Mix (HTTP) parsed dst: {} cost: {}",
                                target,
                                format_duration(start_time.elapsed())
                            );

                            router
                                .dispatch_stream(
                                    Box::new(stream),
                                    Metadata::tcp(&target, &tag_clone)
                                        .with_source(&TargetAddr::Ip(peer_addr))
                                        .with_user(user),
                                )
                                .await
                                .context("Routing error")?;
                        }
                    }

                    Ok(())
                }
                .await;

                if let Err(e) = result {
                    error!("Mix handler error: {:#}", e);
                }
            });
        }
    }
}
