use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use tracing::{Instrument, error, field, info_span};

use crate::proxy::TargetAddr;
use crate::proxy::observe::UserAccount;
use crate::proxy::outbound::{AnyPacket, AnyStream};
use crate::proxy::router::{Metadata, Router};

#[derive(Clone)]
pub struct InboundContext {
    pub tag: Arc<str>,
    pub protocol: &'static str,
    pub idle_timeout: Duration,
    pub router: Arc<Router>,
}

pub struct ConnMeta {
    pub peer_addr: SocketAddr,
    pub local_addr: Option<SocketAddr>,
}

pub enum InboundOutcome {
    Tcp {
        stream: AnyStream,
        target: TargetAddr,
        user: Option<UserAccount>,
    },
    Udp {
        packet: Arc<dyn AnyPacket>,
        target: TargetAddr,
        user: Option<UserAccount>,
        first_packet: Option<Bytes>,
    },
    /// Runs after the handshake timeout expires so long-lived sessions
    /// (mux loops, UDP associations) are never capped by handshake time.
    Custom(Pin<Box<dyn Future<Output = ()> + Send>>),
    Handled,
}

impl InboundContext {
    pub fn new(
        tag: impl Into<Arc<str>>,
        protocol: &'static str,
        idle_timeout: Duration,
        router: Arc<Router>,
    ) -> Self {
        Self {
            tag: tag.into(),
            protocol,
            idle_timeout,
            router,
        }
    }

    pub async fn dispatch_tcp(
        &self,
        stream: AnyStream,
        source: SocketAddr,
        target: TargetAddr,
        user: Option<UserAccount>,
    ) {
        let span = info_span!(
            "tcp",
            i = %self.tag,
            s = %source,
            d = field::Empty,
            r = field::Empty,
            o = field::Empty
        );
        let source_addr = TargetAddr::Ip(source);
        if let Err(e) = self
            .router
            .dispatch_stream(
                stream,
                Metadata::tcp(&target, &self.tag)
                    .with_source(&source_addr)
                    .with_user(user),
            )
            .instrument(span)
            .await
        {
            error!(
                "{} inbound '{}' TCP routing error: {:#}",
                self.protocol, self.tag, e
            );
        }
    }

    pub async fn dispatch_udp(
        &self,
        packet: Arc<dyn AnyPacket>,
        source: SocketAddr,
        target: TargetAddr,
        user: Option<UserAccount>,
        first_packet: Option<Bytes>,
    ) {
        let span = info_span!(
            "udp",
            i = %self.tag,
            s = %source,
            d = field::Empty,
            r = field::Empty,
            o = field::Empty
        );
        let source_addr = TargetAddr::Ip(source);
        if let Err(e) = self
            .router
            .dispatch_packet(
                packet,
                Metadata::udp(&source_addr, &target, &self.tag).with_user(user),
                first_packet,
                self.idle_timeout,
            )
            .instrument(span)
            .await
        {
            error!(
                "{} inbound '{}' UDP routing error: {:#}",
                self.protocol, self.tag, e
            );
        }
    }

    pub async fn dispatch_outcome(&self, outcome: InboundOutcome, source: SocketAddr) {
        match outcome {
            InboundOutcome::Tcp {
                stream,
                target,
                user,
            } => {
                self.dispatch_tcp(stream, source, target, user).await;
            }
            InboundOutcome::Udp {
                packet,
                target,
                user,
                first_packet,
            } => {
                self.dispatch_udp(packet, source, target, user, first_packet)
                    .await;
            }
            InboundOutcome::Custom(fut) => fut.await,
            InboundOutcome::Handled => {}
        }
    }
}
