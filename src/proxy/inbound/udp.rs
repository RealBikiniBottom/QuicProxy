use std::sync::Arc;

use async_trait::async_trait;
use bytes::Bytes;
use dashmap::DashMap;
use tokio::sync::{Notify, mpsc};
use tracing::{Instrument, error, field, info_span};

use crate::proxy::inbound::context::InboundContext;
use crate::proxy::observe::UserAccount;
use crate::proxy::outbound::{AnyPacket, PacketInfo, SessionKey, SessionMap, UdpHandler};
use crate::proxy::router::Metadata;
use crate::proxy::{SourceAddr, TargetAddr};

const UDP_SESSION_QUEUE_CAPACITY: usize = 16;

pub struct UdpPacket {
    pub source: SourceAddr,
    pub target: TargetAddr,
    pub payload: Bytes,
    pub user: Option<UserAccount>,
}

#[async_trait]
pub trait UdpInboundSocket: Send + Sync + 'static {
    /// Returns `Ok(None)` for invalid or unauthenticated datagrams that should be ignored.
    async fn recv_packet(&self) -> anyhow::Result<Option<UdpPacket>>;

    async fn send_packet(
        &self,
        buf: Bytes,
        from: &SourceAddr,
        target: &TargetAddr,
    ) -> anyhow::Result<usize>;
}

struct InboundPacketAdapter(Arc<dyn UdpInboundSocket>);

#[async_trait]
impl AnyPacket for InboundPacketAdapter {
    async fn send_to(
        &self,
        buf: Bytes,
        from: &SourceAddr,
        target: &TargetAddr,
    ) -> anyhow::Result<usize> {
        self.0.send_packet(buf, from, target).await
    }

    async fn recv_from(&self) -> anyhow::Result<PacketInfo> {
        anyhow::bail!("UdpInboundSocket is driven by serve_udp")
    }
}

async fn send_to_existing_session(
    sessions: &SessionMap,
    key: &SessionKey,
    tx: mpsc::Sender<Bytes>,
    payload: Bytes,
) -> Option<Bytes> {
    match tx.send(payload).await {
        Ok(()) => None,
        Err(error) => {
            sessions.remove_if(key, |_, active_tx| {
                active_tx.same_channel(&tx) && active_tx.is_closed()
            });
            Some(error.0)
        }
    }
}

pub async fn serve_udp(
    socket: Arc<dyn UdpInboundSocket>,
    ctx: InboundContext,
    reset: Arc<Notify>,
) -> anyhow::Result<()> {
    let adapter: Arc<dyn AnyPacket> = Arc::new(InboundPacketAdapter(socket.clone()));
    let sessions: SessionMap = Arc::new(DashMap::new());

    loop {
        let packet = match socket.recv_packet().await {
            Ok(Some(packet)) => packet,
            Ok(None) => continue,
            Err(e) => {
                error!(
                    "{} inbound '{}' UDP recv error: {:#}",
                    ctx.protocol, ctx.tag, e
                );
                return Err(e);
            }
        };

        let mut payload = packet.payload;
        let key = (packet.source, packet.target);
        if let Some(tx) = sessions.get(&key).map(|entry| entry.value().clone()) {
            match send_to_existing_session(&sessions, &key, tx, payload).await {
                Some(recovered) => payload = recovered,
                None => continue,
            }
        }

        let session_key = Arc::new(key);
        let (new_tx, new_rx) = mpsc::channel::<Bytes>(UDP_SESSION_QUEUE_CAPACITY);
        sessions.insert(session_key.clone(), new_tx);

        let handler = Arc::new(UdpHandler::new(
            adapter.clone(),
            new_rx,
            session_key.clone(),
        ));
        let ctx = ctx.clone();
        let sessions = sessions.clone();
        let reset = reset.clone();
        let user = packet.user;

        let span = info_span!(
            "udp",
            i = %ctx.tag,
            s = %session_key.0,
            d = field::Empty,
            r = field::Empty,
            o = field::Empty
        );

        tokio::spawn(
            async move {
                let metadata = Metadata::udp(&session_key.0, &session_key.1, &ctx.tag)
                    .with_user(user)
                    .with_stop_notify(reset);
                if let Err(err) = ctx
                    .router
                    .dispatch_packet(handler, metadata, Some(payload), ctx.idle_timeout)
                    .await
                {
                    error!(
                        "{} inbound '{}' UDP session {} error: {:#}",
                        ctx.protocol, ctx.tag, session_key.0, err
                    );
                }
                sessions.remove_if(session_key.as_ref(), |_, active_tx| active_tx.is_closed());
            }
            .instrument(span),
        );
    }
}
