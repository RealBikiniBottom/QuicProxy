use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use futures::future::{BoxFuture, FutureExt};
use shadowquic::msgs::squic::{ConnStats, FECStats, SQExtError};
use shadowquic::quic::{AuthedConn, FecConn, QuicConnection, QuicErrorRepr};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

#[derive(Clone)]
pub enum StackConn {
    Jimmy(JimmyConn),
    #[cfg(feature = "quic-spongebob")]
    Sponge(SpongeConn),
    #[cfg(feature = "quic-noq")]
    Noq(NoqConn),
}

#[derive(Clone)]
pub struct JimmyConn {
    pub inner: quinn::Connection,
    pub authed_user: Option<String>,
}

#[cfg(feature = "quic-spongebob")]
#[derive(Clone)]
pub struct SpongeConn {
    pub inner: quinn_jls::Connection,
    pub authed_user: Option<String>,
}

#[cfg(feature = "quic-noq")]
#[derive(Clone)]
pub struct NoqConn {
    pub inner: noq::Connection,
    pub bound_addrs: Vec<SocketAddr>,
}

pub struct BoxedSend(Pin<Box<dyn AsyncWrite + Send + Sync>>);
pub struct BoxedRecv(Pin<Box<dyn AsyncRead + Send + Sync>>);

impl BoxedSend {
    fn new(stream: impl AsyncWrite + Send + Sync + Unpin + 'static) -> Self {
        Self(Box::pin(stream))
    }
}

impl BoxedRecv {
    fn new(stream: impl AsyncRead + Send + Sync + Unpin + 'static) -> Self {
        Self(Box::pin(stream))
    }
}

impl AsyncWrite for BoxedSend {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.0.as_mut().poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.0.as_mut().poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.0.as_mut().poll_shutdown(cx)
    }
}

impl AsyncRead for BoxedRecv {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        self.0.as_mut().poll_read(cx, buf)
    }
}

fn map_err(err: impl std::fmt::Display) -> QuicErrorRepr {
    QuicErrorRepr::QuicConnection(err.to_string())
}

impl StackConn {
    pub fn from_jimmy(conn: quinn::Connection) -> Self {
        let authed_user = conn.jls_chosen_user();
        Self::Jimmy(JimmyConn {
            inner: conn,
            authed_user,
        })
    }

    #[cfg(feature = "quic-spongebob")]
    pub fn from_sponge(conn: quinn_jls::Connection) -> Self {
        let authed_user = conn.jls_chosen_user();
        Self::Sponge(SpongeConn {
            inner: conn,
            authed_user,
        })
    }

    #[cfg(feature = "quic-noq")]
    pub fn from_noq(conn: noq::Connection, bound_addrs: Vec<SocketAddr>) -> Self {
        Self::Noq(NoqConn {
            inner: conn,
            bound_addrs,
        })
    }

    pub fn peer_id(&self) -> u64 {
        QuicConnection::peer_id(self)
    }

    pub fn remote_address(&self) -> SocketAddr {
        QuicConnection::remote_address(self)
    }

    pub fn close_reason_is_some(&self) -> bool {
        QuicConnection::close_reason(self).is_some()
    }

    pub fn close(&self, error_code: u64, reason: &[u8]) {
        QuicConnection::close(self, error_code, reason);
    }

    pub fn rtt(&self) -> Duration {
        match self {
            Self::Jimmy(c) => c.inner.rtt(),
            #[cfg(feature = "quic-spongebob")]
            Self::Sponge(c) => c.inner.rtt(),
            #[cfg(feature = "quic-noq")]
            Self::Noq(c) => c
                .inner
                .path_stats(0u32.into())
                .map(|s| s.rtt)
                .unwrap_or(Duration::from_millis(100)),
        }
    }

    pub fn path_stats(&self) -> Option<(u64, u64, u16, f32)> {
        let stats = QuicConnection::get_conn_stats(self)?;
        Some((
            stats.lost_packets,
            stats.sent_packets,
            stats.current_mtu,
            stats.rtt as f32,
        ))
    }

    pub async fn authenticated(&self) -> bool {
        match self {
            Self::Jimmy(c) => c.inner.authenticated().await.is_ok(),
            #[cfg(feature = "quic-spongebob")]
            Self::Sponge(c) => c.inner.authenticated().await.is_ok(),
            #[cfg(feature = "quic-noq")]
            Self::Noq(c) => c.inner.authenticated().await.is_ok(),
        }
    }

    /// Opens a bidirectional stream and a verdict that becomes `true` only when
    /// the handshake finished and the server accepted any 0-RTT data on it.
    pub async fn open_bi_with_verdict(
        &self,
    ) -> Result<(BoxedSend, BoxedRecv, BoxFuture<'static, bool>), QuicErrorRepr> {
        match self {
            Self::Jimmy(c) => {
                let (send, recv) = c.inner.open_bi().await.map_err(map_err)?;
                let verdict = quinn_zero_rtt_verdict(c.inner.clone(), send.stopped());
                Ok((BoxedSend::new(send), BoxedRecv::new(recv), verdict))
            }
            #[cfg(feature = "quic-spongebob")]
            Self::Sponge(c) => {
                let (send, recv) = c.inner.open_bi().await.map_err(map_err)?;
                let verdict = sponge_zero_rtt_verdict(c.inner.clone(), send.stopped());
                Ok((BoxedSend::new(send), BoxedRecv::new(recv), verdict))
            }
            #[cfg(feature = "quic-noq")]
            Self::Noq(c) => {
                let (send, recv) = c.inner.open_bi().await.map_err(map_err)?;
                let verdict = noq_zero_rtt_verdict(c.inner.clone(), send.stopped());
                Ok((BoxedSend::new(send), BoxedRecv::new(recv), verdict))
            }
        }
    }

    #[cfg(feature = "quic-noq")]
    pub async fn add_extra_path(&self, local: SocketAddr, dst: SocketAddr) -> anyhow::Result<()> {
        match self {
            Self::Noq(c) => {
                c.inner
                    .authenticated()
                    .await
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
                if !c.inner.is_multipath_enabled() {
                    tracing::warn!("peer did not negotiate multipath, keeping the primary path");
                    return Ok(());
                }
                let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
                loop {
                    match QuicConnection::add_path(self, local, dst).await {
                        Ok(()) => return Ok(()),
                        Err(e)
                            if e.to_string().to_ascii_lowercase().contains("exhausted")
                                && tokio::time::Instant::now() < deadline =>
                        {
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                        Err(e) => return Err(anyhow::anyhow!("{e}")),
                    }
                }
            }
            _ => anyhow::bail!("multipath requires stack noq"),
        }
    }
}

#[async_trait]
impl QuicConnection for StackConn {
    type SendStream = BoxedSend;
    type RecvStream = BoxedRecv;

    async fn open_bi(&self) -> Result<(Self::SendStream, Self::RecvStream, u64), QuicErrorRepr> {
        match self {
            Self::Jimmy(c) => {
                let (send, recv) = c.inner.open_bi().await.map_err(map_err)?;
                let id = send.id().index();
                Ok((BoxedSend::new(send), BoxedRecv::new(recv), id))
            }
            #[cfg(feature = "quic-spongebob")]
            Self::Sponge(c) => {
                let (send, recv) = c.inner.open_bi().await.map_err(map_err)?;
                let id = send.id().index();
                Ok((BoxedSend::new(send), BoxedRecv::new(recv), id))
            }
            #[cfg(feature = "quic-noq")]
            Self::Noq(c) => {
                let (send, recv) = c.inner.open_bi().await.map_err(map_err)?;
                let id = send.id().index();
                Ok((BoxedSend::new(send), BoxedRecv::new(recv), id))
            }
        }
    }

    async fn accept_bi(&self) -> Result<(Self::SendStream, Self::RecvStream, u64), QuicErrorRepr> {
        match self {
            Self::Jimmy(c) => {
                let (send, recv) = c.inner.accept_bi().await.map_err(map_err)?;
                let id = send.id().index();
                Ok((BoxedSend::new(send), BoxedRecv::new(recv), id))
            }
            #[cfg(feature = "quic-spongebob")]
            Self::Sponge(c) => {
                let (send, recv) = c.inner.accept_bi().await.map_err(map_err)?;
                let id = send.id().index();
                Ok((BoxedSend::new(send), BoxedRecv::new(recv), id))
            }
            #[cfg(feature = "quic-noq")]
            Self::Noq(c) => {
                let (send, recv) = c.inner.accept_bi().await.map_err(map_err)?;
                let id = send.id().index();
                Ok((BoxedSend::new(send), BoxedRecv::new(recv), id))
            }
        }
    }

    async fn open_uni(&self) -> Result<(Self::SendStream, u64), QuicErrorRepr> {
        match self {
            Self::Jimmy(c) => {
                let send = c.inner.open_uni().await.map_err(map_err)?;
                let id = send.id().index();
                Ok((BoxedSend::new(send), id))
            }
            #[cfg(feature = "quic-spongebob")]
            Self::Sponge(c) => {
                let send = c.inner.open_uni().await.map_err(map_err)?;
                let id = send.id().index();
                Ok((BoxedSend::new(send), id))
            }
            #[cfg(feature = "quic-noq")]
            Self::Noq(c) => {
                let send = c.inner.open_uni().await.map_err(map_err)?;
                let id = send.id().index();
                Ok((BoxedSend::new(send), id))
            }
        }
    }

    async fn accept_uni(&self) -> Result<(Self::RecvStream, u64), QuicErrorRepr> {
        match self {
            Self::Jimmy(c) => {
                let recv = c.inner.accept_uni().await.map_err(map_err)?;
                let id = recv.id().index();
                Ok((BoxedRecv::new(recv), id))
            }
            #[cfg(feature = "quic-spongebob")]
            Self::Sponge(c) => {
                let recv = c.inner.accept_uni().await.map_err(map_err)?;
                let id = recv.id().index();
                Ok((BoxedRecv::new(recv), id))
            }
            #[cfg(feature = "quic-noq")]
            Self::Noq(c) => {
                let recv = c.inner.accept_uni().await.map_err(map_err)?;
                let id = recv.id().index();
                Ok((BoxedRecv::new(recv), id))
            }
        }
    }

    async fn read_datagram(&self) -> Result<Bytes, QuicErrorRepr> {
        match self {
            Self::Jimmy(c) => c.inner.read_datagram().await.map_err(map_err),
            #[cfg(feature = "quic-spongebob")]
            Self::Sponge(c) => c.inner.read_datagram().await.map_err(map_err),
            #[cfg(feature = "quic-noq")]
            Self::Noq(c) => c.inner.read_datagram().await.map_err(map_err),
        }
    }

    async fn send_datagram(&self, bytes: Bytes) -> Result<(), QuicErrorRepr> {
        match self {
            Self::Jimmy(c) => c.inner.send_datagram(bytes).map_err(map_err),
            #[cfg(feature = "quic-spongebob")]
            Self::Sponge(c) => c.inner.send_datagram(bytes).map_err(map_err),
            #[cfg(feature = "quic-noq")]
            Self::Noq(c) => c.inner.send_datagram(bytes).map_err(map_err),
        }
    }

    #[cfg(feature = "quic-noq")]
    async fn add_path(
        &self,
        local_addr: SocketAddr,
        dst_addr: SocketAddr,
    ) -> Result<(), QuicErrorRepr> {
        match self {
            Self::Noq(c) => {
                let socket_index = c
                    .bound_addrs
                    .iter()
                    .position(|addr| *addr == local_addr)
                    .ok_or_else(|| {
                        QuicErrorRepr::QuicIoError(format!("no UDP socket bound to {local_addr}"))
                    })?;
                let alias = (c.bound_addrs.len() > 1).then(|| socket_alias(socket_index));
                let tuple = noq::FourTuple::new(dst_addr, alias);
                c.inner
                    .open_path_ensure(tuple, Default::default())
                    .await
                    .map_err(map_err)?;
                Ok(())
            }
            _ => Err(QuicErrorRepr::QuicIoError(
                "this QUIC backend does not support adding paths".into(),
            )),
        }
    }

    fn close(&self, error_code: u64, reason: &[u8]) {
        match self {
            Self::Jimmy(c) => {
                let code = quinn::VarInt::from_u64(error_code).unwrap_or(quinn::VarInt::MAX);
                c.inner.close(code, reason);
            }
            #[cfg(feature = "quic-spongebob")]
            Self::Sponge(c) => {
                let code =
                    quinn_jls::VarInt::from_u64(error_code).unwrap_or(quinn_jls::VarInt::MAX);
                c.inner.close(code, reason);
            }
            #[cfg(feature = "quic-noq")]
            Self::Noq(c) => {
                let code = noq::VarInt::from_u64(error_code).unwrap_or(noq::VarInt::MAX);
                c.inner.close(code, reason);
            }
        }
    }

    fn close_reason(&self) -> Option<QuicErrorRepr> {
        match self {
            Self::Jimmy(c) => c.inner.close_reason().map(map_err),
            #[cfg(feature = "quic-spongebob")]
            Self::Sponge(c) => c.inner.close_reason().map(map_err),
            #[cfg(feature = "quic-noq")]
            Self::Noq(c) => c.inner.close_reason().map(map_err),
        }
    }

    fn remote_address(&self) -> SocketAddr {
        match self {
            Self::Jimmy(c) => c.inner.remote_address(),
            #[cfg(feature = "quic-spongebob")]
            Self::Sponge(c) => c.inner.remote_address(),
            #[cfg(feature = "quic-noq")]
            Self::Noq(c) => c
                .inner
                .path(noq::PathId::ZERO)
                .and_then(|p| p.remote_address().ok())
                .unwrap_or(SocketAddr::from(([0, 0, 0, 0], 0))),
        }
    }

    fn peer_id(&self) -> u64 {
        match self {
            Self::Jimmy(c) => c.inner.stable_id() as u64,
            #[cfg(feature = "quic-spongebob")]
            Self::Sponge(c) => c.inner.stable_id() as u64,
            #[cfg(feature = "quic-noq")]
            Self::Noq(c) => c.inner.stable_id() as u64,
        }
    }

    fn get_conn_stats(&self) -> Option<ConnStats> {
        match self {
            Self::Jimmy(c) => {
                let stats = c.inner.stats();
                Some(ConnStats {
                    lost_packets: stats.path.lost_packets,
                    sent_packets: stats.path.sent_packets,
                    rtt: c.inner.rtt().as_secs_f64() * 1000.0,
                    current_mtu: stats.path.current_mtu,
                })
            }
            #[cfg(feature = "quic-spongebob")]
            Self::Sponge(c) => {
                let stats = c.inner.stats();
                Some(ConnStats {
                    lost_packets: stats.path.lost_packets,
                    sent_packets: stats.path.sent_packets,
                    rtt: c.inner.rtt().as_secs_f64() * 1000.0,
                    current_mtu: stats.path.current_mtu,
                })
            }
            #[cfg(feature = "quic-noq")]
            Self::Noq(c) => {
                let path_stats = c.inner.path_stats(0u32.into())?;
                let stats = c.inner.stats();
                Some(ConnStats {
                    lost_packets: stats.lost_packets,
                    sent_packets: stats.sent_packets,
                    rtt: path_stats.rtt.as_secs_f64() * 1000.0,
                    current_mtu: path_stats.current_mtu,
                })
            }
        }
    }
}

impl AuthedConn for StackConn {
    fn authed_user(&self) -> Option<String> {
        match self {
            Self::Jimmy(c) => c.authed_user.clone().or_else(|| c.inner.jls_chosen_user()),
            #[cfg(feature = "quic-spongebob")]
            Self::Sponge(c) => c.authed_user.clone().or_else(|| c.inner.jls_chosen_user()),
            #[cfg(feature = "quic-noq")]
            Self::Noq(_) => None,
        }
    }
}

#[async_trait]
impl FecConn for StackConn {
    fn get_fec_stats(&self) -> Option<FECStats> {
        match self {
            Self::Jimmy(c) => {
                let stats = c.inner.stats().fec;
                Some(FECStats {
                    rx_source_symbols: stats.sources_rx,
                    rx_recovered_symbols: stats.recovered,
                    rx_repair_symbols: stats.repairs_rx,
                    tx_source_symbols: stats.sources_tx,
                    tx_repair_symbols: stats.repairs_tx,
                })
            }
            #[cfg(feature = "quic-spongebob")]
            Self::Sponge(c) => {
                let stats = c.inner.stats().fec;
                Some(FECStats {
                    rx_source_symbols: stats.sources_rx,
                    rx_recovered_symbols: stats.recovered,
                    rx_repair_symbols: stats.repairs_rx,
                    tx_source_symbols: stats.sources_tx,
                    tx_repair_symbols: stats.repairs_tx,
                })
            }
            #[cfg(feature = "quic-noq")]
            Self::Noq(_) => None,
        }
    }

    fn supports_fec(&self) -> bool {
        match self {
            Self::Jimmy(_) => true,
            #[cfg(feature = "quic-spongebob")]
            Self::Sponge(_) => true,
            #[cfg(feature = "quic-noq")]
            Self::Noq(_) => false,
        }
    }

    async fn wait_fec_ready(&self) -> Result<(), QuicErrorRepr> {
        match self {
            Self::Jimmy(c) => {
                c.inner.authenticated().await.map_err(map_err)?;
                if c.inner.is_jls() == Some(false) {
                    return Err(QuicErrorRepr::JlsAuthFailed);
                }
                Ok(())
            }
            #[cfg(feature = "quic-spongebob")]
            Self::Sponge(c) => {
                c.inner.authenticated().await.map_err(map_err)?;
                if c.inner.is_jls() == Some(false) {
                    return Err(QuicErrorRepr::JlsAuthFailed);
                }
                Ok(())
            }
            #[cfg(feature = "quic-noq")]
            Self::Noq(_) => Ok(()),
        }
    }

    fn arm_fec_receive(&self, n: u8, k: u8, flush_timeout: Duration) -> Result<(), SQExtError> {
        match self {
            Self::Jimmy(c) => {
                let cfg = quinn::FecConfig::new(n, k, flush_timeout)
                    .map_err(|e| SQExtError::Other(e.to_string()))?;
                c.inner
                    .arm_fec_receive(cfg)
                    .map_err(|e| SQExtError::Other(e.to_string()))
            }
            #[cfg(feature = "quic-spongebob")]
            Self::Sponge(c) => {
                let cfg = quinn_jls::FecConfig::new(n, k, flush_timeout)
                    .map_err(|e| SQExtError::Other(e.to_string()))?;
                c.inner
                    .arm_fec_receive(cfg)
                    .map_err(|e| SQExtError::Other(e.to_string()))
            }
            #[cfg(feature = "quic-noq")]
            Self::Noq(_) => Err(SQExtError::NotAvailable),
        }
    }

    fn enable_fec_transmit(
        &self,
        n: u8,
        k: u8,
        flush_timeout: Duration,
        repair_symbols: Option<u8>,
    ) -> Result<(), SQExtError> {
        match self {
            Self::Jimmy(c) => {
                let cfg = quinn::FecConfig::new(n, k, flush_timeout)
                    .and_then(|cfg| cfg.with_repair_symbols(repair_symbols))
                    .map_err(|e| SQExtError::Other(e.to_string()))?;
                c.inner
                    .enable_fec_transmit(cfg)
                    .map_err(|e| SQExtError::Other(e.to_string()))
            }
            #[cfg(feature = "quic-spongebob")]
            Self::Sponge(c) => {
                let cfg = quinn_jls::FecConfig::new(n, k, flush_timeout)
                    .and_then(|cfg| cfg.with_repair_symbols(repair_symbols))
                    .map_err(|e| SQExtError::Other(e.to_string()))?;
                c.inner
                    .enable_fec_transmit(cfg)
                    .map_err(|e| SQExtError::Other(e.to_string()))
            }
            #[cfg(feature = "quic-noq")]
            Self::Noq(_) => Err(SQExtError::NotAvailable),
        }
    }
}

#[cfg(feature = "quic-noq")]
pub(crate) fn socket_alias(index: usize) -> std::net::IpAddr {
    const ALIAS_PREFIX: u128 = 0xfd53_5155_4943_0000u128 << 64;
    std::net::Ipv6Addr::from(ALIAS_PREFIX | index as u128).into()
}

fn quinn_zero_rtt_verdict(
    conn: quinn::Connection,
    stopped: impl std::future::Future<Output = Result<Option<quinn::VarInt>, quinn::StoppedError>>
    + Send
    + 'static,
) -> BoxFuture<'static, bool> {
    async move {
        if conn.authenticated().await.is_err() {
            return false;
        }
        !matches!(
            stopped.now_or_never(),
            Some(Err(quinn::StoppedError::ZeroRttRejected))
        )
    }
    .boxed()
}

#[cfg(feature = "quic-spongebob")]
fn sponge_zero_rtt_verdict(
    conn: quinn_jls::Connection,
    stopped: impl std::future::Future<
        Output = Result<Option<quinn_jls::VarInt>, quinn_jls::StoppedError>,
    > + Send
    + 'static,
) -> BoxFuture<'static, bool> {
    async move {
        if conn.authenticated().await.is_err() {
            return false;
        }
        !matches!(
            stopped.now_or_never(),
            Some(Err(quinn_jls::StoppedError::ZeroRttRejected))
        )
    }
    .boxed()
}

#[cfg(feature = "quic-noq")]
fn noq_zero_rtt_verdict(
    conn: noq::Connection,
    stopped: impl std::future::Future<Output = Result<Option<noq::VarInt>, noq::StoppedError>>
    + Send
    + 'static,
) -> BoxFuture<'static, bool> {
    async move {
        if conn.authenticated().await.is_err() {
            return false;
        }
        !matches!(
            stopped.now_or_never(),
            Some(Err(noq::StoppedError::ZeroRttRejected))
        )
    }
    .boxed()
}
