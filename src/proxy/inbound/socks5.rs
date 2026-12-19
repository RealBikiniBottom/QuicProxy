use crate::config::{AuthUser, InboundConfig};
use crate::proxy::inbound::AnyInbound;
use crate::proxy::inbound::context::{ConnMeta, InboundContext, InboundOutcome};
use crate::proxy::inbound::listener::{
    DEFAULT_HANDSHAKE_TIMEOUT, StreamAcceptor, TcpProtocolHandler, TcpServerConfig, serve_tcp,
};
use crate::proxy::observe::UserAccount;
use crate::proxy::outbound::{AnyPacket, AnyStream, PacketInfo};
use crate::proxy::router::{Router, start_udp_loop};
use crate::proxy::{SourceAddr, TargetAddr};
use crate::utils::new_io_other_error;
use crate::utils::socket::socket_helpers::ensure_udp_send_buffer;
use crate::utils::socket::udp_recv;
use async_trait::async_trait;
use bytes::Bytes;
use std::io::Result;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::{Mutex, Notify, oneshot};
use tokio::time::Duration;
use tracing::{debug, info};

pub struct Socks5Inbound {
    tag: String,
    idle_timeout: Duration,
    addr: SocketAddr,
    set_system_proxy: bool,
    users: Option<Arc<[AuthUser]>>,
}

impl Socks5Inbound {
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

struct Socks5ProtocolHandler {
    users: Option<Arc<[AuthUser]>>,
}

#[async_trait]
impl TcpProtocolHandler for Socks5ProtocolHandler {
    async fn accept(
        &self,
        stream: AnyStream,
        meta: ConnMeta,
        ctx: &InboundContext,
    ) -> anyhow::Result<InboundOutcome> {
        match handle_client(stream, meta.peer_addr, meta.local_addr, self.users.clone()).await? {
            Some(Socks5Handler::Stream(stream, target, user)) => Ok(InboundOutcome::Tcp {
                stream: Box::new(stream),
                target,
                user,
            }),
            Some(Socks5Handler::Packet(udp_socket, client_addr, tcp_socket, user)) => {
                info!(
                    "SOCKS5 UDP ASSOCIATE from {}. Routing packets...",
                    meta.peer_addr
                );
                let router = ctx.router.clone();
                let idle_timeout = ctx.idle_timeout;
                let tag = ctx.tag.to_string();
                Ok(InboundOutcome::Custom(Box::pin(async move {
                    start_udp_worker(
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
    }
}

#[async_trait]
impl AnyInbound for Socks5Inbound {
    fn protocol(&self) -> &str {
        "socks5"
    }

    fn idle_timeout(&self) -> Duration {
        self.idle_timeout
    }

    async fn listen(&self) -> anyhow::Result<()> {
        let handler = Arc::new(Socks5ProtocolHandler {
            users: self.users.clone(),
        });
        serve_tcp(
            TcpServerConfig {
                address: self.addr,
                tag: self.tag.clone(),
                protocol: "socks5",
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

pub enum Socks5Handler<S> {
    Stream(S, TargetAddr, Option<UserAccount>),
    Packet(Arc<UdpSocket>, SocketAddr, S, Option<UserAccount>),
}

pub struct UdpWorkerConfig {
    pub session_timeout: Duration,
    pub cleanup_interval: Duration,
}

impl Default for UdpWorkerConfig {
    fn default() -> Self {
        Self {
            session_timeout: Duration::from_secs(100),
            cleanup_interval: Duration::from_secs(60),
        }
    }
}

struct Socks5InboundPacket {
    socket: Arc<UdpSocket>,
    client_tcp_addr: SocketAddr,
    client_udp_addr: Mutex<Option<SocketAddr>>,
}

#[async_trait]
impl AnyPacket for Socks5InboundPacket {
    async fn send_to(
        &self,
        buf: Bytes,
        _target: &TargetAddr,
        from: &SourceAddr,
    ) -> anyhow::Result<usize> {
        let guard = self.client_udp_addr.lock().await;
        let client_addr = match *guard {
            Some(addr) => addr,
            None => return Err(anyhow::anyhow!("No client UDP address known yet")),
        };
        drop(guard);

        let mut data = Vec::with_capacity(3 + from.encoded_len() + buf.len());
        data.extend_from_slice(&[0x00, 0x00, 0x00]);
        from.write_to(&mut data);
        data.extend_from_slice(&buf);
        self.socket
            .send_to(&data, client_addr)
            .await
            .map_err(Into::into)
    }

    async fn recv_from(&self) -> anyhow::Result<PacketInfo> {
        loop {
            let (mut buf, src) = udp_recv::recv_from(&self.socket).await?;
            let n = buf.len();
            if src.ip() != self.client_tcp_addr.ip() || n < 4 {
                continue;
            }

            let mut client_udp_addr = self.client_udp_addr.lock().await;
            *client_udp_addr = Some(src);
            drop(client_udp_addr);

            // SOCKS5 UDP header: RSV(2) | FRAG(1) | ATYP(1) | DST.ADDR | DST.PORT | DATA
            let mut cursor = std::io::Cursor::new(&buf[3..n]);
            if let Ok(target) = TargetAddr::read_from(&mut cursor).await {
                let payload_start = 3 + cursor.position() as usize;
                if payload_start > n {
                    continue;
                }
                let _ = buf.split_to(payload_start);
                return Ok((TargetAddr::Ip(src), target, buf));
            }
        }
    }
}

pub async fn start_udp_worker<S>(
    router: Arc<Router>,
    udp_socket: Arc<UdpSocket>,
    client_addr: SocketAddr,
    mut tcp_socket: S,
    timeout_duration: Duration,
    inbound_tag: String,
    user: Option<UserAccount>,
) where
    S: AsyncRead + Unpin + Send + 'static,
{
    let inbound_packet = Arc::new(Socks5InboundPacket {
        socket: udp_socket,
        client_tcp_addr: client_addr,
        client_udp_addr: Mutex::new(None),
    });

    let reset = Arc::new(Notify::new());
    let reset_clone = reset.clone();
    let (control_closed_tx, control_closed_rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let mut drain_buf = [0u8; 1];
        loop {
            // RFC 1928: closing the TCP control stream ends the UDP association.
            match tcp_socket.read(&mut drain_buf).await {
                Err(_) | Ok(0) => break,
                Ok(_) => continue,
            }
        }
        debug!("tcp control stream closed");
        reset_clone.notify_waiters();
        let _ = control_closed_tx.send(());
    });

    tokio::select! {
        _ = start_udp_loop(
            inbound_packet,
            router,
            inbound_tag,
            user,
            timeout_duration,
            reset,
        ) => {}
        _ = control_closed_rx => {
            debug!("SOCKS5 UDP association closed");
        }
    }
}

pub async fn handle_client<S>(
    mut tcp_socket: S,
    peer_addr: SocketAddr,
    local_addr: Option<SocketAddr>,
    users: Option<Arc<[AuthUser]>>,
) -> Result<Option<Socks5Handler<S>>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut buf = [0u8; 2];
    tcp_socket.read_exact(&mut buf).await?;

    if buf[0] != 0x05 {
        return Err(new_io_other_error("Not SOCKS5 protocol"));
    }

    let nmethods = buf[1] as usize;
    let mut methods = vec![0u8; nmethods];
    tcp_socket.read_exact(&mut methods).await?;

    let method = if users.is_some() {
        if methods.contains(&0x02) {
            0x02
        } else {
            tcp_socket.write_all(&[0x05, 0xFF]).await?;
            return Err(new_io_other_error("No acceptable methods (auth required)"));
        }
    } else if methods.contains(&0x00) {
        0x00
    } else {
        tcp_socket.write_all(&[0x05, 0xFF]).await?;
        return Err(new_io_other_error("No acceptable methods"));
    };

    tcp_socket.write_all(&[0x05, method]).await?;

    let user = if method == 0x02 {
        let mut ver = [0u8; 1];
        tcp_socket.read_exact(&mut ver).await?;
        if ver[0] != 0x01 {
            return Err(new_io_other_error("Unsupported auth version"));
        }

        let mut ulen = [0u8; 1];
        tcp_socket.read_exact(&mut ulen).await?;
        let mut uname = vec![0u8; ulen[0] as usize];
        tcp_socket.read_exact(&mut uname).await?;

        let mut plen = [0u8; 1];
        tcp_socket.read_exact(&mut plen).await?;
        let mut passwd = vec![0u8; plen[0] as usize];
        tcp_socket.read_exact(&mut passwd).await?;

        let account = users.as_ref().and_then(|users| {
            users
                .iter()
                .find(|u| u.username.as_bytes() == uname && u.password.as_bytes() == passwd)
        });
        let Some(account) = account else {
            tcp_socket.write_all(&[0x01, 0x01]).await?;
            return Err(new_io_other_error("Authentication failed"));
        };
        tcp_socket.write_all(&[0x01, 0x00]).await?;
        Some(UserAccount::new(account.username.as_str()))
    } else {
        None
    };

    let mut head = [0u8; 3];
    tcp_socket.read_exact(&mut head).await?;
    let ver = head[0];
    let cmd = head[1];
    if ver != 0x05 {
        return Err(new_io_other_error("Malformed SOCKS5 request"));
    }

    match cmd {
        0x01 => {
            let target = parse_target(&mut tcp_socket).await?;
            tcp_socket
                .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await?;
            Ok(Some(Socks5Handler::Stream(tcp_socket, target, user)))
        }
        0x03 => {
            let _client_udp_addr = parse_target(&mut tcp_socket).await?;
            let udp_bind_addr = if let Some(addr) = local_addr {
                SocketAddr::new(addr.ip(), 0)
            } else {
                "0.0.0.0:0".parse().unwrap()
            };

            let udp_socket = match UdpSocket::bind(udp_bind_addr).await {
                Ok(s) => s,
                Err(e) => {
                    info!(
                        "Failed to bind UDP to {}, falling back to 0.0.0.0:0. Error: {}",
                        udp_bind_addr, e
                    );
                    UdpSocket::bind("0.0.0.0:0").await?
                }
            };
            ensure_udp_send_buffer(&socket2::SockRef::from(&udp_socket));
            let local_addr = udp_socket.local_addr()?;
            info!("Bound UDP socket for SOCKS5 ASSOCIATE at {}", local_addr);

            let mut response = vec![0x05, 0x00, 0x00];
            match local_addr {
                SocketAddr::V4(v4) => {
                    response.push(0x01);
                    response.extend_from_slice(&v4.ip().octets());
                }
                SocketAddr::V6(v6) => {
                    response.push(0x04);
                    response.extend_from_slice(&v6.ip().octets());
                }
            }
            response.extend_from_slice(&local_addr.port().to_be_bytes());
            tcp_socket.write_all(&response).await?;

            Ok(Some(Socks5Handler::Packet(
                Arc::new(udp_socket),
                peer_addr,
                tcp_socket,
                user,
            )))
        }
        _ => {
            tcp_socket
                .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await?;
            Err(new_io_other_error(format!("Unsupported command: {}", cmd)))
        }
    }
}

async fn parse_target<S>(socket: &mut S) -> Result<TargetAddr>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    TargetAddr::read_from(socket)
        .await
        .map_err(|e| std::io::Error::other(format!("{e}")))
}
