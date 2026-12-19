use super::context::{ConnMeta, InboundContext, InboundOutcome};
use super::listener::{
    DEFAULT_HANDSHAKE_TIMEOUT, StreamAcceptor, TcpProtocolHandler, TcpServerConfig, TlsPolicy,
    serve_tcp,
};
use super::users::PasswordUsers;
use crate::config::{AuthUser, InboundConfig};
use crate::proxy::inbound::{AnyInbound, SubUri};
use crate::proxy::observe::UserAccount;
use crate::proxy::outbound::trojan::UdpPacketReader;
use crate::proxy::outbound::{AnyPacket, AnyStream, PacketInfo};
use crate::proxy::{SourceAddr, TargetAddr};
use crate::utils::new_io_other_error;
use async_trait::async_trait;
use bytes::Bytes;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::Mutex;

struct TrojanInboundPacket {
    rx: Mutex<UdpPacketReader<tokio::io::ReadHalf<AnyStream>>>,
    tx: Mutex<tokio::io::WriteHalf<AnyStream>>,
    client_addr: TargetAddr,
}

impl TrojanInboundPacket {
    fn new(stream: AnyStream, client_addr: TargetAddr) -> Self {
        let (rx, tx) = tokio::io::split(stream);
        Self {
            rx: Mutex::new(UdpPacketReader::new(rx)),
            tx: Mutex::new(tx),
            client_addr,
        }
    }
}

#[async_trait]
impl AnyPacket for TrojanInboundPacket {
    async fn send_to(
        &self,
        buf: Bytes,
        from: &SourceAddr,
        _target: &TargetAddr,
    ) -> anyhow::Result<usize> {
        let mut packet = Vec::with_capacity(from.encoded_len() + 4 + buf.len());
        from.write_to(&mut packet);
        packet.extend_from_slice(&(buf.len() as u16).to_be_bytes());
        packet.extend_from_slice(b"\r\n");
        packet.extend_from_slice(&buf);

        let mut tx = self.tx.lock().await;
        tx.write_all(&packet).await?;
        tx.flush().await?;

        Ok(buf.len())
    }

    async fn recv_from(&self) -> anyhow::Result<PacketInfo> {
        let (target, payload) = self.rx.lock().await.read_packet().await?;
        Ok((self.client_addr.clone(), target, payload))
    }
}

#[derive(Clone)]
pub struct TrojanInbound {
    tag: String,
    address: SocketAddr,
    idle_timeout: Duration,
    users: Arc<PasswordUsers>,
    acceptor: StreamAcceptor,
}

#[derive(Debug)]
pub enum TrojanHandler<S> {
    Stream(S, TargetAddr),
    Udp(S, TargetAddr),
}

struct TrojanProtocolHandler {
    users: Arc<PasswordUsers>,
}

#[async_trait]
impl TcpProtocolHandler for TrojanProtocolHandler {
    async fn accept(
        &self,
        stream: AnyStream,
        meta: ConnMeta,
        _ctx: &InboundContext,
    ) -> anyhow::Result<InboundOutcome> {
        let Some((parsed, user)) = handle_client(stream, &self.users).await? else {
            return Ok(InboundOutcome::Handled);
        };
        match parsed {
            TrojanHandler::Stream(stream, target) => Ok(InboundOutcome::Tcp {
                stream,
                target,
                user,
            }),
            TrojanHandler::Udp(stream, target) => {
                let packet = Arc::new(TrojanInboundPacket::new(
                    stream,
                    TargetAddr::Ip(meta.peer_addr),
                ));
                Ok(InboundOutcome::Udp {
                    packet,
                    target,
                    user,
                    first_packet: None,
                })
            }
        }
    }
}

impl TrojanInbound {
    pub fn new(tag: String, cfg: &InboundConfig, users: Vec<AuthUser>) -> anyhow::Result<Self> {
        if users.is_empty() {
            anyhow::bail!("Trojan inbound '{}' requires a password", tag);
        }

        let acceptor = StreamAcceptor::from_config(cfg, TlsPolicy::OptionalDefaultOn, "Trojan")?;
        let address = cfg.socket_addr()?;

        Ok(Self {
            tag,
            users: Arc::new(PasswordUsers::new("trojan", users)?),
            address,
            idle_timeout: cfg.idle_timeout(),
            acceptor,
        })
    }
}

#[async_trait]
impl AnyInbound for TrojanInbound {
    fn protocol(&self) -> &str {
        "trojan"
    }

    fn idle_timeout(&self) -> Duration {
        self.idle_timeout
    }

    async fn listen(&self) -> anyhow::Result<()> {
        let handler = Arc::new(TrojanProtocolHandler {
            users: self.users.clone(),
        });
        serve_tcp(
            TcpServerConfig {
                address: self.address,
                tag: self.tag.clone(),
                protocol: "trojan",
                idle_timeout: self.idle_timeout,
                handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
                set_system_proxy: false,
            },
            self.acceptor.clone(),
            handler,
        )
        .await
    }

    fn supports_users(&self) -> bool {
        true
    }

    async fn add_user(&self, user: &AuthUser) -> anyhow::Result<()> {
        self.users.upsert(user)
    }

    async fn remove_user(&self, username: &str) -> anyhow::Result<()> {
        self.users.remove(username);
        Ok(())
    }

    fn build_sub_link(&self, host: &str, user: &AuthUser, name: &str) -> Vec<String> {
        if !self.users.contains(&user.username) {
            return Vec::new();
        }

        let Some(mut uri) = SubUri::new("trojan", host, self.address.port()) else {
            return Vec::new();
        };
        uri.userinfo(&user.password);
        if let Some(tls) = self.acceptor.tls_config()
            && let Some(sni) = tls.sni.as_deref().filter(|s| !s.is_empty())
        {
            uri.query("sni", sni);
        }
        let transport = self.acceptor.transport();
        if transport.is_ws() {
            uri.query("type", "ws");
            if let Some(path) = transport.ws_path() {
                uri.query("path", path);
            }
            if let Some(ws_host) = transport.ws_host() {
                uri.query("host", ws_host);
            }
        } else {
            uri.query("type", "tcp");
        }
        if self.acceptor.tls_config().is_some() {
            uri.query("insecure", "true");
        }
        uri.fragment(name);
        vec![uri.finish()]
    }
}

async fn handle_client<S>(
    mut stream: S,
    users: &PasswordUsers,
) -> std::io::Result<Option<(TrojanHandler<S>, Option<UserAccount>)>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    // Trojan request: hex(SHA224(password))[56] | CRLF | cmd[1] | addr | CRLF | payload
    let mut buf = [0u8; 58];
    stream.read_exact(&mut buf).await?;

    let hash = &buf[0..56];
    let crlf = &buf[56..58];
    if crlf != b"\r\n" {
        return Err(new_io_other_error(format!(
            "Invalid Trojan request: missing CRLF after password, got {:?}",
            crlf
        )));
    }

    let received_hash = hash.to_ascii_lowercase();
    let account = users
        .authenticate(&received_hash)
        .ok_or_else(|| new_io_other_error("Invalid Trojan password"))?
        .account();

    let cmd = stream.read_u8().await?;
    let target_addr = TargetAddr::read_from(&mut stream)
        .await
        .map_err(|e| new_io_other_error(format!("{e}")))?;

    let mut crlf = [0u8; 2];
    stream.read_exact(&mut crlf).await?;
    if &crlf != b"\r\n" {
        return Err(new_io_other_error(
            "Invalid Trojan request: missing CRLF after request",
        ));
    }

    match cmd {
        1 => Ok(Some((TrojanHandler::Stream(stream, target_addr), account))),
        3 => Ok(Some((TrojanHandler::Udp(stream, target_addr), account))),
        _ => Err(new_io_other_error(format!("Unsupported CMD: {}", cmd))),
    }
}
