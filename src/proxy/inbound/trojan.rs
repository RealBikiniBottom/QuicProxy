use super::password_users::PasswordUsers;
use crate::config::{AuthUser, InboundConfig};
use crate::proxy::TlsConfig;
use crate::proxy::observe::UserAccount;
use crate::proxy::outbound::trojan::UdpPacketReader;
use crate::proxy::outbound::{AnyPacket, AnyStream, PacketInfo};
use crate::proxy::router::{Metadata, Router, get_router};
use crate::proxy::{SourceAddr, TargetAddr, inbound};
use crate::utils::new_io_other_error;
use async_trait::async_trait;
use bytes::Bytes;
use inbound::AnyInbound;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::Mutex;
use tokio_rustls::TlsAcceptor;
use tracing::{Instrument, error, field, info, info_span};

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
    tls: TlsConfig,
}

#[derive(Debug)]
pub enum TrojanHandler<S> {
    Stream(S, TargetAddr),
    Udp(S, TargetAddr),
}

impl TrojanInbound {
    pub fn new(tag: String, cfg: &InboundConfig, users: Vec<AuthUser>) -> anyhow::Result<Self> {
        if users.is_empty() {
            anyhow::bail!("Trojan inbound '{}' requires a password", tag);
        }

        let tls = TlsConfig::from_inbound(cfg)?;

        let address = cfg.socket_addr()?;

        Ok(Self {
            tag,
            users: Arc::new(PasswordUsers::new("trojan", users)?),
            address,
            idle_timeout: cfg.idle_timeout(),
            tls,
        })
    }

    async fn listen_tcp(&self) -> anyhow::Result<()> {
        let listener = super::create_tcp_listener(self.address)?;

        let server_config = crate::utils::tls::server_config(&self.tls, "Trojan")?;

        let tls_acceptor = TlsAcceptor::from(Arc::new(server_config));

        info!("Trojan TLS Inbound listening on {}", self.address);

        loop {
            let (socket, peer_addr) = match listener.accept().await {
                Ok(conn) => conn,
                Err(e) => {
                    error!("Trojan inbound accept error: {}", e);
                    continue;
                }
            };
            let peer_addr_str = peer_addr.to_string();
            let router = get_router()?;
            let users = self.users.clone();
            let tag = self.tag.clone();
            let udp_timeout = self.idle_timeout;
            let acceptor = tls_acceptor.clone();
            let tls = self.tls.clone();

            info!(
                "TrojanInbound accept proxy request from {}",
                peer_addr.to_string()
            );
            tokio::spawn(async move {
                let stream = match run_with_timeout(
                    acceptor.accept(socket),
                    udp_timeout,
                    &format!("Trojan TLS handshake timeout from {}", peer_addr_str),
                    &format!("Trojan TLS handshake error from {}", peer_addr_str),
                )
                .await
                {
                    Some(s) => {
                        if let Err(e) =
                            crate::proxy::verify_jls_connection(&tls, s.get_ref().1.jls_state())
                        {
                            error!("Trojan inbound JLS error from {}: {}", peer_addr_str, e);
                            return;
                        }
                        Box::new(s) as AnyStream
                    }
                    None => return,
                };

                handle_connection(stream, router, users, tag, peer_addr, udp_timeout).await;
            });
        }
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
        self.listen_tcp().await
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
        use crate::proxy::inbound::{encode_uri_component, uri_host};

        if !self.users.contains(&user.username) {
            return Vec::new();
        }

        let host = uri_host(host);
        let mut params: Vec<String> = Vec::new();
        if let Some(sni) = self.tls.sni.as_deref().filter(|s| !s.is_empty()) {
            params.push(format!("sni={}", encode_uri_component(sni)));
        }
        params.push("type=tcp".to_string());
        params.push("insecure=true".to_string());

        vec![format!(
            "trojan://{}@{host}:{}?{}#{}",
            encode_uri_component(&user.password),
            self.address.port(),
            params.join("&"),
            encode_uri_component(name),
        )]
    }
}

async fn run_with_timeout<F, T, E>(
    fut: F,
    timeout_duration: Duration,
    timeout_msg: &str,
    error_msg: &str,
) -> Option<T>
where
    F: std::future::Future<Output = Result<T, E>>,
    E: std::fmt::Display,
{
    match tokio::time::timeout(timeout_duration, fut).await {
        Ok(Ok(res)) => Some(res),
        Ok(Err(e)) => {
            error!("{}: {}", error_msg, e);
            None
        }
        Err(_) => {
            error!("{}", timeout_msg);
            None
        }
    }
}

async fn handle_connection<S>(
    stream: S,
    router: Arc<Router>,
    users: Arc<PasswordUsers>,
    tag: String,
    peer_addr: SocketAddr,
    udp_timeout: Duration,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    async move {
        let result = match run_with_timeout(
            handle_client(stream, &users),
            udp_timeout,
            &format!("Trojan handshake timeout for client {}", peer_addr),
            &format!("Error handling Trojan client {}", peer_addr),
        )
        .await
        {
            Some(res) => res,
            None => return,
        };

        match result {
            Some((TrojanHandler::Stream(stream, target), user)) => {
                let span = info_span!(
                    "tcp",
                    i = tag,
                    s = peer_addr.to_string(),
                    d = field::Empty,
                    r = field::Empty,
                    o = field::Empty
                );
                async move {
                    if let Err(e) = router
                        .dispatch_stream(
                            Box::new(stream),
                            Metadata::tcp(&target, tag.as_ref())
                                .with_source(&TargetAddr::Ip(peer_addr))
                                .with_user(user),
                        )
                        .await
                    {
                        error!("Routing stream error: {:#}", e);
                    }
                }
                .instrument(span)
                .await;
            }
            Some((TrojanHandler::Udp(stream, target), user)) => {
                let span = info_span!(
                    "udp",
                    i = tag,
                    s = peer_addr.to_string(),
                    d = field::Empty,
                    r = field::Empty,
                    o = field::Empty
                );
                let client_addr = TargetAddr::Ip(peer_addr);
                let in_packet = Arc::new(TrojanInboundPacket::new(
                    Box::new(stream),
                    client_addr.clone(),
                ));
                async move {
                    if let Err(e) = router
                        .dispatch_packet(
                            in_packet,
                            Metadata::udp(&client_addr, &target, &tag).with_user(user),
                            None,
                            udp_timeout,
                        )
                        .await
                    {
                        error!("Routing udp error: {:#}", e);
                    }
                }
                .instrument(span)
                .await;
            }
            None => {}
        }
    }
    .await;
}

async fn handle_client<S>(
    mut stream: S,
    users: &PasswordUsers,
) -> std::io::Result<Option<(TrojanHandler<S>, Option<UserAccount>)>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    // 1. Read password (56 bytes hex -> 28 bytes? No, sha224 is 28 bytes, hex is 56 chars)
    // Trojan protocol:
    // +-----------------------+---------+----------------+---------+----------+
    // | hex(SHA224(password)) |  CRLF   | Trojan Request |  CRLF   | Payload  |
    // +-----------------------+---------+----------------+---------+----------+
    // |          56           | X'0D0A' |    Variable    | X'0D0A' | Variable |
    // +-----------------------+---------+----------------+---------+----------+

    let mut buf = [0u8; 58]; // 56 bytes hash + 2 bytes CRLF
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

    // 2. Read Trojan Request
    // +-----+------+----------+----------+
    // | Cmd | Atyp | DST.ADDR | DST.PORT |
    // +-----+------+----------+----------+

    let cmd = stream.read_u8().await?;
    let target_addr = TargetAddr::read_from(&mut stream)
        .await
        .map_err(|e| new_io_other_error(format!("{e}")))?;

    // 3. Read CRLF after Request
    let mut crlf = [0u8; 2];
    stream.read_exact(&mut crlf).await?;
    if &crlf != b"\r\n" {
        return Err(new_io_other_error(
            "Invalid Trojan request: missing CRLF after request",
        ));
    }

    match cmd {
        1 => {
            // CONNECT
            // The remaining stream is the payload.
            Ok(Some((TrojanHandler::Stream(stream, target_addr), account)))
        }
        3 => {
            // UDP ASSOCIATE
            Ok(Some((TrojanHandler::Udp(stream, target_addr), account)))
        }
        _ => Err(new_io_other_error(format!("Unsupported CMD: {}", cmd))),
    }
}
