use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::{Result, bail};
use arc_swap::ArcSwap;
use async_trait::async_trait;
use bytes::{Bytes, BytesMut};
use dashmap::DashMap;
use shadowsocks::config::{ServerType, ServerUser, ServerUserManager, method_support_eih};
use shadowsocks::context::{Context as SsContext, SharedContext};
use shadowsocks::crypto::CipherKind;
use shadowsocks::relay::tcprelay::proxy_stream::server::ProxyServerStream;
use shadowsocks::relay::udprelay::crypto_io::{decrypt_client_payload, encrypt_server_payload};
use shadowsocks::relay::udprelay::options::UdpSocketControlData;
use tokio::net::UdpSocket;
use tokio::sync::Notify;
use tracing::{debug, info};

use crate::config::{AuthUser, InboundConfig};
use crate::proxy::inbound::AnyInbound;
use crate::proxy::inbound::context::{ConnMeta, InboundContext, InboundOutcome};
use crate::proxy::inbound::listener::{
    DEFAULT_HANDSHAKE_TIMEOUT, StreamAcceptor, TcpProtocolHandler, TcpServerConfig, serve_tcp,
};
use crate::proxy::inbound::udp::{UdpInboundSocket, UdpPacket, serve_udp};
use crate::proxy::observe::UserAccount;
use crate::proxy::outbound::AnyStream;
use crate::proxy::router::get_router;
use crate::proxy::shadowsocks_proto::{
    address_to_target, build_ss_uri, derive_aead2022_key, derive_key, parse_cipher,
    target_to_address,
};
use crate::proxy::{SourceAddr, TargetAddr};
use crate::utils::now_millis;
use crate::utils::socket::socket_helpers::{
    ensure_udp_send_buffer, try_create_dualstack_udpsocket,
};
use crate::utils::socket::udp_recv;

const DEFAULT_CIPHER: &str = "aes-256-gcm";
const UDP_CLIENT_CLEANUP_THRESHOLD: usize = 256;

#[derive(Clone, Copy, Debug)]
struct NetworkFlags {
    tcp: bool,
    udp: bool,
}

impl NetworkFlags {
    fn from_config(raw: Option<&str>) -> Result<Self> {
        match raw.map(str::trim).unwrap_or("") {
            "" | "tcp_and_udp" | "both" => Ok(Self {
                tcp: true,
                udp: true,
            }),
            "tcp" | "tcp_only" => Ok(Self {
                tcp: true,
                udp: false,
            }),
            "udp" | "udp_only" => Ok(Self {
                tcp: false,
                udp: true,
            }),
            other => bail!("unsupported shadowsocks network: {other}"),
        }
    }
}

struct SsUserSnapshot {
    manager: Arc<ServerUserManager>,
    by_name: HashMap<Arc<str>, ServerUser>,
    by_key: HashMap<Bytes, Vec<Arc<str>>>,
}

impl SsUserSnapshot {
    fn from_by_name(by_name: HashMap<Arc<str>, ServerUser>) -> Self {
        let mut manager = ServerUserManager::new();
        let mut by_key: HashMap<Bytes, Vec<Arc<str>>> = HashMap::new();
        for (name, user) in &by_name {
            manager.add_user(user.clone());
            by_key
                .entry(Bytes::copy_from_slice(user.key()))
                .or_default()
                .push(name.clone());
        }
        Self {
            manager: Arc::new(manager),
            by_name,
            by_key,
        }
    }
}

struct SsUsers {
    method: CipherKind,
    snapshot: ArcSwap<SsUserSnapshot>,
}

impl SsUsers {
    fn new(method: CipherKind, users: Vec<AuthUser>) -> Self {
        let mut by_name = HashMap::new();
        for user in users {
            if user.username.is_empty() || user.password.is_empty() {
                continue;
            }
            let key = derive_aead2022_key(method, &user.password);
            by_name.insert(
                Arc::from(user.username.as_str()),
                ServerUser::new(user.username, key),
            );
        }
        Self {
            method,
            snapshot: ArcSwap::from_pointee(SsUserSnapshot::from_by_name(by_name)),
        }
    }

    fn manager(&self) -> Arc<ServerUserManager> {
        self.snapshot.load().manager.clone()
    }

    fn lookup_by_key(&self, key: &[u8]) -> Option<UserAccount> {
        let snap = self.snapshot.load();
        match snap.by_key.get(key)?.as_slice() {
            [name] => Some(UserAccount::new(name.clone())),
            _ => None,
        }
    }

    fn encoded_key(&self, username: &str) -> Option<String> {
        self.snapshot
            .load()
            .by_name
            .get(username)
            .map(ServerUser::encoded_key)
    }

    fn upsert(&self, user: &AuthUser) -> Result<()> {
        if user.username.is_empty() || user.password.is_empty() {
            bail!("shadowsocks user and password cannot be empty");
        }
        let new_key = derive_aead2022_key(self.method, &user.password);
        let name: Arc<str> = Arc::from(user.username.as_str());
        // Preserve existing ServerUser entries so unchanged keys keep the same heap pointer
        // required by shadowsocks' thread-local AEAD-2022 UDP CIPHER_CACHE.
        self.snapshot.rcu(|current| {
            let mut by_name = current.by_name.clone();
            let unchanged = by_name
                .get(&name)
                .is_some_and(|existing| existing.key() == new_key.as_ref());
            if !unchanged {
                by_name.insert(
                    name.clone(),
                    ServerUser::new(user.username.clone(), new_key.clone()),
                );
            }
            SsUserSnapshot::from_by_name(by_name)
        });
        Ok(())
    }

    fn remove(&self, username: &str) {
        self.snapshot.rcu(|current| {
            let mut by_name = current.by_name.clone();
            by_name.remove(username);
            SsUserSnapshot::from_by_name(by_name)
        });
    }
}

pub struct ShadowsocksInbound {
    tag: String,
    address: SocketAddr,
    idle_timeout: Duration,
    method: CipherKind,
    server_password: String,
    server_key: Bytes,
    network: NetworkFlags,
    ss_ctx: SharedContext,
    users: Option<Arc<SsUsers>>,
}

impl ShadowsocksInbound {
    pub fn new(tag: String, cfg: &InboundConfig, users: Vec<AuthUser>) -> Result<Self> {
        let method_name = cfg
            .method
            .as_deref()
            .or(cfg.udp_mod.as_deref())
            .unwrap_or(DEFAULT_CIPHER);
        let method = parse_cipher(method_name)?;
        let network = NetworkFlags::from_config(cfg.network.as_deref())?;
        let eih_capable = method_support_eih(method);

        let multi_user = match cfg.multi_user {
            Some(true) if !eih_capable => {
                bail!(
                    "shadowsocks inbound '{tag}': multi_user requires 2022-blake3-aes-128-gcm or 2022-blake3-aes-256-gcm"
                );
            }
            Some(flag) => flag,
            None => eih_capable && !users.is_empty(),
        };

        let server_password = match (method, cfg.password.as_deref()) {
            (CipherKind::NONE, pwd) => pwd.unwrap_or("").to_string(),
            (_, Some(pwd)) if !pwd.is_empty() => pwd.to_string(),
            _ => bail!("shadowsocks inbound '{tag}' requires password"),
        };
        let server_key = derive_key(method, &server_password)?;

        let ss_users = if multi_user {
            Some(Arc::new(SsUsers::new(method, users)))
        } else {
            None
        };

        Ok(Self {
            tag,
            address: cfg.socket_addr()?,
            idle_timeout: cfg.idle_timeout(),
            method,
            server_password,
            server_key,
            network,
            ss_ctx: SsContext::new_shared(ServerType::Server),
            users: ss_users,
        })
    }
}

struct SsTcpHandler {
    ss_ctx: SharedContext,
    method: CipherKind,
    server_key: Bytes,
    users: Option<Arc<SsUsers>>,
}

#[async_trait]
impl TcpProtocolHandler for SsTcpHandler {
    async fn accept(
        &self,
        stream: AnyStream,
        _meta: ConnMeta,
        _ctx: &InboundContext,
    ) -> Result<InboundOutcome> {
        let user_manager = self.users.as_ref().map(|u| u.manager());
        let mut ss_stream = ProxyServerStream::from_stream_with_user_manager(
            self.ss_ctx.clone(),
            stream,
            self.method,
            &self.server_key,
            user_manager,
        );
        let addr = ss_stream.handshake().await?;
        let user = match (&self.users, ss_stream.user_key()) {
            (Some(users), Some(key)) => users.lookup_by_key(key),
            _ => None,
        };
        Ok(InboundOutcome::Tcp {
            stream: Box::new(ss_stream),
            target: address_to_target(addr),
            user,
        })
    }
}

struct SsUdpClientState {
    server_session_id: u64,
    client_session_id: AtomicU64,
    packet_id: AtomicU64,
    user: RwLock<Option<Arc<ServerUser>>>,
    last_active_ms: AtomicU64,
}

impl SsUdpClientState {
    fn new(client_session_id: u64, user: Option<Arc<ServerUser>>, now_ms: u64) -> Self {
        Self {
            server_session_id: rand::random(),
            client_session_id: AtomicU64::new(client_session_id),
            packet_id: AtomicU64::new(0),
            user: RwLock::new(user),
            last_active_ms: AtomicU64::new(now_ms),
        }
    }

    fn update(&self, client_session_id: u64, user: Option<Arc<ServerUser>>, now_ms: u64) {
        self.client_session_id
            .store(client_session_id, Ordering::Relaxed);
        *self.user.write().unwrap_or_else(|e| e.into_inner()) = user;
        self.last_active_ms.store(now_ms, Ordering::Relaxed);
    }
}

struct SsUdpSocket {
    socket: UdpSocket,
    ss_ctx: SharedContext,
    method: CipherKind,
    server_key: Bytes,
    users: Option<Arc<SsUsers>>,
    clients: DashMap<SocketAddr, Arc<SsUdpClientState>>,
    client_ttl_ms: u64,
}

impl SsUdpSocket {
    fn bind(
        address: SocketAddr,
        ss_ctx: SharedContext,
        method: CipherKind,
        server_key: Bytes,
        users: Option<Arc<SsUsers>>,
        idle_timeout: Duration,
    ) -> Result<Self> {
        let std_sock = try_create_dualstack_udpsocket(address)?;
        ensure_udp_send_buffer(&socket2::SockRef::from(&std_sock));
        let socket = UdpSocket::from_std(std_sock)?;
        let client_ttl_ms = (idle_timeout.as_millis() as u64)
            .saturating_mul(2)
            .max(60_000);
        Ok(Self {
            socket,
            ss_ctx,
            method,
            server_key,
            users,
            clients: DashMap::new(),
            client_ttl_ms,
        })
    }

    fn prune_idle_clients(&self, now_ms: u64) {
        if self.clients.len() < UDP_CLIENT_CLEANUP_THRESHOLD {
            return;
        }
        let ttl = self.client_ttl_ms;
        self.clients.retain(|_, state| {
            now_ms.saturating_sub(state.last_active_ms.load(Ordering::Relaxed)) <= ttl
        });
    }
}

#[async_trait]
impl UdpInboundSocket for SsUdpSocket {
    async fn recv_packet(&self) -> Result<Option<UdpPacket>> {
        let (mut buf, peer) = udp_recv::recv_from(&self.socket).await?;
        let mut raw = buf.to_vec();
        let user_manager = self.users.as_ref().map(|u| u.manager());
        let (n, target_addr, ctrl) = match decrypt_client_payload(
            &self.ss_ctx,
            self.method,
            &self.server_key,
            &mut raw,
            user_manager.as_deref(),
        ) {
            Ok(res) => res,
            Err(e) => {
                debug!("shadowsocks UDP decrypt error from {peer}: {e}");
                return Ok(None);
            }
        };

        let mut user_account = None;
        if let Some(ctrl) = ctrl {
            let now_ms = now_millis();
            self.prune_idle_clients(now_ms);
            if let (Some(users), Some(ss_user)) = (&self.users, &ctrl.user) {
                user_account = users.lookup_by_key(ss_user.key());
            }
            if let Some(state) = self.clients.get(&peer) {
                state.update(ctrl.client_session_id, ctrl.user, now_ms);
            } else {
                self.clients.insert(
                    peer,
                    Arc::new(SsUdpClientState::new(
                        ctrl.client_session_id,
                        ctrl.user,
                        now_ms,
                    )),
                );
            }
        }

        buf.clear();
        raw.truncate(n);
        let payload = Bytes::from(raw);
        Ok(Some(UdpPacket {
            source: TargetAddr::Ip(peer),
            target: address_to_target(target_addr),
            payload,
            user: user_account,
        }))
    }

    async fn send_packet(
        &self,
        buf: Bytes,
        from: &SourceAddr,
        target: &TargetAddr,
    ) -> Result<usize> {
        let TargetAddr::Ip(client_addr) = target else {
            bail!("shadowsocks UDP reply requires IP client address, got {target}");
        };
        let ss_from = target_to_address(from);
        let mut ctrl = UdpSocketControlData::default();
        let mut enc_key: &[u8] = &self.server_key;
        let user_guard: Option<Arc<ServerUser>>;

        if self.method.is_aead_2022() {
            let Some(state) = self.clients.get(client_addr) else {
                bail!("shadowsocks AEAD-2022 UDP client state missing for {client_addr}");
            };
            ctrl.server_session_id = state.server_session_id;
            ctrl.client_session_id = state.client_session_id.load(Ordering::Relaxed);
            ctrl.packet_id = state.packet_id.fetch_add(1, Ordering::Relaxed);
            user_guard = state.user.read().unwrap_or_else(|e| e.into_inner()).clone();
            if let Some(ref user) = user_guard {
                enc_key = user.key();
            }
            state.last_active_ms.store(now_millis(), Ordering::Relaxed);
        }

        let mut out = BytesMut::with_capacity(buf.len() + 256);
        encrypt_server_payload(
            &self.ss_ctx,
            self.method,
            enc_key,
            &ss_from,
            &ctrl,
            &buf,
            &mut out,
        );
        self.socket.send_to(&out, *client_addr).await?;
        Ok(buf.len())
    }
}

#[async_trait]
impl AnyInbound for ShadowsocksInbound {
    fn protocol(&self) -> &str {
        "shadowsocks"
    }

    fn idle_timeout(&self) -> Duration {
        self.idle_timeout
    }

    async fn listen(&self) -> Result<()> {
        let tcp_fut = async {
            if !self.network.tcp {
                return Ok(());
            }
            let handler = Arc::new(SsTcpHandler {
                ss_ctx: self.ss_ctx.clone(),
                method: self.method,
                server_key: self.server_key.clone(),
                users: self.users.clone(),
            });
            serve_tcp(
                TcpServerConfig {
                    address: self.address,
                    tag: self.tag.clone(),
                    protocol: "shadowsocks",
                    idle_timeout: self.idle_timeout,
                    handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
                    set_system_proxy: false,
                },
                StreamAcceptor::plain(),
                handler,
            )
            .await
        };

        let udp_fut = async {
            if !self.network.udp {
                return Ok(());
            }
            let router = get_router()?;
            let udp_socket = Arc::new(SsUdpSocket::bind(
                self.address,
                self.ss_ctx.clone(),
                self.method,
                self.server_key.clone(),
                self.users.clone(),
                self.idle_timeout,
            )?);
            info!(
                "shadowsocks inbound '{}' UDP listening on {}",
                self.tag, self.address
            );
            let ctx =
                InboundContext::new(self.tag.clone(), "shadowsocks", self.idle_timeout, router);
            serve_udp(udp_socket, ctx, Arc::new(Notify::new())).await
        };

        tokio::try_join!(tcp_fut, udp_fut)?;
        Ok(())
    }

    fn supports_users(&self) -> bool {
        self.users.is_some()
    }

    async fn add_user(&self, user: &AuthUser) -> Result<()> {
        if let Some(users) = &self.users {
            users.upsert(user)?;
        }
        Ok(())
    }

    async fn remove_user(&self, username: &str) -> Result<()> {
        if let Some(users) = &self.users {
            users.remove(username);
        }
        Ok(())
    }

    fn build_sub_link(&self, host: &str, user: &AuthUser, name: &str) -> Vec<String> {
        let user_key_b64 = match &self.users {
            Some(users) => match users.encoded_key(&user.username) {
                Some(k) => Some(k),
                None => return Vec::new(),
            },
            None => None,
        };
        build_ss_uri(
            self.method,
            &self.server_password,
            &self.server_key,
            user_key_b64.as_deref(),
            host,
            self.address.port(),
            name,
        )
        .into_iter()
        .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
    use shadowsocks::{ProxyClientStream, ProxySocket, ServerConfig};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn user(name: &str, pw: &str) -> AuthUser {
        AuthUser {
            username: name.to_string(),
            password: pw.to_string(),
        }
    }

    #[test]
    fn ss_users_upsert_preserves_pointer_for_unchanged_key() {
        let users = SsUsers::new(
            CipherKind::AEAD2022_BLAKE3_AES_128_GCM,
            vec![user("alice", "pw-a")],
        );
        let before = users
            .snapshot
            .load()
            .by_name
            .get("alice")
            .unwrap()
            .key()
            .as_ptr();

        users.upsert(&user("bob", "pw-b")).unwrap();
        let after_add = users
            .snapshot
            .load()
            .by_name
            .get("alice")
            .unwrap()
            .key()
            .as_ptr();
        assert_eq!(before, after_add);

        users.upsert(&user("alice", "pw-a")).unwrap();
        let after_same = users
            .snapshot
            .load()
            .by_name
            .get("alice")
            .unwrap()
            .key()
            .as_ptr();
        assert_eq!(before, after_same);

        users.upsert(&user("alice", "pw-a2")).unwrap();
        assert_eq!(
            users
                .lookup_by_key(&derive_aead2022_key(
                    CipherKind::AEAD2022_BLAKE3_AES_128_GCM,
                    "pw-a2"
                ))
                .unwrap()
                .username
                .as_ref(),
            "alice"
        );
        assert!(
            users
                .lookup_by_key(&derive_aead2022_key(
                    CipherKind::AEAD2022_BLAKE3_AES_128_GCM,
                    "pw-a"
                ))
                .is_none()
        );
        users.remove("bob");
        assert!(users.encoded_key("bob").is_none());
    }

    #[tokio::test]
    async fn tcp_eih_multi_user_round_trip() {
        let server_key_b64 = BASE64_STANDARD.encode([1u8; 16]);
        let alice_key = derive_aead2022_key(CipherKind::AEAD2022_BLAKE3_AES_128_GCM, "alice-pw");
        let alice_key_b64 = BASE64_STANDARD.encode(&alice_key);
        let method = CipherKind::AEAD2022_BLAKE3_AES_128_GCM;
        let server_key = derive_key(method, &server_key_b64).unwrap();
        let users = Arc::new(SsUsers::new(method, vec![user("alice", "alice-pw")]));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handler = SsTcpHandler {
            ss_ctx: SsContext::new_shared(ServerType::Server),
            method,
            server_key,
            users: Some(users),
        };

        let server_task = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let mut ss_stream = ProxyServerStream::from_stream_with_user_manager(
                handler.ss_ctx.clone(),
                sock,
                handler.method,
                &handler.server_key,
                handler.users.as_ref().map(|u| u.manager()),
            );
            let target = ss_stream.handshake().await.unwrap();
            assert_eq!(address_to_target(target).to_string(), "example.com:443");
            let account = handler
                .users
                .as_ref()
                .unwrap()
                .lookup_by_key(ss_stream.user_key().unwrap())
                .unwrap();
            assert_eq!(account.username.as_ref(), "alice");
            let mut buf = [0u8; 5];
            ss_stream.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"hello");
            ss_stream.write_all(b"world").await.unwrap();
            ss_stream.flush().await.unwrap();
        });

        let client_ctx = SsContext::new_shared(ServerType::Local);
        let client_cfg =
            ServerConfig::new(addr, format!("{server_key_b64}:{alice_key_b64}"), method).unwrap();
        let mut client =
            ProxyClientStream::connect(client_ctx, &client_cfg, ("example.com".to_string(), 443))
                .await
                .unwrap();
        client.write_all(b"hello").await.unwrap();
        client.flush().await.unwrap();
        let mut reply = [0u8; 5];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"world");
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn udp_aead2022_eih_round_trip_monotonic_packet_id() {
        let server_key_b64 = BASE64_STANDARD.encode([3u8; 16]);
        let alice_key = derive_aead2022_key(CipherKind::AEAD2022_BLAKE3_AES_128_GCM, "alice-pw");
        let alice_key_b64 = BASE64_STANDARD.encode(&alice_key);
        let method = CipherKind::AEAD2022_BLAKE3_AES_128_GCM;
        let server_key = derive_key(method, &server_key_b64).unwrap();
        let users = Arc::new(SsUsers::new(method, vec![user("alice", "alice-pw")]));

        let server_sock = Arc::new(
            SsUdpSocket::bind(
                "127.0.0.1:0".parse().unwrap(),
                SsContext::new_shared(ServerType::Server),
                method,
                server_key,
                Some(users),
                Duration::from_secs(30),
            )
            .unwrap(),
        );
        let server_addr = server_sock.socket.local_addr().unwrap();

        let client_ctx = SsContext::new_shared(ServerType::Local);
        let client_cfg = ServerConfig::new(
            server_addr,
            format!("{server_key_b64}:{alice_key_b64}"),
            method,
        )
        .unwrap();
        let client = ProxySocket::connect(client_ctx, &client_cfg).await.unwrap();

        let dst1: shadowsocks::relay::Address = ("198.51.100.1".to_string(), 53).into();
        let dst2: shadowsocks::relay::Address = ("203.0.113.2".to_string(), 5353).into();
        let mut ctrl = UdpSocketControlData::default();
        ctrl.client_session_id = 0x1234_5678;

        for (i, dst) in [dst1.clone(), dst2.clone()].into_iter().enumerate() {
            ctrl.packet_id = i as u64;
            client.send_with_ctrl(&dst, &ctrl, b"ping").await.unwrap();
            let pkt = server_sock.recv_packet().await.unwrap().unwrap();
            assert_eq!(pkt.user.unwrap().username.as_ref(), "alice");
            assert_eq!(&pkt.payload[..], b"ping");
            server_sock
                .send_packet(Bytes::from_static(b"pong"), &pkt.target, &pkt.source)
                .await
                .unwrap();
            let mut resp = [0u8; 2048];
            let (n, src, _, resp_ctrl) = client.recv_with_ctrl(&mut resp).await.unwrap();
            assert_eq!(&resp[..n], b"pong");
            assert_eq!(address_to_target(src), address_to_target(dst));
            assert_eq!(resp_ctrl.unwrap().packet_id, i as u64);
        }
    }
}
