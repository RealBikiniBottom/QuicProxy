use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex as SyncMutex};
use std::time::Duration;

use aes::Aes128;
use anyhow::bail;
use arc_swap::ArcSwap;
use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use bytes::{Buf, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::config::{AuthUser, InboundConfig};
use crate::proxy::inbound::AnyInbound;
use crate::proxy::inbound::context::{ConnMeta, InboundContext, InboundOutcome};
use crate::proxy::inbound::listener::{
    DEFAULT_HANDSHAKE_TIMEOUT, StreamAcceptor, TcpProtocolHandler, TcpServerConfig, TlsPolicy,
    serve_tcp,
};
use crate::proxy::observe::UserAccount;
use crate::proxy::outbound::{AnyPacket, AnyStream, PacketInfo};
use crate::proxy::vmess_proto::{
    BodyConfig, COMMAND_TCP, COMMAND_UDP, KDF_SALT_CONST_AEAD_RESP_HEADER_LEN_IV,
    KDF_SALT_CONST_AEAD_RESP_HEADER_LEN_KEY, KDF_SALT_CONST_AEAD_RESP_HEADER_PAYLOAD_IV,
    KDF_SALT_CONST_AEAD_RESP_HEADER_PAYLOAD_KEY, KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_AEAD_IV,
    KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_AEAD_KEY,
    KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_LENGTH_AEAD_IV,
    KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_LENGTH_AEAD_KEY, OPTION_CHUNK_STREAM, SECURITY_AES_128_GCM,
    SECURITY_CHACHA20_POLY1305, SECURITY_NONE, VERSION, VmessBodyStream, aes_gcm_decrypt,
    aes_gcm_encrypt, auth_id_cipher, decrypt_auth_id, new_id, parse_uuid, read_vmess_addr,
    vmess_kdf_1_one_shot, vmess_kdf_3_one_shot,
};
use crate::proxy::{SourceAddr, TargetAddr};
use crate::utils::error::Context as _;

const AUTH_TIME_WINDOW_SECS: u64 = 120;
const MIN_HEADER_LEN: usize = 42;
const MAX_HEADER_LEN: usize = 4096;

struct VmessUserEntry {
    username: Arc<str>,
    uuid: Uuid,
    cmd_key: [u8; 16],
    auth_id_cipher: Aes128,
}

impl VmessUserEntry {
    fn new(user: &AuthUser) -> anyhow::Result<Self> {
        if user.username.is_empty() {
            bail!("vmess user cannot be empty");
        }
        let uuid = parse_uuid(&user.username);
        let id = new_id(&uuid);
        let cipher = auth_id_cipher(&id.cmd_key);
        Ok(Self {
            username: Arc::from(user.username.as_str()),
            uuid,
            cmd_key: id.cmd_key,
            auth_id_cipher: cipher,
        })
    }
}

struct VmessUsers {
    entries: ArcSwap<Vec<Arc<VmessUserEntry>>>,
}

impl VmessUsers {
    fn new(users: Vec<AuthUser>) -> anyhow::Result<Self> {
        let mut entries = Vec::with_capacity(users.len());
        for user in &users {
            entries.push(Arc::new(VmessUserEntry::new(user)?));
        }
        Ok(Self {
            entries: ArcSwap::from_pointee(entries),
        })
    }

    fn upsert(&self, user: &AuthUser) -> anyhow::Result<()> {
        let entry = Arc::new(VmessUserEntry::new(user)?);
        self.entries.rcu(|current| {
            let mut next = (**current).clone();
            match next.iter_mut().find(|e| e.username == entry.username) {
                Some(slot) => *slot = entry.clone(),
                None => next.push(entry.clone()),
            }
            next
        });
        Ok(())
    }

    fn remove(&self, username: &str) {
        self.entries.rcu(|current| {
            let mut next = (**current).clone();
            next.retain(|e| e.username.as_ref() != username);
            next
        });
    }

    fn uuid_for(&self, username: &str) -> Option<Uuid> {
        self.entries
            .load()
            .iter()
            .find(|e| e.username.as_ref() == username)
            .map(|e| e.uuid)
    }

    fn match_auth_id(&self, auth_id: &[u8; 16]) -> Option<(Arc<VmessUserEntry>, [u8; 16], u64)> {
        for entry in self.entries.load().iter() {
            if let Some((decoded, ts)) = decrypt_auth_id(&entry.auth_id_cipher, auth_id) {
                return Some((entry.clone(), decoded, ts));
            }
        }
        None
    }
}

struct ReplayBuckets {
    current: HashSet<[u8; 16]>,
    previous: HashSet<[u8; 16]>,
    rotated_at: u64,
}

struct ReplayFilter(SyncMutex<ReplayBuckets>);

impl ReplayFilter {
    fn new() -> Self {
        Self::with_start_time(crate::utils::now_timestamp())
    }

    fn with_start_time(now: u64) -> Self {
        Self(SyncMutex::new(ReplayBuckets {
            current: HashSet::new(),
            previous: HashSet::new(),
            rotated_at: now,
        }))
    }

    fn check_and_insert(&self, id: [u8; 16], now: u64) -> bool {
        let mut guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if now.saturating_sub(guard.rotated_at) >= AUTH_TIME_WINDOW_SECS {
            let old = std::mem::take(&mut guard.current);
            guard.previous = old;
            guard.rotated_at = now;
        }
        if guard.current.contains(&id) || guard.previous.contains(&id) {
            return false;
        }
        guard.current.insert(id);
        true
    }
}

struct VmessHandler {
    users: Arc<VmessUsers>,
    replay: Arc<ReplayFilter>,
}

pub struct VmessInbound {
    tag: String,
    address: SocketAddr,
    idle_timeout: Duration,
    acceptor: StreamAcceptor,
    users: Arc<VmessUsers>,
    replay: Arc<ReplayFilter>,
}

impl VmessInbound {
    pub fn new(tag: String, cfg: &InboundConfig, users: Vec<AuthUser>) -> anyhow::Result<Self> {
        if users.is_empty() {
            bail!("vmess inbound '{}' requires at least one user", tag);
        }
        let acceptor = StreamAcceptor::from_config(cfg, TlsPolicy::OptionalDefaultOff, "VMess")?;
        Ok(Self {
            tag,
            address: cfg.socket_addr()?,
            idle_timeout: cfg.idle_timeout(),
            acceptor,
            users: Arc::new(VmessUsers::new(users)?),
            replay: Arc::new(ReplayFilter::new()),
        })
    }
}

#[async_trait]
impl TcpProtocolHandler for VmessHandler {
    async fn accept(
        &self,
        stream: AnyStream,
        meta: ConnMeta,
        _ctx: &InboundContext,
    ) -> anyhow::Result<InboundOutcome> {
        let (body, dst, is_udp, user) = accept_vmess(stream, &self.users, &self.replay).await?;
        if is_udp {
            let packet = Arc::new(VmessInboundPacket::new(
                body,
                TargetAddr::Ip(meta.peer_addr),
                dst.clone(),
            ));
            Ok(InboundOutcome::Udp {
                packet,
                target: dst,
                user,
                first_packet: None,
            })
        } else {
            Ok(InboundOutcome::Tcp {
                stream: Box::new(body),
                target: dst,
                user,
            })
        }
    }
}

#[async_trait]
impl AnyInbound for VmessInbound {
    fn protocol(&self) -> &str {
        "vmess"
    }

    fn idle_timeout(&self) -> Duration {
        self.idle_timeout
    }

    async fn listen(&self) -> anyhow::Result<()> {
        let handler = Arc::new(VmessHandler {
            users: self.users.clone(),
            replay: self.replay.clone(),
        });
        serve_tcp(
            TcpServerConfig {
                address: self.address,
                tag: self.tag.clone(),
                protocol: "vmess",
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
        let Some(uuid) = self.users.uuid_for(&user.username) else {
            return Vec::new();
        };
        let transport = self.acceptor.transport();
        let net = if transport.is_ws() { "ws" } else { "tcp" };
        let path = transport.ws_path().unwrap_or("");
        let ws_host = transport.ws_host().unwrap_or("");
        let (tls, sni) = match self.acceptor.tls_config() {
            Some(cfg) => ("tls", cfg.sni.as_deref().unwrap_or("")),
            None => ("", ""),
        };
        let json = serde_json::json!({
            "v": "2",
            "ps": name,
            "add": host,
            "port": self.address.port().to_string(),
            "id": uuid.to_string(),
            "aid": "0",
            "scy": "auto",
            "net": net,
            "type": "none",
            "host": ws_host,
            "path": path,
            "tls": tls,
            "sni": sni,
        });
        vec![format!(
            "vmess://{}",
            BASE64_STANDARD.encode(json.to_string())
        )]
    }
}

struct VmessRequest {
    dst: TargetAddr,
    security: u8,
    option: u8,
    is_udp: bool,
    req_body_iv: [u8; 16],
    req_body_key: [u8; 16],
    resp_v: u8,
}

async fn accept_vmess<S>(
    mut stream: S,
    users: &VmessUsers,
    replay: &ReplayFilter,
) -> anyhow::Result<(VmessBodyStream<S>, TargetAddr, bool, Option<UserAccount>)>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let mut prefix = [0u8; 42];
    stream.read_exact(&mut prefix).await?;
    let auth_id: [u8; 16] = prefix[..16].try_into().unwrap();
    let enc_len: [u8; 18] = prefix[16..34].try_into().unwrap();
    let connection_nonce: [u8; 8] = prefix[34..42].try_into().unwrap();

    let Some((entry, decoded_id, timestamp)) = users.match_auth_id(&auth_id) else {
        bail!("VMess authentication failed");
    };
    let now = crate::utils::now_timestamp();
    if now.abs_diff(timestamp) > AUTH_TIME_WINDOW_SECS {
        bail!("VMess auth timestamp out of window");
    }
    if !replay.check_and_insert(decoded_id, now) {
        bail!("VMess replayed auth id");
    }

    let len_key = &vmess_kdf_3_one_shot(
        &entry.cmd_key,
        KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_LENGTH_AEAD_KEY,
        &auth_id,
        &connection_nonce,
    )[..16];
    let len_iv = &vmess_kdf_3_one_shot(
        &entry.cmd_key,
        KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_LENGTH_AEAD_IV,
        &auth_id,
        &connection_nonce,
    )[..12];
    let plain_len = aes_gcm_decrypt(len_key, len_iv, &enc_len, Some(&auth_id))
        .context("vmess header length decrypt")?;
    if plain_len.len() < 2 {
        bail!("vmess header length too short");
    }
    let header_len = u16::from_be_bytes([plain_len[0], plain_len[1]]) as usize;
    if !(MIN_HEADER_LEN..=MAX_HEADER_LEN).contains(&header_len) {
        bail!("invalid vmess header length: {header_len}");
    }

    let key = &vmess_kdf_3_one_shot(
        &entry.cmd_key,
        KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_AEAD_KEY,
        &auth_id,
        &connection_nonce,
    )[..16];
    let iv = &vmess_kdf_3_one_shot(
        &entry.cmd_key,
        KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_AEAD_IV,
        &auth_id,
        &connection_nonce,
    )[..12];
    let mut enc_header = vec![0u8; header_len + 16];
    stream.read_exact(&mut enc_header).await?;
    let header = aes_gcm_decrypt(key, iv, &enc_header, Some(&auth_id))
        .context("vmess header payload decrypt")?;

    let request = parse_request(&header)?;
    let resp_body_key: [u8; 16] = crate::utils::sha256(&request.req_body_key)[..16]
        .try_into()
        .unwrap();
    let resp_body_iv: [u8; 16] = crate::utils::sha256(&request.req_body_iv)[..16]
        .try_into()
        .unwrap();

    send_response_header(
        &mut stream,
        request.resp_v,
        request.option,
        &resp_body_key,
        &resp_body_iv,
    )
    .await?;

    let body = VmessBodyStream::new(
        stream,
        BodyConfig {
            security: request.security,
            option: request.option,
            read_key: request.req_body_key,
            read_iv: request.req_body_iv,
            write_key: resp_body_key,
            write_iv: resp_body_iv,
            auth_len_key: request.req_body_key,
            auth_len_iv: request.req_body_iv,
        },
    )?;

    let user = Some(UserAccount::new(entry.username.clone()));
    Ok((body, request.dst, request.is_udp, user))
}

async fn send_response_header<S: AsyncWrite + Unpin>(
    stream: &mut S,
    resp_v: u8,
    option: u8,
    resp_body_key: &[u8; 16],
    resp_body_iv: &[u8; 16],
) -> anyhow::Result<()> {
    let payload = [resp_v, option, 0, 0];
    let mut buf = BytesMut::with_capacity(2 + 16 + payload.len() + 16);
    let len_key =
        &vmess_kdf_1_one_shot(resp_body_key, KDF_SALT_CONST_AEAD_RESP_HEADER_LEN_KEY)[..16];
    let len_iv = &vmess_kdf_1_one_shot(resp_body_iv, KDF_SALT_CONST_AEAD_RESP_HEADER_LEN_IV)[..12];
    buf.extend_from_slice(&aes_gcm_encrypt(
        len_key,
        len_iv,
        &(payload.len() as u16).to_be_bytes(),
        None,
    )?);
    let key =
        &vmess_kdf_1_one_shot(resp_body_key, KDF_SALT_CONST_AEAD_RESP_HEADER_PAYLOAD_KEY)[..16];
    let iv = &vmess_kdf_1_one_shot(resp_body_iv, KDF_SALT_CONST_AEAD_RESP_HEADER_PAYLOAD_IV)[..12];
    buf.extend_from_slice(&aes_gcm_encrypt(key, iv, &payload, None)?);
    stream.write_all(&buf).await?;
    stream.flush().await?;
    Ok(())
}

fn parse_request(header: &[u8]) -> anyhow::Result<VmessRequest> {
    if header.len() < MIN_HEADER_LEN {
        bail!("vmess header too short");
    }
    let checksum_offset = header.len() - 4;
    let expected_sum = u32::from_be_bytes(header[checksum_offset..].try_into().unwrap());
    let actual_sum = const_fnv1a_hash::fnv1a_hash_32(&header[..checksum_offset], None);
    if actual_sum != expected_sum {
        bail!("vmess header checksum mismatch");
    }

    let mut cur = &header[..checksum_offset];
    let version = cur.get_u8();
    if version != VERSION {
        bail!("unsupported vmess version: {version}");
    }
    let mut req_body_iv = [0u8; 16];
    cur.copy_to_slice(&mut req_body_iv);
    let mut req_body_key = [0u8; 16];
    cur.copy_to_slice(&mut req_body_key);
    let resp_v = cur.get_u8();
    let option = cur.get_u8();
    let pad_security = cur.get_u8();
    let padding_len = (pad_security >> 4) as usize;
    let security = pad_security & 0x0F;
    let _reserved = cur.get_u8();
    let cmd = cur.get_u8();

    if !matches!(
        security,
        SECURITY_AES_128_GCM | SECURITY_CHACHA20_POLY1305 | SECURITY_NONE
    ) {
        bail!("unsupported vmess security: {security}");
    }
    let is_udp = match cmd {
        COMMAND_TCP => false,
        COMMAND_UDP => true,
        other => bail!("unsupported vmess command: {other}"),
    };
    if is_udp && (option & OPTION_CHUNK_STREAM) == 0 {
        bail!("vmess UDP requires chunk stream option");
    }
    if cur.len() < padding_len {
        bail!("vmess header padding truncated");
    }
    let addr_slice = &cur[..cur.len() - padding_len];
    let (dst, consumed) = read_vmess_addr(addr_slice)?;
    if consumed != addr_slice.len() {
        bail!("vmess header has unexpected trailing bytes");
    }

    Ok(VmessRequest {
        dst,
        security,
        option,
        is_udp,
        req_body_iv,
        req_body_key,
        resp_v,
    })
}

struct VmessInboundPacket<S> {
    rx: Mutex<ReadHalf<VmessBodyStream<S>>>,
    tx: Mutex<WriteHalf<VmessBodyStream<S>>>,
    client_addr: TargetAddr,
    dst: TargetAddr,
}

impl<S> VmessInboundPacket<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    fn new(stream: VmessBodyStream<S>, client_addr: TargetAddr, dst: TargetAddr) -> Self {
        let (rx, tx) = tokio::io::split(stream);
        Self {
            rx: Mutex::new(rx),
            tx: Mutex::new(tx),
            client_addr,
            dst,
        }
    }
}

#[async_trait]
impl<S> AnyPacket for VmessInboundPacket<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    async fn send_to(
        &self,
        buf: Bytes,
        _from: &SourceAddr,
        _target: &TargetAddr,
    ) -> anyhow::Result<usize> {
        let len = buf.len();
        let mut tx = self.tx.lock().await;
        tx.write_all(&buf).await?;
        tx.flush().await?;
        Ok(len)
    }

    async fn recv_from(&self) -> anyhow::Result<PacketInfo> {
        let mut rx = self.rx.lock().await;
        let mut buf = vec![0u8; 65535];
        let n = rx.read(&mut buf).await?;
        if n == 0 {
            bail!("vmess udp stream closed");
        }
        buf.truncate(n);
        Ok((self.client_addr.clone(), self.dst.clone(), Bytes::from(buf)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::vmess_proto::{Builder, VmessOption};
    use bytes::BufMut;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn user(uuid: &str) -> AuthUser {
        AuthUser {
            username: uuid.to_string(),
            password: uuid.to_string(),
        }
    }

    const UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";

    async fn round_trip_with_pipe(uuid: &str, security: &str, payload: &[u8], pipe_size: usize) {
        let (client_io, server_io) = tokio::io::duplex(pipe_size);
        let users = VmessUsers::new(vec![user(uuid)]).unwrap();
        let replay = ReplayFilter::new();

        let client = async {
            let opt = VmessOption {
                uuid: uuid.to_string(),
                alter_id: 0,
                security: security.to_string(),
                udp: false,
                dst: TargetAddr::Domain("example.com".to_string(), 443),
            };
            let builder = Builder::new(&opt).unwrap();
            let mut vmess = builder.proxy_stream(Box::new(client_io)).await.unwrap();
            vmess.write_all(payload).await.unwrap();
            vmess.flush().await.unwrap();
            let mut echo = vec![0u8; payload.len()];
            vmess.read_exact(&mut echo).await.unwrap();
            assert_eq!(&echo, payload);
        };

        let server = async {
            let (mut body, dst, is_udp, _user) =
                accept_vmess(server_io, &users, &replay).await.unwrap();
            assert!(!is_udp);
            assert_eq!(dst.to_string(), "example.com:443");
            let mut buf = vec![0u8; payload.len()];
            body.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, payload);
            body.write_all(payload).await.unwrap();
            body.flush().await.unwrap();
        };

        tokio::join!(client, server);
    }

    #[tokio::test]
    async fn aes_gcm_chacha20_none_and_non_uuid_round_trip() {
        for sec in ["aes-128-gcm", "chacha20-poly1305", "none"] {
            round_trip_with_pipe(UUID, sec, b"hello vmess", 64 * 1024).await;
        }
        round_trip_with_pipe("alice", "aes-128-gcm", b"hello non-uuid vmess", 64 * 1024).await;
    }

    #[tokio::test]
    async fn round_trip_survives_partial_writes() {
        let payload: Vec<u8> = (0..100_000u32).map(|i| i as u8).collect();
        for security in ["aes-128-gcm", "none"] {
            round_trip_with_pipe(UUID, security, &payload, 1000).await;
        }
    }

    #[tokio::test]
    async fn wrong_uuid_is_rejected() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let users = VmessUsers::new(vec![user("11111111-1111-1111-1111-111111111111")]).unwrap();
        let replay = ReplayFilter::new();

        let client = async {
            let opt = VmessOption {
                uuid: UUID.to_string(),
                alter_id: 0,
                security: "aes-128-gcm".to_string(),
                udp: false,
                dst: TargetAddr::Domain("example.com".to_string(), 443),
            };
            let _ = Builder::new(&opt)
                .unwrap()
                .proxy_stream(Box::new(client_io))
                .await;
        };

        let server = async {
            assert!(accept_vmess(server_io, &users, &replay).await.is_err());
        };

        tokio::join!(client, server);
    }

    #[tokio::test]
    async fn replay_filter_rejects_duplicate_and_rotates() {
        let now = 1_000u64;
        let replay = ReplayFilter::with_start_time(now);
        let id = [42u8; 16];
        assert!(replay.check_and_insert(id, now));
        assert!(!replay.check_and_insert(id, now + 10));
        assert!(!replay.check_and_insert(id, now + AUTH_TIME_WINDOW_SECS + 1));
        assert!(replay.check_and_insert(id, now + AUTH_TIME_WINDOW_SECS * 2 + 2));
    }

    #[tokio::test]
    async fn udp_packet_allows_concurrent_send_and_recv() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let req_key = [1u8; 16];
        let req_iv = [2u8; 16];
        let resp_key = [3u8; 16];
        let resp_iv = [4u8; 16];

        let mut client = VmessBodyStream::new(
            client_io,
            BodyConfig {
                security: SECURITY_AES_128_GCM,
                option: OPTION_CHUNK_STREAM,
                read_key: resp_key,
                read_iv: resp_iv,
                write_key: req_key,
                write_iv: req_iv,
                auth_len_key: req_key,
                auth_len_iv: req_iv,
            },
        )
        .unwrap();
        let server_body = VmessBodyStream::new(
            server_io,
            BodyConfig {
                security: SECURITY_AES_128_GCM,
                option: OPTION_CHUNK_STREAM,
                read_key: req_key,
                read_iv: req_iv,
                write_key: resp_key,
                write_iv: resp_iv,
                auth_len_key: req_key,
                auth_len_iv: req_iv,
            },
        )
        .unwrap();

        let packet = Arc::new(VmessInboundPacket::new(
            server_body,
            TargetAddr::Ip("127.0.0.1:1234".parse().unwrap()),
            TargetAddr::Ip("8.8.8.8:53".parse().unwrap()),
        ));
        let recv_pkt = packet.clone();
        let recv_task = tokio::spawn(async move { recv_pkt.recv_from().await.unwrap() });
        tokio::task::yield_now().await;

        let sent = packet
            .send_to(
                Bytes::from_static(b"reply"),
                &TargetAddr::Ip("8.8.8.8:53".parse().unwrap()),
                &TargetAddr::Ip("127.0.0.1:1234".parse().unwrap()),
            )
            .await
            .unwrap();
        assert_eq!(sent, 5);

        let mut reply = [0u8; 5];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"reply");

        client.write_all(b"query").await.unwrap();
        client.flush().await.unwrap();
        let (_, _, data) = recv_task.await.unwrap();
        assert_eq!(&data[..], b"query");
    }

    #[test]
    fn parse_request_validates_checksum_security_and_cmd() {
        let mut h = Vec::new();
        h.push(VERSION);
        h.extend_from_slice(&[0u8; 16]);
        h.extend_from_slice(&[0u8; 16]);
        h.push(7);
        h.push(OPTION_CHUNK_STREAM);
        h.push(SECURITY_AES_128_GCM);
        h.push(0);
        h.push(COMMAND_TCP);
        h.put_u16(443);
        h.push(0x02);
        h.push(11);
        h.extend_from_slice(b"example.com");
        let sum = const_fnv1a_hash::fnv1a_hash_32(&h, None);
        h.extend_from_slice(&sum.to_be_bytes());

        let req = parse_request(&h).unwrap();
        assert_eq!(req.dst.to_string(), "example.com:443");
        assert!(!req.is_udp);

        let mut bad = h.clone();
        bad[0] ^= 1;
        assert!(parse_request(&bad).is_err());
    }

    #[test]
    fn build_sub_link_emits_standard_vmess_json() {
        let cfg: InboundConfig = serde_json::from_value(serde_json::json!({
            "type": "vmess",
            "address": "127.0.0.1",
            "port": 10086,
            "tls": { "enable": true, "sni": "cdn.example.com" },
            "transport": { "type": "ws", "path": "/vm", "host": "ws.example.com" }
        }))
        .unwrap();
        let inbound = VmessInbound::new("vm".into(), &cfg, vec![user("alice")]).unwrap();
        let links = inbound.build_sub_link("1.2.3.4", &user("alice"), "Node-IPv4");
        assert_eq!(links.len(), 1);
        let raw = links[0].strip_prefix("vmess://").unwrap();
        let decoded: serde_json::Value =
            serde_json::from_slice(&BASE64_STANDARD.decode(raw).unwrap()).unwrap();
        assert_eq!(decoded["id"], parse_uuid("alice").to_string());
        assert_eq!(decoded["net"], "ws");
        assert_eq!(decoded["path"], "/vm");
        assert_eq!(decoded["host"], "ws.example.com");
        assert_eq!(decoded["tls"], "tls");
        assert_eq!(decoded["sni"], "cdn.example.com");
        assert_eq!(decoded["port"], "10086");
    }
}
