use anyhow::{Result, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use bytes::Bytes;
use quicproxy::bootstrap;
use quicproxy::config::{Config, OutboundConfig};
use quicproxy::proxy::TargetAddr;
use quicproxy::proxy::observe::get_observer;
use quicproxy::proxy::outbound::anytls::AnytlsOutbound;
use quicproxy::proxy::outbound::shadowsocks::ShadowsocksOutbound;
use quicproxy::proxy::outbound::sunnyquic::SunnyQuicOutbound;
use quicproxy::proxy::outbound::trojan::TrojanOutbound;
use quicproxy::proxy::outbound::vmess::VmessOutbound;
use quicproxy::proxy::outbound::{AnyOutbound, AnyStream};
use quicproxy::proxy::shadowsocks_proto::derive_aead2022_key;
use serde::Deserialize;
use serde_json::json;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, LazyLock};
use std::time::Duration;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

const API_PASSWORD: &str = "user-manager-api-secret";
const START_TIMEOUT: Duration = Duration::from_secs(15);
const IO_TIMEOUT: Duration = Duration::from_secs(3);
const POLL_TIMEOUT: Duration = Duration::from_secs(3);
const POLL_INTERVAL: Duration = Duration::from_millis(25);

// Core startup installs process-wide singletons (observer, router, inbounds, cache).
static CORE_LOCK: LazyLock<tokio::sync::Mutex<()>> = LazyLock::new(|| tokio::sync::Mutex::new(()));

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
struct UserStatsResponse {
    username: String,
    upload: u64,
    download: u64,
    tcp_conns: u64,
    udp_conns: u64,
    total_tcp: u64,
    total_udp: u64,
}

#[derive(Clone, Copy)]
struct Ports {
    api: u16,
    trojan: u16,
    anytls: u16,
    vmess: u16,
    shadowsocks: u16,
    shadowquic: u16,
}

impl Ports {
    async fn allocate() -> Self {
        let api = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let trojan = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let anytls = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let vmess = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let shadowsocks = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let shadowquic = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        Self {
            api: api.local_addr().unwrap().port(),
            trojan: trojan.local_addr().unwrap().port(),
            anytls: anytls.local_addr().unwrap().port(),
            vmess: vmess.local_addr().unwrap().port(),
            shadowsocks: shadowsocks.local_addr().unwrap().port(),
            shadowquic: shadowquic.local_addr().unwrap().port(),
        }
    }
}

const SS_SERVER_KEY_B64: &str = "AQEBAQEBAQEBAQEBAQEBAQ==";

struct TestCore {
    shutdown: oneshot::Sender<()>,
    handle: JoinHandle<()>,
    ports: Ports,
    api_base: String,
    client: reqwest::Client,
}

impl TestCore {
    async fn start(db_path: &Path, config_path: &Path) -> Self {
        let ports = Ports::allocate().await;
        let config_json = json!({
            "users": [{ "username": "seed", "password": "seed-pw" }],
            "inbounds": {
                "trojan_in": {
                    "type": "trojan",
                    "address": "127.0.0.1",
                    "port": ports.trojan,
                    "tls": { "enable": true }
                },
                "anytls_in": {
                    "type": "anytls",
                    "address": "127.0.0.1",
                    "port": ports.anytls,
                    "tls": { "enable": true }
                },
                "vmess_in": {
                    "type": "vmess",
                    "address": "127.0.0.1",
                    "port": ports.vmess
                },
                "ss_in": {
                    "type": "shadowsocks",
                    "address": "127.0.0.1",
                    "port": ports.shadowsocks,
                    "method": "2022-blake3-aes-128-gcm",
                    "password": SS_SERVER_KEY_B64,
                    "multi_user": true
                },
                "sq_in": {
                    "type": "sunnyquic",
                    "address": "127.0.0.1",
                    "port": ports.shadowquic,
                    "tls": { "enable": true, "sni": "localhost" }
                }
            },
            "outbounds": {
                "final_outbound": "direct_out",
                "servers": { "direct_out": { "type": "direct" } }
            },
            "dns": {
                "default_server": "local_dns",
                "servers": {
                    "local_dns": {
                        "type": "udp",
                        "address": "127.0.0.1",
                        "port": 53,
                        "outbound": "direct_out"
                    }
                }
            },
            "router": { "default_mode": "direct" },
            "log": { "level": "warn" },
            "cache": { "obs_cache": { "path": db_path.to_string_lossy() } },
            "observe": { "enabled": true, "cache": "obs_cache", "log_interval": 3600 },
            "api": { "address": "127.0.0.1", "port": ports.api, "password": API_PASSWORD },
            "subscription": { "host": "127.0.0.1", "name": "UserTest" }
        });
        std::fs::write(config_path, config_json.to_string()).expect("write test config");

        let config = Config::load(Some(config_path.to_path_buf())).expect("load test config");
        let (shutdown, rx) = oneshot::channel();
        let handle = tokio::spawn(async move {
            let signal = async move {
                let _ = rx.await;
                Ok(())
            };
            if let Err(error) = bootstrap::run_with_signal(config, signal).await {
                eprintln!("core exited with error: {error:#}");
            }
        });

        for (name, port) in [
            ("api", ports.api),
            ("trojan_in", ports.trojan),
            ("anytls_in", ports.anytls),
            ("vmess_in", ports.vmess),
            ("ss_in", ports.shadowsocks),
        ] {
            wait_for_tcp(port, name).await;
        }

        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();

        Self {
            shutdown,
            handle,
            ports,
            api_base: format!("http://127.0.0.1:{}", ports.api),
            client,
        }
    }

    async fn wait_for_shadowquic_ready(&self, echo_addr: SocketAddr) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let client = shadowquic_client(self.ports.shadowquic, "seed", "seed-pw");
            if tcp_echo_via(&client, echo_addr, b"ok").await.is_ok() {
                drop(client);
                self.wait_for_user_stats("seed", |s| s.tcp_conns == 0).await;
                return;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "shadowquic inbound did not become ready"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    async fn get_users(&self) -> Vec<UserStatsResponse> {
        let response = self
            .client
            .get(format!("{}/users", self.api_base))
            .bearer_auth(API_PASSWORD)
            .send()
            .await
            .expect("GET /users");
        assert_eq!(response.status(), reqwest::StatusCode::OK);
        response.json().await.expect("GET /users json")
    }

    async fn add_user(&self, username: &str, password: &str) -> reqwest::StatusCode {
        self.client
            .post(format!("{}/users", self.api_base))
            .bearer_auth(API_PASSWORD)
            .json(&json!({ "username": username, "password": password }))
            .send()
            .await
            .expect("POST /users")
            .status()
    }

    async fn delete_user(&self, username: &str) -> reqwest::StatusCode {
        self.client
            .delete(format!("{}/users", self.api_base))
            .query(&[("username", username)])
            .bearer_auth(API_PASSWORD)
            .send()
            .await
            .expect("DELETE /users")
            .status()
    }

    async fn get_user_stats(
        &self,
        username: Option<&str>,
        clear: bool,
    ) -> (reqwest::StatusCode, Option<Vec<UserStatsResponse>>) {
        let mut request = self
            .client
            .get(format!("{}/users/stats", self.api_base))
            .bearer_auth(API_PASSWORD);
        if let Some(name) = username {
            request = request.query(&[("username", name)]);
        }
        if clear {
            request = request.query(&[("clear", "true")]);
        }
        let response = request.send().await.expect("GET /users/stats");
        let status = response.status();
        let body = if status == reqwest::StatusCode::OK {
            Some(response.json().await.expect("GET /users/stats json"))
        } else {
            None
        };
        (status, body)
    }

    async fn wait_for_user_stats(
        &self,
        username: &str,
        pred: impl Fn(&UserStatsResponse) -> bool,
    ) -> UserStatsResponse {
        let deadline = tokio::time::Instant::now() + POLL_TIMEOUT;
        let mut last = None;
        loop {
            let (status, body) = self.get_user_stats(Some(username), false).await;
            if status == reqwest::StatusCode::OK
                && let Some(mut items) = body
                && let Some(stats) = items.pop()
            {
                if pred(&stats) {
                    return stats;
                }
                last = Some(stats);
            }
            if tokio::time::Instant::now() >= deadline {
                panic!("timed out waiting for stats of '{username}', last={last:?}");
            }
            tokio::time::sleep(POLL_INTERVAL).await;
        }
    }

    async fn stop(self) {
        let _ = self.shutdown.send(());
        tokio::time::timeout(START_TIMEOUT, self.handle)
            .await
            .expect("core shutdown timed out")
            .expect("core task panicked");
    }
}

async fn wait_for_tcp(port: u16, name: &str) {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let deadline = tokio::time::Instant::now() + START_TIMEOUT;
    loop {
        if TcpStream::connect(addr).await.is_ok() {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "{name} did not start listening on {addr}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn spawn_tcp_echo() -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut rd, mut wr) = stream.split();
                let _ = tokio::io::copy(&mut rd, &mut wr).await;
            });
        }
    });
    (addr, task)
}

async fn spawn_udp_echo() -> (SocketAddr, JoinHandle<()>) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut buf = [0u8; 65535];
        while let Ok((len, peer)) = socket.recv_from(&mut buf).await {
            let _ = socket.send_to(&buf[..len], peer).await;
        }
    });
    (addr, task)
}

fn outbound_config(value: serde_json::Value) -> OutboundConfig {
    serde_json::from_value(value).expect("parse outbound config")
}

fn trojan_client(port: u16, password: &str) -> Arc<dyn AnyOutbound> {
    let cfg = outbound_config(json!({
        "type": "trojan",
        "address": "127.0.0.1",
        "port": port,
        "password": password,
        "connect_timeout": 3,
        "tls": { "enable": true, "insecure": true, "server_name": "localhost" }
    }));
    TrojanOutbound::new("trojan_test".into(), &cfg).unwrap()
}

fn anytls_client(port: u16, password: &str) -> Arc<dyn AnyOutbound> {
    let cfg = outbound_config(json!({
        "type": "anytls",
        "address": "127.0.0.1",
        "port": port,
        "password": password,
        "disable_mux": true,
        "connect_timeout": 3,
        "tls": { "enable": true, "insecure": true, "server_name": "localhost" }
    }));
    AnytlsOutbound::new("anytls_test".into(), &cfg).unwrap()
}

fn vmess_client(port: u16, username: &str) -> Arc<dyn AnyOutbound> {
    let cfg = outbound_config(json!({
        "type": "vmess",
        "address": "127.0.0.1",
        "port": port,
        "uuid": username,
        "connect_timeout": 3
    }));
    VmessOutbound::new("vmess_test".into(), &cfg).unwrap()
}

fn shadowsocks_client(port: u16, password: &str) -> Arc<dyn AnyOutbound> {
    let user_key = derive_aead2022_key(
        shadowsocks::crypto::CipherKind::AEAD2022_BLAKE3_AES_128_GCM,
        password,
    );
    let user_key_b64 = BASE64_STANDARD.encode(&user_key);
    let cfg = outbound_config(json!({
        "type": "shadowsocks",
        "address": "127.0.0.1",
        "port": port,
        "method": "2022-blake3-aes-128-gcm",
        "password": format!("{SS_SERVER_KEY_B64}:{user_key_b64}"),
        "connect_timeout": 3
    }));
    ShadowsocksOutbound::new("ss_test".into(), &cfg).unwrap()
}

fn shadowquic_client(port: u16, username: &str, password: &str) -> Arc<dyn AnyOutbound> {
    let cfg = outbound_config(json!({
        "type": "sunnyquic",
        "address": "127.0.0.1",
        "port": port,
        "username": username,
        "password": password,
        "connect_timeout": 3,
        "tls": { "enable": true, "insecure": true, "sni": "localhost" }
    }));
    SunnyQuicOutbound::new("sq_test".into(), &cfg).unwrap()
}

async fn echo_on_stream(stream: &mut AnyStream, payload: &[u8]) -> Result<()> {
    tokio::time::timeout(IO_TIMEOUT, async {
        stream.write_all(payload).await?;
        stream.flush().await?;
        let mut received = vec![0u8; payload.len()];
        stream.read_exact(&mut received).await?;
        if received != payload {
            bail!("echo mismatch");
        }
        Ok(())
    })
    .await?
}

async fn tcp_echo_via(
    outbound: &Arc<dyn AnyOutbound>,
    echo_addr: SocketAddr,
    payload: &[u8],
) -> Result<()> {
    let mut stream = outbound.connect_stream(&TargetAddr::Ip(echo_addr)).await?;
    echo_on_stream(&mut stream, payload).await?;
    let _ = stream.shutdown().await;
    Ok(())
}

async fn udp_echo_via_trojan(
    port: u16,
    password: &str,
    udp_echo_addr: SocketAddr,
    payload: &[u8],
) -> Result<()> {
    let outbound = trojan_client(port, password);
    let target = TargetAddr::Ip(udp_echo_addr);
    let packet = outbound.connect_packet(&target).await?;
    let sent = packet
        .send_to(
            Bytes::copy_from_slice(payload),
            &TargetAddr::dummy(),
            &target,
        )
        .await?;
    if sent != payload.len() {
        bail!("short udp send: {sent} != {}", payload.len());
    }
    let (_, _, reply) = tokio::time::timeout(IO_TIMEOUT, packet.recv_from()).await??;
    if reply.as_ref() != payload {
        bail!("udp echo mismatch");
    }
    Ok(())
}

#[tokio::test]
async fn user_api_auth_and_validation() {
    let _guard = CORE_LOCK.lock().await;
    let dir = TempDir::new().unwrap();
    let core = TestCore::start(&dir.path().join("obs.db"), &dir.path().join("config.json")).await;

    for token in [None, Some("wrong")] {
        let auth = |req: reqwest::RequestBuilder| match token {
            Some(t) => req.bearer_auth(t),
            None => req,
        };
        assert_eq!(
            auth(core.client.get(format!("{}/users", core.api_base)))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            auth(
                core.client
                    .post(format!("{}/users", core.api_base))
                    .json(&json!({ "username": "alice", "password": "pw" }))
            )
            .send()
            .await
            .unwrap()
            .status(),
            reqwest::StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            auth(
                core.client
                    .delete(format!("{}/users", core.api_base))
                    .query(&[("username", "seed")])
            )
            .send()
            .await
            .unwrap()
            .status(),
            reqwest::StatusCode::UNAUTHORIZED
        );
        for url in [
            format!("{}/users/stats", core.api_base),
            format!("{}/users/stats?username=seed", core.api_base),
        ] {
            assert_eq!(
                auth(core.client.get(url)).send().await.unwrap().status(),
                reqwest::StatusCode::UNAUTHORIZED
            );
        }
    }

    assert_eq!(
        core.add_user("", "pw").await,
        reqwest::StatusCode::BAD_REQUEST
    );
    assert_eq!(
        core.client
            .delete(format!("{}/users", core.api_base))
            .bearer_auth(API_PASSWORD)
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::BAD_REQUEST
    );
    assert_eq!(
        core.delete_user("ghost").await,
        reqwest::StatusCode::NOT_FOUND
    );
    assert_eq!(
        core.get_user_stats(Some("ghost"), false).await,
        (reqwest::StatusCode::NOT_FOUND, None)
    );

    let expected = vec![UserStatsResponse {
        username: "seed".into(),
        upload: 0,
        download: 0,
        tcp_conns: 0,
        udp_conns: 0,
        total_tcp: 0,
        total_udp: 0,
    }];
    assert_eq!(core.get_users().await, expected);
    assert_eq!(
        core.get_user_stats(None, false).await,
        (reqwest::StatusCode::OK, Some(expected.clone()))
    );
    assert_eq!(
        core.get_user_stats(Some("seed"), false).await,
        (reqwest::StatusCode::OK, Some(expected))
    );

    core.stop().await;
}

#[tokio::test]
async fn add_update_and_delete_users_propagate_to_inbounds_and_kill_active_connections() {
    let _guard = CORE_LOCK.lock().await;
    let (echo_addr, echo_task) = spawn_tcp_echo().await;
    let dir = TempDir::new().unwrap();
    let core = TestCore::start(&dir.path().join("obs.db"), &dir.path().join("config.json")).await;
    core.wait_for_shadowquic_ready(echo_addr).await;

    for (name, client) in [
        ("trojan", trojan_client(core.ports.trojan, "seed-pw")),
        ("anytls", anytls_client(core.ports.anytls, "seed-pw")),
        ("vmess", vmess_client(core.ports.vmess, "seed")),
        (
            "shadowsocks",
            shadowsocks_client(core.ports.shadowsocks, "seed-pw"),
        ),
        (
            "shadowquic",
            shadowquic_client(core.ports.shadowquic, "seed", "seed-pw"),
        ),
    ] {
        tcp_echo_via(&client, echo_addr, b"seed")
            .await
            .unwrap_or_else(|e| panic!("seed should succeed on {name}: {e:#}"));
    }

    for (name, client) in [
        ("trojan", trojan_client(core.ports.trojan, "alice-pw-1")),
        ("anytls", anytls_client(core.ports.anytls, "alice-pw-1")),
        ("vmess", vmess_client(core.ports.vmess, "alice")),
        (
            "shadowsocks",
            shadowsocks_client(core.ports.shadowsocks, "alice-pw-1"),
        ),
        (
            "shadowquic",
            shadowquic_client(core.ports.shadowquic, "alice", "alice-pw-1"),
        ),
    ] {
        assert!(
            tcp_echo_via(&client, echo_addr, b"nope").await.is_err(),
            "unknown alice should be rejected on {name}"
        );
    }

    assert_eq!(
        core.add_user("alice", "alice-pw-1").await,
        reqwest::StatusCode::OK
    );

    for (name, client) in [
        ("trojan", trojan_client(core.ports.trojan, "alice-pw-1")),
        ("anytls", anytls_client(core.ports.anytls, "alice-pw-1")),
        ("vmess", vmess_client(core.ports.vmess, "alice")),
        (
            "shadowsocks",
            shadowsocks_client(core.ports.shadowsocks, "alice-pw-1"),
        ),
        (
            "shadowquic",
            shadowquic_client(core.ports.shadowquic, "alice", "alice-pw-1"),
        ),
    ] {
        tcp_echo_via(&client, echo_addr, b"hello")
            .await
            .unwrap_or_else(|e| panic!("added alice should succeed on {name}: {e:#}"));
    }

    let before_update = core
        .wait_for_user_stats("alice", |s| {
            s.tcp_conns == 0 && s.upload > 0 && s.download > 0 && s.total_tcp >= 5
        })
        .await;

    assert_eq!(
        core.add_user("alice", "alice-pw-2").await,
        reqwest::StatusCode::OK
    );
    let (_, after_update_items) = core.get_user_stats(Some("alice"), false).await;
    let after_update = after_update_items.unwrap().pop().unwrap();
    assert_eq!(after_update.upload, before_update.upload);
    assert_eq!(after_update.download, before_update.download);
    assert_eq!(after_update.total_tcp, before_update.total_tcp);

    for (name, client) in [
        ("trojan", trojan_client(core.ports.trojan, "alice-pw-1")),
        ("anytls", anytls_client(core.ports.anytls, "alice-pw-1")),
        (
            "shadowsocks",
            shadowsocks_client(core.ports.shadowsocks, "alice-pw-1"),
        ),
        (
            "shadowquic",
            shadowquic_client(core.ports.shadowquic, "alice", "alice-pw-1"),
        ),
    ] {
        assert!(
            tcp_echo_via(&client, echo_addr, b"old").await.is_err(),
            "old password should be rejected on {name}"
        );
    }

    for (name, client) in [
        ("trojan", trojan_client(core.ports.trojan, "alice-pw-2")),
        ("anytls", anytls_client(core.ports.anytls, "alice-pw-2")),
        (
            "shadowsocks",
            shadowsocks_client(core.ports.shadowsocks, "alice-pw-2"),
        ),
        (
            "shadowquic",
            shadowquic_client(core.ports.shadowquic, "alice", "alice-pw-2"),
        ),
    ] {
        tcp_echo_via(&client, echo_addr, b"new")
            .await
            .unwrap_or_else(|e| panic!("updated password should succeed on {name}: {e:#}"));
    }

    let trojan = trojan_client(core.ports.trojan, "alice-pw-2");
    let mut live_stream = trojan
        .connect_stream(&TargetAddr::Ip(echo_addr))
        .await
        .unwrap();
    echo_on_stream(&mut live_stream, b"hold").await.unwrap();
    core.wait_for_user_stats("alice", |s| s.tcp_conns == 1)
        .await;

    assert_eq!(
        core.delete_user("alice").await,
        reqwest::StatusCode::NO_CONTENT
    );

    let mut probe = [0u8; 1];
    let read_result = tokio::time::timeout(IO_TIMEOUT, live_stream.read(&mut probe))
        .await
        .expect("deleted user's active stream should close promptly");
    assert!(
        matches!(read_result, Ok(0) | Err(_)),
        "expected active stream to close after delete, got {read_result:?}"
    );
    drop(live_stream);
    drop(trojan);

    assert_eq!(
        core.delete_user("alice").await,
        reqwest::StatusCode::NOT_FOUND
    );
    assert_eq!(
        core.get_user_stats(Some("alice"), false).await,
        (reqwest::StatusCode::NOT_FOUND, None)
    );
    assert!(
        !core.get_users().await.iter().any(|u| u.username == "alice"),
        "deleted user should not appear in GET /users"
    );

    for (name, client) in [
        ("trojan", trojan_client(core.ports.trojan, "alice-pw-2")),
        ("anytls", anytls_client(core.ports.anytls, "alice-pw-2")),
        ("vmess", vmess_client(core.ports.vmess, "alice")),
        (
            "shadowsocks",
            shadowsocks_client(core.ports.shadowsocks, "alice-pw-2"),
        ),
        (
            "shadowquic",
            shadowquic_client(core.ports.shadowquic, "alice", "alice-pw-2"),
        ),
    ] {
        assert!(
            tcp_echo_via(&client, echo_addr, b"gone").await.is_err(),
            "deleted alice should be rejected on {name}"
        );
    }

    tcp_echo_via(
        &trojan_client(core.ports.trojan, "seed-pw"),
        echo_addr,
        b"still-ok",
    )
    .await
    .expect("seed should keep working after alice deletion");

    core.stop().await;
    echo_task.abort();
}

#[tokio::test]
async fn real_tcp_and_udp_traffic_accounting_and_clear_stats() {
    let _guard = CORE_LOCK.lock().await;
    let (tcp_echo, tcp_task) = spawn_tcp_echo().await;
    let (udp_echo, udp_task) = spawn_udp_echo().await;
    let dir = TempDir::new().unwrap();
    let core = TestCore::start(&dir.path().join("obs.db"), &dir.path().join("config.json")).await;

    assert_eq!(
        core.add_user("alice", "alice-pw").await,
        reqwest::StatusCode::OK
    );
    assert_eq!(
        core.add_user("bob", "bob-pw").await,
        reqwest::StatusCode::OK
    );

    tcp_echo_via(
        &trojan_client(core.ports.trojan, "alice-pw"),
        tcp_echo,
        &vec![b'a'; 100],
    )
    .await
    .unwrap();
    tcp_echo_via(
        &anytls_client(core.ports.anytls, "alice-pw"),
        tcp_echo,
        &vec![b'b'; 250],
    )
    .await
    .unwrap();
    tcp_echo_via(
        &vmess_client(core.ports.vmess, "alice"),
        tcp_echo,
        &vec![b'c'; 75],
    )
    .await
    .unwrap();
    udp_echo_via_trojan(core.ports.trojan, "alice-pw", udp_echo, &vec![b'd'; 64])
        .await
        .unwrap();
    tcp_echo_via(
        &trojan_client(core.ports.trojan, "bob-pw"),
        tcp_echo,
        &vec![b'e'; 333],
    )
    .await
    .unwrap();

    core.wait_for_user_stats("alice", |s| {
        s.tcp_conns == 0
            && s.udp_conns == 0
            && s.upload == 489
            && s.download == 489
            && s.total_tcp == 3
            && s.total_udp == 1
    })
    .await;
    core.wait_for_user_stats("bob", |s| {
        s.tcp_conns == 0
            && s.upload == 333
            && s.download == 333
            && s.total_tcp == 1
            && s.total_udp == 0
    })
    .await;

    let listed = core.get_users().await;
    assert!(listed.iter().any(|u| u.username == "seed"));
    assert_eq!(
        listed
            .iter()
            .find(|u| u.username == "alice")
            .map(|u| (u.upload, u.download)),
        Some((489, 489))
    );
    assert_eq!(
        listed
            .iter()
            .find(|u| u.username == "bob")
            .map(|u| (u.upload, u.download)),
        Some((333, 333))
    );

    let sub = core
        .client
        .get(format!("{}/sub", core.api_base))
        .query(&[("username", "alice"), ("password", "alice-pw")])
        .send()
        .await
        .unwrap();
    assert_eq!(sub.status(), reqwest::StatusCode::OK);
    assert_eq!(
        sub.headers()
            .get("subscription-userinfo")
            .and_then(|v| v.to_str().ok()),
        Some("upload=489; download=489; total=0; expire=0")
    );

    let trojan = trojan_client(core.ports.trojan, "alice-pw");
    let mut live_stream = trojan
        .connect_stream(&TargetAddr::Ip(tcp_echo))
        .await
        .unwrap();
    echo_on_stream(&mut live_stream, &[b'x'; 11]).await.unwrap();
    core.wait_for_user_stats("alice", |s| {
        s.tcp_conns == 1 && s.upload == 500 && s.download == 500 && s.total_tcp == 4
    })
    .await;

    let (status, cleared) = core.get_user_stats(Some("alice"), true).await;
    assert_eq!(status, reqwest::StatusCode::OK);
    assert_eq!(
        cleared.unwrap(),
        vec![UserStatsResponse {
            username: "alice".into(),
            upload: 500,
            download: 500,
            tcp_conns: 1,
            udp_conns: 0,
            total_tcp: 4,
            total_udp: 1,
        }]
    );

    let (status, zeroed) = core.get_user_stats(Some("alice"), false).await;
    assert_eq!(status, reqwest::StatusCode::OK);
    assert_eq!(
        zeroed.unwrap(),
        vec![UserStatsResponse {
            username: "alice".into(),
            upload: 0,
            download: 0,
            tcp_conns: 1,
            udp_conns: 0,
            total_tcp: 0,
            total_udp: 0,
        }]
    );

    echo_on_stream(&mut live_stream, &[b'y'; 20]).await.unwrap();
    core.wait_for_user_stats("alice", |s| {
        s.upload == 20 && s.download == 20 && s.tcp_conns == 1
    })
    .await;

    let (status, bob) = core.get_user_stats(Some("bob"), false).await;
    assert_eq!(status, reqwest::StatusCode::OK);
    let bob = bob.unwrap().pop().unwrap();
    assert_eq!((bob.upload, bob.download, bob.total_tcp), (333, 333, 1));

    let _ = live_stream.shutdown().await;
    drop(live_stream);
    drop(trojan);
    core.wait_for_user_stats("alice", |s| s.tcp_conns == 0)
        .await;

    let (status, all_cleared) = core.get_user_stats(None, true).await;
    assert_eq!(status, reqwest::StatusCode::OK);
    let all_cleared = all_cleared.unwrap();
    assert_eq!(
        all_cleared
            .iter()
            .find(|u| u.username == "alice")
            .map(|u| (u.upload, u.download)),
        Some((20, 20))
    );
    assert_eq!(
        all_cleared
            .iter()
            .find(|u| u.username == "bob")
            .map(|u| (u.upload, u.download)),
        Some((333, 333))
    );

    let (status, after_all_clear) = core.get_user_stats(None, false).await;
    assert_eq!(status, reqwest::StatusCode::OK);
    for stats in after_all_clear.unwrap() {
        assert_eq!(
            (
                stats.upload,
                stats.download,
                stats.total_tcp,
                stats.total_udp
            ),
            (0, 0, 0, 0),
            "expected cleared counters for {}",
            stats.username
        );
    }

    core.stop().await;
    tcp_task.abort();
    udp_task.abort();
}

#[tokio::test]
async fn persisted_users_and_updated_passwords_work_on_real_inbounds_after_restart() {
    let _guard = CORE_LOCK.lock().await;
    let (echo_addr, echo_task) = spawn_tcp_echo().await;
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("obs.db");
    let config_path = dir.path().join("config.json");

    let core = TestCore::start(&db_path, &config_path).await;
    core.wait_for_shadowquic_ready(echo_addr).await;

    assert_eq!(
        core.add_user("alice", "pw-old").await,
        reqwest::StatusCode::OK
    );
    assert_eq!(
        core.add_user("bob", "bob-pw").await,
        reqwest::StatusCode::OK
    );
    assert_eq!(
        core.add_user("alice", "pw-new").await,
        reqwest::StatusCode::OK
    );

    tcp_echo_via(
        &trojan_client(core.ports.trojan, "pw-new"),
        echo_addr,
        &vec![b'a'; 128],
    )
    .await
    .unwrap();
    tcp_echo_via(
        &anytls_client(core.ports.anytls, "bob-pw"),
        echo_addr,
        &vec![b'b'; 64],
    )
    .await
    .unwrap();

    core.wait_for_user_stats("alice", |s| {
        s.tcp_conns == 0 && s.upload == 128 && s.download == 128 && s.total_tcp == 1
    })
    .await;
    core.wait_for_user_stats("bob", |s| {
        s.tcp_conns == 0 && s.upload == 64 && s.download == 64 && s.total_tcp == 1
    })
    .await;

    assert_eq!(
        core.delete_user("bob").await,
        reqwest::StatusCode::NO_CONTENT
    );
    get_observer().unwrap().log_statistics();
    core.stop().await;

    let core = TestCore::start(&db_path, &config_path).await;
    core.wait_for_shadowquic_ready(echo_addr).await;

    let payload = [b'z'; 32];
    for (name, client) in [
        ("trojan", trojan_client(core.ports.trojan, "pw-new")),
        ("anytls", anytls_client(core.ports.anytls, "pw-new")),
        ("vmess", vmess_client(core.ports.vmess, "alice")),
        (
            "shadowquic",
            shadowquic_client(core.ports.shadowquic, "alice", "pw-new"),
        ),
    ] {
        tcp_echo_via(&client, echo_addr, &payload)
            .await
            .unwrap_or_else(|e| panic!("persisted alice should succeed on {name}: {e:#}"));
    }

    for (name, client) in [
        ("trojan", trojan_client(core.ports.trojan, "pw-old")),
        ("anytls", anytls_client(core.ports.anytls, "pw-old")),
        (
            "shadowquic",
            shadowquic_client(core.ports.shadowquic, "alice", "pw-old"),
        ),
    ] {
        assert!(
            tcp_echo_via(&client, echo_addr, b"old").await.is_err(),
            "old password should stay rejected on {name} after restart"
        );
    }

    for (name, client) in [
        ("trojan", trojan_client(core.ports.trojan, "bob-pw")),
        ("anytls", anytls_client(core.ports.anytls, "bob-pw")),
        ("vmess", vmess_client(core.ports.vmess, "bob")),
        (
            "shadowquic",
            shadowquic_client(core.ports.shadowquic, "bob", "bob-pw"),
        ),
    ] {
        assert!(
            tcp_echo_via(&client, echo_addr, b"bob").await.is_err(),
            "deleted bob should stay rejected on {name} after restart"
        );
    }

    core.wait_for_user_stats("alice", |s| {
        s.tcp_conns == 0 && s.upload == 256 && s.download == 256 && s.total_tcp == 5
    })
    .await;
    assert_eq!(
        core.get_user_stats(Some("bob"), false).await,
        (reqwest::StatusCode::NOT_FOUND, None)
    );
    let users = core.get_users().await;
    assert!(users.iter().any(|u| u.username == "alice"));
    assert!(users.iter().any(|u| u.username == "seed"));
    assert!(!users.iter().any(|u| u.username == "bob"));

    core.stop().await;
    echo_task.abort();
}
