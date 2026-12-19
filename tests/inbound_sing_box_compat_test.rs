//! Cross-implementation tests for quicproxy's VMess, Shadowsocks, and Trojan-WS inbounds.
//!
//! Uses `sing-box` as the client (with a local SOCKS5 inbound) connecting to a
//! real `quicproxy` server process.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde_json::json;
use std::io::Write;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::LazyLock;
use std::time::Duration;
use tempfile::NamedTempFile;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

const VMESS_UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";
const TROJAN_PASSWORD: &str = "trojan-inbound-ws-password";
const WS_PATH: &str = "/proxy-ws";
const START_TIMEOUT: Duration = Duration::from_secs(15);
const IO_TIMEOUT: Duration = Duration::from_secs(10);
const LARGE_IO_TIMEOUT: Duration = Duration::from_secs(120);
const LARGE_BLOCK_SIZE: usize = 1024 * 1024;
const LARGE_BLOCK_COUNT: usize = 4;
const CONCURRENT_REQUESTS: usize = 16;
const CONCURRENT_PAYLOAD_SIZE: usize = 64 * 1024;

fn compat_log_level() -> String {
    std::env::var("COMPAT_LOG_LEVEL").unwrap_or_else(|_| "warn".to_string())
}

static SING_BOX_BINARY: LazyLock<PathBuf> = LazyLock::new(|| {
    if let Some(binary) = std::env::var_os("SING_BOX_BIN").map(PathBuf::from) {
        assert!(
            binary.is_file(),
            "sing-box binary not found at {}",
            binary.display()
        );
        return binary;
    }
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    let prebuilt = manifest.join("target/sing-box-compat/sing-box");
    if prebuilt.is_file() {
        return prebuilt;
    }
    let source = std::env::var_os("SING_BOX_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| manifest.parent().unwrap().join("sing-box"));
    assert!(
        source.join("go.mod").is_file(),
        "sing-box source not found at {}; set SING_BOX_DIR or SING_BOX_BIN",
        source.display()
    );
    let output_dir = manifest.join("target/sing-box-compat");
    std::fs::create_dir_all(&output_dir).unwrap();
    let result = Command::new("go")
        .current_dir(&source)
        .args(["build", "-trimpath", "-tags", "with_quic", "-o"])
        .arg(&prebuilt)
        .arg("./cmd/sing-box")
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "failed to build sing-box:\n{}",
        String::from_utf8_lossy(&result.stderr)
    );
    prebuilt
});

struct ChildGuard {
    child: Child,
    _config: NamedTempFile,
}

impl ChildGuard {
    fn spawn(mut command: Command, config: NamedTempFile) -> Self {
        command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit());
        let child = command.spawn().expect("spawn compatibility-test process");
        Self {
            child,
            _config: config,
        }
    }

    fn assert_running(&mut self, name: &str) {
        if let Some(status) = self.child.try_wait().expect("inspect child status") {
            panic!("{name} exited early with {status}");
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn free_tcp_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn write_config(config: serde_json::Value) -> NamedTempFile {
    let mut file = NamedTempFile::new().unwrap();
    serde_json::to_writer(&mut file, &config).unwrap();
    file.flush().unwrap();
    file
}

fn spawn_sing_box(config: serde_json::Value) -> ChildGuard {
    let config = write_config(config);
    let mut command = Command::new(&*SING_BOX_BINARY);
    command.arg("run").arg("-c").arg(config.path());
    ChildGuard::spawn(command, config)
}

fn spawn_quicproxy(config: serde_json::Value) -> ChildGuard {
    let config = write_config(config);
    let mut command = Command::new(env!("CARGO_BIN_EXE_quicproxy"));
    command.arg("--config").arg(config.path()).env(
        "RUST_LOG",
        std::env::var("COMPAT_RUST_LOG").unwrap_or_else(|_| "quicproxy=warn".to_string()),
    );
    ChildGuard::spawn(command, config)
}

async fn wait_for_tcp(port: u16, child: &mut ChildGuard, name: &str) {
    let deadline = tokio::time::Instant::now() + START_TIMEOUT;
    loop {
        child.assert_running(name);
        if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "{name} did not listen on port {port}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn spawn_tcp_echo() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut rd, mut wr) = stream.split();
                let _ = tokio::io::copy(&mut rd, &mut wr).await;
            });
        }
    });
    (address, task)
}

async fn spawn_udp_echo() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut data = [0; 65535];
        while let Ok((length, peer)) = socket.recv_from(&mut data).await {
            let _ = socket.send_to(&data[..length], peer).await;
        }
    });
    (address, task)
}

async fn read_socks_reply(stream: &mut TcpStream) -> SocketAddr {
    let mut header = [0; 4];
    stream.read_exact(&mut header).await.unwrap();
    assert_eq!(header[0], 5);
    assert_eq!(header[1], 0, "SOCKS5 request failed with {}", header[1]);
    match header[3] {
        1 => {
            let mut address = [0; 6];
            stream.read_exact(&mut address).await.unwrap();
            SocketAddr::new(
                Ipv4Addr::new(address[0], address[1], address[2], address[3]).into(),
                u16::from_be_bytes([address[4], address[5]]),
            )
        }
        atyp => panic!("unexpected SOCKS5 reply address type {atyp}"),
    }
}

async fn socks_connect(port: u16, target: SocketAddr) -> TcpStream {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    stream.write_all(&[5, 1, 0]).await.unwrap();
    let mut greeting = [0; 2];
    stream.read_exact(&mut greeting).await.unwrap();
    assert_eq!(greeting, [5, 0]);
    let SocketAddr::V4(target) = target else {
        panic!("expected IPv4 target");
    };
    let mut req = vec![5, 1, 0, 1];
    req.extend_from_slice(&target.ip().octets());
    req.extend_from_slice(&target.port().to_be_bytes());
    stream.write_all(&req).await.unwrap();
    read_socks_reply(&mut stream).await;
    stream
}

async fn assert_tcp_echo(socks_port: u16, target: SocketAddr, payload: &[u8]) {
    let mut stream = socks_connect(socks_port, target).await;
    stream.write_all(payload).await.unwrap();
    let mut echoed = vec![0; payload.len()];
    tokio::time::timeout(IO_TIMEOUT, stream.read_exact(&mut echoed))
        .await
        .expect("TCP echo timed out")
        .expect("read TCP echo");
    assert_eq!(echoed, payload);
}

async fn assert_large_tcp_echo(socks_port: u16, target: SocketAddr) {
    let stream = socks_connect(socks_port, target).await;
    let (mut reader, mut writer) = stream.into_split();
    let mut payload = vec![0; LARGE_BLOCK_SIZE];
    let mut echoed = vec![0; LARGE_BLOCK_SIZE];

    for round in 0..LARGE_BLOCK_COUNT {
        for (offset, byte) in payload.iter_mut().enumerate() {
            *byte = ((offset.wrapping_mul(31) + round * 17) % 251) as u8;
        }
        tokio::time::timeout(LARGE_IO_TIMEOUT, async {
            tokio::try_join!(writer.write_all(&payload), reader.read_exact(&mut echoed))
        })
        .await
        .expect("large TCP echo timed out")
        .expect("large TCP echo failed");
        assert_eq!(echoed, payload);
    }
}

async fn assert_concurrent_tcp_echo(socks_port: u16, target: SocketAddr) {
    let mut set = tokio::task::JoinSet::new();
    for id in 0..CONCURRENT_REQUESTS {
        set.spawn(async move {
            let payload: Vec<u8> = (0..CONCURRENT_PAYLOAD_SIZE)
                .map(|i| ((i.wrapping_mul(31) + id * 17) % 251) as u8)
                .collect();
            assert_tcp_echo(socks_port, target, &payload).await;
        });
    }
    tokio::time::timeout(Duration::from_secs(60), async {
        while let Some(res) = set.join_next().await {
            res.unwrap();
        }
    })
    .await
    .expect("concurrent TCP echo timed out");
}

async fn assert_udp_echo(socks_port: u16, targets: &[SocketAddr], payload: &[u8]) {
    let mut control = TcpStream::connect(("127.0.0.1", socks_port)).await.unwrap();
    control.write_all(&[5, 1, 0]).await.unwrap();
    let mut greeting = [0; 2];
    control.read_exact(&mut greeting).await.unwrap();
    assert_eq!(greeting, [5, 0]);
    control
        .write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    let relay = read_socks_reply(&mut control).await;
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    for target in targets {
        let SocketAddr::V4(v4) = target else {
            panic!("expected IPv4 target");
        };
        let mut packet = vec![0, 0, 0, 1];
        packet.extend_from_slice(&v4.ip().octets());
        packet.extend_from_slice(&v4.port().to_be_bytes());
        packet.extend_from_slice(payload);
        socket.send_to(&packet, relay).await.unwrap();
        let mut response = [0; 65535];
        let (length, _) = tokio::time::timeout(IO_TIMEOUT, socket.recv_from(&mut response))
            .await
            .expect("UDP echo timed out")
            .expect("read UDP echo");
        assert!(length >= 10);
        assert_eq!(&response[10..length], payload);
    }
}

fn generate_tls_files() -> (PathBuf, PathBuf) {
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let mut cert_file = NamedTempFile::new().unwrap();
    cert_file
        .write_all(certified.cert.pem().as_bytes())
        .unwrap();
    let (_, cert_path) = cert_file.keep().unwrap();
    let mut key_file = NamedTempFile::new().unwrap();
    key_file
        .write_all(certified.signing_key.serialize_pem().as_bytes())
        .unwrap();
    let (_, key_path) = key_file.keep().unwrap();
    (cert_path, key_path)
}

fn quicproxy_server_config(inbounds: serde_json::Value) -> serde_json::Value {
    json!({
        "inbounds": inbounds,
        "outbounds": {
            "final_outbound": "direct",
            "servers": { "direct": { "type": "direct" } }
        },
        "dns": {
            "default_server": "local-dns",
            "servers": {
                "local-dns": {
                    "type": "udp",
                    "address": "127.0.0.1",
                    "port": 53,
                    "outbound": "direct"
                }
            }
        },
        "router": { "default_mode": "direct" },
        "log": { "level": compat_log_level() }
    })
}

fn sing_box_client_config(socks_port: u16, outbound: serde_json::Value) -> serde_json::Value {
    json!({
        "log": { "level": compat_log_level() },
        "inbounds": [{
            "type": "socks",
            "tag": "socks-in",
            "listen": "127.0.0.1",
            "listen_port": socks_port
        }],
        "outbounds": [outbound]
    })
}

async fn check_vmess_inbound_case(
    label: &str,
    security: &str,
    global_padding: bool,
    authenticated_length: bool,
    tls: bool,
    ws: bool,
    tcp_echo: SocketAddr,
    udp_echo: SocketAddr,
    stress: bool,
) {
    let server_port = free_tcp_port();
    let (cert_path, key_path) = generate_tls_files();
    let mut inbound = json!({
        "type": "vmess",
        "address": "127.0.0.1",
        "port": server_port,
        "uuid": VMESS_UUID
    });
    let mut outbound = json!({
        "type": "vmess",
        "tag": "vmess-out",
        "server": "127.0.0.1",
        "server_port": server_port,
        "uuid": VMESS_UUID,
        "security": security,
        "alter_id": 0,
        "global_padding": global_padding,
        "authenticated_length": authenticated_length
    });
    if tls {
        inbound["tls"] = json!({
            "enable": true,
            "cert": cert_path.to_str().unwrap(),
            "key": key_path.to_str().unwrap(),
            "sni": "localhost"
        });
        outbound["tls"] = json!({
            "enabled": true,
            "insecure": true,
            "server_name": "localhost"
        });
    }
    if ws {
        inbound["transport"] = json!({ "type": "ws", "path": WS_PATH });
        outbound["transport"] = json!({ "type": "ws", "path": WS_PATH });
    }

    let mut server = spawn_quicproxy(quicproxy_server_config(json!({ "vmess_in": inbound })));
    wait_for_tcp(server_port, &mut server, &format!("quicproxy {label}")).await;

    let socks_port = free_tcp_port();
    let mut client = spawn_sing_box(sing_box_client_config(socks_port, outbound));
    wait_for_tcp(socks_port, &mut client, &format!("sing-box {label}")).await;

    assert_tcp_echo(socks_port, tcp_echo, label.as_bytes()).await;
    assert_tcp_echo(socks_port, tcp_echo, b"ok").await;
    if !(security == "zero" && !tls) {
        assert_udp_echo(socks_port, &[udp_echo], label.as_bytes()).await;
    }
    if stress {
        assert_large_tcp_echo(socks_port, tcp_echo).await;
        assert_concurrent_tcp_echo(socks_port, tcp_echo).await;
    }

    let _ = std::fs::remove_file(&cert_path);
    let _ = std::fs::remove_file(&key_path);
}

#[tokio::test]
async fn vmess_inbound_is_compatible_with_sing_box_client() {
    let (tcp_echo, tcp_task) = spawn_tcp_echo().await;
    let (udp_echo, udp_task) = spawn_udp_echo().await;

    for security in ["auto", "aes-128-gcm", "chacha20-poly1305", "none"] {
        check_vmess_inbound_case(
            &format!("vmess-{security}"),
            security,
            false,
            false,
            false,
            false,
            tcp_echo,
            udp_echo,
            false,
        )
        .await;
    }
    check_vmess_inbound_case(
        "vmess-aes-gp-al",
        "aes-128-gcm",
        true,
        true,
        false,
        false,
        tcp_echo,
        udp_echo,
        true,
    )
    .await;
    check_vmess_inbound_case(
        "vmess-chacha-gp-al",
        "chacha20-poly1305",
        true,
        true,
        false,
        false,
        tcp_echo,
        udp_echo,
        false,
    )
    .await;
    check_vmess_inbound_case(
        "vmess-zero-tls",
        "zero",
        false,
        false,
        true,
        false,
        tcp_echo,
        udp_echo,
        false,
    )
    .await;
    check_vmess_inbound_case(
        "vmess-ws",
        "aes-128-gcm",
        true,
        true,
        false,
        true,
        tcp_echo,
        udp_echo,
        false,
    )
    .await;
    check_vmess_inbound_case(
        "vmess-wss",
        "auto",
        false,
        false,
        true,
        true,
        tcp_echo,
        udp_echo,
        false,
    )
    .await;

    tcp_task.abort();
    udp_task.abort();
}

async fn check_ss_inbound_case(
    label: &str,
    method: &str,
    server_password: &str,
    client_password: &str,
    users: Option<serde_json::Value>,
    tcp_echo: SocketAddr,
    udp_targets: &[SocketAddr],
    stress: bool,
) {
    let server_port = free_tcp_port();
    let mut inbound = json!({
        "type": "shadowsocks",
        "address": "127.0.0.1",
        "port": server_port,
        "method": method,
        "password": server_password
    });
    if let Some(users) = users {
        inbound["users"] = users;
        inbound["multi_user"] = json!(true);
    }
    let outbound = json!({
        "type": "shadowsocks",
        "tag": "ss-out",
        "server": "127.0.0.1",
        "server_port": server_port,
        "method": method,
        "password": client_password
    });

    let mut server = spawn_quicproxy(quicproxy_server_config(json!({ "ss_in": inbound })));
    wait_for_tcp(server_port, &mut server, &format!("quicproxy {label}")).await;

    let socks_port = free_tcp_port();
    let mut client = spawn_sing_box(sing_box_client_config(socks_port, outbound));
    wait_for_tcp(socks_port, &mut client, &format!("sing-box {label}")).await;

    assert_tcp_echo(socks_port, tcp_echo, label.as_bytes()).await;
    assert_udp_echo(socks_port, udp_targets, label.as_bytes()).await;
    if stress {
        assert_large_tcp_echo(socks_port, tcp_echo).await;
        assert_concurrent_tcp_echo(socks_port, tcp_echo).await;
    }
}

#[tokio::test]
async fn shadowsocks_inbound_is_compatible_with_sing_box_client() {
    let (tcp_echo, tcp_task) = spawn_tcp_echo().await;
    let (udp_echo_1, udp_task_1) = spawn_udp_echo().await;
    let (udp_echo_2, udp_task_2) = spawn_udp_echo().await;
    let udp_targets = [udp_echo_1, udp_echo_2];

    for method in ["aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305"] {
        check_ss_inbound_case(
            &format!("ss-{method}"),
            method,
            "compat-password",
            "compat-password",
            None,
            tcp_echo,
            &udp_targets,
            method == "aes-256-gcm",
        )
        .await;
    }

    let key_128 = BASE64.encode([1u8; 16]);
    let user_key_128 = BASE64.encode([9u8; 16]);
    let key_256 = BASE64.encode([2u8; 32]);
    let user_key_256 = BASE64.encode([8u8; 32]);

    check_ss_inbound_case(
        "ss-2022-aes128",
        "2022-blake3-aes-128-gcm",
        &key_128,
        &key_128,
        None,
        tcp_echo,
        &udp_targets,
        false,
    )
    .await;
    check_ss_inbound_case(
        "ss-2022-aes256",
        "2022-blake3-aes-256-gcm",
        &key_256,
        &key_256,
        None,
        tcp_echo,
        &udp_targets,
        false,
    )
    .await;
    check_ss_inbound_case(
        "ss-2022-chacha20",
        "2022-blake3-chacha20-poly1305",
        &key_256,
        &key_256,
        None,
        tcp_echo,
        &udp_targets,
        false,
    )
    .await;
    check_ss_inbound_case(
        "ss-2022-eih-aes128",
        "2022-blake3-aes-128-gcm",
        &key_128,
        &format!("{key_128}:{user_key_128}"),
        Some(json!([{ "username": "alice", "password": user_key_128 }])),
        tcp_echo,
        &udp_targets,
        true,
    )
    .await;
    check_ss_inbound_case(
        "ss-2022-eih-aes256",
        "2022-blake3-aes-256-gcm",
        &key_256,
        &format!("{key_256}:{user_key_256}"),
        Some(json!([{ "username": "alice", "password": user_key_256 }])),
        tcp_echo,
        &udp_targets,
        false,
    )
    .await;

    tcp_task.abort();
    udp_task_1.abort();
    udp_task_2.abort();
}

#[tokio::test]
async fn trojan_ws_inbound_is_compatible_with_sing_box_client() {
    let (tcp_echo, tcp_task) = spawn_tcp_echo().await;
    let (udp_echo, udp_task) = spawn_udp_echo().await;
    let (cert_path, key_path) = generate_tls_files();

    for (label, tls) in [("trojan-ws", false), ("trojan-wss", true)] {
        let server_port = free_tcp_port();
        let mut inbound = json!({
            "type": "trojan",
            "address": "127.0.0.1",
            "port": server_port,
            "password": TROJAN_PASSWORD,
            "transport": { "type": "ws", "path": WS_PATH },
            "tls": { "enable": tls }
        });
        let mut outbound = json!({
            "type": "trojan",
            "tag": "trojan-out",
            "server": "127.0.0.1",
            "server_port": server_port,
            "password": TROJAN_PASSWORD,
            "transport": { "type": "ws", "path": WS_PATH }
        });
        if tls {
            inbound["tls"] = json!({
                "enable": true,
                "cert": cert_path.to_str().unwrap(),
                "key": key_path.to_str().unwrap(),
                "sni": "localhost"
            });
            outbound["tls"] = json!({
                "enabled": true,
                "insecure": true,
                "server_name": "localhost"
            });
        }

        let mut server = spawn_quicproxy(quicproxy_server_config(json!({ "trojan_in": inbound })));
        wait_for_tcp(server_port, &mut server, &format!("quicproxy {label}")).await;

        let socks_port = free_tcp_port();
        let mut client = spawn_sing_box(sing_box_client_config(socks_port, outbound));
        wait_for_tcp(socks_port, &mut client, &format!("sing-box {label}")).await;

        assert_tcp_echo(socks_port, tcp_echo, label.as_bytes()).await;
        assert_udp_echo(socks_port, &[udp_echo], label.as_bytes()).await;
    }

    let _ = std::fs::remove_file(&cert_path);
    let _ = std::fs::remove_file(&key_path);
    tcp_task.abort();
    udp_task.abort();
}
