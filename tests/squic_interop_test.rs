//! Optional interop against a local official shadowquic/sunnyquic binary.
//!
//! Set `SHADOWQUIC_BIN` or build the sibling `shadowquic` checkout.
//! Missing binary or certificates skips the case so `make test` still passes.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::LazyLock;
use std::time::Duration;

use tempfile::NamedTempFile;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, OwnedMutexGuard};

static INTEROP_LOCK: LazyLock<std::sync::Arc<Mutex<()>>> =
    LazyLock::new(|| std::sync::Arc::new(Mutex::new(())));

#[tokio::test]
async fn official_shadowquic_server_with_quicproxy_client() {
    let Some(env) = InteropEnv::start().await else {
        return;
    };
    let official_cfg = env.dir.path().join("off_sq_server.yaml");
    std::fs::write(
        &official_cfg,
        format!(
            r#"
inbound:
  type: shadowquic
  bind-addr: "127.0.0.1:{}"
  users:
    - username: "user"
      password: "pwd"
  jls-upstream:
    addr: "localhost:443"
  server-name: "localhost"
  alpn: ["h3"]
  zero-rtt: true
outbound:
  type: direct
log-level: "warn"
"#,
            env.server_port
        ),
    )
    .unwrap();
    let qp_cfg = write_json(json_qp_sq_client(env.server_port, env.socks_port));
    let mut official = spawn_official(&env.bins.official, &official_cfg);
    let mut proxy = spawn_quicproxy(&env.bins.quicproxy, qp_cfg.path());
    let result = socks_echo(env.socks_port, env.echo_port).await;
    kill(&mut official);
    kill(&mut proxy);
    result.expect("official shadowquic server + quicproxy client");
}

#[tokio::test]
async fn quicproxy_shadowquic_server_with_official_client() {
    let Some(env) = InteropEnv::start().await else {
        return;
    };
    let qp_cfg = write_json(json_qp_sq_server(env.server_port));
    let official_cfg = env.dir.path().join("off_sq_client.yaml");
    std::fs::write(
        &official_cfg,
        format!(
            r#"
inbound:
  type: socks
  bind-addr: "127.0.0.1:{}"
outbound:
  type: shadowquic
  addr: "127.0.0.1:{}"
  username: "user"
  password: "pwd"
  server-name: "localhost"
  alpn: ["h3"]
  zero-rtt: true
log-level: "warn"
"#,
            env.socks_port, env.server_port
        ),
    )
    .unwrap();
    let mut proxy = spawn_quicproxy(&env.bins.quicproxy, qp_cfg.path());
    let mut official = spawn_official(&env.bins.official, &official_cfg);
    let result = socks_echo(env.socks_port, env.echo_port).await;
    kill(&mut official);
    kill(&mut proxy);
    result.expect("quicproxy shadowquic server + official client");
}

#[tokio::test]
async fn official_sunnyquic_server_with_quicproxy_client() {
    let Some(env) = InteropEnv::start().await else {
        return;
    };
    let Some(certs) = Certs::discover() else {
        eprintln!("skip sunnyquic interop: official certificates not found");
        return;
    };
    let official_cfg = env.dir.path().join("off_sy_server.yaml");
    std::fs::write(
        &official_cfg,
        format!(
            r#"
inbound:
  type: sunnyquic
  bind-addr: "127.0.0.1:{}"
  users:
    - username: "user"
      password: "pwd"
  cert-path: "{}"
  key-path: "{}"
  server-name: "localhost"
  alpn: ["h3"]
  zero-rtt: true
outbound:
  type: direct
log-level: "warn"
"#,
            env.server_port,
            certs.cert.display(),
            certs.key.display()
        ),
    )
    .unwrap();
    let qp_cfg = write_json(json_qp_sy_client(env.server_port, env.socks_port));
    let mut official = spawn_official(&env.bins.official, &official_cfg);
    let mut proxy = spawn_quicproxy(&env.bins.quicproxy, qp_cfg.path());
    let result = socks_echo(env.socks_port, env.echo_port).await;
    kill(&mut official);
    kill(&mut proxy);
    result.expect("official sunnyquic server + quicproxy client");
}

#[tokio::test]
async fn quicproxy_sunnyquic_server_with_official_client() {
    let Some(env) = InteropEnv::start().await else {
        return;
    };
    let Some(certs) = Certs::discover() else {
        eprintln!("skip sunnyquic interop: official certificates not found");
        return;
    };
    let qp_cfg = write_json(json_qp_sy_server(env.server_port, &certs));
    let official_cfg = env.dir.path().join("off_sy_client.yaml");
    std::fs::write(
        &official_cfg,
        format!(
            r#"
inbound:
  type: socks
  bind-addr: "127.0.0.1:{}"
outbound:
  type: sunnyquic
  addr: "127.0.0.1:{}"
  username: "user"
  password: "pwd"
  server-name: "localhost"
  cert-path: "{}"
  alpn: ["h3"]
  zero-rtt: true
log-level: "warn"
"#,
            env.socks_port,
            env.server_port,
            certs.ca.display()
        ),
    )
    .unwrap();
    let mut proxy = spawn_quicproxy(&env.bins.quicproxy, qp_cfg.path());
    let mut official = spawn_official(&env.bins.official, &official_cfg);
    let result = socks_echo(env.socks_port, env.echo_port).await;
    kill(&mut official);
    kill(&mut proxy);
    result.expect("quicproxy sunnyquic server + official client");
}

struct InteropEnv {
    _guard: OwnedMutexGuard<()>,
    bins: InteropBins,
    dir: tempfile::TempDir,
    echo_port: u16,
    server_port: u16,
    socks_port: u16,
    _echo: tokio::task::JoinHandle<()>,
}

impl InteropEnv {
    async fn start() -> Option<Self> {
        let guard = INTEROP_LOCK.clone().lock_owned().await;
        let bins = InteropBins::discover()?;
        let dir = tempfile::tempdir().unwrap();
        let (echo_port, echo) = spawn_echo().await;
        Some(Self {
            _guard: guard,
            bins,
            dir,
            echo_port,
            server_port: free_tcp_port(),
            socks_port: free_tcp_port(),
            _echo: echo,
        })
    }
}

struct InteropBins {
    official: PathBuf,
    quicproxy: PathBuf,
}

impl InteropBins {
    fn discover() -> Option<Self> {
        let official = official_bin()?;
        let quicproxy = PathBuf::from(env!("CARGO_BIN_EXE_quicproxy"));
        if !quicproxy.exists() {
            eprintln!("skip interop: quicproxy binary not found");
            return None;
        }
        Some(Self {
            official,
            quicproxy,
        })
    }
}

struct Certs {
    cert: PathBuf,
    key: PathBuf,
    ca: PathBuf,
}

impl Certs {
    fn discover() -> Option<Self> {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../shadowquic/assets/certs");
        let certs = Self {
            cert: root.join("localhost.crt"),
            key: root.join("localhost.key"),
            ca: root.join("MyCA.pem"),
        };
        if certs.cert.exists() && certs.key.exists() && certs.ca.exists() {
            Some(certs)
        } else {
            None
        }
    }
}

fn official_bin() -> Option<PathBuf> {
    if let Ok(path) = std::env::var("SHADOWQUIC_BIN") {
        let path = PathBuf::from(path);
        if path.exists() {
            return Some(path);
        }
    }
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let mut candidates = vec![
        manifest.join("../shadowquic/target/debug/shadowquic"),
        manifest.join("../shadowquic/target/release/shadowquic"),
    ];
    if let Ok(target) = std::env::var("CARGO_TARGET_DIR") {
        candidates.push(PathBuf::from(&target).join("debug/shadowquic"));
        candidates.push(PathBuf::from(target).join("release/shadowquic"));
    }
    candidates.into_iter().find(|p| p.exists()).or_else(|| {
        eprintln!("skip interop: official shadowquic binary not found");
        None
    })
}

fn dns_block() -> serde_json::Value {
    serde_json::json!({
        "default_server": "local_dns",
        "servers": {
            "local_dns": {
                "type": "udp",
                "address": "8.8.8.8",
                "port": 53,
                "outbound": "direct_out"
            }
        }
    })
}

fn json_qp_sq_client(server_port: u16, socks_port: u16) -> serde_json::Value {
    serde_json::json!({
        "inbounds": { "socks_in": { "type": "socks5", "address": "127.0.0.1", "port": socks_port } },
        "dns": dns_block(),
        "outbounds": {
            "final_outbound": "sq_out",
            "servers": {
                "direct_out": { "type": "direct" },
                "sq_out": {
                    "type": "shadowquic",
                    "address": "127.0.0.1",
                    "port": server_port,
                    "tls": {
                        "enable_jls": true,
                        "jls_username": "user",
                        "jls_password": "pwd",
                        "sni": "localhost",
                        "alpn": ["h3"]
                    }
                }
            }
        },
        "router": { "default_mode": "proxy" }
    })
}

fn json_qp_sq_server(port: u16) -> serde_json::Value {
    serde_json::json!({
        "inbounds": {
            "sq_in": {
                "type": "shadowquic",
                "address": "127.0.0.1",
                "port": port,
                "tls": {
                    "enable_jls": true,
                    "jls_username": "user",
                    "jls_password": "pwd",
                    "sni": "localhost",
                    "alpn": ["h3"]
                }
            }
        },
        "dns": dns_block(),
        "outbounds": { "final_outbound": "direct_out", "servers": { "direct_out": { "type": "direct" } } },
        "router": { "default_mode": "proxy" }
    })
}

fn json_qp_sy_client(server_port: u16, socks_port: u16) -> serde_json::Value {
    serde_json::json!({
        "inbounds": { "socks_in": { "type": "socks5", "address": "127.0.0.1", "port": socks_port } },
        "dns": dns_block(),
        "outbounds": {
            "final_outbound": "sq_out",
            "servers": {
                "direct_out": { "type": "direct" },
                "sq_out": {
                    "type": "sunnyquic",
                    "address": "127.0.0.1",
                    "port": server_port,
                    "username": "user",
                    "password": "pwd",
                    "tls": { "enable": true, "insecure": true, "sni": "localhost", "alpn": ["h3"] }
                }
            }
        },
        "router": { "default_mode": "proxy" }
    })
}

fn json_qp_sy_server(port: u16, certs: &Certs) -> serde_json::Value {
    serde_json::json!({
        "inbounds": {
            "sq_in": {
                "type": "sunnyquic",
                "address": "127.0.0.1",
                "port": port,
                "username": "user",
                "password": "pwd",
                "tls": {
                    "enable": true,
                    "sni": "localhost",
                    "cert": certs.cert,
                    "key": certs.key,
                    "alpn": ["h3"]
                }
            }
        },
        "dns": dns_block(),
        "outbounds": { "final_outbound": "direct_out", "servers": { "direct_out": { "type": "direct" } } },
        "router": { "default_mode": "proxy" }
    })
}

fn write_json(value: serde_json::Value) -> NamedTempFile {
    let file = NamedTempFile::new().unwrap();
    std::fs::write(file.path(), value.to_string()).unwrap();
    file
}

fn spawn_official(bin: &Path, cfg: &Path) -> Child {
    Command::new(bin)
        .arg("-c")
        .arg(cfg)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn official shadowquic")
}

fn spawn_quicproxy(bin: &Path, cfg: &Path) -> Child {
    Command::new(bin)
        .arg("-c")
        .arg(cfg)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn quicproxy")
}

fn kill(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

fn free_tcp_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

async fn spawn_echo() -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = tokio::spawn(async move {
        loop {
            let (mut sock, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if sock.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    (port, handle)
}

async fn socks_echo(socks_port: u16, echo_port: u16) -> Result<(), String> {
    wait_tcp(socks_port).await?;
    let mut stream = TcpStream::connect(("127.0.0.1", socks_port))
        .await
        .map_err(|e| e.to_string())?;
    stream
        .write_all(&[5, 1, 0])
        .await
        .map_err(|e| e.to_string())?;
    let mut greet = [0u8; 2];
    stream
        .read_exact(&mut greet)
        .await
        .map_err(|e| e.to_string())?;
    if greet != [5, 0] {
        return Err(format!("bad socks greet {greet:?}"));
    }
    let mut req = vec![5, 1, 0, 1, 127, 0, 0, 1];
    req.extend_from_slice(&echo_port.to_be_bytes());
    stream.write_all(&req).await.map_err(|e| e.to_string())?;
    let mut resp = Vec::new();
    while resp.len() < 10 {
        let mut buf = [0u8; 22];
        let n = stream.read(&mut buf).await.map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("socks reply eof".into());
        }
        resp.extend_from_slice(&buf[..n]);
    }
    if resp[1] != 0 {
        return Err(format!("socks connect failed {resp:?}"));
    }
    stream
        .write_all(b"interop-ok")
        .await
        .map_err(|e| e.to_string())?;
    let mut got = Vec::new();
    while got.len() < 10 {
        let mut buf = [0u8; 32];
        let n = tokio::time::timeout(Duration::from_secs(8), stream.read(&mut buf))
            .await
            .map_err(|_| "echo timeout".to_string())?
            .map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        got.extend_from_slice(&buf[..n]);
    }
    if got != b"interop-ok" {
        return Err(format!("echo mismatch {got:?}"));
    }
    Ok(())
}

async fn wait_tcp(port: u16) -> Result<(), String> {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    for _ in 0..80 {
        if TcpStream::connect(addr).await.is_ok() {
            tokio::time::sleep(Duration::from_millis(400)).await;
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    Err(format!("port {port} not ready"))
}
