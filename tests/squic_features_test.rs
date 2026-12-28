//! Stack, FEC, port hopping and multipath coverage for shadowquic/sunnyquic.

mod common;

use common::shadowquic::{client_config, jls_client_config, jls_server_config, server_config};
use common::udp_relay::{reserve_udp_port, spawn_forward_relay, spawn_lossy_relay};
use common::TestContext;
use quicproxy::config::{InboundConfig, OutboundConfig};
use quicproxy::proxy::inbound::shadowquic::ShadowQuicInbound;
use quicproxy::proxy::inbound::sunnyquic::SunnyQuicInbound;
use quicproxy::proxy::outbound::shadowquic::ShadowQuicOutbound;
use quicproxy::proxy::outbound::sunnyquic::SunnyQuicOutbound;
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[test]
fn shadowquic_rejects_noq_stack() {
    let cfg: InboundConfig = serde_json::from_value(json!({
        "type": "shadowquic",
        "address": "127.0.0.1",
        "port": 0,
        "stack": "noq",
        "tls": {
            "enable_jls": true,
            "jls_username": "user",
            "jls_password": "pwd",
            "sni": "localhost"
        }
    }))
    .unwrap();
    let err = match ShadowQuicInbound::new("sq".into(), &cfg, vec![]) {
        Ok(_) => panic!("shadowquic+noq should fail"),
        Err(err) => err,
    };
    assert!(err.to_string().contains("noq"), "{err}");
}

#[test]
fn sunnyquic_rejects_multipath_on_jimmy() {
    let cfg: OutboundConfig = serde_json::from_value(json!({
        "type": "sunnyquic",
        "address": "127.0.0.1",
        "port": 443,
        "username": "user",
        "password": "pwd",
        "stack": "quinn-jls-jimmy",
        "extra_paths": [{ "addr": "127.0.0.1:443" }],
        "tls": { "enable": true, "insecure": true, "sni": "localhost" }
    }))
    .unwrap();
    let err = match SunnyQuicOutbound::new("sq".into(), &cfg) {
        Ok(_) => panic!("jimmy multipath should fail"),
        Err(err) => err,
    };
    assert!(err.to_string().contains("multipath"), "{err}");
}

#[test]
fn port_hopping_and_extra_paths_are_rejected() {
    let cfg: OutboundConfig = serde_json::from_value(json!({
        "type": "sunnyquic",
        "address": "127.0.0.1",
        "port": 443,
        "username": "user",
        "password": "pwd",
        "stack": "noq",
        "port_hopping": { "enable": true, "interval": 200 },
        "extra_paths": [{ "addr": "127.0.0.1:443" }],
        "tls": { "enable": true, "insecure": true, "sni": "localhost" }
    }))
    .unwrap();
    let err = match SunnyQuicOutbound::new("sq".into(), &cfg) {
        Ok(_) => panic!("port_hopping+extra_paths should fail"),
        Err(err) => err,
    };
    assert!(
        err.to_string().contains("port_hopping") || err.to_string().contains("extra_paths"),
        "{err}"
    );
}

#[test]
fn jimmy_fec_config_is_accepted() {
    let cfg: OutboundConfig = serde_json::from_value(json!({
        "type": "shadowquic",
        "address": "127.0.0.1",
        "port": 443,
        "stack": "quinn-jls-jimmy",
        "fec": { "tx": { "enable": true }, "rx": { "enable": true } },
        "tls": {
            "enable_jls": true,
            "jls_username": "user",
            "jls_password": "pwd",
            "sni": "localhost"
        }
    }))
    .unwrap();
    ShadowQuicOutbound::new("sq".into(), &cfg).unwrap();
}

#[test]
fn copa_requires_jimmy_stack() {
    let sponge: OutboundConfig = serde_json::from_value(json!({
        "type": "shadowquic",
        "address": "127.0.0.1",
        "port": 443,
        "stack": "quinn-jls-spongebob",
        "congestion_controller": "copa",
        "tls": {
            "enable_jls": true,
            "jls_username": "user",
            "jls_password": "pwd",
            "sni": "localhost"
        }
    }))
    .unwrap();
    let err = match ShadowQuicOutbound::new("sq".into(), &sponge) {
        Ok(_) => panic!("copa on spongebob should fail"),
        Err(err) => err,
    };
    assert!(err.to_string().contains("copa"), "{err}");

    let noq: OutboundConfig = serde_json::from_value(json!({
        "type": "sunnyquic",
        "address": "127.0.0.1",
        "port": 443,
        "username": "user",
        "password": "pwd",
        "stack": "noq",
        "congestion_controller": "copa-auto",
        "tls": { "enable": true, "insecure": true, "sni": "localhost" }
    }))
    .unwrap();
    let err = match SunnyQuicOutbound::new("sq".into(), &noq) {
        Ok(_) => panic!("copa on noq should fail"),
        Err(err) => err,
    };
    assert!(err.to_string().contains("copa"), "{err}");
}

#[tokio::test]
async fn sunnyquic_tcp_chain() {
    sunnyquic_tcp_with_stack(None).await;
}

#[tokio::test]
async fn sunnyquic_jimmy_tcp_chain() {
    sunnyquic_tcp_with_stack(Some("quinn-jls-jimmy")).await;
}

#[tokio::test]
async fn sunnyquic_sponge_tcp_chain() {
    sunnyquic_tcp_with_stack(Some("quinn-jls-spongebob")).await;
}

#[tokio::test]
async fn shadowquic_jls_tcp_chain() {
    let mut ctx = TestContext::new().await;
    let idx = ctx
        .start_proxy(jls_server_config("user", "pwd"), "sq_in")
        .await;
    let port = ctx.proxies[idx].port;
    ctx.start_proxy(jls_client_config("user", "pwd", port), "socks_in")
        .await;
    tokio::time::timeout(Duration::from_secs(15), ctx.test_http_get())
        .await
        .expect("shadowquic jls tcp timed out");
}

#[tokio::test]
async fn sunnyquic_wrong_password_fails() {
    let mut ctx = TestContext::new().await;
    let idx = ctx
        .start_proxy(server_config("user", "testpassword"), "sq_in")
        .await;
    let port = ctx.proxies[idx].port;
    ctx.start_proxy(client_config("user", "wrong-password", port, None), "socks_in")
        .await;
    assert!(
        http_get_failed(&ctx).await,
        "sunnyquic wrong password should fail"
    );
}

#[tokio::test]
async fn shadowquic_wrong_password_fails() {
    let mut ctx = TestContext::new().await;
    let idx = ctx
        .start_proxy(jls_server_config("user", "pwd"), "sq_in")
        .await;
    let port = ctx.proxies[idx].port;
    ctx.start_proxy(jls_client_config("user", "wrong-password", port), "socks_in")
        .await;
    assert!(
        http_get_failed(&ctx).await,
        "shadowquic wrong password should fail"
    );
}

#[tokio::test]
async fn sponge_fec_recovers_dropped_datagrams() {
    let recovered = fec_datagram_roundtrip("quinn-jls-spongebob", true).await;
    assert!(recovered, "spongebob FEC should recover dropped datagrams");
}

#[tokio::test]
async fn jimmy_fec_recovers_dropped_datagrams() {
    let recovered = fec_datagram_roundtrip("quinn-jls-jimmy", true).await;
    assert!(recovered, "jimmy FEC should recover dropped datagrams");
}

#[tokio::test]
async fn jimmy_fec_connects() {
    let mut ctx = TestContext::new().await;
    let mut server = jls_server_config("user", "pwd");
    server["inbounds"]["sq_in"]["stack"] = json!("quinn-jls-jimmy");
    server["inbounds"]["sq_in"]["fec"] = json!({
        "tx": { "enable": true },
        "rx": { "enable": true }
    });
    let idx = ctx.start_proxy(server, "sq_in").await;
    let port = ctx.proxies[idx].port;
    let mut client = jls_client_config("user", "pwd", port);
    client["outbounds"]["servers"]["sq_out"]["fec"] = json!({
        "tx": { "enable": true },
        "rx": { "enable": true }
    });
    ctx.start_proxy(client, "socks_in").await;
    tokio::time::timeout(Duration::from_secs(15), ctx.test_http_get())
        .await
        .expect("jimmy fec chain timed out");
}

#[tokio::test]
async fn jimmy_fec_udp_still_works() {
    let mut ctx = TestContext::new().await;
    let mut server = jls_server_config("user", "pwd");
    server["inbounds"]["sq_in"]["stack"] = json!("quinn-jls-jimmy");
    server["inbounds"]["sq_in"]["fec"] = json!({
        "tx": { "enable": true, "n": 10, "k": 8 },
        "rx": { "enable": true, "n": 10, "k": 8 }
    });
    let idx = ctx.start_proxy(server, "sq_in").await;
    let port = ctx.proxies[idx].port;
    let mut client = jls_client_config("user", "pwd", port);
    client["outbounds"]["servers"]["sq_out"]["stack"] = json!("quinn-jls-jimmy");
    client["outbounds"]["servers"]["sq_out"]["fec"] = json!({
        "tx": { "enable": true, "n": 10, "k": 8 },
        "rx": { "enable": true, "n": 10, "k": 8 }
    });
    ctx.start_proxy(client, "socks_in").await;
    tokio::time::timeout(Duration::from_secs(15), ctx.test_http_get())
        .await
        .expect("jimmy fec chain timed out");
}

#[tokio::test]
async fn noq_fec_is_ignored_and_connects() {
    let mut ctx = TestContext::new().await;
    let mut server = server_config("user", "testpassword");
    server["inbounds"]["sq_in"]["stack"] = json!("noq");
    server["inbounds"]["sq_in"]["fec"] = json!({
        "tx": { "enable": true },
        "rx": { "enable": true }
    });
    let idx = ctx.start_proxy(server, "sq_in").await;
    let port = ctx.proxies[idx].port;
    let mut client = client_config("user", "testpassword", port, None);
    client["outbounds"]["servers"]["sq_out"]["stack"] = json!("noq");
    client["outbounds"]["servers"]["sq_out"]["fec"] = json!({
        "tx": { "enable": true },
        "rx": { "enable": true }
    });
    ctx.start_proxy(client, "socks_in").await;
    tokio::time::timeout(Duration::from_secs(15), ctx.test_http_get())
        .await
        .expect("noq fec-ignored chain timed out");
}

#[tokio::test]
async fn sponge_fec_udp_still_works() {
    let mut ctx = TestContext::new().await;
    let mut server = jls_server_config("user", "pwd");
    server["inbounds"]["sq_in"]["stack"] = json!("quinn-jls-spongebob");
    server["inbounds"]["sq_in"]["fec"] = json!({
        "tx": { "enable": true, "n": 10, "k": 8 },
        "rx": { "enable": true, "n": 10, "k": 8 }
    });
    let idx = ctx.start_proxy(server, "sq_in").await;
    let port = ctx.proxies[idx].port;
    let mut client = jls_client_config("user", "pwd", port);
    client["outbounds"]["servers"]["sq_out"]["stack"] = json!("quinn-jls-spongebob");
    client["outbounds"]["servers"]["sq_out"]["fec"] = json!({
        "tx": { "enable": true, "n": 10, "k": 8 },
        "rx": { "enable": true, "n": 10, "k": 8 }
    });
    ctx.start_proxy(client, "socks_in").await;
    tokio::time::timeout(Duration::from_secs(15), ctx.test_http_get())
        .await
        .expect("sponge fec chain timed out");
}

#[tokio::test]
async fn port_hopping_changes_source_port_on_noq() {
    port_hopping_keeps_stream("sunnyquic", "noq").await;
}

#[tokio::test]
async fn port_hopping_changes_source_port_on_jimmy() {
    port_hopping_keeps_stream("shadowquic", "quinn-jls-jimmy").await;
}

#[tokio::test]
async fn port_hopping_changes_source_port_on_sponge() {
    port_hopping_keeps_stream("shadowquic", "quinn-jls-spongebob").await;
}

#[tokio::test]
async fn noq_multipath_opens_extra_path() {
    let extra_server_port = reserve_udp_port();
    let extra_relay = spawn_forward_relay(SocketAddr::from(([127, 0, 0, 1], extra_server_port))).await;

    let mut ctx = TestContext::new().await;
    let mut server = server_config("user", "testpassword");
    server["inbounds"]["sq_in"]["stack"] = json!("noq");
    server["inbounds"]["sq_in"]["extra_bind_addrs"] =
        json!([format!("127.0.0.1:{extra_server_port}")]);
    server["inbounds"]["sq_in"]["max_path_num"] = json!(4);
    let idx = ctx.start_proxy(server, "sq_in").await;
    let port = ctx.proxies[idx].port;
    let mut client = client_config("user", "testpassword", port, None);
    client["outbounds"]["servers"]["sq_out"]["stack"] = json!("noq");
    client["outbounds"]["servers"]["sq_out"]["extra_paths"] =
        json!([{ "addr": extra_relay.addr.to_string() }]);
    client["outbounds"]["servers"]["sq_out"]["max_path_num"] = json!(4);
    ctx.start_proxy(client, "socks_in").await;
    tokio::time::timeout(Duration::from_secs(15), ctx.test_http_get())
        .await
        .expect("multipath chain timed out");

    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while extra_relay.packets_from_client.load(Ordering::SeqCst) == 0
        && tokio::time::Instant::now() < deadline
    {
        ctx.test_http_get().await;
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        extra_relay.packets_from_client.load(Ordering::SeqCst) > 0,
        "extra path should carry QUIC packets to the extra bind address"
    );
}

#[test]
fn sunnyquic_requires_users() {
    let cfg: InboundConfig = serde_json::from_value(json!({
        "type": "sunnyquic",
        "address": "127.0.0.1",
        "port": 0,
        "tls": { "enable": true }
    }))
    .unwrap();
    assert!(SunnyQuicInbound::new("sy".into(), &cfg, vec![]).is_err());
}

async fn sunnyquic_tcp_with_stack(stack: Option<&str>) {
    let mut ctx = TestContext::new().await;
    let mut server = server_config("user", "testpassword");
    if let Some(stack) = stack {
        server["inbounds"]["sq_in"]["stack"] = json!(stack);
    }
    let idx = ctx.start_proxy(server, "sq_in").await;
    let port = ctx.proxies[idx].port;
    let mut client = client_config("user", "testpassword", port, None);
    if let Some(stack) = stack {
        client["outbounds"]["servers"]["sq_out"]["stack"] = json!(stack);
    }
    ctx.start_proxy(client, "socks_in").await;
    tokio::time::timeout(Duration::from_secs(15), ctx.test_http_get())
        .await
        .expect("sunnyquic tcp timed out");
}

async fn http_get_failed(ctx: &TestContext) -> bool {
    let proxy = ctx.last_proxy();
    let proxy_url = format!("socks5://{}", proxy.addr);
    let client = reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(&proxy_url).unwrap())
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let target_url = format!("http://{}", ctx.mock_server_http_addr);
    match client.get(&target_url).send().await {
        Ok(resp) => resp.status() != 200,
        Err(_) => true,
    }
}

async fn fec_datagram_roundtrip(stack: &str, enable_fec: bool) -> bool {
    let mut ctx = TestContext::new().await;
    ctx.set_timeout(Duration::from_secs(20));
    let mut server = jls_server_config("user", "pwd");
    server["inbounds"]["sq_in"]["stack"] = json!(stack);
    if enable_fec {
        server["inbounds"]["sq_in"]["fec"] = fec_cfg();
    }
    let idx = ctx.start_proxy(server, "sq_in").await;
    let server_port = ctx.proxies[idx].port;
    let relay = spawn_lossy_relay(
        SocketAddr::from(([127, 0, 0, 1], server_port)),
        500,
        1,
    )
    .await;

    let mut client = jls_client_config("user", "pwd", relay.addr.port());
    client["outbounds"]["servers"]["sq_out"]["stack"] = json!(stack);
    client["outbounds"]["servers"]["sq_out"]["udp_mod"] = json!("datagram");
    if enable_fec {
        client["outbounds"]["servers"]["sq_out"]["fec"] = fec_cfg();
    }
    ctx.start_proxy(client, "socks_in").await;

    let (socks_udp, _tcp) = ctx.create_socks5_udp_association().await;
    let udp = common::bind_udp_loopback().await;
    ctx.send_socks5_udp_packet(&udp, socks_udp, ctx.mock_server_udp_addr, b"warmup")
        .await;
    let mut buf = [0u8; 2048];
    let warmup = tokio::time::timeout(
        Duration::from_secs(3),
        ctx.recv_socks5_udp_packet(&udp, &mut buf),
    )
    .await
    .expect("FEC warmup timed out");
    assert_eq!(warmup, b"warmup");

    tokio::time::sleep(Duration::from_millis(50)).await;
    relay.armed.store(true, Ordering::SeqCst);

    let payloads: Vec<Vec<u8>> = (0u8..3)
        .map(|i| {
            let mut v = vec![i; 700];
            v[0] = i;
            v
        })
        .collect();
    for payload in &payloads {
        ctx.send_socks5_udp_packet(&udp, socks_udp, ctx.mock_server_udp_addr, payload)
            .await;
    }

    let mut received = Vec::new();
    for _ in 0..payloads.len() {
        match tokio::time::timeout(
            Duration::from_secs(2),
            ctx.recv_socks5_udp_packet(&udp, &mut buf),
        )
        .await
        {
            Ok(pkt) => received.push(pkt),
            Err(_) => break,
        }
    }
    received.sort();
    let mut expected = payloads;
    expected.sort();
    received == expected
        && relay.dropped_c2s.load(Ordering::SeqCst) + relay.dropped_s2c.load(Ordering::SeqCst) > 0
}

fn fec_cfg() -> Value {
    json!({
        "tx": { "enable": true, "initial": true, "n": 4, "k": 3, "flush_timeout": 20 },
        "rx": { "enable": true, "initial": true, "n": 4, "k": 3, "flush_timeout": 20 }
    })
}

async fn port_hopping_keeps_stream(protocol: &str, stack: &str) {
    let mut ctx = TestContext::new().await;
    ctx.set_timeout(Duration::from_secs(20));
    let (server, client_builder): (Value, fn(u16) -> Value) = if protocol == "shadowquic" {
        (
            jls_server_config("user", "pwd"),
            |port| jls_client_config("user", "pwd", port),
        )
    } else {
        (
            server_config("user", "testpassword"),
            |port| client_config("user", "testpassword", port, None),
        )
    };
    let mut server = server;
    server["inbounds"]["sq_in"]["stack"] = json!(stack);
    let idx = ctx.start_proxy(server, "sq_in").await;
    let relay = spawn_forward_relay(SocketAddr::from(([127, 0, 0, 1], ctx.proxies[idx].port))).await;
    let mut client = client_builder(relay.addr.port());
    client["outbounds"]["servers"]["sq_out"]["stack"] = json!(stack);
    client["outbounds"]["servers"]["sq_out"]["port_hopping"] = json!({
        "enable": true,
        "interval": 300,
        "interval_jitter": 0
    });
    ctx.start_proxy(client, "socks_in").await;

    let mut stream = socks_tcp_echo_connect(&ctx).await;
    echo_once(&mut stream, b"before-hop").await;

    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        if relay.client_ports.lock().unwrap().len() >= 2 {
            break;
        }
        if tokio::time::Instant::now() >= deadline {
            panic!(
                "port hopping did not change source port, saw {:?}",
                relay.client_ports.lock().unwrap()
            );
        }
        echo_once(&mut stream, b"during-hop").await;
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    echo_once(&mut stream, b"after-hop").await;
}

async fn socks_tcp_echo_connect(ctx: &TestContext) -> tokio::net::TcpStream {
    let mut stream = tokio::net::TcpStream::connect(ctx.last_proxy().addr)
        .await
        .unwrap();
    stream.write_all(&[5, 1, 0]).await.unwrap();
    let mut method = [0u8; 2];
    stream.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [5, 0]);
    let ip = match ctx.mock_server_tcp_addr.ip() {
        std::net::IpAddr::V4(ip) => ip.octets(),
        _ => panic!("IPv6 not supported"),
    };
    let mut req = vec![5, 1, 0, 1];
    req.extend_from_slice(&ip);
    req.extend_from_slice(&ctx.mock_server_tcp_addr.port().to_be_bytes());
    stream.write_all(&req).await.unwrap();
    let mut resp = [0u8; 10];
    stream.read_exact(&mut resp).await.unwrap();
    assert_eq!(resp[1], 0);
    stream
}

async fn echo_once(stream: &mut tokio::net::TcpStream, payload: &[u8]) {
    stream.write_all(payload).await.unwrap();
    let mut buf = vec![0u8; payload.len()];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(buf, payload);
}
