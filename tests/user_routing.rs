use quicproxy::config::{AuthUser, Config};
use quicproxy::proxy::TargetAddr;
use quicproxy::proxy::inbound::{
    http,
    socks5::{self, Socks5Handler},
};
use quicproxy::proxy::observe::UserAccount;
use quicproxy::proxy::outbound::init_outbounds;
use quicproxy::proxy::router::{Metadata, Router};
use serde_json::json;
use std::sync::Arc;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};

#[tokio::test]
async fn authenticated_name_is_the_prefix_of_a_rule_entry() {
    let config: Config = serde_json::from_value(json!({
        "outbounds": {
            "final_outbound": "default",
            "servers": {
                "default": {"type":"direct"},
                "first": {"type":"direct"},
                "second": {"type":"direct"}
            }
        },
        "router": {"rules":[
            {"users":["vip001","abcd","abcd","中文名"], "inbounds":["mix"], "source_ip_cidr":["192.0.2.0/24"], "outbound":"first"},
            {"user":"abcx", "network":["tcp"], "outbound":"second"},
            {"users":[], "outbound":"default"}
        ]}
    })).unwrap();
    init_outbounds(&config).unwrap();
    let router = Router::new(&config).unwrap();
    let source = TargetAddr::Ip("192.0.2.1:5000".parse().unwrap());
    let target = TargetAddr::Ip("198.51.100.1:443".parse().unwrap());
    for (username, expected) in [
        (Some("abc"), "first"),
        (Some("abcd"), "first"),
        (Some("a"), "first"),
        (Some("vip"), "first"),
        (Some("中文"), "first"),
        (Some("abcde"), "default"),
        (Some("bcd"), "default"),
        (Some("ABC"), "default"),
        (Some(""), "default"),
        (None, "default"),
    ] {
        for meta in [
            Metadata::tcp(&target, "mix").with_source(&source),
            Metadata::udp(&source, &target, "mix"),
        ] {
            let meta = meta.with_user(username.map(UserAccount::new));
            let decision = router.select_out(&meta, None).await;
            assert_eq!(decision.outbound.tag(), expected, "{username:?}");
            assert_eq!(
                decision.matched_rule_index,
                Some(if expected == "first" { 0 } else { 2 })
            );
        }
    }
    for (meta, expected) in [
        (
            Metadata::tcp(&target, "other").with_source(&source),
            "second",
        ),
        (Metadata::tcp(&target, "mix"), "second"),
        (Metadata::udp(&source, &target, "other"), "default"),
    ] {
        let meta = meta.with_user(Some(UserAccount::new("abc")));
        assert_eq!(
            router.select_out(&meta, None).await.outbound.tag(),
            expected
        );
    }
}

fn accounts() -> Arc<[AuthUser]> {
    Arc::new([AuthUser {
        username: "abc".into(),
        password: "pw".into(),
    }])
}

#[tokio::test]
async fn http_only_forwards_authenticated_identity() {
    for users in [Some(accounts()), None] {
        let (mut client, server) = tokio::io::duplex(512);
        client
            .write_all(
                b"CONNECT example.org:443 HTTP/1.1\r\nProxy-Authorization: Basic YWJjOnB3\r\n\r\n",
            )
            .await
            .unwrap();
        let handler = http::handle_client(server, users.clone())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            handler.user.as_ref().map(|u| u.username.as_ref()),
            users.as_ref().map(|_| "abc")
        );
    }
}

#[tokio::test]
async fn socks5_propagates_user_for_connect_and_udp_associate() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    for command in [1, 3] {
        let mut client = TcpStream::connect(addr).await.unwrap();
        let (stream, peer) = listener.accept().await.unwrap();
        client
            .write_all(&[
                5, 1, 2, 1, 3, b'a', b'b', b'c', 2, b'p', b'w', 5, command, 0, 1, 127, 0, 0, 1, 0,
                80,
            ])
            .await
            .unwrap();
        let handler = socks5::handle_client(stream, peer, Some(addr), Some(accounts()))
            .await
            .unwrap()
            .unwrap();
        let account = match (command, handler) {
            (1, Socks5Handler::Stream(_, _, user)) | (3, Socks5Handler::Packet(_, _, _, user)) => {
                user
            }
            _ => panic!("Unexpected SOCKS5 command"),
        };
        assert_eq!(account.unwrap().username.as_ref(), "abc");
    }
}
