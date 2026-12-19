use quicproxy::config::{Config, NetworkType, RuleConfig};
use quicproxy::proxy::TargetAddr;
use quicproxy::proxy::outbound::init_outbounds;
use quicproxy::proxy::router::{Metadata, Router, Rule};
use serde_json::json;
use simple_dns::{QTYPE, TYPE};

#[tokio::test]
async fn source_rules_select_outbounds_in_order() {
    let config: Config = serde_json::from_value(json!({
        "outbounds": {
            "final_outbound": "default",
            "servers": {
                "default": {"type": "direct"},
                "device": {"type": "direct"},
                "subnet": {"type": "direct"}
            }
        },
        "router": {"rules": [
            {"source_ip_cidr": ["192.168.1.10/32"], "ip_cidr": ["203.0.113.0/24"], "outbound": "device"},
            {"source_ip_cidr": ["192.168.1.0/24", "2001:db8::/64"], "outbound": "subnet"},
            {"source_ip_cidr": [], "port": [443], "outbound": "default"},
            {"source_ip_cidr": ["198.51.100.0/24"], "network": ["udp"], "inbounds": ["tun"],
             "protocol": ["dns"], "query_type": ["A"], "domain": ["example.org"], "outbound": "device"}
        ]}
    })).unwrap();
    init_outbounds(&config).unwrap();
    let router = Router::new(&config).unwrap();
    check_dns_routing(&router).await;
    for network in [NetworkType::Tcp, NetworkType::Udp] {
        for (source, destination, tag, index) in [
            (Some("192.168.1.10"), "203.0.113.1:443", "device", Some(0)),
            (Some("192.168.1.10"), "198.51.100.1:443", "subnet", Some(1)),
            (Some("192.168.1.11"), "203.0.113.1:443", "subnet", Some(1)),
            (
                Some("2001:db8::1"),
                "[2001:db8:1::1]:443",
                "subnet",
                Some(1),
            ),
            (Some("192.168.2.10"), "203.0.113.1:443", "default", Some(2)),
            (None, "203.0.113.1:443", "default", Some(2)),
            (None, "203.0.113.1:80", "default", None),
        ] {
            let target = TargetAddr::Ip(destination.parse().unwrap());
            let source = source
                .map(|ip| TargetAddr::Ip(std::net::SocketAddr::new(ip.parse().unwrap(), 12345)));
            let unknown = TargetAddr::Domain("client.invalid".into(), 12345);
            let metadata = match (&network, &source) {
                (NetworkType::Tcp, Some(addr)) => Metadata::tcp(&target, "tun").with_source(addr),
                (NetworkType::Tcp, None) => Metadata::tcp(&target, "tun"),
                (NetworkType::Udp, addr) => {
                    Metadata::udp(addr.as_ref().unwrap_or(&unknown), &target, "tun")
                }
            };
            let decision = router.select_out(&metadata, None).await;
            assert_eq!(
                (decision.outbound.tag(), decision.matched_rule_index),
                (tag, index)
            );
            assert_eq!(decision.final_target, target);
        }
    }
}

async fn check_dns_routing(router: &Router) {
    let target = TargetAddr::Ip("192.0.2.1:53".parse().unwrap());
    let source = TargetAddr::Ip("198.51.100.2:53000".parse().unwrap());
    let metadata = Metadata::udp(&source, &target, "tun");
    let query = quicproxy::dns::build_dns_query_packet("example.org", QTYPE::TYPE(TYPE::A))
        .unwrap()
        .build_bytes_vec()
        .unwrap();
    let decision = router.select_out(&metadata, Some(&query)).await;
    assert_eq!(decision.matched_rule_index, Some(3));
    assert_eq!(
        decision.final_target,
        TargetAddr::Domain("example.org".into(), 53)
    );
    assert_eq!(metadata.target, &target);
    assert!(!decision.is_fakeip);

    let other = TargetAddr::Ip("192.0.2.2:53000".parse().unwrap());
    let skipped = router
        .select_out(&Metadata::udp(&other, &target, "tun"), Some(&query))
        .await;
    assert_eq!(skipped.matched_rule_index, None);
    assert_eq!(skipped.final_target, target);
    for unmatched in [
        Metadata::tcp(&target, "tun").with_source(&source),
        Metadata::udp(&source, &target, "other"),
    ] {
        assert_eq!(
            router
                .select_out(&unmatched, Some(&query))
                .await
                .matched_rule_index,
            None
        );
    }
}

#[test]
fn invalid_source_cidr_is_rejected() {
    let config: RuleConfig = serde_json::from_value(json!({
        "source_ip_cidr": ["192.168.1.1/33"], "outbound": "default"
    }))
    .unwrap();
    let error = Rule::new(&config).err().unwrap().to_string();
    assert!(error.contains("source_ip_cidr") && error.contains("192.168.1.1/33"));
}
