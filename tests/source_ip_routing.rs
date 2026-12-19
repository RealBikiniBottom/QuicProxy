use quicproxy::config::{Config, NetworkType, RuleConfig};
use quicproxy::proxy::TargetAddr;
use quicproxy::proxy::outbound::init_outbounds;
use quicproxy::proxy::router::{Router, Rule};
use serde_json::json;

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
            {"source_ip_cidr": [], "port": [443], "outbound": "default"}
        ]}
    })).unwrap();
    init_outbounds(&config).unwrap();
    let router = Router::new(&config).unwrap();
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
            let (outbound, routed, matched, _) = router
                .select_out_from(
                    &target,
                    "tun",
                    Some(network.clone()),
                    None,
                    source.map(|ip| ip.parse().unwrap()),
                )
                .await;
            assert_eq!((outbound.tag(), matched), (tag, index));
            assert_eq!(routed, target);
        }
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
