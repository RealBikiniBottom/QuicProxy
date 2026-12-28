use std::sync::Arc;

use crate::config::{AuthUser, InboundConfig};
use crate::proxy::inbound::AnyInbound;
use crate::proxy::inbound::squic::SquicInbound;
use crate::proxy::squic_bridge::SquicProtocol;

pub struct ShadowQuicInbound;

impl ShadowQuicInbound {
    pub fn new(
        tag: String,
        cfg: &InboundConfig,
        users: Vec<AuthUser>,
    ) -> anyhow::Result<Arc<dyn AnyInbound>> {
        Ok(Arc::new(SquicInbound::new(
            tag,
            cfg,
            users,
            SquicProtocol::ShadowQuic,
        )?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::InboundConfig;

    fn test_inbound(users: Vec<AuthUser>) -> Arc<dyn AnyInbound> {
        let cfg: InboundConfig = serde_json5::from_str(
            r#"{ type: "shadowquic", address: "127.0.0.1", port: 0, tls: { enable_jls: true, jls_username: "seed", jls_password: "pw", sni: "localhost" } }"#,
        )
        .unwrap();
        ShadowQuicInbound::new("sq_in".to_string(), &cfg, users).unwrap()
    }

    #[tokio::test]
    async fn add_user_appends_and_updates() {
        let inbound = test_inbound(vec![AuthUser {
            username: "seed".to_string(),
            password: "pw".to_string(),
        }]);
        inbound
            .add_user(&AuthUser {
                username: "alice".to_string(),
                password: "a1".to_string(),
            })
            .await
            .unwrap();
        inbound
            .add_user(&AuthUser {
                username: "alice".to_string(),
                password: "a2".to_string(),
            })
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn remove_user_drops_only_the_target() {
        let inbound = test_inbound(vec![
            AuthUser {
                username: "seed".to_string(),
                password: "pw".to_string(),
            },
            AuthUser {
                username: "alice".to_string(),
                password: "a1".to_string(),
            },
        ]);
        inbound.remove_user("alice").await.unwrap();
    }

    #[test]
    fn share_link_includes_negotiated_fec() {
        let cfg: InboundConfig = serde_json5::from_str(
            r#"{
                type: "shadowquic",
                address: "127.0.0.1",
                port: 443,
                fec: { tx: { enable: true, n: 10, k: 8 }, rx: { enable: true, n: 10, k: 8 } },
                tls: { enable_jls: true, jls_username: "seed", jls_password: "pw", sni: "localhost", zero_rtt: true }
            }"#,
        )
        .unwrap();
        let inbound = ShadowQuicInbound::new(
            "sq_in".to_string(),
            &cfg,
            vec![AuthUser {
                username: "alice".to_string(),
                password: "secret".to_string(),
            }],
        )
        .unwrap();
        let links = inbound.build_sub_link(
            "1.2.3.4",
            &AuthUser {
                username: "alice".to_string(),
                password: "secret".to_string(),
            },
            "Node-IPv4",
        );
        assert_eq!(links.len(), 1);
        let link = &links[0];
        assert!(link.starts_with("sq://alice:secret@1.2.3.4:443?"), "{link}");
        assert!(link.contains("sni=localhost"), "{link}");
        assert!(link.contains("zero_rtt=true"), "{link}");
        assert!(link.contains("mtu=1400"), "{link}");
        assert!(link.contains("fec=true"), "{link}");
        assert!(link.contains("fec_n=10"), "{link}");
        assert!(link.contains("fec_k=8"), "{link}");
        assert!(link.ends_with("#Node-IPv4"), "{link}");
    }

    #[test]
    fn share_link_omits_fec_when_disabled() {
        let inbound = test_inbound(vec![AuthUser {
            username: "alice".to_string(),
            password: "secret".to_string(),
        }]);
        let links = inbound.build_sub_link(
            "1.2.3.4",
            &AuthUser {
                username: "alice".to_string(),
                password: "secret".to_string(),
            },
            "Node-IPv4",
        );
        assert_eq!(links.len(), 1);
        assert!(!links[0].contains("fec="), "{}", links[0]);
    }

    #[test]
    fn rejects_non_jls_shadowquic() {
        let cfg: InboundConfig = serde_json5::from_str(
            r#"{ type: "shadowquic", address: "127.0.0.1", port: 0, username: "seed", password: "pw", tls: { enable: true } }"#,
        )
        .unwrap();
        assert!(ShadowQuicInbound::new("sq_in".to_string(), &cfg, vec![]).is_err());
    }
}
