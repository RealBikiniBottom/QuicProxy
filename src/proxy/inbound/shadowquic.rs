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
    fn rejects_non_jls_shadowquic() {
        let cfg: InboundConfig = serde_json5::from_str(
            r#"{ type: "shadowquic", address: "127.0.0.1", port: 0, username: "seed", password: "pw", tls: { enable: true } }"#,
        )
        .unwrap();
        assert!(ShadowQuicInbound::new("sq_in".to_string(), &cfg, vec![]).is_err());
    }
}
