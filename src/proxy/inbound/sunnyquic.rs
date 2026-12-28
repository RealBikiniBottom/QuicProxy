use std::sync::Arc;

use crate::config::{AuthUser, InboundConfig};
use crate::proxy::inbound::AnyInbound;
use crate::proxy::inbound::squic::SquicInbound;
use crate::proxy::squic_bridge::SquicProtocol;

pub struct SunnyQuicInbound;

impl SunnyQuicInbound {
    pub fn new(
        tag: String,
        cfg: &InboundConfig,
        users: Vec<AuthUser>,
    ) -> anyhow::Result<Arc<dyn AnyInbound>> {
        Ok(Arc::new(SquicInbound::new(
            tag,
            cfg,
            users,
            SquicProtocol::SunnyQuic,
        )?))
    }
}
