use std::sync::Arc;

use crate::config::OutboundConfig;
use crate::proxy::outbound::AnyOutbound;
use crate::proxy::outbound::squic::SquicOutbound;
use crate::proxy::squic_bridge::SquicProtocol;

pub struct SunnyQuicOutbound;

impl SunnyQuicOutbound {
    pub fn new(tag: String, cfg: &OutboundConfig) -> anyhow::Result<Arc<dyn AnyOutbound>> {
        SquicOutbound::new(tag, cfg, SquicProtocol::SunnyQuic)
    }
}
