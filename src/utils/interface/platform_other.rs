use super::InterfaceInfo;
use anyhow::{Result, bail};
use std::net::IpAddr;

pub(super) struct ListContext;

#[allow(dead_code)]
impl ListContext {
    pub(super) fn new() -> Self {
        Self
    }
}

#[allow(dead_code)]
pub(super) fn enhance_interface(
    _ctx: &ListContext,
    _iface_name: &str,
    _friendly_name: &mut Option<String>,
    _gateway: &mut Option<String>,
) {
}

pub(super) fn set_dns(_iface: &InterfaceInfo, _dns: &[IpAddr]) -> Result<()> {
    bail!("Platform not supported")
}

pub(super) fn restore_dns(_iface: &InterfaceInfo) -> Result<()> {
    bail!("Platform not supported")
}
