use crate::config::NetworkType;
use crate::proxy::observe::UserAccount;
use crate::proxy::outbound::AnyOutbound;
use crate::proxy::{SourceAddr, TargetAddr};
use simple_dns::QTYPE;
use std::net::IpAddr;
use std::sync::Arc;
use tokio::sync::Notify;

pub struct Metadata<'a> {
    pub network: NetworkType,
    pub source: Option<&'a SourceAddr>,
    pub target: &'a TargetAddr,
    pub inbound_tag: &'a str,
    pub user: Option<UserAccount>,
    pub stop_notify: Option<Arc<Notify>>,
}

impl<'a> Metadata<'a> {
    pub fn tcp(target: &'a TargetAddr, inbound_tag: &'a str) -> Self {
        Self {
            network: NetworkType::Tcp,
            source: None,
            target,
            inbound_tag,
            user: None,
            stop_notify: None,
        }
    }

    pub fn udp(source: &'a SourceAddr, target: &'a TargetAddr, inbound_tag: &'a str) -> Self {
        Self {
            network: NetworkType::Udp,
            source: Some(source),
            target,
            inbound_tag,
            user: None,
            stop_notify: None,
        }
    }

    pub fn with_source(mut self, source: &'a SourceAddr) -> Self {
        self.source = Some(source);
        self
    }

    pub fn with_user(mut self, user: Option<UserAccount>) -> Self {
        self.user = user;
        self
    }

    pub fn with_stop_notify(mut self, notify: Arc<Notify>) -> Self {
        self.stop_notify = Some(notify);
        self
    }

    pub fn username(&self) -> Option<&str> {
        self.user
            .as_ref()
            .map(|u| u.username.as_ref())
            .filter(|name| !name.is_empty())
    }

    pub fn source_ip(&self) -> Option<IpAddr> {
        match self.source? {
            SourceAddr::Ip(addr) => Some(addr.ip()),
            SourceAddr::Domain(..) => None,
        }
    }
}

pub struct RouteDecision {
    pub outbound: Arc<dyn AnyOutbound>,
    pub final_target: TargetAddr,
    pub matched_rule_index: Option<usize>,
    pub is_fakeip: bool,
}

#[derive(Default)]
pub struct SniffResult {
    pub protocol: Option<&'static str>,
    pub query_type: Option<QTYPE>,
    pub target_override: Option<TargetAddr>,
}
