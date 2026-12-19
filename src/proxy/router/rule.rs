use ipnet::IpNet;
use simple_dns::QTYPE;
use std::net::IpAddr;
use std::sync::Arc;
use tracing::error;

use crate::config::{NetworkType, RouterMode, RuleConfig};
use crate::dns::{AnyDNS, get_dns_by_tag};
use crate::proxy::TargetAddr;
use crate::proxy::outbound::{AnyOutbound, get_outbound_by_tag};
use crate::utils::error::Context;
use anyhow::{Result, ensure};

use super::geoip::Geoip;
use super::geoip::get_geoip_by_tag;
use super::{Metadata, SniffResult};

#[derive(Clone)]
pub enum RuleAction {
    Route(Arc<dyn AnyOutbound>),
}

pub struct Rule {
    pub mode: Option<Vec<RouterMode>>,
    pub domain: Option<Vec<String>>,
    pub domain_suffix: Option<Vec<String>>,
    pub inbounds_tag: Option<Vec<String>>,
    users: Vec<String>,
    pub source_ip_cidr: Vec<IpNet>,
    pub ip_cidr: Option<Vec<IpNet>>,
    pub port: Option<Vec<u16>>,
    pub port_range: Option<Vec<(u16, u16)>>,
    pub network: Option<Vec<NetworkType>>,
    pub protocol: Option<Vec<String>>,
    pub query_type: Option<Vec<QTYPE>>,

    pub dns: Option<Arc<dyn AnyDNS>>,
    pub geoip: Vec<Arc<Geoip>>,
    pub reverse: Option<Arc<dyn AnyDNS>>,
    pub outbound: Arc<dyn AnyOutbound>,
}

fn parse_cidrs(values: Option<&[String]>, field: &str) -> Result<Option<Vec<IpNet>>> {
    values
        .map(|values| {
            values
                .iter()
                .map(|value| {
                    value
                        .parse::<IpNet>()
                        .with_context(|| format!("Invalid {field} CIDR: {value}"))
                })
                .collect()
        })
        .transpose()
}

impl Rule {
    pub fn new(cfg: &RuleConfig) -> Result<Self> {
        let network = cfg
            .network
            .as_ref()
            .map(|net_list| {
                net_list
                    .iter()
                    .map(|t| match t.to_uppercase().as_str() {
                        "TCP" => Ok(NetworkType::Tcp),
                        "UDP" => Ok(NetworkType::Udp),
                        _ => Err(anyhow::anyhow!("Unsupported NetworkType: {}", t)),
                    })
                    .collect::<Result<Vec<_>>>()
                    .context("Failed to parse network types")
            })
            .transpose()?;

        let mode = cfg
            .mode
            .as_ref()
            .map(|mode_list| {
                mode_list
                    .iter()
                    .map(|t| match t.to_lowercase().as_str() {
                        "rule" => Ok(RouterMode::Rule),
                        "proxy" => Ok(RouterMode::Proxy),
                        "direct" => Ok(RouterMode::Direct),
                        _ => Err(anyhow::anyhow!("Unsupported RouterMode: {}", t)),
                    })
                    .collect::<Result<Vec<_>>>()
                    .context("Failed to parse router modes")
            })
            .transpose()?;

        let mut users = cfg.users.clone().unwrap_or_default();
        users.sort_unstable();
        users.dedup();

        let source_ip_cidr =
            parse_cidrs(cfg.source_ip_cidr.as_deref(), "source_ip_cidr")?.unwrap_or_default();
        let ip_cidr = parse_cidrs(cfg.ip_cidr.as_deref(), "ip_cidr")?;

        let port_range = cfg
            .port_range
            .as_ref()
            .map(|ranges| {
                ranges
                    .iter()
                    .map(|s| {
                        if let Some((start_s, end_s)) = s.split_once('-') {
                            let start = start_s
                                .trim()
                                .parse::<u16>()
                                .with_context(|| format!("Invalid start port in '{}'", s))?;
                            let end = end_s
                                .trim()
                                .parse::<u16>()
                                .with_context(|| format!("Invalid end port in '{}'", s))?;
                            ensure!(start <= end, "Port range start > end: {}", s);
                            Ok((start, end))
                        } else {
                            let port = s
                                .trim()
                                .parse::<u16>()
                                .with_context(|| format!("Invalid port in '{}'", s))?;
                            Ok((port, port))
                        }
                    })
                    .collect::<Result<Vec<_>>>()
                    .context("Failed to parse port ranges")
            })
            .transpose()?;

        let query_type = cfg
            .query_type
            .as_ref()
            .filter(|types| !types.is_empty())
            .map(|types| {
                types
                    .iter()
                    .map(|t| match t.to_uppercase().as_str() {
                        "A" => Ok(simple_dns::QTYPE::TYPE(simple_dns::TYPE::A)),
                        "AAAA" => Ok(simple_dns::QTYPE::TYPE(simple_dns::TYPE::AAAA)),
                        _ => Err(anyhow::anyhow!("Unsupported DNS query type: {}", t)),
                    })
                    .collect::<anyhow::Result<Vec<_>>>()
                    .context("Failed to parse DNS query types")
            })
            .transpose()?;

        let reverse = cfg
            .reverse
            .as_ref()
            .map(|tag| get_dns_by_tag(tag))
            .transpose()?;
        let dns = cfg
            .dns
            .as_ref()
            .map(|tag| get_dns_by_tag(tag))
            .transpose()?;

        let port = cfg.port.as_ref().filter(|v| !v.is_empty()).cloned();
        let domain = cfg.domain.as_ref().filter(|v| !v.is_empty()).cloned();
        let inbounds_tag = cfg.inbounds.as_ref().filter(|v| !v.is_empty()).cloned();
        let domain_suffix = cfg
            .domain_suffix
            .as_ref()
            .filter(|v| !v.is_empty())
            .cloned();
        let protocol = cfg.protocol.as_ref().filter(|v| !v.is_empty()).cloned();

        let outbound_tag = cfg
            .outbound
            .as_ref()
            .context("require outbound in rule config")?;
        let outbound = get_outbound_by_tag(outbound_tag)
            .with_context(|| format!("rule references unknown outbound '{}'", outbound_tag))?;

        // 9. GeoIP: resolve tags once at startup so unknown tags fail early
        // and per-match map lookups are avoided at runtime.
        let geoip = cfg
            .geoip
            .as_ref()
            .filter(|v| !v.is_empty())
            .map(|tags| {
                tags.iter()
                    .map(|t| {
                        get_geoip_by_tag(t)
                            .with_context(|| format!("rule references unknown geoip '{}'", t))
                    })
                    .collect::<Result<Vec<_>>>()
            })
            .transpose()?
            .unwrap_or_default();

        Ok(Self {
            mode,
            outbound,
            domain,
            domain_suffix,
            inbounds_tag,
            geoip,
            users,
            source_ip_cidr,
            ip_cidr,
            port,
            port_range,
            network,
            protocol,
            query_type,
            dns,
            reverse,
        })
    }

    pub fn matches_source(&self, source_ip: Option<IpAddr>) -> bool {
        self.source_ip_cidr.is_empty()
            || source_ip.is_some_and(|ip| self.source_ip_cidr.iter().any(|net| net.contains(&ip)))
    }

    fn matches_user(&self, metadata: &Metadata<'_>) -> bool {
        if self.users.is_empty() {
            return true;
        }
        let Some(name) = metadata.username() else {
            return false;
        };
        // The authenticated name is the prefix, so only the first rule entry >= name can start a matching range.
        let first = self.users.partition_point(|entry| entry.as_str() < name);
        self.users
            .get(first)
            .is_some_and(|entry| entry.starts_with(name))
    }

    pub(super) fn matches_metadata(&self, metadata: &Metadata<'_>, mode: RouterMode) -> bool {
        self.mode
            .as_ref()
            .is_none_or(|modes| modes.is_empty() || modes.contains(&mode))
            && self
                .inbounds_tag
                .as_ref()
                .is_none_or(|tags| tags.iter().any(|tag| tag == metadata.inbound_tag))
            && self
                .network
                .as_ref()
                .is_none_or(|nets| nets.is_empty() || nets.contains(&metadata.network))
            && self.matches_user(metadata)
            && self.matches_source(metadata.source_ip())
    }

    pub(super) async fn matches_target(
        &self,
        target: &TargetAddr,
        sniffed: &SniffResult,
    ) -> (bool, Option<TargetAddr>) {
        if let Some(protocols) = &self.protocol {
            if !protocols.is_empty() {
                if let Some(ctx_proto) = sniffed.protocol {
                    if !protocols.iter().any(|p| p == ctx_proto) {
                        return (false, None);
                    }
                } else {
                    return (false, None);
                }
            }
        }

        let has_port_rules = self.port.as_ref().map_or(false, |v| !v.is_empty())
            || self.port_range.as_ref().map_or(false, |v| !v.is_empty());

        if has_port_rules {
            let port = target.port();
            let mut port_match = false;

            if let Some(ports) = &self.port {
                if ports.contains(&port) {
                    port_match = true;
                }
            }

            if !port_match {
                if let Some(ranges) = &self.port_range {
                    for (start, end) in ranges {
                        if port >= *start && port <= *end {
                            port_match = true;
                            break;
                        }
                    }
                }
            }

            if !port_match {
                return (false, None);
            }
        }

        let has_domain_rules = self.domain.as_ref().map_or(false, |v| !v.is_empty())
            || self.domain_suffix.as_ref().map_or(false, |v| !v.is_empty());

        if has_domain_rules {
            if let TargetAddr::Domain(domain, _) = target {
                let mut matched = false;

                if let Some(domains) = &self.domain {
                    matched = domains.iter().any(|d| domain.eq_ignore_ascii_case(d));
                }

                if !matched {
                    if let Some(domain_suffixes) = &self.domain_suffix {
                        matched = domain_suffixes
                            .iter()
                            .any(|suffix| domain_matches_suffix(domain, suffix));
                    }
                }

                if !matched {
                    return (false, None);
                }
            } else {
                return (false, None);
            }
        }

        if let Some(types) = &self.query_type {
            if let Some(qtype) = sniffed.query_type {
                if !types.contains(&qtype) {
                    return (false, None);
                }
            } else {
                return (false, None);
            }
        }

        if let Some(ip_cidrs) = &self.ip_cidr {
            if !ip_cidrs.is_empty() {
                if let TargetAddr::Ip(socket_addr) = target {
                    if !ip_cidrs.iter().any(|cidr| cidr.contains(&socket_addr.ip())) {
                        return (false, None);
                    }
                } else {
                    return (false, None);
                }
            }
        }

        if let Some(reverse_dns) = &self.reverse {
            if let TargetAddr::Ip(socket_addr) = target {
                match reverse_dns.reverse(&socket_addr.ip()).await {
                    Some(domain) => {
                        return (true, Some(TargetAddr::Domain(domain, socket_addr.port())));
                    }
                    None => {
                        return (false, None);
                    }
                };
            } else {
                return (false, None);
            }
        }

        if !self.geoip.is_empty() {
            let mut is_matched = false;
            for geoip in self.geoip.iter() {
                match geoip.lookup(target).await {
                    Ok(true) => {
                        is_matched = true;
                        break;
                    }
                    Ok(false) => {}
                    Err(e) => error!("geoip lookup failed for {:?}: {:?}", geoip.tag, e),
                }
            }
            if !is_matched {
                return (false, None);
            }
        }

        (true, None)
    }
}

/// Case-insensitive suffix match with a `.` boundary so that
/// suffix `example.com` does not match `badexample.com`, but matches
/// `example.com` itself and any `*.example.com`.
fn domain_matches_suffix(domain: &str, suffix: &str) -> bool {
    let domain = domain.as_bytes();
    let suffix = suffix.as_bytes();
    if suffix.is_empty() || domain.len() < suffix.len() {
        return false;
    }
    let start = domain.len() - suffix.len();
    domain[start..].eq_ignore_ascii_case(suffix) && (start == 0 || domain[start - 1] == b'.')
}

#[cfg(test)]
mod tests {
    use super::domain_matches_suffix;

    #[test]
    fn suffix_match_respects_dot_boundary() {
        let s = "example.com";
        assert!(domain_matches_suffix("example.com", s));
        assert!(domain_matches_suffix("www.example.com", s));
        assert!(domain_matches_suffix("a.b.example.com", s));
        assert!(!domain_matches_suffix("badexample.com", s));
        assert!(!domain_matches_suffix("example.com.evil", s));
    }

    #[test]
    fn suffix_match_is_case_insensitive() {
        assert!(domain_matches_suffix("WWW.EXAMPLE.COM", "example.com"));
        assert!(domain_matches_suffix("www.example.com", "EXAMPLE.COM"));
        assert!(domain_matches_suffix("Example.com", "example.com"));
    }
}
