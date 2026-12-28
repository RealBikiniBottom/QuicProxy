use crate::utils::error::Context;
use anyhow::bail;
use hashbrown::HashMap;
use serde::{Deserialize, Serialize};
use serde_json;
use serde_json5;
use std::fs::File;
use std::io::Read;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;
use tracing::info;

use crate::proxy::TargetAddr;

const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
/// RFC 8305 "Connection Attempt Delay".
const DEFAULT_ATTEMPT_DELAY: Duration = Duration::from_millis(250);

fn duration_from_secs_or(value: Option<u64>, default: Duration) -> Duration {
    value.map(Duration::from_secs).unwrap_or(default)
}

fn required_endpoint<'a>(
    address: &'a Option<String>,
    port: Option<u16>,
    bound: &str,
) -> anyhow::Result<(&'a str, u16)> {
    let address = address
        .as_deref()
        .with_context(|| format!("{bound} requires address"))?;
    let port = port.with_context(|| format!("{bound} requires port"))?;
    Ok((address, port))
}

fn required_credentials<'a>(
    username: &'a Option<String>,
    password: &'a Option<String>,
    bound: &str,
) -> anyhow::Result<(&'a str, &'a str)> {
    let username = username
        .as_deref()
        .with_context(|| format!("{bound} requires username"))?;
    let password = password
        .as_deref()
        .with_context(|| format!("{bound} requires password"))?;
    Ok((username, password))
}

#[derive(Debug, Deserialize, Clone)]
pub struct CacheConfig {
    /// redb database file path. Required: hot data lives in redb's built-in page cache.
    pub path: Option<String>,
    /// redb page cache budget in MB.
    #[serde(default = "default_memory_size_mb")]
    pub memory_size_mb: usize,
}

fn default_memory_size_mb() -> usize {
    crate::cache::DEFAULT_MEMORY_SIZE_MB
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            path: None,
            memory_size_mb: default_memory_size_mb(),
        }
    }
}

#[derive(Debug, Deserialize, Clone, PartialEq, Eq, Serialize)]
pub struct AuthUser {
    pub username: String,
    pub password: String,
}

#[derive(Debug, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub inbounds: HashMap<String, InboundConfig>,
    pub outbounds: Outbounds,
    pub router: RouterConfig,
    #[serde(default)]
    pub dns: DnsConfig,
    #[serde(default)]
    pub cache: HashMap<String, CacheConfig>,
    pub observe: Option<ObserveConfig>,
    pub ntp: Option<NtpConfig>,
    #[serde(default = "default_log_config")]
    pub log: LogConfig,
    pub api: Option<ApiConfig>,
    /// Settings used by the core API to render subscription links for clients.
    pub subscription: Option<SubscriptionConfig>,
    /// Users applied to every inbound that supports user management.
    #[serde(default)]
    pub users: Vec<AuthUser>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct SubscriptionConfig {
    /// Public host(s) advertised in generated node links. Accepts either a
    /// single string or an array, e.g. `"1.2.3.4"` or
    /// `["2001:db8::1", "1.2.3.4"]`.
    pub host: SubscriptionHost,
    /// Optional base name prefixed to every generated node.
    pub name: Option<String>,
    /// `profile-update-interval` header value, in hours.
    pub update_interval: Option<u64>,
    /// `profile-web-page-url` header value.
    pub web_page_url: Option<String>,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(untagged)]
pub enum SubscriptionHost {
    Single(String),
    Multiple(Vec<String>),
}

impl SubscriptionConfig {
    /// Non-empty hosts with IPv6 entries first so v6 nodes lead the
    /// subscription body.
    pub fn hosts(&self) -> Vec<String> {
        let raw = match &self.host {
            SubscriptionHost::Single(host) => vec![host.clone()],
            SubscriptionHost::Multiple(hosts) => hosts.clone(),
        };
        let mut hosts: Vec<String> = raw
            .into_iter()
            .map(|h| h.trim().to_string())
            .filter(|h| !h.is_empty())
            .collect();
        hosts.sort_by_key(|h| !h.contains(':'));
        hosts
    }
}

#[derive(Debug, Deserialize, Clone)]
pub struct ApiConfig {
    pub address: String,
    pub port: u16,
    pub password: String,
    /// Optional web state file shared across browsers and tabs.
    #[serde(default)]
    pub persist_path: Option<String>,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(untagged)]
pub enum LogConfig {
    Level(String),
    Detailed {
        #[serde(default = "default_true")]
        enable: bool,
        level: String,
        path: Option<String>,
        #[serde(default = "default_true")]
        color: bool,
        #[serde(default = "default_true")]
        stdout: bool,
        #[serde(default = "default_log_max_size")]
        max_size: Option<u64>,
        #[serde(default = "default_backtrace")]
        backtrace: BacktraceMode,
    },
}

#[derive(Debug, Deserialize, Clone)]
#[serde(rename_all = "lowercase")]
pub enum BacktraceMode {
    Off,
    On,
    Full,
}

impl BacktraceMode {
    pub fn as_env_value(&self) -> &str {
        match self {
            BacktraceMode::Off => "0",
            BacktraceMode::On => "1",
            BacktraceMode::Full => "full",
        }
    }
}

fn default_backtrace() -> BacktraceMode {
    // Release builds on Windows/iOS carry no symbols, so captured frames are
    // all `<unknown>`; errors carry `[file:line]` via utils::error instead.
    BacktraceMode::Off
}

fn default_log_max_size() -> Option<u64> {
    Some(10 * 1024 * 1024)
}

impl Default for LogConfig {
    fn default() -> Self {
        LogConfig::Level("info".to_string())
    }
}

fn default_true() -> bool {
    true
}

fn default_mtu() -> u16 {
    1400
}

fn default_false() -> bool {
    false
}

fn default_log_config() -> LogConfig {
    LogConfig::default()
}

impl Config {
    pub fn load(path: Option<PathBuf>) -> anyhow::Result<Self> {
        let config_path = match path {
            Some(p) => p,
            None => PathBuf::from("config.json"),
        };
        if !config_path.exists() {
            bail!("configuration file not found: {:?}", config_path);
        }

        let mut file = File::open(&config_path)
            .with_context(|| format!("cannot open configuration file {:?}", config_path))?;
        let mut raw = String::new();
        file.read_to_string(&mut raw)
            .with_context(|| format!("cannot read configuration file {:?}", config_path))?;

        let value: serde_json::Value = serde_json5::from_str(&raw)
            .with_context(|| format!("JSON5 parse error in {:?}", config_path))?;

        let normalized = serde_json::to_string(&value)
            .with_context(|| format!("cannot normalize JSON in {:?}", config_path))?;

        let mut deserializer = serde_json::Deserializer::from_str(&normalized);
        let config: Config = serde_path_to_error::deserialize(&mut deserializer).map_err(|e| {
            anyhow::anyhow!(
                "configuration schema error in {:?}:\n  -> {}: {}",
                config_path,
                e.path(),
                e.inner()
            )
        })?;

        info!("Successfully loaded config from {:?}", config_path);
        Ok(config)
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            inbounds: HashMap::new(),
            outbounds: Outbounds::default(),
            router: RouterConfig::default(),
            dns: DnsConfig::default(),
            cache: HashMap::new(),
            observe: None,
            ntp: None,
            log: LogConfig::default(),
            api: None,
            subscription: None,
            users: Vec::new(),
        }
    }
}

#[derive(Debug, Deserialize, Clone)]
pub struct ObserveConfig {
    pub enabled: bool,
    pub cache: Option<String>,
    #[serde(default = "default_log_interval")]
    pub log_interval: u64,
}

fn default_log_interval() -> u64 {
    30
}

/// When enabled, every wall-clock read in the core (protocol timestamps, TLS
/// certificate validation, caches) uses the NTP-corrected time.
#[derive(Debug, Deserialize, Clone)]
pub struct NtpConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_ntp_address")]
    pub address: String,
    #[serde(default = "default_ntp_port")]
    pub port: u16,
    /// Re-sync interval such as `"30m"` or `"1h"`. Defaults to 30 minutes.
    pub interval: Option<String>,
    /// Outbound carrying the NTP queries. Defaults to the final outbound.
    pub outbound: Option<String>,
    /// DNS server resolving `address`. Defaults to the default DNS server.
    pub dns: Option<String>,
}

fn default_ntp_address() -> String {
    "time.apple.com".to_string()
}

fn default_ntp_port() -> u16 {
    123
}

#[derive(Debug, Deserialize, Clone)]
pub struct DnsConfig {
    #[serde(default)]
    pub servers: HashMap<String, DnsServerConfig>,
    #[serde(default)]
    pub default_server: Option<String>,
    /// Locally return NODATA for resolver.arpa to disable DDR discovery.
    #[serde(default)]
    pub block_ddr: bool,
}

#[derive(Debug, Deserialize, Clone)]
pub struct DnsCacheConfig {
    #[serde(default)]
    pub enabled: bool,
    pub path: Option<String>,
    #[serde(default = "default_cache_size")]
    pub size: u64,
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            servers: HashMap::new(),
            default_server: None,
            block_ddr: false,
        }
    }
}

#[derive(Debug, Deserialize, Clone, Copy, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum DnsStrategy {
    PreferIpv4,
    PreferIpv6,
    Ipv4Only,
    Ipv6Only,
}

#[derive(Debug, Deserialize, Clone)]
pub struct DnsServerConfig {
    #[serde(rename = "type")]
    pub protocol_type: String,
    pub address: Option<String>,
    pub port: Option<u16>,
    pub min_ttl: Option<u64>,
    pub max_ttl: Option<u64>,
    pub outbound: Option<String>,
    pub cache: Option<String>,
    pub dns: Option<String>,
    pub range: Option<Vec<String>>,
    #[serde(default)]
    pub reject_ipv6: bool,
    /// EDNS Client Subnet added to upstream queries, e.g. `"203.0.113.0/24"`.
    pub client_subnet: Option<String>,
    /// Replace a client subnet the query already carries instead of keeping it.
    #[serde(default)]
    pub client_subnet_override: bool,
}

#[derive(Debug, Deserialize, Clone, Default)]
pub struct FecConfig {
    pub tx: Option<FecDirectionConfig>,
    pub rx: Option<FecDirectionConfig>,
}

#[derive(Debug, Deserialize, Clone, Default)]
pub struct FecDirectionConfig {
    #[serde(default = "default_true")]
    pub enable: bool,
    #[serde(default = "default_false")]
    pub initial: bool,
    #[serde(default = "default_false")]
    pub adaptive: bool,
    pub n: Option<u8>,
    pub k: Option<u8>,
    pub redundancy: Option<f64>,
    pub flush_timeout: Option<u64>,
}

#[derive(Debug, Deserialize, Clone, Default)]
pub struct PortHoppingConfig {
    #[serde(default = "default_false")]
    pub enable: bool,
    #[serde(default = "default_port_hopping_interval")]
    pub interval: u64,
    #[serde(default)]
    pub interval_jitter: u64,
}

fn default_port_hopping_interval() -> u64 {
    1000
}

#[derive(Debug, Deserialize, Clone)]
pub struct ExtraPathConfig {
    pub addr: String,
    pub bind: Option<String>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct InboundTlsConfig {
    #[serde(default = "default_false")]
    pub enable: bool,
    #[serde(alias = "sni")]
    pub server_name: Option<String>,
    pub cert: Option<String>,
    pub key: Option<String>,
    pub alpn: Option<Vec<String>>,
    pub zero_rtt: Option<bool>,

    #[serde(default = "default_false")]
    pub enable_jls: bool,
    pub jls_username: Option<String>,
    pub jls_password: Option<String>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct OutboundTlsConfig {
    #[serde(default = "default_false")]
    pub enable: bool,
    pub insecure: Option<bool>,
    #[serde(alias = "sni")]
    pub server_name: Option<String>,
    pub ca: Option<String>,
    pub alpn: Option<Vec<String>>,
    pub zero_rtt: Option<bool>,

    #[serde(default = "default_false")]
    pub enable_jls: bool,
    pub jls_username: Option<String>,
    pub jls_password: Option<String>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct TransportConfig {
    #[serde(rename = "type")]
    pub protocol_type: String,
    pub path: Option<String>,
    pub host: Option<String>,
    pub service_name: Option<String>,
}

#[derive(Debug, Deserialize, Serialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum TunStack {
    Lwip,
    Smoltcp,
    System,
    Native,
}

impl Default for TunStack {
    fn default() -> Self {
        if crate::utils::os::is_mobile() {
            TunStack::System
        } else {
            TunStack::Lwip
        }
    }
}

#[derive(Debug, Deserialize, Clone)]
pub struct InboundConfig {
    #[serde(rename = "type")]
    pub protocol_type: String,
    pub address: Option<String>,
    pub port: Option<u16>,
    #[serde(default = "default_false")]
    pub set_system_proxy: bool,
    pub tls: Option<InboundTlsConfig>,
    pub transport: Option<TransportConfig>,

    pub idle_timeout: Option<u64>,
    pub username: Option<String>,
    pub password: Option<String>,
    #[serde(alias = "cipher")]
    pub method: Option<String>,
    pub network: Option<String>,
    pub multi_user: Option<bool>,
    /// VMess user id. Like the outbound, vmess has no username/password, so the
    /// primary credential is the UUID (and `users[].username` holds a UUID too).
    pub uuid: Option<String>,
    /// Per-inbound users. Merged with the top-level `users` list at startup.
    #[serde(default)]
    pub users: Vec<AuthUser>,
    pub udp_mod: Option<String>,
    #[serde(alias = "cc", alias = "congestion-control")]
    pub congestion_controller: Option<String>,
    pub stack: Option<String>,
    pub fec: Option<FecConfig>,
    pub extra_bind_addrs: Option<Vec<String>>,
    pub max_path_num: Option<u32>,

    #[serde(default = "default_false")]
    pub gso: bool,
    #[serde(default = "default_true")]
    pub mtu_discoveriy: bool,
    pub mtu: Option<u16>,
    #[serde(default = "default_mtu")]
    pub min_mtu: u16,
    #[serde(default = "default_mtu")]
    pub initial_mtu: u16,
    pub auto_route: Option<bool>,
    #[serde(default = "default_false")]
    pub strict_route: bool,
    #[serde(default = "default_false")]
    pub block_ipv6: bool,
    pub tun_name: Option<String>,
    pub tun_address: Option<Vec<String>>,
    pub tun_fd: Option<i32>,
    #[serde(default)]
    pub tun_stack: TunStack,
    /// DNS inbound: the DNS server tag answering queries. Defaults to the default server.
    pub dns: Option<String>,
    /// DNS inbound: the DNS-over-HTTPS request path. Defaults to `/dns-query`.
    pub path: Option<String>,
    /// DNS inbound ECS: unset passes the client's through, `"auto"` derives it from the
    /// client address, `"strip"` removes it, or a fixed subnet such as `"198.51.100.0/24"`.
    pub client_subnet: Option<String>,
    /// DNS inbound: prefix lengths for `client_subnet: "auto"`. Default 24 / 56.
    pub client_subnet_prefix: Option<ClientSubnetPrefix>,
    /// DNS inbound: take the client address from this header, e.g. `X-Forwarded-For`.
    pub client_subnet_header: Option<String>,
}

#[derive(Debug, Deserialize, Clone, Copy)]
pub struct ClientSubnetPrefix {
    pub ipv4: Option<u8>,
    pub ipv6: Option<u8>,
}

impl InboundConfig {
    /// Returns the configured idle timeout, or the common 30-second default.
    pub fn idle_timeout(&self) -> Duration {
        self.idle_timeout_or(DEFAULT_IDLE_TIMEOUT)
    }

    /// Returns the configured idle timeout, or a protocol-specific default.
    pub fn idle_timeout_or(&self, default: Duration) -> Duration {
        duration_from_secs_or(self.idle_timeout, default)
    }

    /// Returns the required host and port for this inbound.
    pub fn endpoint(&self) -> anyhow::Result<(&str, u16)> {
        let bound = format!("{} inbound", self.protocol_type);
        required_endpoint(&self.address, self.port, &bound)
    }

    /// Returns the inbound endpoint parsed as a socket address.
    pub fn socket_addr(&self) -> anyhow::Result<SocketAddr> {
        let (address, port) = self.endpoint()?;
        address
            .parse::<IpAddr>()
            .map(|ip| SocketAddr::new(ip, port))
            .with_context(|| {
                format!(
                    "{} inbound has an invalid socket address",
                    self.protocol_type
                )
            })
    }

    /// Returns the required username and password for this inbound.
    pub fn credentials(&self, tag: &str) -> anyhow::Result<(&str, &str)> {
        let bound = format!("{} inbound '{}'", self.protocol_type, tag);
        required_credentials(&self.username, &self.password, &bound)
    }

    /// Merge global, inbound-level and legacy single-credential users, keeping
    /// the first occurrence of each username.
    pub fn merged_auth_users(&self, global: &[AuthUser]) -> Vec<AuthUser> {
        let mut users: Vec<AuthUser> = Vec::new();
        let mut push = |user: AuthUser| {
            if !users.iter().any(|u| u.username == user.username) {
                users.push(user);
            }
        };
        for user in global {
            push(user.clone());
        }
        for user in &self.users {
            push(user.clone());
        }
        // VMess has no username/password: the UUID is the only credential, so it
        // doubles as both the username and the password.
        if self.protocol_type.eq_ignore_ascii_case("vmess")
            && let Some(uuid) = &self.uuid
        {
            push(AuthUser {
                username: uuid.clone(),
                password: uuid.clone(),
            });
        }
        if !self.protocol_type.eq_ignore_ascii_case("shadowsocks")
            && let Some(password) = &self.password
        {
            // With no username the password doubles as the identity, so the
            // single-credential style never shows up as a synthetic "default".
            let username = self.username.clone().unwrap_or_else(|| password.clone());
            push(AuthUser {
                username,
                password: password.clone(),
            });
        }
        // ShadowQuic JLS keeps its users in the TLS config; fold them into the
        // same user list so they are tracked and survive runtime add/remove.
        if self.protocol_type.eq_ignore_ascii_case("shadowquic")
            && let Some(tls) = &self.tls
            && tls.enable_jls
            && let Some(password) = &tls.jls_password
        {
            let username = tls.jls_username.clone().unwrap_or_else(|| password.clone());
            push(AuthUser {
                username,
                password: password.clone(),
            });
        }
        users
    }

    /// Returns a string-valued mode setting or the protocol-specific default.
    pub fn udp_mode_or<'a>(&'a self, default: &'a str) -> &'a str {
        self.udp_mod.as_deref().unwrap_or(default)
    }
}

#[derive(Debug, Deserialize)]
pub struct Outbounds {
    #[serde(default)]
    pub servers: HashMap<String, OutboundConfig>,
    pub final_outbound: Option<String>,
}

impl Default for Outbounds {
    fn default() -> Self {
        Self {
            servers: HashMap::new(),
            final_outbound: None,
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct OutboundConfig {
    #[serde(rename = "type")]
    pub protocol_type: String,
    pub address: Option<String>,
    pub port: Option<u16>,
    pub connect_timeout: Option<u64>,
    /// Delay in milliseconds between TCP attempts for resolved addresses. Zero starts all at once.
    pub attempt_delay_ms: Option<u64>,
    pub bind_interface: Option<String>,

    pub dns: Option<String>,

    pub idle_timeout: Option<u64>,
    pub username: Option<String>,
    pub password: Option<String>,
    #[serde(alias = "cipher")]
    pub method: Option<String>,
    pub uuid: Option<String>,
    pub udp_mod: Option<String>,
    #[serde(alias = "cc", alias = "congestion-control")]
    pub congestion_controller: Option<String>,
    pub stack: Option<String>,
    pub fec: Option<FecConfig>,
    pub port_hopping: Option<PortHoppingConfig>,
    pub extra_paths: Option<Vec<ExtraPathConfig>>,
    pub max_path_num: Option<u32>,

    pub pool_size: Option<u16>,
    #[serde(default = "default_false")]
    pub gso: bool,
    #[serde(default = "default_true")]
    pub mtu_discoveriy: bool,
    #[serde(default = "default_mtu")]
    pub min_mtu: u16,
    #[serde(default = "default_mtu")]
    pub initial_mtu: u16,
    pub outbounds: Option<Vec<String>>,
    pub default_outbound: Option<String>,
    pub url: Option<String>,
    pub interval: Option<u64>,
    pub tolerance: Option<u64>,
    pub prefer_ipv6: Option<bool>,
    pub cache: Option<String>,
    pub tls: Option<OutboundTlsConfig>,
    pub transport: Option<TransportConfig>,

    /// Use a separate TLS session for each proxy connection.
    #[serde(default = "default_false")]
    pub disable_mux: bool,

    /// Probe idle or unresponsive ShadowQuic connections before reuse. Disabled by default.
    #[serde(default = "default_false")]
    pub liveness_probe: bool,
}

impl OutboundConfig {
    /// Returns the configured idle timeout, or the common 30-second default.
    pub fn idle_timeout(&self) -> Duration {
        duration_from_secs_or(self.idle_timeout, DEFAULT_IDLE_TIMEOUT)
    }

    /// Returns the configured connection timeout, or the common 30-second default.
    pub fn connect_timeout(&self) -> Duration {
        duration_from_secs_or(self.connect_timeout, DEFAULT_CONNECT_TIMEOUT)
    }

    /// Returns the delay between staggered TCP connection attempts, or 250 ms.
    pub fn attempt_delay(&self) -> Duration {
        self.attempt_delay_ms
            .map(Duration::from_millis)
            .unwrap_or(DEFAULT_ATTEMPT_DELAY)
    }

    /// Returns the required endpoint parsed as a proxy target address.
    pub fn endpoint(&self, tag: &str) -> anyhow::Result<TargetAddr> {
        let bound = format!("{} outbound '{}'", self.protocol_type, tag);
        let (address, port) = required_endpoint(&self.address, self.port, &bound)?;
        TargetAddr::from_str2(address, port)
    }

    /// Returns the required username and password for this outbound.
    pub fn credentials(&self, tag: &str) -> anyhow::Result<(&str, &str)> {
        let bound = format!("{} outbound '{}'", self.protocol_type, tag);
        required_credentials(&self.username, &self.password, &bound)
    }

    /// Returns a string-valued mode setting or the protocol-specific default.
    pub fn udp_mode_or<'a>(&'a self, default: &'a str) -> &'a str {
        self.udp_mod.as_deref().unwrap_or(default)
    }
}

/// Cache configuration for selector outbound
#[derive(Debug, Deserialize, Clone)]
pub struct SelectorCacheConfig {
    pub enabled: bool,
    pub path: Option<String>,
}

use std::fmt;

#[derive(Debug, Clone, Deserialize)]
pub struct GeoIpConfig {
    #[serde(rename = "type")]
    pub db_type: String,
    pub path: String,
    pub url: Option<String>,
    pub download_outbound: Option<String>,
    pub update_interval: Option<String>,
    pub cache: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct GeoipDBConfig {
    #[serde(rename = "type")]
    pub db_type: String,
    pub path: String,
    pub url: Option<String>,
    pub download_outbound: Option<String>,
    pub update_interval: Option<String>,
    pub cache: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct RouterConfig {
    #[serde(default, alias = "mode")]
    pub default_mode: RouterMode,
    #[serde(default)]
    pub rules: Vec<RuleConfig>,
    #[serde(default, rename = "db")]
    pub geoip_db: HashMap<String, GeoipDBConfig>,
    #[serde(default)]
    pub geoip: HashMap<String, GeoipConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetworkType {
    Tcp,
    Udp,
}

impl std::str::FromStr for NetworkType {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "tcp" => Ok(NetworkType::Tcp),
            "udp" => Ok(NetworkType::Udp),
            _ => Err(format!("Invalid network type: {}", s)),
        }
    }
}

fn deserialize_rule_users<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<Vec<String>>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Users {
        One(String),
        Many(Vec<String>),
    }
    Ok(
        Option::<Users>::deserialize(deserializer)?.map(|users| match users {
            Users::One(name) => vec![name],
            Users::Many(names) => names,
        }),
    )
}

#[derive(Debug, Deserialize)]
pub struct RuleConfig {
    pub mode: Option<Vec<String>>,
    pub domain: Option<Vec<String>>,
    pub domain_suffix: Option<Vec<String>>,
    pub inbounds: Option<Vec<String>>,
    #[serde(default, alias = "user", deserialize_with = "deserialize_rule_users")]
    pub users: Option<Vec<String>>,
    pub source_ip_cidr: Option<Vec<String>>,
    pub ip_cidr: Option<Vec<String>>,
    pub port: Option<Vec<u16>>,
    pub port_range: Option<Vec<String>>,
    pub network: Option<Vec<String>>,
    pub protocol: Option<Vec<String>>,
    pub query_type: Option<Vec<String>>,
    pub outbound: Option<String>,

    pub dns: Option<String>,
    pub geoip: Option<Vec<String>>,
    pub reverse: Option<String>, // for FakeIP
}

#[derive(Debug, Deserialize, Serialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum RouterMode {
    Rule,
    Proxy,
    Direct,
}

impl fmt::Display for RouterMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RouterMode::Rule => write!(f, "rule"),
            RouterMode::Proxy => write!(f, "proxy"),
            RouterMode::Direct => write!(f, "direct"),
        }
    }
}

impl Default for RouterMode {
    fn default() -> Self {
        RouterMode::Rule
    }
}

#[derive(Debug, Deserialize, Clone)]
pub struct GeoipConfig {
    #[serde(rename = "db")]
    pub db: String,
    pub ip_country: Vec<String>,
    pub dns: Option<String>,
    pub ttl: u64,
    pub cache: Option<String>,
}

fn default_cache_size() -> u64 {
    100
}

#[allow(dead_code)]
fn default_cache_ttl() -> u64 {
    3600 // 1 hour
}

impl Default for RouterConfig {
    fn default() -> Self {
        Self {
            default_mode: RouterMode::default(),
            rules: Vec::new(),
            geoip_db: HashMap::new(),
            geoip: HashMap::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        AuthUser, CacheConfig, DnsConfig, InboundConfig, OutboundConfig, SubscriptionConfig,
        duration_from_secs_or,
    };
    use crate::cache::DEFAULT_MEMORY_SIZE_MB;
    use serde_json::json;
    use std::time::Duration;

    #[test]
    fn password_without_username_uses_password_as_identity() {
        let inbound: InboundConfig = serde_json::from_value(json!({
            "type": "trojan",
            "address": "127.0.0.1",
            "port": 443,
            "password": "secret"
        }))
        .unwrap();

        assert_eq!(
            inbound.merged_auth_users(&[]),
            vec![AuthUser {
                username: "secret".to_string(),
                password: "secret".to_string(),
            }]
        );

        let named: InboundConfig = serde_json::from_value(json!({
            "type": "trojan",
            "address": "127.0.0.1",
            "port": 443,
            "username": "alice",
            "password": "secret"
        }))
        .unwrap();
        assert_eq!(
            named.merged_auth_users(&[]),
            vec![AuthUser {
                username: "alice".to_string(),
                password: "secret".to_string(),
            }]
        );
    }

    #[test]
    fn jls_password_without_username_uses_password_as_identity() {
        let inbound: InboundConfig = serde_json::from_value(json!({
            "type": "shadowquic",
            "address": "127.0.0.1",
            "port": 443,
            "tls": {
                "enable_jls": true,
                "jls_password": "jls-secret"
            }
        }))
        .unwrap();

        assert_eq!(
            inbound.merged_auth_users(&[]),
            vec![AuthUser {
                username: "jls-secret".to_string(),
                password: "jls-secret".to_string(),
            }]
        );
    }

    #[test]
    fn duration_from_secs_uses_configured_value_or_default() {
        let default = Duration::from_secs(30);

        assert_eq!(
            duration_from_secs_or(Some(12), default),
            Duration::from_secs(12)
        );
        assert_eq!(duration_from_secs_or(None, default), default);
    }

    #[test]
    fn cache_config_memory_size_defaults_and_can_be_overridden() {
        let default: CacheConfig = serde_json::from_value(json!({ "path": "cache.db" })).unwrap();
        assert_eq!(default.memory_size_mb, DEFAULT_MEMORY_SIZE_MB);

        let configured: CacheConfig =
            serde_json::from_value(json!({ "path": "cache.db", "memory_size_mb": 64 })).unwrap();
        assert_eq!(configured.memory_size_mb, 64);
    }

    #[test]
    fn dns_block_ddr_defaults_to_false_and_can_be_enabled() {
        let default: DnsConfig = serde_json::from_value(json!({})).unwrap();
        assert!(!default.block_ddr);

        let enabled: DnsConfig = serde_json::from_value(json!({ "block_ddr": true })).unwrap();
        assert!(enabled.block_ddr);
    }

    #[test]
    fn bound_config_resolves_common_values() {
        let inbound: InboundConfig = serde_json::from_value(json!({
            "type": "socks5",
            "address": "127.0.0.1",
            "port": 1080
        }))
        .unwrap();
        assert_eq!(inbound.socket_addr().unwrap().port(), 1080);
        assert_eq!(inbound.idle_timeout(), Duration::from_secs(30));

        let outbound: OutboundConfig = serde_json::from_value(json!({
            "type": "shadowquic",
            "address": "proxy.example.com",
            "port": 443,
            "username": "user",
            "password": "secret",
            "udp_mod": "datagram"
        }))
        .unwrap();
        let endpoint = outbound.endpoint("proxy").unwrap();
        assert_eq!(endpoint.host(), "proxy.example.com");
        assert_eq!(endpoint.port(), 443);
        assert_eq!(outbound.credentials("proxy").unwrap(), ("user", "secret"));
        assert_eq!(outbound.connect_timeout(), Duration::from_secs(30));
        assert_eq!(outbound.udp_mode_or("stream"), "datagram");
    }

    #[test]
    fn inbound_socket_addr_accepts_ipv6_without_brackets() {
        let inbound: InboundConfig = serde_json::from_value(json!({
            "type": "socks5",
            "address": "::",
            "port": 1080
        }))
        .unwrap();

        assert_eq!(inbound.socket_addr().unwrap(), "[::]:1080".parse().unwrap());
    }

    #[test]
    fn subscription_host_accepts_string_or_array_with_ipv6_first() {
        let single: SubscriptionConfig = serde_json::from_value(json!({
            "host": "1.2.3.4"
        }))
        .unwrap();
        assert_eq!(single.hosts(), vec!["1.2.3.4".to_string()]);

        let multiple: SubscriptionConfig = serde_json::from_value(json!({
            "host": ["1.2.3.4", "2001:db8::1", ""]
        }))
        .unwrap();
        assert_eq!(
            multiple.hosts(),
            vec!["2001:db8::1".to_string(), "1.2.3.4".to_string()]
        );
    }
}
