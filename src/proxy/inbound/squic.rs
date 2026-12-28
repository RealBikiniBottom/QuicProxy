use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::bail;
use arc_swap::ArcSwap;
use async_trait::async_trait;
use dashmap::DashMap;
use tokio::sync::OnceCell;
use tracing::{error, info};

use crate::config::{AuthUser, FecConfig, FecDirectionConfig, InboundConfig};
use crate::proxy::TlsConfig;
use crate::proxy::inbound::context::InboundContext;
use crate::proxy::inbound::{AnyInbound, SubUri};
use crate::proxy::router::get_router;
use crate::proxy::squic_bridge::conn::StackConn;
use crate::proxy::squic_bridge::endpoint::{JlsUpdater, ServerParams, StackServer};
use crate::proxy::squic_bridge::{
    QuicStack, SquicProtocol, serve_proxy_requests, sunny_users, to_upstream_fec,
    validate_stack_combo, warn_ignored_fec,
};
use crate::utils::error::Context;

const CLOSE_CODE: u64 = 263;

pub struct SquicInbound {
    tag: String,
    protocol: SquicProtocol,
    address: String,
    port: u16,
    tls: TlsConfig,
    users: Arc<ArcSwap<Vec<AuthUser>>>,
    stack: QuicStack,
    jls_updater: OnceCell<JlsUpdater>,
    conns: Arc<DashMap<SocketAddr, (StackConn, Option<Arc<str>>)>>,
    enable_gso: bool,
    enable_mtudis: bool,
    min_mtu: u16,
    initial_mtu: u16,
    congestion_controller: Option<String>,
    idle_timeout: Duration,
    fec: Option<crate::config::FecConfig>,
    extra_bind_addrs: Vec<SocketAddr>,
    max_path_num: u32,
}

impl SquicInbound {
    pub fn new(
        tag: String,
        cfg: &InboundConfig,
        users: Vec<AuthUser>,
        protocol: SquicProtocol,
    ) -> anyhow::Result<Self> {
        let mut tls = TlsConfig::from_inbound(cfg)?;
        tls.zero_rtt = cfg.tls.as_ref().and_then(|t| t.zero_rtt).unwrap_or(true);
        let stack = QuicStack::parse(cfg.stack.as_deref(), protocol)?;
        validate_stack_combo(protocol, stack, Some(cfg), None)?;
        warn_ignored_fec(stack, cfg.fec.as_ref());
        if let Some(fec) = to_upstream_fec(cfg.fec.as_ref(), stack) {
            fec.validate().map_err(|e| anyhow::anyhow!("{e}"))?;
        }

        match protocol {
            SquicProtocol::ShadowQuic => {
                if !tls.enable_jls {
                    bail!(
                        "shadowquic inbound '{}' requires tls.enable_jls; use type sunnyquic for username/password",
                        tag
                    );
                }
            }
            SquicProtocol::SunnyQuic => {
                if tls.enable_jls {
                    bail!("sunnyquic inbound '{}' does not support JLS", tag);
                }
                if !tls.enable {
                    bail!("sunnyquic inbound '{}' requires TLS to be enabled", tag);
                }
                if users.is_empty() {
                    bail!("sunnyquic inbound '{}' requires username and password", tag);
                }
            }
        }

        let extra_bind_addrs = cfg
            .extra_bind_addrs
            .as_ref()
            .map(|addrs| {
                addrs
                    .iter()
                    .map(|a| {
                        a.parse()
                            .with_context(|| format!("invalid extra_bind_addrs {a}"))
                    })
                    .collect::<anyhow::Result<Vec<_>>>()
            })
            .transpose()?
            .unwrap_or_default();

        let (address, port) = cfg.endpoint()?;
        Ok(Self {
            tag,
            protocol,
            users: Arc::new(ArcSwap::from_pointee(users)),
            stack,
            jls_updater: OnceCell::new(),
            conns: Arc::new(DashMap::new()),
            congestion_controller: cfg.congestion_controller.clone(),
            tls,
            address: address.to_string(),
            port,
            idle_timeout: cfg.idle_timeout(),
            enable_gso: cfg.gso,
            enable_mtudis: cfg.mtu_discoveriy,
            min_mtu: cfg.min_mtu,
            initial_mtu: cfg.initial_mtu,
            fec: cfg.fec.clone(),
            extra_bind_addrs,
            max_path_num: cfg.max_path_num.unwrap_or(12),
        })
    }
}

#[async_trait]
impl AnyInbound for SquicInbound {
    fn protocol(&self) -> &str {
        self.protocol.as_str()
    }

    fn idle_timeout(&self) -> Duration {
        self.idle_timeout
    }

    async fn listen(&self) -> anyhow::Result<()> {
        let listen_addr = SocketAddr::new(self.address.parse::<IpAddr>()?, self.port);
        let initial_users = self.users.load().as_ref().clone();
        let server = StackServer::new(
            self.stack,
            ServerParams {
                addr: listen_addr,
                extra_bind_addrs: &self.extra_bind_addrs,
                idle_timeout: self.idle_timeout,
                cert_path: self.tls.cert.as_deref(),
                key_path: self.tls.key.as_deref(),
                congestion_controller: self.congestion_controller.clone(),
                sni: self.tls.sni.clone(),
                alpn: self.tls.alpns.clone(),
                zero_rtt: self.tls.zero_rtt,
                jls_users: &initial_users,
                is_jls: self.tls.enable_jls,
                enable_gso: self.enable_gso,
                enable_mtudis: self.enable_mtudis,
                initial_mtu: self.initial_mtu,
                min_mtu: self.min_mtu,
                fec: self.fec.clone(),
                max_path_num: self.max_path_num,
            },
        )
        .with_context(|| format!("QUIC server failed to listen on {listen_addr}"))?;

        if let Some(updater) = server.jls_updater() {
            let _ = self.jls_updater.set(updater);
        }

        let ctx = InboundContext::new(
            self.tag.clone(),
            self.protocol.as_str(),
            self.idle_timeout,
            get_router()?,
        );
        info!(
            "{} inbound listening on {} (stack {})",
            self.protocol.as_str(),
            listen_addr,
            self.stack.as_str()
        );

        loop {
            match server.accept().await {
                Ok(conn) => {
                    let remote = conn.remote_address();
                    let user = conn_user(&conn, self.protocol);
                    self.conns.insert(remote, (conn.clone(), user.clone()));
                    let ctx = ctx.clone();
                    let users = sunny_users(self.users.load().as_ref());
                    let fec = to_upstream_fec(self.fec.as_ref(), self.stack);
                    let protocol = self.protocol;
                    let conns = self.conns.clone();
                    tokio::spawn(async move {
                        serve_proxy_requests(conn, protocol, users, fec, ctx, conns.clone()).await;
                        conns.remove(&remote);
                    });
                }
                Err(e) => {
                    error!(
                        "Failed to accept {} connection: {e}",
                        self.protocol.as_str()
                    );
                    break;
                }
            }
        }
        Ok(())
    }

    fn supports_users(&self) -> bool {
        true
    }

    async fn add_user(&self, user: &AuthUser) -> anyhow::Result<()> {
        let mut users = self.users.load().as_ref().clone();
        match users.iter_mut().find(|u| u.username == user.username) {
            Some(existing) => existing.password = user.password.clone(),
            None => users.push(user.clone()),
        }
        self.users.store(Arc::new(users.clone()));
        if let Some(updater) = self.jls_updater.get() {
            updater.update_jls_users(&users)?;
        }
        Ok(())
    }

    async fn remove_user(&self, username: &str) -> anyhow::Result<()> {
        let users: Vec<AuthUser> = self
            .users
            .load()
            .iter()
            .filter(|u| u.username != username)
            .cloned()
            .collect();
        self.users.store(Arc::new(users.clone()));
        if let Some(updater) = self.jls_updater.get() {
            updater.update_jls_users(&users)?;
        }
        let stale: Vec<SocketAddr> = self
            .conns
            .iter()
            .filter(|e| e.value().1.as_deref() == Some(username))
            .map(|e| *e.key())
            .collect();
        for addr in stale {
            if let Some((_, (conn, _))) = self.conns.remove(&addr) {
                conn.close(CLOSE_CODE, b"user removed");
            }
        }
        Ok(())
    }

    fn build_sub_link(&self, host: &str, user: &AuthUser, name: &str) -> Vec<String> {
        if self.protocol != SquicProtocol::ShadowQuic {
            return Vec::new();
        }
        if !self
            .users
            .load()
            .iter()
            .any(|u| u.username == user.username)
        {
            return Vec::new();
        }
        let Some(mut uri) = SubUri::new("sq", host, self.port) else {
            return Vec::new();
        };
        uri.credentials(&user.username, &user.password);
        if let Some(sni) = self.tls.sni.as_deref().filter(|s| !s.is_empty()) {
            uri.query("sni", sni);
        }
        if self.tls.zero_rtt {
            uri.query("zero_rtt", "true");
        }
        if self.min_mtu == self.initial_mtu {
            uri.query("mtu", &self.min_mtu.to_string());
        }
        if let Some(alpns) = self.tls.alpns.as_ref().filter(|a| !a.is_empty()) {
            uri.query("alpn", &alpns.join(","));
        }
        if let Some(cc) = self
            .congestion_controller
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            uri.query("congestion", cc);
        }
        if self.stack.supports_fec()
            && let Some(fec) = self.fec.as_ref().filter(|fec| fec_enabled(fec))
        {
            uri.query("fec", "true");
            if let (Some(n), Some(k)) = (shared_fec_n(fec), shared_fec_k(fec)) {
                uri.query("fec_n", &n.to_string());
                uri.query("fec_k", &k.to_string());
            }
        }
        uri.fragment(name);
        vec![uri.finish()]
    }
}

fn fec_dir_enabled(dir: &FecDirectionConfig) -> bool {
    dir.enable && dir.n != Some(0) && dir.redundancy != Some(0.0)
}

fn fec_enabled(fec: &FecConfig) -> bool {
    fec.tx.as_ref().is_some_and(fec_dir_enabled) || fec.rx.as_ref().is_some_and(fec_dir_enabled)
}

fn shared_fec_dim(fec: &FecConfig, pick: impl Fn(&FecDirectionConfig) -> Option<u8>) -> Option<u8> {
    let tx = fec
        .tx
        .as_ref()
        .filter(|d| fec_dir_enabled(d))
        .and_then(&pick);
    let rx = fec
        .rx
        .as_ref()
        .filter(|d| fec_dir_enabled(d))
        .and_then(&pick);
    match (tx, rx) {
        (Some(a), Some(b)) if a == b => Some(a),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        _ => None,
    }
}

fn shared_fec_n(fec: &FecConfig) -> Option<u8> {
    shared_fec_dim(fec, |d| d.n)
}

fn shared_fec_k(fec: &FecConfig) -> Option<u8> {
    shared_fec_dim(fec, |d| d.k)
}

fn conn_user(conn: &StackConn, protocol: SquicProtocol) -> Option<Arc<str>> {
    use shadowquic::quic::AuthedConn;
    match protocol {
        SquicProtocol::ShadowQuic => conn.authed_user().map(Arc::<str>::from),
        SquicProtocol::SunnyQuic => None,
    }
}
