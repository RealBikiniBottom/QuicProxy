pub mod conn;
pub mod endpoint;
pub mod noq_wrap;
pub mod sponge_wrap;

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, bail};
use shadowquic::config::{FecCfg, FecDirectionCfg};
use shadowquic::msgs::socks5::{AddrOrDomain, SocksAddr, VarVec};
use shadowquic::quic::AuthedConn;
use shadowquic::squic::SQConn;
use shadowquic::squic::inbound::{SQServerConn, SunnyQuicUsers};
use shadowquic::{ProxyRequest, UdpRecv, UdpSend};
use tokio::sync::SetOnce;
use tracing::{debug, warn};

use crate::config::{AuthUser, ExtraPathConfig, FecConfig, InboundConfig, OutboundConfig};
use crate::proxy::TargetAddr;
use crate::proxy::inbound::context::InboundContext;
use crate::proxy::observe::UserAccount;
use crate::proxy::outbound::{AnyPacket, AnyStream, PacketInfo};

use self::conn::StackConn;

pub const SUNNY_QUIC_AUTH_LEN: usize = 64;

pub fn gen_sunny_auth_hash(username: &str, password: &str) -> [u8; SUNNY_QUIC_AUTH_LEN] {
    *shadowquic::sunnyquic::gen_sunny_user_hash(username, password)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuicStack {
    Jimmy,
    SpongeBob,
    Noq,
}

impl QuicStack {
    pub fn parse(value: Option<&str>, protocol: SquicProtocol) -> anyhow::Result<Self> {
        let default = match protocol {
            SquicProtocol::ShadowQuic => Self::Jimmy,
            SquicProtocol::SunnyQuic => Self::Noq,
        };
        let Some(raw) = value.map(str::trim).filter(|s| !s.is_empty()) else {
            return Ok(default);
        };
        match raw.to_ascii_lowercase().as_str() {
            "quinn-jls-jimmy" | "quinn-jls_jimmy" => Ok(Self::Jimmy),
            "quinn-jls-spongebob" | "quinn-jls_spongebob" | "quinn-jls_sponge" => {
                Ok(Self::SpongeBob)
            }
            "noq" => Ok(Self::Noq),
            other => bail!("unknown QUIC stack '{other}'"),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Jimmy => "quinn-jls-jimmy",
            Self::SpongeBob => "quinn-jls-spongebob",
            Self::Noq => "noq",
        }
    }

    pub fn supports_fec(self) -> bool {
        matches!(self, Self::Jimmy | Self::SpongeBob)
    }

    pub fn supports_copa(self) -> bool {
        matches!(self, Self::Jimmy)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SquicProtocol {
    ShadowQuic,
    SunnyQuic,
}

impl SquicProtocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ShadowQuic => "shadowquic",
            Self::SunnyQuic => "sunnyquic",
        }
    }
}

pub fn validate_stack_combo(
    protocol: SquicProtocol,
    stack: QuicStack,
    inbound: Option<&InboundConfig>,
    outbound: Option<&OutboundConfig>,
) -> anyhow::Result<()> {
    if protocol == SquicProtocol::ShadowQuic && stack == QuicStack::Noq {
        bail!("shadowquic cannot use stack 'noq' because JLS is unavailable");
    }
    if stack == QuicStack::SpongeBob && !cfg!(feature = "quic-spongebob") {
        bail!("stack 'quinn-jls-spongebob' is not compiled in");
    }
    if stack == QuicStack::Noq && !cfg!(feature = "quic-noq") {
        bail!("stack 'noq' is not compiled in");
    }

    let extra_paths = outbound
        .and_then(|c| c.extra_paths.as_ref())
        .is_some_and(|p| !p.is_empty());
    let extra_bind = inbound
        .and_then(|c| c.extra_bind_addrs.as_ref())
        .is_some_and(|p| !p.is_empty());
    let max_path = inbound
        .and_then(|c| c.max_path_num)
        .or_else(|| outbound.and_then(|c| c.max_path_num));
    let wants_multipath = extra_paths || extra_bind || max_path.is_some();
    if wants_multipath && !(protocol == SquicProtocol::SunnyQuic && stack == QuicStack::Noq) {
        bail!("multipath fields require type sunnyquic with stack noq");
    }

    if let (Some(hop), true) = (outbound.and_then(|c| c.port_hopping.as_ref()), extra_paths)
        && hop.enable
    {
        bail!("port_hopping and extra_paths cannot be enabled together");
    }

    if let Some(cc) = inbound
        .and_then(|c| c.congestion_controller.as_deref())
        .or_else(|| outbound.and_then(|c| c.congestion_controller.as_deref()))
    {
        let name = cc.to_ascii_lowercase();
        if name.starts_with("copa") && !stack.supports_copa() {
            bail!("congestion controller '{cc}' requires stack quinn-jls-jimmy");
        }
    }
    Ok(())
}

pub fn warn_ignored_fec(stack: QuicStack, fec: Option<&FecConfig>) {
    if fec.is_some() && !stack.supports_fec() {
        warn!(
            "FEC is configured but ignored on stack {}; only quinn-jls-jimmy and quinn-jls-spongebob enable FEC",
            stack.as_str()
        );
    }
}

pub fn to_upstream_fec(cfg: Option<&FecConfig>, stack: QuicStack) -> Option<FecCfg> {
    if !stack.supports_fec() {
        return None;
    }
    let cfg = cfg?;
    Some(FecCfg {
        tx: cfg.tx.as_ref().map(to_upstream_fec_dir),
        rx: cfg.rx.as_ref().map(to_upstream_fec_dir),
    })
}

fn to_upstream_fec_dir(dir: &crate::config::FecDirectionConfig) -> FecDirectionCfg {
    FecDirectionCfg {
        enable: dir.enable,
        initial: dir.initial,
        adaptive: dir.adaptive,
        n: dir.n,
        k: dir.k,
        redundancy: dir.redundancy,
        flush_timeout: dir.flush_timeout.map(Into::into),
    }
}

pub fn target_to_socks(target: &TargetAddr) -> SocksAddr {
    match target {
        TargetAddr::Ip(SocketAddr::V4(addr)) => SocksAddr {
            addr: AddrOrDomain::V4(addr.ip().octets()),
            port: addr.port(),
        },
        TargetAddr::Ip(SocketAddr::V6(addr)) => SocksAddr {
            addr: AddrOrDomain::V6(addr.ip().octets()),
            port: addr.port(),
        },
        TargetAddr::Domain(domain, port) => SocksAddr::from_domain(domain.clone(), *port),
    }
}

pub fn socks_to_target(addr: &SocksAddr) -> TargetAddr {
    match &addr.addr {
        AddrOrDomain::V4(octets) => TargetAddr::Ip(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::from(*octets)),
            addr.port,
        )),
        AddrOrDomain::V6(octets) => TargetAddr::Ip(SocketAddr::new(
            IpAddr::V6(Ipv6Addr::from(*octets)),
            addr.port,
        )),
        AddrOrDomain::Domain(VarVec { contents, len }) => {
            let name = String::from_utf8_lossy(&contents[..*len as usize]).into_owned();
            TargetAddr::Domain(name, addr.port)
        }
    }
}

pub fn sunny_users(users: &[AuthUser]) -> SunnyQuicUsers {
    let mut map = HashMap::new();
    for user in users {
        map.insert(
            shadowquic::sunnyquic::gen_sunny_user_hash(&user.username, &user.password),
            user.username.clone(),
        );
    }
    Arc::new(map)
}

pub fn wrap_server_conn(
    conn: StackConn,
    protocol: SquicProtocol,
    users: SunnyQuicUsers,
    fec: Option<FecCfg>,
) -> Arc<SQServerConn<StackConn>> {
    let authed = match protocol {
        SquicProtocol::ShadowQuic => {
            let user = conn.authed_user().unwrap_or_default();
            SetOnce::new_with(Some(Ok(user)))
        }
        SquicProtocol::SunnyQuic => SetOnce::new(),
    };
    if let Some(fec) = fec.as_ref() {
        let sq = SQConn::new(conn.clone(), authed);
        sq.start_initial_adaptive_fec(fec.tx);
        Arc::new(SQServerConn {
            inner: sq,
            users,
            user_manager: None,
            fec_cfg: Some(fec.clone()),
            fec_negotiated: Default::default(),
        })
    } else {
        Arc::new(SQServerConn {
            inner: SQConn::new(conn, authed),
            users,
            user_manager: None,
            fec_cfg: None,
            fec_negotiated: Default::default(),
        })
    }
}

pub async fn serve_proxy_requests(
    conn: StackConn,
    protocol: SquicProtocol,
    users: SunnyQuicUsers,
    fec: Option<FecCfg>,
    ctx: InboundContext,
    conns: Arc<dashmap::DashMap<std::net::SocketAddr, (StackConn, Option<Arc<str>>)>>,
) {
    let (tx, mut rx) = tokio::sync::mpsc::channel::<ProxyRequest>(16);
    let server = wrap_server_conn(conn.clone(), protocol, users, fec);
    if protocol == SquicProtocol::SunnyQuic {
        let authed = server.inner.clone();
        let conns = conns.clone();
        let remote = conn.remote_address();
        tokio::spawn(async move {
            if let Ok(name) = authed.authed.wait().await {
                if let Some(mut entry) = conns.get_mut(&remote) {
                    entry.1 = Some(Arc::<str>::from(name.as_str()));
                }
            }
        });
    }
    tokio::spawn(async move {
        if let Err(e) = server.handle_connection(tx).await {
            debug!("squic connection ended: {e}");
        }
    });

    while let Some(req) = rx.recv().await {
        let ctx = ctx.clone();
        tokio::spawn(async move {
            dispatch_request(req, ctx).await;
        });
    }
    conn.close(263, b"");
}

async fn dispatch_request(req: ProxyRequest, ctx: InboundContext) {
    let user = req
        .user_context()
        .stats
        .as_ref()
        .map(|s| UserAccount::new(s.username.as_str()));
    let source = req
        .src_addr()
        .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0)));
    let req_dst = req.dst().clone();
    match req {
        ProxyRequest::Tcp(session) => {
            let target = socks_to_target(&req_dst);
            ctx.dispatch_tcp(Box::new(session.stream), source, target, user)
                .await;
        }
        ProxyRequest::Udp(session) => {
            let target = socks_to_target(&req_dst);
            let packet = Arc::new(SquicPacket {
                recv: tokio::sync::Mutex::new(session.recv),
                send: session.send,
            });
            ctx.dispatch_udp(packet, source, target, user, None).await;
        }
    }
}

struct SquicPacket {
    recv: tokio::sync::Mutex<Box<dyn UdpRecv>>,
    send: Arc<dyn UdpSend>,
}

#[async_trait::async_trait]
impl AnyPacket for SquicPacket {
    async fn send_to(
        &self,
        buf: bytes::Bytes,
        _from: &TargetAddr,
        target: &TargetAddr,
    ) -> anyhow::Result<usize> {
        self.send
            .send_to(buf, target_to_socks(target))
            .await
            .map_err(|e| anyhow::anyhow!("{e}"))
    }

    async fn recv_from(&self) -> anyhow::Result<PacketInfo> {
        let (data, addr) = self
            .recv
            .lock()
            .await
            .recv_from()
            .await
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        let target = socks_to_target(&addr);
        Ok((target.clone(), target, data))
    }
}

pub fn boxed_stream(
    stream: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
) -> AnyStream {
    Box::new(stream)
}

pub fn port_hopping_interval(interval: u64, jitter: u64) -> u64 {
    if jitter == 0 {
        interval
    } else {
        interval.saturating_add(rand::random::<u64>() % jitter.saturating_add(1))
    }
}

pub fn extra_path_addrs(paths: &[ExtraPathConfig]) -> anyhow::Result<Vec<SocketAddr>> {
    paths
        .iter()
        .map(|p| {
            p.addr
                .parse()
                .with_context(|| format!("invalid extra path addr {}", p.addr))
        })
        .collect()
}

pub fn idle_timeout_ms(timeout: Duration) -> u64 {
    timeout.as_millis() as u64
}
