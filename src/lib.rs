#[cfg(all(target_os = "linux", feature = "unshare"))]
extern crate bincode_next as bincode;

#[cfg(feature = "udpgw")]
use crate::udpgw::UdpGwClient;
use crate::{
    directions::{IncomingDataEvent, IncomingDirection, OutgoingDirection},
    http::HttpManager,
    no_proxy::NoProxyManager,
    session_info::{IpProtocol, SessionInfo},
    virtual_dns::VirtualDns,
};
pub use clap::ValueEnum;
use ipstack::{IpStackStream, IpStackTcpStream};
use proxy_handler::{ProxyHandler, ProxyHandlerManager};
use socks::SocksProxyManager;
pub use socks5_impl::UserKey;
#[cfg(feature = "udpgw")]
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};
use std::{
    io::ErrorKind,
    net::{IpAddr, SocketAddr},
    sync::Arc,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpSocket, TcpStream, UdpSocket},
    sync::{Mutex, mpsc::Receiver},
};
pub use tokio_util::sync::CancellationToken;
use tproxy_config::is_private_ip;
pub use tun::DEFAULT_MTU;
use udp_datagram::{UDP_BUFFER_SIZE, UdpDatagramStream};
use udp_stream::UdpStream;
#[cfg(feature = "udpgw")]
use udpgw::{UDPGW_KEEPALIVE_TIME, UDPGW_MAX_CONNECTIONS, UdpGwClientStream, UdpGwResponse};

pub use log::LevelFilter;
pub use socks5_impl::{ProxyParameters, ProxyType};
pub use {
    args::{ArgDns, Args},
    error::{BoxError, Error, Result},
    traffic_status::{TrafficStatus, tun2proxy_set_traffic_status_callback},
};

pub use general_api::general_run_async;

pub const FORCE_EXIT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

pub mod admin;
mod android;
mod args;
mod directions;
mod dns;
mod dump_logger;
mod error;
mod general_api;
mod http;
pub mod multi_tun;
mod no_proxy;
mod proxy_handler;
mod route_setup;
pub mod router;
mod session_info;
pub mod socket_transfer;
mod socks;
mod socks_pool;
#[cfg(target_os = "linux")]
mod tproxy;
mod traffic_status;
mod udp_datagram;
#[cfg(feature = "udpgw")]
pub mod udpgw;
mod virtual_dns;
#[doc(hidden)]
pub mod win_svc;

const DNS_PORT: u16 = 53;

#[derive(Hash, Copy, Clone, Eq, PartialEq, Debug)]
#[cfg_attr(
    all(target_os = "linux", feature = "unshare"),
    derive(bincode::Encode, bincode::Decode, serde::Serialize, serde::Deserialize)
)]
pub enum SocketProtocol {
    Tcp,
    Udp,
}

#[derive(Hash, Copy, Clone, Eq, PartialEq, Debug)]
#[cfg_attr(
    all(target_os = "linux", feature = "unshare"),
    derive(bincode::Encode, bincode::Decode, serde::Serialize, serde::Deserialize)
)]
pub enum SocketDomain {
    IpV4,
    IpV6,
}

impl From<IpAddr> for SocketDomain {
    fn from(value: IpAddr) -> Self {
        match value {
            IpAddr::V4(_) => Self::IpV4,
            IpAddr::V6(_) => Self::IpV6,
        }
    }
}

struct SocketQueue {
    tcp_v4: Mutex<Receiver<TcpSocket>>,
    tcp_v6: Option<Mutex<Receiver<TcpSocket>>>,
    udp_v4: Mutex<Receiver<UdpSocket>>,
    udp_v6: Option<Mutex<Receiver<UdpSocket>>>,
}

struct SessionCountGuard(Arc<std::sync::atomic::AtomicUsize>);

impl SessionCountGuard {
    #[cfg(test)]
    fn new(count: Arc<std::sync::atomic::AtomicUsize>) -> Self {
        Self::try_new(count, usize::MAX).unwrap()
    }

    pub(crate) fn try_new(count: Arc<std::sync::atomic::AtomicUsize>, limit: usize) -> Option<Self> {
        let mut current = count.load(std::sync::atomic::Ordering::Acquire);
        loop {
            if current >= limit {
                return None;
            }
            match count.compare_exchange_weak(
                current,
                current + 1,
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(observed) => current = observed,
            }
        }
        Some(Self(count))
    }
}

impl Drop for SessionCountGuard {
    fn drop(&mut self) {
        let current = self.0.fetch_sub(1, std::sync::atomic::Ordering::Relaxed).saturating_sub(1);
        log::trace!("Session count {current}");
    }
}

impl SocketQueue {
    async fn recv_tcp(&self, domain: SocketDomain) -> Result<TcpSocket, std::io::Error> {
        let receiver = match domain {
            SocketDomain::IpV4 => &self.tcp_v4,
            SocketDomain::IpV6 => self.tcp_v6.as_ref().ok_or_else(|| std::io::Error::from(ErrorKind::Unsupported))?,
        };
        receiver.lock().await.recv().await.ok_or(ErrorKind::Other.into())
    }
    async fn recv_udp(&self, domain: SocketDomain) -> Result<UdpSocket, std::io::Error> {
        let receiver = match domain {
            SocketDomain::IpV4 => &self.udp_v4,
            SocketDomain::IpV6 => self.udp_v6.as_ref().ok_or_else(|| std::io::Error::from(ErrorKind::Unsupported))?,
        };
        receiver.lock().await.recv().await.ok_or(ErrorKind::Other.into())
    }
}

#[cfg(all(target_os = "linux", feature = "unshare"))]
const SOCKET_REQUEST_INITIAL_RETRY_DELAY: std::time::Duration = std::time::Duration::from_millis(100);
#[cfg(all(target_os = "linux", feature = "unshare"))]
const SOCKET_REQUEST_MAX_RETRY_DELAY: std::time::Duration = std::time::Duration::from_secs(5);

#[cfg(all(target_os = "linux", feature = "unshare"))]
fn is_recoverable_socket_request_error(err: &crate::Error) -> bool {
    match err {
        crate::Error::Io(err) => matches!(
            err.kind(),
            std::io::ErrorKind::Interrupted
                | std::io::ErrorKind::WouldBlock
                | std::io::ErrorKind::TimedOut
                | std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::ConnectionAborted
                | std::io::ErrorKind::ConnectionRefused
        ),
        crate::Error::NixErrno(err) => matches!(
            *err,
            nix::errno::Errno::EINTR | nix::errno::Errno::EAGAIN | nix::errno::Errno::ENOBUFS | nix::errno::Errno::ENOMEM
        ),
        _ => false,
    }
}

#[cfg(all(target_os = "linux", feature = "unshare"))]
fn next_socket_request_retry_delay(delay: std::time::Duration) -> std::time::Duration {
    delay.saturating_mul(2).min(SOCKET_REQUEST_MAX_RETRY_DELAY)
}

#[cfg(all(target_os = "linux", feature = "unshare"))]
async fn wait_for_socket_request_retry<T>(tx: &tokio::sync::mpsc::Sender<T>, delay: std::time::Duration) -> bool {
    tokio::select! {
        _ = tx.closed() => false,
        _ = tokio::time::sleep(delay) => true,
    }
}

#[cfg(all(target_os = "linux", feature = "unshare"))]
fn create_socket_queue(socket: Arc<Mutex<tokio::net::UnixDatagram>>, ipv6_enabled: bool) -> SocketQueue {
    use crate::socket_transfer::request_sockets;
    use tokio::sync::mpsc::channel;

    macro_rules! create_receiver {
        ($domain:ident) => {{
            const SOCKETS_PER_REQUEST: usize = 64;

            let socket = socket.clone();
            let (tx, rx) = channel(SOCKETS_PER_REQUEST);
            tokio::spawn(async move {
                let mut retry_delay = SOCKET_REQUEST_INITIAL_RETRY_DELAY;
                loop {
                    let sockets = match request_sockets(socket.lock().await, SocketDomain::$domain, SOCKETS_PER_REQUEST as u32).await {
                        Ok(sockets) => sockets,
                        Err(err) if is_recoverable_socket_request_error(&err) => {
                            log::warn!(
                                "Recoverable socket allocation request failure for {:?}: {err}; retrying in {retry_delay:?}",
                                SocketDomain::$domain
                            );
                            if !wait_for_socket_request_retry(&tx, retry_delay).await {
                                return;
                            }
                            retry_delay = next_socket_request_retry_delay(retry_delay);
                            continue;
                        }
                        Err(err) => {
                            log::error!(
                                "Permanent socket allocation request failure for {:?}; stopping queue: {err}",
                                SocketDomain::$domain
                            );
                            return;
                        }
                    };
                    if sockets.is_empty() {
                        log::warn!(
                            "Socket allocation returned no sockets for {:?}; retrying in {retry_delay:?}",
                            SocketDomain::$domain
                        );
                        if !wait_for_socket_request_retry(&tx, retry_delay).await {
                            return;
                        }
                        retry_delay = next_socket_request_retry_delay(retry_delay);
                        continue;
                    }
                    retry_delay = SOCKET_REQUEST_INITIAL_RETRY_DELAY;
                    for socket in sockets {
                        if tx.send(socket).await.is_err() {
                            return;
                        }
                    }
                }
            });
            Mutex::new(rx)
        }};
    }

    SocketQueue {
        tcp_v4: create_receiver!(IpV4),
        tcp_v6: ipv6_enabled.then(|| create_receiver!(IpV6)),
        udp_v4: create_receiver!(IpV4),
        udp_v6: ipv6_enabled.then(|| create_receiver!(IpV6)),
    }
}

#[cfg(all(target_os = "linux", feature = "unshare"))]
#[cfg(test)]
mod socket_request_retry_tests {
    use super::*;

    #[test]
    fn socket_request_errors_are_classified_for_retry() {
        for kind in [
            std::io::ErrorKind::Interrupted,
            std::io::ErrorKind::WouldBlock,
            std::io::ErrorKind::TimedOut,
            std::io::ErrorKind::ConnectionReset,
        ] {
            assert!(is_recoverable_socket_request_error(&std::io::Error::from(kind).into()));
        }
        for kind in [
            std::io::ErrorKind::InvalidInput,
            std::io::ErrorKind::InvalidData,
            std::io::ErrorKind::PermissionDenied,
        ] {
            assert!(!is_recoverable_socket_request_error(&std::io::Error::from(kind).into()));
        }
        assert!(!is_recoverable_socket_request_error(&crate::Error::from(
            "invalid socket-transfer response"
        )));
    }

    #[test]
    fn socket_request_retry_delay_grows_and_is_capped() {
        let next = next_socket_request_retry_delay(SOCKET_REQUEST_INITIAL_RETRY_DELAY);
        assert_eq!(next, std::time::Duration::from_millis(200));

        let capped = (0..10).fold(SOCKET_REQUEST_INITIAL_RETRY_DELAY, |delay, _| {
            next_socket_request_retry_delay(delay)
        });
        assert_eq!(capped, SOCKET_REQUEST_MAX_RETRY_DELAY);
    }
}

async fn create_tcp_stream(
    socket_queue: &Option<Arc<SocketQueue>>,
    peer: SocketAddr,
    outbound_mark: Option<u32>,
) -> std::io::Result<TcpStream> {
    match &socket_queue {
        None => crate::socks_pool::create_outbound_tcp_stream(peer, outbound_mark).await,
        Some(queue) => {
            let stream = queue.recv_tcp(peer.ip().into()).await?.connect(peer).await?;
            // 全局启用 TCP_NODELAY 降低小包延迟
            let _ = stream.set_nodelay(true);
            Ok(stream)
        }
    }
}

async fn create_udp_stream(
    socket_queue: &Option<Arc<SocketQueue>>,
    peer: SocketAddr,
    outbound_mark: Option<u32>,
) -> std::io::Result<UdpStream> {
    match &socket_queue {
        None => {
            let bind_addr = match peer {
                SocketAddr::V4(_) => SocketAddr::from((std::net::Ipv4Addr::UNSPECIFIED, 0)),
                SocketAddr::V6(_) => SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, 0)),
            };
            let socket = crate::socks_pool::create_outbound_udp_socket(bind_addr, outbound_mark).await?;
            socket.connect(peer).await?;
            UdpStream::from_tokio(socket, peer).await
        }
        Some(queue) => {
            let socket = queue.recv_udp(peer.ip().into()).await?;
            socket.connect(peer).await?;
            UdpStream::from_tokio(socket, peer).await
        }
    }
}

/// Run the proxy server
/// # Arguments
/// * `device` - The network device to use
/// * `mtu` - The MTU of the network device
/// * `args` - The arguments to use
/// * `shutdown_token` - The token to exit the server
/// # Returns
/// * The number of sessions while exiting
pub async fn run<D>(device: D, mtu: u16, args: Args, shutdown_token: CancellationToken) -> crate::Result<usize>
where
    D: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    args.validate_runtime()
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidInput, err))?;
    let use_router = args.routes_file.is_some() || args.ip_pool.is_some() || args.proxy.is_none();
    let router = if use_router {
        #[cfg(target_os = "linux")]
        let outbound_mark = args.outbound_mark;
        #[cfg(not(target_os = "linux"))]
        let outbound_mark = 0xff_u32;

        let config = crate::router::RouterConfig {
            routes_file: args.routes_file.clone(),
            ip_pool: args.ip_pool,
            fwmark_base: args.fwmark_base,
            socks_pool_size: args.socks_pool_size,
            socks_pool_idle_timeout: args.socks_pool_idle_timeout,
            udp_relay_reuse: args.udp_relay_reuse,
            udp_relay_idle_timeout: args.udp_relay_idle_timeout,
            outbound_mark,
            mark_outbound: args.socket_mark().is_some(),
            proxy_connect_timeout: args.proxy_connect_timeout,
            multi_tun: args.multi_tun,
            tun_prefix: args.tun_prefix.clone(),
        };
        let r = if args.routes_file.is_some() {
            crate::router::ProxyRouter::from_file(config).await?
        } else {
            crate::router::ProxyRouter::new(config)
        };
        if r.get_default_route().is_none()
            && let Some(proxy) = &args.proxy
        {
            r.add_route(
                &proxy.to_string(),
                args.ip_pool.is_none().then_some(std::net::Ipv4Addr::UNSPECIFIED.into()),
                None,
                true,
            )
            .await?;
        }
        Some(Arc::new(r))
    } else {
        None
    };

    run_with_router(device, mtu, args, router, shutdown_token).await
}

/// 数据面目标分发模式（统一复用单 TUN 循环）
enum DataPlaneTarget {
    /// 多代理单 TUN 按源 IP 路由
    Router(Arc<crate::router::ProxyRouter>),
    /// 单进程多 TUN：每个 TUN 绑定各自可原地热切换的单一上游
    SingleUpstream(Arc<crate::multi_tun::SingleUpstreamProxyManager>),
    /// 传统单代理模式
    LegacySingle(Box<LegacyTarget>),
}

struct LegacyTarget {
    proxy_type: ProxyType,
    socks_pool: Option<crate::socks_pool::SocksTcpPool>,
}

/// 使用独立可热切换上游运行单个 TUN 数据面（供单进程多 TUN 模式调用，共享全局会话计数）
pub async fn run_with_single_upstream<D>(
    device: D,
    mtu: u16,
    args: Args,
    upstream_mgr: Arc<crate::multi_tun::SingleUpstreamProxyManager>,
    task_count: Arc<std::sync::atomic::AtomicUsize>,
    shutdown_token: CancellationToken,
) -> crate::Result<usize>
where
    D: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mgr: Arc<dyn ProxyHandlerManager> = upstream_mgr.clone();
    run_tun_loop(
        device,
        mtu,
        args,
        mgr,
        DataPlaneTarget::SingleUpstream(upstream_mgr),
        task_count,
        shutdown_token,
    )
    .await
}

/// 使用可选的 `ProxyRouter` 运行单 TUN 代理数据面（支持单代理向后兼容与多代理路由）
pub async fn run_with_router<D>(
    device: D,
    mtu: u16,
    args: Args,
    router: Option<Arc<crate::router::ProxyRouter>>,
    shutdown_token: CancellationToken,
) -> crate::Result<usize>
where
    D: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    log::info!("{} {} starting...", env!("CARGO_PKG_NAME"), version_info!());

    let outbound_mark = args.socket_mark();

    #[cfg(all(target_os = "linux", feature = "unshare"))]
    let has_socket_queue = args.socket_transfer_fd.is_some();
    #[cfg(not(all(target_os = "linux", feature = "unshare")))]
    let has_socket_queue = false;

    let (mgr, target): (Arc<dyn ProxyHandlerManager>, DataPlaneTarget) = if let Some(router) = router {
        log::info!("多代理路由模式已启用");
        (router.clone(), DataPlaneTarget::Router(router))
    } else {
        let proxy = args.proxy.as_ref().ok_or("Missing --proxy or --routes-file")?;
        let server_addr = if let Some(addr) = proxy.addr.as_ref() {
            tokio::time::timeout(args.connect_timeout(), addr.resolve_using_tokio())
                .await
                .map_err(|_| std::io::Error::new(ErrorKind::TimedOut, "proxy DNS lookup timed out"))??
                .next()
        } else {
            None
        };

        if proxy.proxy_type != ProxyType::None && server_addr.is_none() {
            return Err("无法解析代理服务器地址".into());
        }

        if let Some(addr) = server_addr {
            log::info!("Proxy {} server: {addr}", proxy.proxy_type);
        }

        let key = proxy.credentials.clone();
        use socks5_impl::protocol::Version::{V4, V5};
        let mgr: Arc<dyn ProxyHandlerManager> = match proxy.proxy_type {
            ProxyType::Socks5 => Arc::new(SocksProxyManager::new(
                server_addr.ok_or("无法解析代理服务器地址")?,
                V5,
                key.clone(),
            )),
            ProxyType::Socks4 => Arc::new(SocksProxyManager::new(
                server_addr.ok_or("无法解析代理服务器地址")?,
                V4,
                key.clone(),
            )),
            ProxyType::Http => Arc::new(HttpManager::new(server_addr.ok_or("无法解析代理服务器地址")?, key.clone())),
            ProxyType::None => Arc::new(NoProxyManager::new()),
            ProxyType::Mixed => unreachable!("Mixed proxy type should not be used here"),
        };

        let pool = if proxy.proxy_type == ProxyType::Socks5 && !has_socket_queue {
            server_addr.and_then(|addr| {
                (args.socks_pool_size > 0 && !crate::socks_pool::needs_session_credentials(key.as_ref())).then(|| {
                    crate::socks_pool::SocksTcpPool::new(
                        addr,
                        key,
                        args.socks_pool_size,
                        std::time::Duration::from_secs(args.socks_pool_idle_timeout),
                        outbound_mark,
                    )
                    .with_handshake_timeout(args.connect_timeout())
                })
            })
        } else {
            None
        };

        (
            mgr,
            DataPlaneTarget::LegacySingle(Box::new(LegacyTarget {
                proxy_type: proxy.proxy_type,
                socks_pool: pool,
            })),
        )
    };

    let task_count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    run_tun_loop(device, mtu, args, mgr, target, task_count, shutdown_token).await
}

async fn run_tun_loop<D>(
    device: D,
    mtu: u16,
    args: Args,
    mgr: Arc<dyn ProxyHandlerManager>,
    target: DataPlaneTarget,
    task_count: Arc<std::sync::atomic::AtomicUsize>,
    shutdown_token: CancellationToken,
) -> crate::Result<usize>
where
    D: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let outbound_mark = args.socket_mark();

    let dns_addr = args.dns_addr;
    let ipv6_enabled = args.ipv6_enabled;
    let virtual_dns = if args.dns == ArgDns::Virtual {
        Some(Arc::new(Mutex::new(VirtualDns::new(args.virtual_dns_pool))))
    } else {
        None
    };

    #[cfg(all(target_os = "linux", feature = "unshare"))]
    let socket_queue = match args.socket_transfer_fd {
        None => None,
        Some(fd) => {
            use crate::socket_transfer::{reconstruct_socket, reconstruct_transfer_socket};

            let fd = reconstruct_socket(fd)?;
            let socket = reconstruct_transfer_socket(fd)?;
            let socket = Arc::new(Mutex::new(socket));
            Some(Arc::new(create_socket_queue(socket, ipv6_enabled)))
        }
    };

    #[cfg(not(all(target_os = "linux", feature = "unshare")))]
    let socket_queue = None;

    let mut ipstack_config = ipstack::IpStackConfig::default();
    ipstack_config.mtu(mtu)?;
    let mut tcp_cfg = ipstack::TcpConfig::default();
    tcp_cfg.timeout = std::time::Duration::from_secs(args.tcp_timeout);
    if let Some(mss) = args.tcp_mss {
        tcp_cfg.options = Some(vec![ipstack::TcpOptions::MaximumSegmentSize(mss)]);
    }
    ipstack_config.with_tcp_config(tcp_cfg);
    ipstack_config.udp_timeout(std::time::Duration::from_secs(args.udp_timeout));

    let mut ip_stack = ipstack::IpStack::new(ipstack_config, device);

    #[cfg(feature = "udpgw")]
    let udpgw_client = args.udpgw_server.map(|addr| {
        log::info!("UDP Gateway enabled, server: {addr}");
        use std::time::Duration;
        let client = Arc::new(UdpGwClient::new(
            mtu,
            args.udpgw_connections.unwrap_or(UDPGW_MAX_CONNECTIONS),
            args.udpgw_keepalive.map(Duration::from_secs).unwrap_or(UDPGW_KEEPALIVE_TIME),
            args.udp_timeout,
            addr,
        ));
        let client_keepalive = client.clone();
        let shutdown_clone = shutdown_token.clone();
        tokio::spawn(async move {
            if let Err(err) = client_keepalive.heartbeat_task(shutdown_clone).await {
                log::error!("UDP Gateway heartbeat task error: {err}");
            }
        });
        client
    });

    let mut session_tasks = tokio::task::JoinSet::new();
    if let DataPlaneTarget::Router(router) = &target {
        router.set_dataplane_ready(true);
    }
    let connect_timeout = args.connect_timeout();
    let tcp_timeout = std::time::Duration::from_secs(args.tcp_timeout);
    use std::sync::atomic::Ordering::Relaxed;

    let result: std::io::Result<()> = 'run: loop {
        let task_count = task_count.clone();
        let virtual_dns = virtual_dns.clone();
        let ip_stack_stream = tokio::select! {
            _ = shutdown_token.cancelled() => {
                log::info!("Shutdown received");
                break 'run Ok(());
            }
            _ = session_tasks.join_next(), if !session_tasks.is_empty() => {
                continue;
            }
            ip_stack_stream = ip_stack.accept() => {
                match ip_stack_stream {
                    Ok(stream) => stream,
                    Err(err) => break 'run Err(err.into()),
                }
            }
        };
        let max_sessions = args.max_sessions;
        match ip_stack_stream {
            IpStackStream::Tcp(tcp) => {
                let Some(session_count) = SessionCountGuard::try_new(task_count.clone(), max_sessions) else {
                    if args.exit_on_fatal_error {
                        log::info!("Too many sessions that over {max_sessions}, exiting...");
                        break 'run Ok(());
                    }
                    log::warn!("Too many sessions that over {max_sessions}, dropping new session");
                    continue;
                };
                let info = SessionInfo::new(tcp.local_addr(), tcp.peer_addr(), IpProtocol::Tcp);
                let domain_name = if let Some(virtual_dns) = &virtual_dns {
                    let mut virtual_dns = virtual_dns.lock().await;
                    virtual_dns.touch_ip(&tcp.peer_addr().ip());
                    virtual_dns.resolve_ip(&tcp.peer_addr().ip()).cloned()
                } else {
                    None
                };
                let upstream = match &target {
                    DataPlaneTarget::Router(r) => r.select_upstream(info.src.ip()),
                    DataPlaneTarget::SingleUpstream(u) => Some(u.load()),
                    DataPlaneTarget::LegacySingle(_) => None,
                };
                let manager = upstream
                    .as_ref()
                    .map(|u| Arc::clone(&u.manager))
                    .unwrap_or_else(|| Arc::clone(&mgr));
                // An unmatched router must not be loaded again after a concurrent reload.
                if matches!(&target, DataPlaneTarget::Router(_)) && upstream.is_none() {
                    continue;
                }
                let proxy_handler = match manager.new_proxy_handler(info, domain_name, false).await {
                    Ok(proxy_handler) => proxy_handler,
                    Err(err) => {
                        log::warn!("创建 TCP 代理处理器失败 {info}: {err}");
                        continue;
                    }
                };
                let socks_pool = match &target {
                    DataPlaneTarget::LegacySingle(upstream) => upstream.socks_pool.clone(),
                    _ => upstream.and_then(|u| u.socks_pool.clone()),
                };
                let socket_queue = socket_queue.clone();
                session_tasks.spawn(async move {
                    let _session_count = session_count;
                    if let Err(err) = handle_tcp_session(
                        tcp,
                        proxy_handler,
                        socket_queue,
                        socks_pool,
                        outbound_mark,
                        connect_timeout,
                        tcp_timeout,
                    )
                    .await
                    {
                        log::error!("{info} error \"{err}\"");
                    }
                });
            }
            IpStackStream::Udp(udp) => {
                let udp = UdpDatagramStream::new(udp, mtu);
                let Some(session_count) = SessionCountGuard::try_new(task_count.clone(), max_sessions) else {
                    if args.exit_on_fatal_error {
                        log::info!("Too many sessions that over {max_sessions}, exiting...");
                        break 'run Ok(());
                    }
                    log::warn!("Too many sessions that over {max_sessions}, dropping new session");
                    continue;
                };
                let mut info = SessionInfo::new(udp.local_addr(), udp.peer_addr(), IpProtocol::Udp);
                let upstream = match &target {
                    DataPlaneTarget::Router(r) => r.select_upstream(info.src.ip()),
                    DataPlaneTarget::SingleUpstream(u) => Some(u.load()),
                    DataPlaneTarget::LegacySingle(_) => None,
                };
                if matches!(&target, DataPlaneTarget::Router(_)) && upstream.is_none() {
                    continue;
                }
                let manager = upstream
                    .as_ref()
                    .map(|u| Arc::clone(&u.manager))
                    .unwrap_or_else(|| Arc::clone(&mgr));
                if info.dst.port() == DNS_PORT {
                    if is_private_ip(info.dst.ip()) {
                        info.dst.set_ip(dns_addr); // !!! Here we change the destination address to remote DNS server!!!
                    }
                    if args.dns == ArgDns::OverTcp {
                        info.protocol = IpProtocol::Tcp;
                        let proxy_handler = match manager.new_proxy_handler(info, None, false).await {
                            Ok(proxy_handler) => proxy_handler,
                            Err(err) => {
                                log::warn!("创建 DNS-over-TCP 代理处理器失败 {info}: {err}");
                                continue;
                            }
                        };
                        let socket_queue = socket_queue.clone();
                        session_tasks.spawn(async move {
                            let _session_count = session_count;
                            if let Err(err) =
                                handle_dns_over_tcp_session(udp, proxy_handler, socket_queue, ipv6_enabled, outbound_mark, connect_timeout)
                                    .await
                            {
                                log::error!("{info} error \"{err}\"");
                            }
                        });
                        continue;
                    }
                    if args.dns == ArgDns::Virtual {
                        session_tasks.spawn(async move {
                            let _session_count = session_count;
                            if let Some(virtual_dns) = virtual_dns
                                && let Err(err) = handle_virtual_dns_session(udp, virtual_dns).await
                            {
                                log::error!("{info} error \"{err}\"");
                            }
                        });
                        continue;
                    }
                    assert_eq!(args.dns, ArgDns::Direct);
                }
                let domain_name = if let Some(virtual_dns) = &virtual_dns {
                    let mut virtual_dns = virtual_dns.lock().await;
                    virtual_dns.touch_ip(&udp.peer_addr().ip());
                    virtual_dns.resolve_ip(&udp.peer_addr().ip()).cloned()
                } else {
                    None
                };
                #[cfg(feature = "udpgw")]
                if let Some(udpgw) = udpgw_client.clone() {
                    let tcp_src = match udp.peer_addr() {
                        SocketAddr::V4(_) => SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)),
                        SocketAddr::V6(_) => SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0)),
                    };
                    let tcpinfo = SessionInfo::new(tcp_src, udpgw.get_udpgw_server_addr(), IpProtocol::Tcp);
                    let proxy_handler = match manager.new_proxy_handler(tcpinfo, None, false).await {
                        Ok(proxy_handler) => proxy_handler,
                        Err(err) => {
                            log::warn!("创建 UDPGW 代理处理器失败 {tcpinfo}: {err}");
                            continue;
                        }
                    };
                    let queue = socket_queue.clone();
                    session_tasks.spawn(async move {
                        let _session_count = session_count;
                        let dst = info.dst; // real UDP destination address
                        let dst_addr = match domain_name {
                            Some(ref d) => socks5_impl::Address::from((d.clone(), dst.port())),
                            None => dst.into(),
                        };
                        if let Err(e) = handle_udp_gateway_session(
                            udp,
                            udpgw,
                            &dst_addr,
                            proxy_handler,
                            queue,
                            ipv6_enabled,
                            ConnectionOptions {
                                mark: outbound_mark,
                                timeout: connect_timeout,
                            },
                        )
                        .await
                        {
                            log::info!("Ending {info} with \"{e}\"");
                        }
                    });
                    continue;
                }
                let proxy_type = match &target {
                    DataPlaneTarget::LegacySingle(upstream) => upstream.proxy_type,
                    _ => upstream.map(|u| u.params.proxy_type).unwrap_or(ProxyType::Socks5),
                };

                match manager.new_proxy_handler(info, domain_name, true).await {
                    Ok(proxy_handler) => {
                        let socket_queue = socket_queue.clone();
                        session_tasks.spawn(async move {
                            let _session_count = session_count;
                            if let Err(err) = handle_udp_associate_session(
                                udp,
                                proxy_type,
                                proxy_handler,
                                socket_queue,
                                ipv6_enabled,
                                outbound_mark,
                                connect_timeout,
                            )
                            .await
                            {
                                log::info!("Ending {info} with \"{err}\"");
                            }
                        });
                    }
                    Err(e) => {
                        log::error!("Failed to create UDP connection: {e}");
                    }
                }
            }
            IpStackStream::UnknownTransport(u) => {
                let len = u.payload().len();
                log::info!("#0 unhandled transport - Ip Protocol {:?}, length {}", u.ip_protocol(), len);
                continue;
            }
            IpStackStream::UnknownNetwork(pkt) => {
                log::info!("#0 unknown transport - {} bytes", pkt.len());
                continue;
            }
        }
    };

    if let DataPlaneTarget::Router(router) = &target {
        router.set_dataplane_ready(false);
    }
    shutdown_token.cancel();
    session_tasks.abort_all();
    while session_tasks.join_next().await.is_some() {}

    result?;
    Ok(task_count.load(Relaxed))
}

#[cfg(all(test, target_os = "linux", feature = "unshare"))]
mod socket_queue_tests {
    use super::create_socket_queue;
    use std::sync::Arc;
    use tokio::sync::Mutex;

    #[tokio::test]
    async fn ipv4_only_mode_does_not_start_ipv6_queues() {
        let (local, _peer) = tokio::net::UnixDatagram::pair().unwrap();
        let queue = create_socket_queue(Arc::new(Mutex::new(local)), false);

        assert!(queue.tcp_v6.is_none());
        assert!(queue.udp_v6.is_none());
    }
}

async fn handle_virtual_dns_session(mut udp: UdpDatagramStream, dns: Arc<Mutex<VirtualDns>>) -> crate::Result<()> {
    let mut buf = vec![0_u8; UDP_BUFFER_SIZE];
    loop {
        let len = match udp.read(&mut buf).await {
            Err(e) => {
                // indicate UDP read fails not an error.
                log::debug!("Virtual DNS session error: {e}");
                break;
            }
            Ok(len) => len,
        };
        if len == 0 {
            break;
        }
        let (msg, qname, ip) = dns.lock().await.generate_query(&buf[..len])?;
        udp.write_datagram(&msg).await?;
        log::debug!("Virtual DNS query: {qname} -> {ip}");
    }
    Ok(())
}

/// 双向转发并在任意方向长时间无流量（含上游半开/静默断连）时触发共享空闲超时。
pub(crate) async fn copy_bidirectional_with_idle<CR, CW, SR, SW>(
    client_reader: &mut CR,
    client_writer: &mut CW,
    server_reader: &mut SR,
    server_writer: &mut SW,
    timeout: std::time::Duration,
) -> crate::Result<()>
where
    CR: AsyncRead + Unpin,
    CW: AsyncWrite + Unpin,
    SR: AsyncRead + Unpin,
    SW: AsyncWrite + Unpin,
{
    let (activity, mut last_activity) = tokio::sync::watch::channel(tokio::time::Instant::now());
    let forward = copy_direction(client_reader, server_writer, true, &activity);
    let reverse = copy_direction(server_reader, client_writer, false, &activity);
    let idle = async {
        loop {
            let deadline = *last_activity.borrow_and_update() + timeout;
            tokio::select! {
                _ = tokio::time::sleep_until(deadline) => {
                    if tokio::time::Instant::now() >= *last_activity.borrow() + timeout {
                        return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "TCP session idle timeout").into());
                    }
                }
                changed = last_activity.changed() => {
                    changed.map_err(|_| std::io::Error::from(std::io::ErrorKind::UnexpectedEof))?;
                }
            }
        }
    };
    tokio::select! {
        result = async { tokio::try_join!(forward, reverse).map(|_| ()) } => result,
        result = idle => result,
    }
}

async fn copy_direction<R, W>(
    reader: &mut R,
    writer: &mut W,
    is_tx: bool,
    activity: &tokio::sync::watch::Sender<tokio::time::Instant>,
) -> crate::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buffer = [0; 16384];
    loop {
        let len = reader.read(&mut buffer).await?;
        if len == 0 {
            writer.shutdown().await?;
            return Ok(());
        }
        activity.send_replace(tokio::time::Instant::now());
        let mut written = 0;
        while written < len {
            let count = writer.write(&buffer[written..len]).await?;
            if count == 0 {
                return Err(std::io::Error::from(std::io::ErrorKind::WriteZero).into());
            }
            written += count;
            activity.send_replace(tokio::time::Instant::now());
            let (tx, rx) = if is_tx { (count, 0) } else { (0, count) };
            let _ = crate::traffic_status::traffic_status_update(tx, rx);
        }
    }
}

async fn handle_tcp_session(
    mut tcp_stack: IpStackTcpStream,
    proxy_handler: Arc<Mutex<dyn ProxyHandler>>,
    socket_queue: Option<Arc<SocketQueue>>,
    socks_pool: Option<crate::socks_pool::SocksTcpPool>,
    outbound_mark: Option<u32>,
    connect_timeout: std::time::Duration,
    tcp_timeout: std::time::Duration,
) -> crate::Result<()> {
    let (session_info, server_addr, domain_name) = {
        let handler = proxy_handler.lock().await;
        (handler.get_session_info(), handler.get_server_addr(), handler.get_domain_name())
    };

    log::info!("Beginning {session_info}");

    let mut server = if socket_queue.is_none()
        && let Some(pool) = socks_pool
    {
        match pool.acquire_and_connect(session_info.dst, domain_name.as_deref()).await {
            Ok(stream) => stream,
            Err(err) => {
                let _ = tcp_stack.shutdown().await;
                return Err(err);
            }
        }
    } else {
        let mut server = tokio::time::timeout(connect_timeout, create_tcp_stream(&socket_queue, server_addr, outbound_mark))
            .await
            .map_err(|_| std::io::Error::from(ErrorKind::TimedOut))??;

        if let Err(e) =
            crate::socks_pool::with_connect_timeout(connect_timeout, handle_proxy_session_inner(&mut server, proxy_handler.clone())).await
        {
            tcp_stack.shutdown().await?;
            return Err(e);
        }

        // Bytes the destination sent before the client said anything can arrive in
        // the same read as the proxy's handshake reply. They are still buffered in
        // the handler and must reach the client before anything read later.
        let early = take_early_server_data(&proxy_handler).await?;
        if !early.is_empty() {
            tcp_stack.write_all(&early).await?;
        }
        server
    };

    let (mut t_rx, mut t_tx) = tokio::io::split(tcp_stack);
    let (mut s_rx, mut s_tx) = server.split();
    let res = copy_bidirectional_with_idle(&mut t_rx, &mut t_tx, &mut s_rx, &mut s_tx, tcp_timeout).await;
    log::info!("Ending {session_info} with {res:?}");

    Ok(())
}

#[cfg(feature = "udpgw")]
struct ConnectionOptions {
    mark: Option<u32>,
    timeout: std::time::Duration,
}

#[cfg(feature = "udpgw")]
async fn handle_udp_gateway_session(
    mut udp_stack: UdpDatagramStream,
    udpgw_client: Arc<UdpGwClient>,
    udp_dst: &socks5_impl::Address,
    proxy_handler: Arc<Mutex<dyn ProxyHandler>>,
    socket_queue: Option<Arc<SocketQueue>>,
    ipv6_enabled: bool,
    connection: ConnectionOptions,
) -> crate::Result<()> {
    let ConnectionOptions {
        mark: outbound_mark,
        timeout: connect_timeout,
    } = connection;
    let proxy_server_addr = { proxy_handler.lock().await.get_server_addr() };
    let udp_mtu = udpgw_client.get_udp_mtu();
    let udp_timeout = udpgw_client.get_udp_timeout();

    let mut stream = loop {
        match udpgw_client.pop_server_connection_from_queue().await {
            Some(mut stream) => {
                if stream.is_closed() {
                    continue;
                } else {
                    stream.rotate_serial_number();
                    break stream;
                }
            }
            None => {
                let mut tcp_server_stream =
                    tokio::time::timeout(connect_timeout, create_tcp_stream(&socket_queue, proxy_server_addr, outbound_mark))
                        .await
                        .map_err(|_| std::io::Error::from(ErrorKind::TimedOut))??;
                if let Err(e) = handle_proxy_session(&mut tcp_server_stream, proxy_handler, connect_timeout).await {
                    return Err(format!("udpgw connection error: {e}").into());
                }
                break UdpGwClientStream::new(tcp_server_stream);
            }
        }
    };

    let tcp_local_addr = stream.local_addr();
    let sn = stream.serial_number();

    log::info!("[UdpGw] Beginning stream {} {} -> {}", sn, tcp_local_addr, udp_dst);

    let Some(mut reader) = stream.get_reader() else {
        return Err("get reader failed".into());
    };

    let Some(mut writer) = stream.get_writer() else {
        return Err("get writer failed".into());
    };

    let mut tmp_buf = vec![0; UDP_BUFFER_SIZE];
    // Partial inbound frame kept outside any future: makes the recv branch
    // cancellation-safe under tokio::select! (see recv_udpgw_packet_csafe).
    let mut recv_acc: Vec<u8> = Vec::with_capacity(4096);
    // The connection may only go back to the pool when the flow ends without
    // leaving a partially read frame behind (see recv_udpgw_packet_csafe).
    let mut reusable = false;

    loop {
        tokio::select! {
            len = udp_stack.read(&mut tmp_buf) => {
                let read_len = match len {
                    Ok(0) => {
                        log::info!("[UdpGw] Ending stream {} {} <> {}", sn, tcp_local_addr, udp_dst);
                        reusable = true;
                        break;
                    }
                    Ok(n) => n,
                    Err(e) => {
                        log::info!("[UdpGw] Ending stream {} {} <> {} with udp stack \"{}\"", sn, tcp_local_addr, udp_dst, e);
                        reusable = true;
                        break;
                    }
                };
                crate::traffic_status::traffic_status_update(read_len, 0)?;
                let sn = stream.serial_number();
                if let Err(e) = UdpGwClient::send_udpgw_packet(ipv6_enabled, &tmp_buf[0..read_len], udp_dst, sn, &mut writer).await {
                    log::info!("[UdpGw] Ending stream {} {} <> {} with send_udpgw_packet {}", sn, tcp_local_addr, udp_dst, e);
                    break;
                }
                log::debug!("[UdpGw] stream {} {} -> {} send len {}", sn, tcp_local_addr, udp_dst, read_len);
                stream.update_activity();
            }
            // Cancellation-safe reader (plain read() + caller-owned buffer):
            // a select! cancellation mid-frame must never lose socket bytes.
            // The per-read timeout is refreshed on every loop iteration, i.e.
            // whenever the application sends a datagram, so active flows keep
            // the stream alive while idle ones are still closed after udp_timeout.
            ret = UdpGwClient::recv_udpgw_packet_csafe(udp_mtu, udp_timeout, &mut reader, &mut recv_acc) => {
                if let Ok((len, _)) = ret {
                    crate::traffic_status::traffic_status_update(0, len)?;
                }
                match ret {
                    Err(e) => {
                        log::warn!("[UdpGw] Ending stream {} {} <> {} with recv_udpgw_packet {}", sn, tcp_local_addr, udp_dst, e);
                        stream.close();
                        break;
                    }
                    Ok((_, packet)) => match packet {
                        //should not received keepalive
                        UdpGwResponse::KeepAlive => {
                            log::error!("[UdpGw] Ending stream {} {} <> {} with recv keepalive", sn, tcp_local_addr, udp_dst);
                            stream.close();
                            break;
                        }
                        //server udp may be timeout,can continue to receive udp data?
                        UdpGwResponse::Error => {
                            log::info!("[UdpGw] Ending stream {} {} <> {} with recv udp error", sn, tcp_local_addr, udp_dst);
                            stream.update_activity();
                            continue;
                        }
                        UdpGwResponse::TcpClose => {
                            log::error!("[UdpGw] Ending stream {} {} <> {} with tcp closed", sn, tcp_local_addr, udp_dst);
                            stream.close();
                            break;
                        }
                        UdpGwResponse::Data(data) => {
                            let conn_id = data.header.conn_id;
                            if conn_id != sn {
                                log::debug!("[UdpGw] stream {sn} {tcp_local_addr} <- {udp_dst} ignoring late packet for retired conn_id {conn_id}");
                                stream.update_activity();
                                continue;
                            }
                            use socks5_impl::StreamOperation;
                            let len = data.len();
                            let f = data.header.flags;
                            log::debug!("[UdpGw] stream {sn} {} <- {} receive {f} len {len}", tcp_local_addr, udp_dst);
                            if let Err(e) = udp_stack.write_datagram(&data.data).await {
                                log::error!("[UdpGw] Ending stream {} {} <> {} with send_udp_packet {}", sn, tcp_local_addr, udp_dst, e);
                                reusable = true;
                                break;
                            }
                        }
                    }
                }
                stream.update_activity();
            }
        }
    }

    // A connection may only return to the pool when no partial inbound frame is
    // buffered: `recv_acc` can still hold bytes read from the socket before the
    // recv branch was cancelled, and the next reader would start mid-stream.
    if reusable && recv_acc.is_empty() {
        match UdpGwClient::send_udpgw_close_packet(sn, &mut writer).await {
            Ok(len) => {
                crate::traffic_status::traffic_status_update(len, 0)?;
                stream.update_activity();
                udpgw_client.store_server_connection_full(stream, reader, writer).await;
            }
            Err(e) => {
                log::debug!("[UdpGw] stream {sn} {tcp_local_addr} -> {udp_dst} send close packet failed: {e}");
                stream.close();
            }
        }
    } else {
        stream.close();
    }
    Ok(())
}

/// 解析并校验 SOCKS5 UDP 响应包头部，返回有效负载切片。
pub(crate) fn extract_socks5_udp_payload<'a>(packet: &'a [u8], expected_dst: SocketAddr, domain_name: Option<&str>) -> Option<&'a [u8]> {
    use socks5_impl::{Address, StreamOperation, protocol::UdpHeader};

    let header = UdpHeader::retrieve_from_stream(&mut &packet[..]).ok()?;
    if header.frag != 0 || header.len() > packet.len() {
        return None;
    }
    let valid_source = match &header.address {
        Address::SocketAddress(addr) => addr.port() == expected_dst.port() && (domain_name.is_some() || *addr == expected_dst),
        Address::DomainAddress(name, port) => {
            *port == expected_dst.port() && domain_name.is_some_and(|domain| name.as_ref().eq_ignore_ascii_case(domain))
        }
    };
    if !valid_source {
        return None;
    }
    Some(&packet[header.len()..])
}

async fn handle_udp_associate_session(
    mut udp_stack: UdpDatagramStream,
    proxy_type: ProxyType,
    proxy_handler: Arc<Mutex<dyn ProxyHandler>>,
    socket_queue: Option<Arc<SocketQueue>>,
    ipv6_enabled: bool,
    outbound_mark: Option<u32>,
    connect_timeout: std::time::Duration,
) -> crate::Result<()> {
    use socks5_impl::{Address, StreamOperation, protocol::UdpHeader};

    let (session_info, server_addr, domain_name, udp_addr) = {
        let handler = proxy_handler.lock().await;
        (
            handler.get_session_info(),
            handler.get_server_addr(),
            handler.get_domain_name(),
            handler.get_udp_associate(),
        )
    };

    log::info!("Beginning {session_info}");

    // `ctrl_server` 必须保持存活，一旦控制 TCP 断开即结束 UDP 会话。
    let (mut ctrl_server, mut udp_addr) = match udp_addr {
        Some(udp_addr) => (None, udp_addr),
        None => {
            let mut server = tokio::time::timeout(connect_timeout, create_tcp_stream(&socket_queue, server_addr, outbound_mark))
                .await
                .map_err(|_| std::io::Error::from(ErrorKind::TimedOut))??;
            let udp_addr = handle_proxy_session(&mut server, proxy_handler, connect_timeout).await?;
            (Some(server), udp_addr.ok_or("udp associate failed")?)
        }
    };

    if udp_addr.ip().is_unspecified() {
        udp_addr.set_ip(server_addr.ip());
    }
    let mut udp_server = tokio::time::timeout(connect_timeout, create_udp_stream(&socket_queue, udp_addr, outbound_mark))
        .await
        .map_err(|_| std::io::Error::from(ErrorKind::TimedOut))??;

    let mut buf1 = vec![0_u8; UDP_BUFFER_SIZE];
    let mut buf2 = vec![0_u8; UDP_BUFFER_SIZE];
    let mut ctrl_probe = [0_u8; 16];
    // 预分配栈上发送缓冲，消除 UDP 热路径每包 Vec 堆分配
    let mut send_buf = [0_u8; 4352];
    loop {
        tokio::select! {
            read = async {
                if let Some(ref mut ctrl) = ctrl_server {
                    ctrl.read(&mut ctrl_probe).await
                } else {
                    std::future::pending().await
                }
            } => {
                match read {
                    Ok(n) if n > 0 => continue,
                    _ => break,
                }
            }
            len = udp_stack.read(&mut buf1) => {
                let len = len?;
                if len == 0 {
                    break;
                }
                let buf1 = &buf1[..len];

                crate::traffic_status::traffic_status_update(len, 0)?;

                if let ProxyType::Socks4 | ProxyType::Socks5 = proxy_type {
                    let s5addr = if let Some(domain_name) = &domain_name {
                        Address::DomainAddress(domain_name.clone().into(), session_info.dst.port())
                    } else {
                        session_info.dst.into()
                    };

                    // 将 SOCKS5 UDP 头与负载写入固定缓冲，避免堆分配
                    let header = UdpHeader::new(0, s5addr);
                    let header_len = header.len();
                    if header_len + len > 65507 {
                        return Err(std::io::Error::new(
                            ErrorKind::InvalidInput,
                            "SOCKS5 UDP datagram exceeds maximum size",
                        )
                        .into());
                    }
                    if header_len + len <= send_buf.len() {
                        let mut cursor = std::io::Cursor::new(&mut send_buf[..header_len]);
                        header.write_to_stream(&mut cursor)?;
                        send_buf[header_len..header_len + len].copy_from_slice(buf1);
                        udp_server.write_all(&send_buf[..header_len + len]).await?;
                    } else {
                        let mut fallback = Vec::with_capacity(header_len + len);
                        header.write_to_stream(&mut fallback)?;
                        fallback.extend_from_slice(buf1);
                        udp_server.write_all(&fallback).await?;
                    }
                } else {
                    udp_server.write_all(buf1).await?;
                }
            }
            len = udp_server.read(&mut buf2) => {
                let len = len?;
                if len == 0 {
                    break;
                }
                let buf2 = &buf2[..len];

                crate::traffic_status::traffic_status_update(0, len)?;

                if let ProxyType::Socks4 | ProxyType::Socks5 = proxy_type {
                    let Some(data) = extract_socks5_udp_payload(buf2, session_info.dst, domain_name.as_deref()) else {
                        continue;
                    };

                    if session_info.dst.port() == DNS_PORT {
                        let mut message = dns::parse_data_to_dns_message(data, false)?;
                        if !ipv6_enabled {
                            dns::remove_ipv6_entries(&mut message);
                        }
                        let dns_bytes = message.to_vec()?;
                        udp_stack.write_datagram(&dns_bytes).await?;
                    } else {
                        udp_stack.write_datagram(data).await?;
                    }
                } else {
                    udp_stack.write_datagram(buf2).await?;
                }
            }
        }
    }

    log::info!("Ending {session_info}");

    Ok(())
}

async fn handle_dns_over_tcp_session(
    mut udp_stack: UdpDatagramStream,
    proxy_handler: Arc<Mutex<dyn ProxyHandler>>,
    socket_queue: Option<Arc<SocketQueue>>,
    ipv6_enabled: bool,
    outbound_mark: Option<u32>,
    connect_timeout: std::time::Duration,
) -> crate::Result<()> {
    let (session_info, server_addr) = {
        let handler = proxy_handler.lock().await;

        (handler.get_session_info(), handler.get_server_addr())
    };

    let mut server = tokio::time::timeout(connect_timeout, create_tcp_stream(&socket_queue, server_addr, outbound_mark))
        .await
        .map_err(|_| std::io::Error::from(ErrorKind::TimedOut))??;

    log::info!("Beginning {session_info}");

    let _ = handle_proxy_session(&mut server, proxy_handler, connect_timeout).await?;

    let mut buf1 = vec![0_u8; UDP_BUFFER_SIZE];
    let mut buf2 = [0_u8; 4096];
    let mut response_buffer = Vec::new();
    loop {
        tokio::select! {
            len = udp_stack.read(&mut buf1) => {
                let len = len?;
                if len == 0 {
                    break;
                }
                let buf1 = &buf1[..len];

                _ = dns::parse_data_to_dns_message(buf1, false)?;

                // Insert the DNS message length in front of the payload
                let len = u16::try_from(buf1.len())?;
                let mut buf = Vec::with_capacity(std::mem::size_of::<u16>() + usize::from(len));
                buf.extend_from_slice(&len.to_be_bytes());
                buf.extend_from_slice(buf1);

                server.write_all(&buf).await?;

                crate::traffic_status::traffic_status_update(buf.len(), 0)?;
            }
            len = server.read(&mut buf2) => {
                let len = len?;
                if len == 0 {
                    break;
                }
                crate::traffic_status::traffic_status_update(0, len)?;

                for packet in decode_dns_tcp_responses(&mut response_buffer, &buf2[..len], ipv6_enabled)? {
                    udp_stack.write_datagram(&packet).await?;
                }
            }
        }
    }

    log::info!("Ending {session_info}");

    Ok(())
}

fn decode_dns_tcp_responses(buffer: &mut Vec<u8>, received: &[u8], ipv6_enabled: bool) -> crate::Result<Vec<Vec<u8>>> {
    buffer.extend_from_slice(received);

    let mut consumed = 0;
    let mut responses = Vec::new();
    while buffer.len() - consumed >= 2 {
        let message_len = u16::from_be_bytes([buffer[consumed], buffer[consumed + 1]]) as usize;
        let frame_end = consumed + 2 + message_len;
        if buffer.len() < frame_end {
            break;
        }

        let mut message = dns::parse_data_to_dns_message(&buffer[consumed + 2..frame_end], false)?;
        let name = dns::extract_domain_from_dns_message(&message)?;
        let ip = dns::extract_ipaddr_from_dns_message(&message);
        log::trace!("DNS over TCP query result: {name} -> {ip:?}");

        if !ipv6_enabled {
            dns::remove_ipv6_entries(&mut message);
        }
        responses.push(message.to_vec()?);
        consumed = frame_end;
    }

    if consumed > 0 {
        buffer.drain(..consumed);
    }
    Ok(responses)
}

#[cfg(target_os = "linux")]
pub(crate) async fn connect_tproxy_with_early_data(
    info: SessionInfo,
    upstream: &crate::router::ResolvedUpstream,
    args: &Args,
) -> crate::Result<(TcpStream, Vec<u8>)> {
    crate::socks_pool::with_connect_timeout(args.connect_timeout(), async {
        if let Some(pool) = &upstream.socks_pool {
            return Ok((pool.acquire_and_connect(info.dst, None).await?, Vec::new()));
        }
        let handler = upstream.manager.new_proxy_handler(info, None, false).await?;
        let addr = handler.lock().await.get_server_addr();
        let mut stream = create_tcp_stream(&None, addr, args.socket_mark()).await?;
        handle_proxy_session_inner(&mut stream, handler.clone()).await?;
        let early = take_early_server_data(&handler).await?;
        Ok((stream, early))
    })
    .await
}

/// Returns server data that arrived together with the proxy handshake reply.
///
/// `handle_proxy_session` stops as soon as the handler reports the connection
/// established. Any bytes that followed the reply in the same read are left in
/// the handler's server-side input buffer, because the handler only moves that
/// buffer to its client-bound output once the handler processes its pending data.
async fn take_early_server_data(proxy_handler: &Arc<Mutex<dyn ProxyHandler>>) -> crate::Result<Vec<u8>> {
    let mut handler = proxy_handler.lock().await;
    handler.process_pending().await?;
    let data = handler.peek_data(OutgoingDirection::ToClient).buffer.to_vec();
    handler.consume_data(OutgoingDirection::ToClient, data.len());
    Ok(data)
}

/// This function is used to handle the business logic of tun2proxy and SOCKS5 server.
/// When handling UDP proxy, the return value UDP associate IP address is the result of this business logic.
/// However, when handling TCP business logic, the return value Ok(None) is meaningless, just indicating that the operation was successful.
async fn handle_proxy_session(
    server: &mut TcpStream,
    proxy_handler: Arc<Mutex<dyn ProxyHandler>>,
    connect_timeout: std::time::Duration,
) -> crate::Result<Option<SocketAddr>> {
    crate::socks_pool::with_connect_timeout(connect_timeout, handle_proxy_session_inner(server, proxy_handler)).await
}

async fn handle_proxy_session_inner(
    server: &mut TcpStream,
    proxy_handler: Arc<Mutex<dyn ProxyHandler>>,
) -> crate::Result<Option<SocketAddr>> {
    let mut launched = false;
    let mut proxy_handler = proxy_handler.lock().await;
    let dir = OutgoingDirection::ToServer;
    let (mut tx, mut rx) = (0, 0);

    loop {
        if proxy_handler.connection_established() {
            break;
        }

        if !launched {
            let data = proxy_handler.peek_data(dir).buffer;
            let len = data.len();
            if len == 0 {
                return Err("proxy_handler launched went wrong".into());
            }
            server.write_all(data).await?;
            proxy_handler.consume_data(dir, len);
            tx += len;

            launched = true;
        }

        let mut buf = [0_u8; 4096];
        let len = server.read(&mut buf).await?;
        if len == 0 {
            return Err("server closed accidentially".into());
        }
        rx += len;
        let event = IncomingDataEvent {
            direction: IncomingDirection::FromServer,
            buffer: &buf[..len],
        };
        proxy_handler.push_data(event).await?;

        let data = proxy_handler.peek_data(dir).buffer;
        let len = data.len();
        if len > 0 {
            server.write_all(data).await?;
            proxy_handler.consume_data(dir, len);
            tx += len;
        }
    }
    crate::traffic_status::traffic_status_update(tx, rx)?;
    Ok(proxy_handler.get_udp_associate())
}

#[cfg(test)]
mod dns_tcp_response_tests {
    use super::*;
    use hickory_proto::{
        op::{Message, MessageType, OpCode, Query},
        rr::{
            Name, RData, Record, RecordType,
            rdata::{A, AAAA},
        },
    };
    use std::{
        net::{Ipv4Addr, Ipv6Addr},
        str::FromStr,
    };

    fn response_frame(name: &str, record_type: RecordType) -> Vec<u8> {
        let name = Name::from_str(name).unwrap();
        let mut message = Message::new(0, MessageType::Response, OpCode::Query);
        message.add_query(Query::query(name.clone(), record_type));
        let answer = match record_type {
            RecordType::A => Record::from_rdata(name, 60, RData::A(A(Ipv4Addr::new(192, 0, 2, 1)))),
            RecordType::AAAA => Record::from_rdata(name, 60, RData::AAAA(AAAA(Ipv6Addr::LOCALHOST))),
            _ => panic!("test response must use A or AAAA"),
        };
        message.add_answer(answer);
        let message = message.to_vec().unwrap();
        let mut frame = Vec::with_capacity(message.len() + 2);
        frame.extend_from_slice(&(message.len() as u16).to_be_bytes());
        frame.extend_from_slice(&message);
        frame
    }

    #[test]
    fn dns_tcp_responses_survive_split_prefix_and_body() {
        let frame = response_frame("example.org.", RecordType::A);
        let mut pending = Vec::new();

        assert!(decode_dns_tcp_responses(&mut pending, &frame[..1], true).unwrap().is_empty());
        assert_eq!(pending, frame[..1]);
        assert!(decode_dns_tcp_responses(&mut pending, &frame[1..5], true).unwrap().is_empty());
        assert_eq!(pending, frame[..5]);

        let responses = decode_dns_tcp_responses(&mut pending, &frame[5..], true).unwrap();
        assert_eq!(responses.len(), 1);
        assert!(pending.is_empty());
        let response = dns::parse_data_to_dns_message(&responses[0], false).unwrap();
        assert_eq!(
            dns::extract_ipaddr_from_dns_message(&response).unwrap(),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))
        );
    }

    #[test]
    fn dns_tcp_decoder_handles_coalesced_frames_and_ipv6_filtering() {
        let a_frame = response_frame("a.example.", RecordType::A);
        let aaaa_frame = response_frame("aaaa.example.", RecordType::AAAA);
        let mut coalesced = a_frame;
        coalesced.extend_from_slice(&aaaa_frame);
        let mut pending = Vec::new();

        let responses = decode_dns_tcp_responses(&mut pending, &coalesced, false).unwrap();
        assert_eq!(responses.len(), 2);
        assert!(pending.is_empty());
        let a_response = dns::parse_data_to_dns_message(&responses[0], false).unwrap();
        assert_eq!(a_response.answers.len(), 1);
        let aaaa_response = dns::parse_data_to_dns_message(&responses[1], false).unwrap();
        assert!(aaaa_response.answers.is_empty());
    }

    #[test]
    fn session_count_guard_releases_count_on_early_exit() {
        let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let result: Result<(), ()> = {
            let _guard = SessionCountGuard::new(count.clone());
            assert_eq!(count.load(std::sync::atomic::Ordering::Relaxed), 1);
            Err(())
        };

        assert!(result.is_err());
        assert_eq!(count.load(std::sync::atomic::Ordering::Relaxed), 0);
    }
}

#[cfg(test)]
mod early_server_data_tests {
    use super::*;
    use socks5_impl::protocol::Version::V5;

    fn session() -> SessionInfo {
        SessionInfo::new(
            "10.0.0.2:40000".parse().unwrap(),
            "203.0.113.9:22".parse().unwrap(),
            IpProtocol::Tcp,
        )
    }

    /// Drains what the handler wants to send to the proxy, as the session loop does.
    async fn drain_to_server(handler: &Arc<Mutex<dyn ProxyHandler>>) {
        let mut handler = handler.lock().await;
        let len = handler.peek_data(OutgoingDirection::ToServer).buffer.len();
        handler.consume_data(OutgoingDirection::ToServer, len);
    }

    async fn from_server(handler: &Arc<Mutex<dyn ProxyHandler>>, bytes: &[u8]) {
        let event = IncomingDataEvent {
            direction: IncomingDirection::FromServer,
            buffer: bytes,
        };
        handler.lock().await.push_data(event).await.unwrap();
    }

    /// A server that speaks first (SSH, SMTP, FTP) can have its first bytes
    /// arrive in the same read as the SOCKS5 reply. They must reach the client.
    #[tokio::test]
    async fn socks5_data_read_with_the_reply_is_kept() {
        let manager = SocksProxyManager::new("127.0.0.1:1080".parse().unwrap(), V5, None);
        let handler = manager.new_proxy_handler(session(), None, false).await.unwrap();

        drain_to_server(&handler).await; // greeting
        from_server(&handler, &[5, 0]).await; // NO AUTH chosen
        drain_to_server(&handler).await; // CONNECT request

        let mut reply_and_banner = vec![5, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        reply_and_banner.extend_from_slice(b"SSH-2.0-test\r\n");
        from_server(&handler, &reply_and_banner).await;
        assert!(handler.lock().await.connection_established());

        assert_eq!(take_early_server_data(&handler).await.unwrap(), b"SSH-2.0-test\r\n");
        assert!(take_early_server_data(&handler).await.unwrap().is_empty(), "drained once");
    }

    /// The same for an HTTP CONNECT proxy, whose 200 response can be followed
    /// by the destination's first bytes in one read.
    #[tokio::test]
    async fn http_connect_data_read_with_the_response_is_kept() {
        let manager = HttpManager::new("127.0.0.1:8080".parse().unwrap(), None);
        let handler = manager.new_proxy_handler(session(), None, false).await.unwrap();

        drain_to_server(&handler).await; // CONNECT request
        from_server(&handler, b"HTTP/1.1 200 Connection established\r\n\r\n220 smtp.test ESMTP\r\n").await;
        assert!(handler.lock().await.connection_established());

        assert_eq!(take_early_server_data(&handler).await.unwrap(), b"220 smtp.test ESMTP\r\n");
    }

    /// With nothing after the reply, there is nothing to deliver.
    #[tokio::test]
    async fn a_bare_reply_leaves_nothing_behind() {
        let manager = SocksProxyManager::new("127.0.0.1:1080".parse().unwrap(), V5, None);
        let handler = manager.new_proxy_handler(session(), None, false).await.unwrap();
        drain_to_server(&handler).await;
        from_server(&handler, &[5, 0]).await;
        drain_to_server(&handler).await;
        from_server(&handler, &[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await;
        assert!(handler.lock().await.connection_established());
        assert!(take_early_server_data(&handler).await.unwrap().is_empty());
    }
}

#[cfg(test)]
mod copy_tests {
    use super::*;
    use tokio::net::TcpListener;

    async fn socket_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        (client, server)
    }

    #[tokio::test]
    async fn write_backpressure_does_not_block_reverse_traffic() {
        let (client, mut proxy_client) = socket_pair().await;
        let (mut proxy_server, server) = socket_pair().await;
        let payload = vec![42; 16 * 1024 * 1024];
        let expected = payload.clone();
        let (mut client_reader, mut client_writer) = client.into_split();
        let (mut server_reader, mut server_writer) = server.into_split();
        let (notify, notified) = tokio::sync::oneshot::channel();
        let write_task = tokio::spawn(async move {
            client_writer.write_all(&payload).await.unwrap();
            client_writer.shutdown().await.unwrap();
        });
        let read_task = tokio::spawn(async move {
            let mut marker = [0; 1];
            client_reader.read_exact(&mut marker).await.unwrap();
            assert_eq!(&marker, b"!");
            notify.send(()).unwrap();
        });
        let server_task = tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(150)).await;
            server_writer.write_all(b"!").await.unwrap();
            notified.await.unwrap();
            let mut received = Vec::new();
            server_reader.read_to_end(&mut received).await.unwrap();
            server_writer.shutdown().await.unwrap();
            assert_eq!(received, expected);
        });
        let (mut cr, mut cw) = proxy_client.split();
        let (mut sr, mut sw) = proxy_server.split();
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            copy_bidirectional_with_idle(&mut cr, &mut cw, &mut sr, &mut sw, std::time::Duration::from_secs(2)),
        )
        .await;
        if !matches!(&result, Ok(Ok(()))) {
            write_task.abort();
            read_task.abort();
            server_task.abort();
        }
        assert!(matches!(&result, Ok(Ok(()))), "reverse direction stalled: {result:?}");
        write_task.await.unwrap();
        read_task.await.unwrap();
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn half_close_still_allows_a_response() {
        let (mut client, mut proxy_client) = socket_pair().await;
        let (mut proxy_server, mut server) = socket_pair().await;
        let client_task = async {
            client.write_all(b"request").await.unwrap();
            client.shutdown().await.unwrap();
            let mut response = Vec::new();
            client.read_to_end(&mut response).await.unwrap();
            assert_eq!(response, b"response");
        };
        let server_task = async {
            let mut request = Vec::new();
            server.read_to_end(&mut request).await.unwrap();
            assert_eq!(request, b"request");
            server.write_all(b"response").await.unwrap();
            server.shutdown().await.unwrap();
        };
        let (mut cr, mut cw) = proxy_client.split();
        let (mut sr, mut sw) = proxy_server.split();
        let copy_task = copy_bidirectional_with_idle(&mut cr, &mut cw, &mut sr, &mut sw, std::time::Duration::from_secs(2));
        let (_, _, result) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            tokio::join!(client_task, server_task, copy_task)
        })
        .await
        .unwrap();
        result.unwrap();
    }

    #[tokio::test]
    async fn idle_connections_have_a_shared_deadline() {
        let (_client, mut proxy_client) = socket_pair().await;
        let (mut proxy_server, _server) = socket_pair().await;
        let (mut cr, mut cw) = proxy_client.split();
        let (mut sr, mut sw) = proxy_server.split();
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            copy_bidirectional_with_idle(&mut cr, &mut cw, &mut sr, &mut sw, std::time::Duration::from_millis(30)),
        )
        .await
        .unwrap();
        assert!(matches!(result, Err(crate::Error::Io(error)) if error.kind() == ErrorKind::TimedOut));
    }

    #[tokio::test]
    async fn traffic_in_one_direction_keeps_both_directions_alive() {
        let (mut client, mut proxy_client) = socket_pair().await;
        let (mut proxy_server, mut server) = socket_pair().await;
        let client_task = async {
            for _ in 0..8 {
                let mut byte = [0; 1];
                client.read_exact(&mut byte).await.unwrap();
                assert_eq!(&byte, b"!");
            }
            client.shutdown().await.unwrap();
        };
        let server_task = async {
            for _ in 0..8 {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                server.write_all(b"!").await.unwrap();
            }
            server.shutdown().await.unwrap();
        };
        let (mut cr, mut cw) = proxy_client.split();
        let (mut sr, mut sw) = proxy_server.split();
        let copy_task = copy_bidirectional_with_idle(&mut cr, &mut cw, &mut sr, &mut sw, std::time::Duration::from_millis(100));
        let (_, _, result) = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            tokio::join!(client_task, server_task, copy_task)
        })
        .await
        .unwrap();
        result.unwrap();
    }

    #[tokio::test]
    async fn half_open_silent_upstream_exits_on_idle_timeout() {
        let (mut client, mut proxy_client) = socket_pair().await;
        let (mut proxy_server, mut server) = socket_pair().await;
        client.write_all(b"bye").await.unwrap();
        client.shutdown().await.unwrap();
        let (hold_tx, hold_rx) = tokio::sync::oneshot::channel::<()>();
        let server_task = tokio::spawn(async move {
            let mut received = [0u8; 3];
            server.read_exact(&mut received).await.unwrap();
            assert_eq!(&received, b"bye");
            // 上游收到 FIN 后保持连接打开且静默、不回 FIN，直到测试结束
            let _ = hold_rx.await;
            drop(server);
        });
        let (mut cr, mut cw) = proxy_client.split();
        let (mut sr, mut sw) = proxy_server.split();
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            copy_bidirectional_with_idle(&mut cr, &mut cw, &mut sr, &mut sw, std::time::Duration::from_millis(50)),
        )
        .await
        .unwrap();
        assert!(matches!(result, Err(crate::Error::Io(error)) if error.kind() == ErrorKind::TimedOut));
        let _ = hold_tx.send(());
        let _ = tokio::time::timeout(std::time::Duration::from_secs(1), server_task).await;
    }
}

#[cfg(test)]
mod udp_associate_tests {
    use super::*;
    use socks5_impl::{
        Address, AsyncStreamOperation, StreamOperation,
        protocol::{AuthMethod, Reply, Request, Response, UdpHeader, Version::V5, handshake, password_method},
    };
    use std::sync::atomic::Ordering;
    use std::time::Duration;
    use tokio::net::TcpListener;
    use tokio::sync::mpsc;

    fn udp_stream(src: &str, dst: &str, initial: Vec<u8>) -> (UdpDatagramStream, mpsc::UnboundedReceiver<Vec<u8>>) {
        let (tx, mut raw_rx) = mpsc::unbounded_channel();
        let (bytes_tx, bytes_rx) = mpsc::unbounded_channel();
        let inner = ipstack::IpStackUdpStream::new(
            src.parse().unwrap(),
            dst.parse().unwrap(),
            initial,
            tx,
            1500,
            Duration::from_secs(2),
            None,
        );
        tokio::spawn(async move {
            while let Some(packet) = raw_rx.recv().await {
                if let Ok(bytes) = packet.to_bytes() {
                    let _ = bytes_tx.send(bytes);
                }
            }
        });
        (UdpDatagramStream::new(inner, 1500), bytes_rx)
    }

    fn udp_frame(addr: Address, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        UdpHeader::new(0, addr).write_to_stream(&mut out).unwrap();
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn extract_socks5_udp_payload_validates_header_and_source() {
        let dst: SocketAddr = "203.0.113.1:27015".parse().unwrap();
        let good = udp_frame(dst.into(), b"ok");
        assert_eq!(extract_socks5_udp_payload(&good, dst, None), Some(&b"ok"[..]));

        // 分片包应被丢弃
        let mut frag = Vec::new();
        UdpHeader::new(1, dst.into()).write_to_stream(&mut frag).unwrap();
        frag.extend_from_slice(b"frag");
        assert_eq!(extract_socks5_udp_payload(&frag, dst, None), None);

        // 截断头部应被丢弃
        assert_eq!(extract_socks5_udp_payload(&[0, 0, 0, 1], dst, None), None);

        // 错误 IP 或端口应被丢弃
        let wrong_ip = udp_frame("203.0.113.9:27015".parse::<SocketAddr>().unwrap().into(), b"no");
        let wrong_port = udp_frame("203.0.113.1:27016".parse::<SocketAddr>().unwrap().into(), b"no");
        assert_eq!(extract_socks5_udp_payload(&wrong_ip, dst, None), None);
        assert_eq!(extract_socks5_udp_payload(&wrong_port, dst, None), None);

        // Virtual DNS 域名回包接受真实解析 IP 或匹配域名（忽略大小写），拒绝其他域名
        let fake_dst: SocketAddr = "198.18.0.2:27015".parse().unwrap();
        let resolved_ip = udp_frame("203.0.113.2:27015".parse::<SocketAddr>().unwrap().into(), b"dns-ip");
        let matching_domain = udp_frame(Address::DomainAddress("GAME.EXAMPLE".into(), 27015), b"dns-name");
        let wrong_domain = udp_frame(Address::DomainAddress("evil.example".into(), 27015), b"bad");
        assert_eq!(
            extract_socks5_udp_payload(&resolved_ip, fake_dst, Some("game.example")),
            Some(&b"dns-ip"[..])
        );
        assert_eq!(
            extract_socks5_udp_payload(&matching_domain, fake_dst, Some("game.example")),
            Some(&b"dns-name"[..])
        );
        assert_eq!(extract_socks5_udp_payload(&wrong_domain, fake_dst, Some("game.example")), None);
    }

    #[tokio::test]
    async fn udp_associate_isolates_same_destination_clients() {
        let (addr, stats, server) = crate::socks_pool::tests::start_mock_socks5(false).await;
        let mgr = SocksProxyManager::new(addr, V5, None);
        let dst = "203.0.113.1:27015";
        let (stream_a, mut rx_a) = udp_stream("10.128.0.1:10001", dst, b"A".to_vec());
        let (stream_b, mut rx_b) = udp_stream("10.128.0.1:10002", dst, b"B".to_vec());
        let info_a = SessionInfo::new(stream_a.local_addr(), stream_a.peer_addr(), IpProtocol::Udp);
        let info_b = SessionInfo::new(stream_b.local_addr(), stream_b.peer_addr(), IpProtocol::Udp);
        let handler_a = mgr.new_proxy_handler(info_a, None, true).await.unwrap();
        let handler_b = mgr.new_proxy_handler(info_b, None, true).await.unwrap();

        let task_a = tokio::spawn(handle_udp_associate_session(
            stream_a,
            ProxyType::Socks5,
            handler_a,
            None,
            false,
            None,
            Duration::from_secs(2),
        ));
        let task_b = tokio::spawn(handle_udp_associate_session(
            stream_b,
            ProxyType::Socks5,
            handler_b,
            None,
            false,
            None,
            Duration::from_secs(2),
        ));

        let pkt_a = tokio::time::timeout(Duration::from_secs(1), rx_a.recv()).await.unwrap().unwrap();
        let pkt_b = tokio::time::timeout(Duration::from_secs(1), rx_b.recv()).await.unwrap().unwrap();
        assert!(pkt_a.ends_with(b"A"));
        assert!(pkt_b.ends_with(b"B"));
        assert_eq!(stats.udp_assoc_count.load(Ordering::SeqCst), 2);
        assert!(tokio::time::timeout(Duration::from_millis(50), rx_a.recv()).await.is_err());

        task_a.abort();
        task_b.abort();
        server.abort();
    }

    #[tokio::test]
    async fn udp_associate_enforces_relay_source_virtual_dns_and_control_eof() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let relay_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = relay_socket.local_addr().unwrap();
        let (peer_tx, peer_rx) = tokio::sync::oneshot::channel();
        let (close_tx, close_rx) = tokio::sync::oneshot::channel::<()>();

        let server = tokio::spawn(async move {
            let (mut control, _) = listener.accept().await.unwrap();
            handshake::Request::retrieve_from_async_stream(&mut control).await.unwrap();
            handshake::Response::new(AuthMethod::UserPass)
                .write_to_async_stream(&mut control)
                .await
                .unwrap();
            let auth = password_method::Request::retrieve_from_async_stream(&mut control).await.unwrap();
            assert_eq!(auth.user_key.username, "alice|udp|10.128.0.1|10001");
            password_method::Response::new(password_method::Status::Succeeded)
                .write_to_async_stream(&mut control)
                .await
                .unwrap();
            Request::retrieve_from_async_stream(&mut control).await.unwrap();
            Response::new(Reply::Succeeded, relay_addr.into())
                .write_to_async_stream(&mut control)
                .await
                .unwrap();
            let mut buf = [0u8; 1024];
            let (_, peer) = relay_socket.recv_from(&mut buf).await.unwrap();
            peer_tx.send(peer).unwrap();
            tokio::time::sleep(Duration::from_millis(80)).await;
            let response = udp_frame("203.0.113.2:27015".parse::<SocketAddr>().unwrap().into(), b"real-response");
            relay_socket.send_to(&response, peer).await.unwrap();
            let _ = close_rx.await;
            let _ = control.shutdown().await;
        });

        let fake_dst = "198.18.0.2:27015";
        let (udp_stream, mut rx) = udp_stream("10.128.0.1:10001", fake_dst, b"request".to_vec());
        let info = SessionInfo::new(udp_stream.local_addr(), udp_stream.peer_addr(), IpProtocol::Udp);
        let mgr = SocksProxyManager::new(addr, V5, Some(UserKey::new("alice+info", "password")));
        let handler = mgr.new_proxy_handler(info, Some("game.example".to_string()), true).await.unwrap();

        let task = tokio::spawn(handle_udp_associate_session(
            udp_stream,
            ProxyType::Socks5,
            handler,
            None,
            false,
            None,
            Duration::from_secs(2),
        ));

        let peer = peer_rx.await.unwrap();
        let attacker = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let forged = udp_frame(fake_dst.parse::<SocketAddr>().unwrap().into(), b"forged");
        attacker.send_to(&forged, peer).await.unwrap();

        let packet = tokio::time::timeout(Duration::from_secs(1), rx.recv()).await.unwrap().unwrap();
        assert!(packet.ends_with(b"real-response"));

        // 关闭控制 TCP 后，UDP 会话必须立即退出
        let _ = close_tx.send(());
        tokio::time::timeout(Duration::from_secs(1), task).await.unwrap().unwrap().unwrap();
        server.await.unwrap();
    }
}
