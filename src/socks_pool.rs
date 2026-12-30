use socks5_impl::{
    Address, AsyncStreamOperation, UserKey,
    protocol::{AuthMethod, Command, Reply, Request, Response, handshake, password_method},
};
use std::{
    collections::VecDeque,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{
    net::{TcpSocket, TcpStream, UdpSocket},
    sync::Mutex,
};

pub(crate) const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

pub(crate) fn needs_session_credentials(credentials: Option<&UserKey>) -> bool {
    credentials.is_some_and(|c| c.username.ends_with("+info"))
}

pub(crate) async fn with_connect_timeout<T>(
    duration: Duration,
    future: impl std::future::Future<Output = crate::Result<T>>,
) -> crate::Result<T> {
    tokio::time::timeout(duration, future)
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "proxy connection/handshake timed out"))?
}

/// 创建出站 TCP 连接：统一启用 TCP_NODELAY，Linux 下可选设置 SO_MARK 防环路
pub async fn create_outbound_tcp_stream(server_addr: SocketAddr, outbound_mark: Option<u32>) -> std::io::Result<TcpStream> {
    let socket = match server_addr {
        SocketAddr::V4(_) => TcpSocket::new_v4()?,
        SocketAddr::V6(_) => TcpSocket::new_v6()?,
    };

    #[cfg(target_os = "linux")]
    if let Some(mark) = outbound_mark.filter(|mark| *mark != 0) {
        let sock_ref = socket2::SockRef::from(&socket);
        sock_ref.set_mark(mark)?;
    }
    #[cfg(not(target_os = "linux"))]
    let _ = outbound_mark;

    let stream = socket.connect(server_addr).await?;
    stream.set_nodelay(true)?;
    Ok(stream)
}

/// 创建出站 UDP Socket：Linux 下可选设置 SO_MARK 防环路
pub async fn create_outbound_udp_socket(bind_addr: SocketAddr, outbound_mark: Option<u32>) -> std::io::Result<UdpSocket> {
    let std_sock = {
        #[cfg(target_os = "linux")]
        {
            let domain = match bind_addr {
                SocketAddr::V4(_) => socket2::Domain::IPV4,
                SocketAddr::V6(_) => socket2::Domain::IPV6,
            };
            let sock = socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
            sock.set_nonblocking(true)?;
            if let Some(mark) = outbound_mark.filter(|mark| *mark != 0) {
                sock.set_mark(mark)?;
            }
            sock.bind(&bind_addr.into())?;
            std::net::UdpSocket::from(sock)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = outbound_mark;
            let sock = std::net::UdpSocket::bind(bind_addr)?;
            sock.set_nonblocking(true)?;
            sock
        }
    };

    UdpSocket::from_std(std_sock)
}

/// 预握手完成的空闲 SOCKS5 TCP 连接
struct PreHandshakedConn {
    stream: TcpStream,
    enqueued_at: Instant,
}

/// 按需懒加载 + 空闲自动回收的 SOCKS5 TCP 预握手连接池
///
/// 核心原则：
/// 1. 初始化时 0 连接，绝不主动连接上游 SOCKS5；
/// 2. 仅当活跃路由触发流量时，按需异步补池至多 `pool_size` 条已完成
///    「TCP 三次握手 + TCP_NODELAY + SOCKS5 Hello + UserPass 认证」的连接；
/// 3. 空闲超过 `idle_timeout` 未被取用时，自动关闭释放并回归 0 连接。
#[derive(Clone)]
pub struct SocksTcpPool {
    server_addr: SocketAddr,
    credentials: Option<UserKey>,
    pool_size: usize,
    idle_timeout: Duration,
    connect_timeout: Duration,
    outbound_mark: Option<u32>,
    idle_conns: Arc<Mutex<VecDeque<PreHandshakedConn>>>,
    inflight_refill: Arc<AtomicUsize>,
    reaper_running: Arc<AtomicBool>,
}

impl SocksTcpPool {
    /// 创建连接池实例（纯内存构造，0 连接，0 后台任务）
    pub fn new(
        server_addr: SocketAddr,
        credentials: Option<UserKey>,
        pool_size: usize,
        idle_timeout: Duration,
        outbound_mark: Option<u32>,
    ) -> Self {
        Self {
            server_addr,
            credentials,
            pool_size,
            idle_timeout,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            outbound_mark,
            idle_conns: Arc::new(Mutex::new(VecDeque::with_capacity(pool_size))),
            inflight_refill: Arc::new(AtomicUsize::new(0)),
            reaper_running: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn with_handshake_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }

    /// 获取当前空闲连接数（用于监控与单元测试）
    pub async fn idle_len(&self) -> usize {
        self.cleanup_expired().await;
        self.idle_conns.lock().await.len()
    }

    /// 惰性清理已过期的空闲连接
    async fn cleanup_expired(&self) {
        let mut guard = self.idle_conns.lock().await;
        Self::cleanup_expired_locked(&mut guard, self.idle_timeout);
    }

    fn cleanup_expired_locked(conns: &mut VecDeque<PreHandshakedConn>, idle_timeout: Duration) {
        let now = Instant::now();
        while let Some(front) = conns.front() {
            if now.duration_since(front.enqueued_at) >= idle_timeout {
                if let Some(expired) = conns.pop_front() {
                    let _ = expired.stream.try_write(&[]);
                    drop(expired);
                }
            } else {
                break;
            }
        }
    }

    /// 当池中有空闲连接时按需启动轻量级过期回收器；池空后自动退出
    fn ensure_reaper_started(&self) {
        if self.idle_timeout.is_zero() {
            return;
        }
        if self
            .reaper_running
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }

        let weak_conns = Arc::downgrade(&self.idle_conns);
        let reaper_running = Arc::clone(&self.reaper_running);
        let idle_timeout = self.idle_timeout;
        let check_interval = (idle_timeout / 4).clamp(Duration::from_millis(50), Duration::from_secs(5));

        tokio::spawn(async move {
            loop {
                tokio::time::sleep(check_interval).await;
                let Some(conns) = weak_conns.upgrade() else {
                    reaper_running.store(false, Ordering::Release);
                    return;
                };
                let mut guard = conns.lock().await;
                Self::cleanup_expired_locked(&mut guard, idle_timeout);
                if guard.is_empty() {
                    reaper_running.store(false, Ordering::Release);
                    return;
                }
            }
        });
    }

    /// 弹出一条未过期的预握手连接
    async fn pop_valid_idle(&self) -> Option<TcpStream> {
        let mut guard = self.idle_conns.lock().await;
        Self::cleanup_expired_locked(&mut guard, self.idle_timeout);
        guard.pop_front().map(|c| c.stream)
    }

    /// 判断是否允许使用预握手池（含 `+info` 动态源地址认证的凭据跳过预握手）
    fn supports_prehandshake(&self) -> bool {
        !needs_session_credentials(self.credentials.as_ref())
    }

    /// 异步按需补池，最多补齐至 `pool_size`
    fn schedule_refill(&self) {
        if self.pool_size == 0 || !self.supports_prehandshake() {
            return;
        }

        let pool = self.clone();
        tokio::spawn(async move {
            let current_idle = {
                let mut guard = pool.idle_conns.lock().await;
                Self::cleanup_expired_locked(&mut guard, pool.idle_timeout);
                guard.len()
            };
            let inflight = pool.inflight_refill.load(Ordering::Acquire);
            if current_idle + inflight >= pool.pool_size {
                return;
            }
            let needed = pool.pool_size.saturating_sub(current_idle + inflight);
            for _ in 0..needed {
                // 再次 CAS/计数限制并发补池总量不超过 pool_size
                let prev = pool.inflight_refill.fetch_add(1, Ordering::AcqRel);
                let idle_now = pool.idle_conns.lock().await.len();
                if idle_now + prev >= pool.pool_size {
                    pool.inflight_refill.fetch_sub(1, Ordering::AcqRel);
                    break;
                }

                let p = pool.clone();
                tokio::spawn(async move {
                    let res = with_connect_timeout(
                        p.connect_timeout,
                        prehandshake_socks5(p.server_addr, p.credentials.as_ref(), p.outbound_mark),
                    )
                    .await;
                    let mut guard = p.idle_conns.lock().await;
                    p.inflight_refill.fetch_sub(1, Ordering::AcqRel);
                    match res {
                        Ok(stream) => {
                            Self::cleanup_expired_locked(&mut guard, p.idle_timeout);
                            if guard.len() < p.pool_size {
                                guard.push_back(PreHandshakedConn {
                                    stream,
                                    enqueued_at: Instant::now(),
                                });
                                drop(guard);
                                p.ensure_reaper_started();
                            }
                        }
                        Err(err) => {
                            log::debug!("SOCKS5 预握手补池失败 ({}): {err}", p.server_addr);
                        }
                    }
                });
            }
        });
    }

    /// 获取已就绪的 SOCKS5 目标连接：
    /// 1. 优先复用已完成 Hello + Auth 的预握手连接，直接发送 CONNECT（仅 1 RTT）；
    /// 2. 池空或复用连接失效时，在握手期限内降级完整直连；
    /// 3. 本路由触发流量后异步按需补池至 `pool_size`。
    pub async fn acquire_and_connect(&self, dst_addr: SocketAddr, domain_name: Option<&str>) -> crate::Result<TcpStream> {
        if !self.supports_prehandshake() {
            return Err("+info credentials require the per-session proxy handler".into());
        }
        with_connect_timeout(self.connect_timeout, self.acquire_inner(dst_addr, domain_name)).await
    }

    async fn acquire_inner(&self, dst_addr: SocketAddr, domain_name: Option<&str>) -> crate::Result<TcpStream> {
        let target_addr = build_socks5_address(dst_addr, domain_name);

        // 1. 尝试从预握手池中取连接并直接发送 CONNECT
        if self.supports_prehandshake() {
            while let Some(mut stream) = self.pop_valid_idle().await {
                match send_socks5_connect(&mut stream, target_addr.clone()).await {
                    Ok(()) => {
                        self.schedule_refill();
                        return Ok(stream);
                    }
                    Err(err) => {
                        log::debug!("复用预握手 SOCKS5 连接发送 CONNECT 失败，尝试下一条或降级直连: {err}");
                        continue;
                    }
                }
            }
        }

        // 2. 池空或全部失效，立即触发异步补池并执行完整直连降级
        self.schedule_refill();

        let mut stream = prehandshake_socks5(self.server_addr, self.credentials.as_ref(), self.outbound_mark).await?;
        send_socks5_connect(&mut stream, target_addr).await?;
        Ok(stream)
    }
}

/// 构造 SOCKS5 目标地址（优先域名以支持远端解析）
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn build_socks5_address(dst_addr: SocketAddr, domain_name: Option<&str>) -> Address {
    if let Some(domain) = domain_name {
        Address::DomainAddress(domain.into(), dst_addr.port())
    } else {
        dst_addr.into()
    }
}

/// 执行 TCP 三次握手 + TCP_NODELAY + SOCKS5 Hello + UserPass 认证
async fn prehandshake_socks5(
    server_addr: SocketAddr,
    credentials: Option<&UserKey>,
    outbound_mark: Option<u32>,
) -> crate::Result<TcpStream> {
    let mut stream = create_outbound_tcp_stream(server_addr, outbound_mark).await?;

    let mut methods = vec![AuthMethod::NoAuth];
    if credentials.is_some() {
        methods.push(AuthMethod::UserPass);
    }

    handshake::Request::new(methods).write_to_async_stream(&mut stream).await?;
    let resp = handshake::Response::retrieve_from_async_stream(&mut stream).await?;

    match resp.method {
        AuthMethod::NoAuth => {}
        AuthMethod::UserPass => {
            let cred = credentials.ok_or_else(|| crate::Error::from("SOCKS5 服务端要求 UserPass 认证但未提供凭据"))?;
            password_method::Request::new(&cred.username, &cred.password)
                .write_to_async_stream(&mut stream)
                .await?;
            let auth_resp = password_method::Response::retrieve_from_async_stream(&mut stream).await?;
            if auth_resp.status != password_method::Status::Succeeded {
                return Err(format!("SOCKS5 认证失败: {:?}", auth_resp.status).into());
            }
        }
        other => {
            return Err(format!("SOCKS5 服务端返回不支持的认证方式: {other:?}").into());
        }
    }

    Ok(stream)
}

/// 在已认证的 SOCKS5 TCP 连接上发送 CONNECT 请求并等待响应（1 RTT）
async fn send_socks5_connect(stream: &mut TcpStream, target_addr: Address) -> crate::Result<()> {
    Request::new(Command::Connect, target_addr).write_to_async_stream(stream).await?;
    let resp = Response::retrieve_from_async_stream(stream).await?;
    if resp.reply != Reply::Succeeded {
        return Err(format!("SOCKS5 CONNECT 失败: {}", resp.reply).into());
    }
    Ok(())
}

/// 在新建立的 TCP 连接上执行 SOCKS5 UDP ASSOCIATE 握手，返回 (控制 TCP 流, 服务端分配的 UDP Relay 地址)
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) async fn handshake_udp_associate(
    server_addr: SocketAddr,
    credentials: Option<&UserKey>,
    outbound_mark: Option<u32>,
) -> crate::Result<(TcpStream, SocketAddr)> {
    let mut stream = prehandshake_socks5(server_addr, credentials, outbound_mark).await?;
    let bind_addr = match server_addr {
        SocketAddr::V4(_) => Address::unspecified_v4(),
        SocketAddr::V6(_) => Address::unspecified_v6(),
    };
    Request::new(Command::UdpAssociate, bind_addr)
        .write_to_async_stream(&mut stream)
        .await?;
    let resp = Response::retrieve_from_async_stream(&mut stream).await?;
    if resp.reply != Reply::Succeeded {
        return Err(format!("SOCKS5 UDP ASSOCIATE 失败: {}", resp.reply).into());
    }
    let mut udp_addr = resp
        .address
        .resolve_using_tokio()
        .await?
        .next()
        .ok_or("UDP relay address could not be resolved")?;
    // 部分 SOCKS5 服务端返回 0.0.0.0:port 或 [::]:port，需回退为控制连接的 server IP
    if udp_addr.ip().is_unspecified() {
        udp_addr.set_ip(server_addr.ip());
    }
    Ok((stream, udp_addr))
}

/// UDP 会话键：(客户端源地址, 目标地址)
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UdpSessionKey {
    pub client_addr: SocketAddr,
    pub dst_addr: SocketAddr,
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// 启动本地 Mock SOCKS5 服务端，记录收到的 Hello / UserPass / Connect / UdpAssociate 次数
    pub(crate) struct MockSocks5Stats {
        pub(crate) tcp_accepts: AtomicUsize,
        pub(crate) hello_count: AtomicUsize,
        pub(crate) auth_count: AtomicUsize,
        pub(crate) connect_count: AtomicUsize,
        pub(crate) udp_assoc_count: AtomicUsize,
    }

    pub(crate) async fn start_mock_socks5(require_auth: bool) -> (SocketAddr, Arc<MockSocks5Stats>, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let stats = Arc::new(MockSocks5Stats {
            tcp_accepts: AtomicUsize::new(0),
            hello_count: AtomicUsize::new(0),
            auth_count: AtomicUsize::new(0),
            connect_count: AtomicUsize::new(0),
            udp_assoc_count: AtomicUsize::new(0),
        });
        let stats_clone = Arc::clone(&stats);

        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                stats_clone.tcp_accepts.fetch_add(1, Ordering::SeqCst);
                let st = Arc::clone(&stats_clone);

                tokio::spawn(async move {
                    let _hello = handshake::Request::retrieve_from_async_stream(&mut stream).await;
                    let Ok(_) = _hello else {
                        return;
                    };
                    st.hello_count.fetch_add(1, Ordering::SeqCst);
                    let method = if require_auth { AuthMethod::UserPass } else { AuthMethod::NoAuth };
                    if handshake::Response::new(method).write_to_async_stream(&mut stream).await.is_err() {
                        return;
                    }

                    if method == AuthMethod::UserPass {
                        let Ok(auth_req) = password_method::Request::retrieve_from_async_stream(&mut stream).await else {
                            return;
                        };
                        st.auth_count.fetch_add(1, Ordering::SeqCst);
                        let status = if auth_req.user_key.username == "user" && auth_req.user_key.password == "pass" {
                            password_method::Status::Succeeded
                        } else {
                            password_method::Status::Failed
                        };
                        if password_method::Response::new(status)
                            .write_to_async_stream(&mut stream)
                            .await
                            .is_err()
                        {
                            return;
                        }
                        if status != password_method::Status::Succeeded {
                            return;
                        }
                    }

                    let Ok(req) = Request::retrieve_from_async_stream(&mut stream).await else {
                        return;
                    };
                    match req.command {
                        Command::Connect => {
                            st.connect_count.fetch_add(1, Ordering::SeqCst);
                            let _ = Response::new(Reply::Succeeded, Address::unspecified_v4())
                                .write_to_async_stream(&mut stream)
                                .await;
                            // 回显收到的数据
                            let mut buf = [0u8; 1024];
                            while let Ok(n) = stream.read(&mut buf).await {
                                if n == 0 {
                                    break;
                                }
                                let _ = stream.write_all(&buf[..n]).await;
                            }
                        }
                        Command::UdpAssociate => {
                            st.udp_assoc_count.fetch_add(1, Ordering::SeqCst);
                            let udp_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                            let udp_addr = udp_sock.local_addr().unwrap();
                            let _ = Response::new(Reply::Succeeded, udp_addr.into())
                                .write_to_async_stream(&mut stream)
                                .await;

                            // 转发回显收到的 SOCKS5 UDP 包（保持原目标地址作为回包源地址）
                            let udp_task = tokio::spawn(async move {
                                let mut buf = [0u8; 4096];
                                while let Ok((len, peer)) = udp_sock.recv_from(&mut buf).await {
                                    let _ = udp_sock.send_to(&buf[..len], peer).await;
                                }
                            });

                            let mut tcp_buf = [0u8; 16];
                            while let Ok(n) = stream.read(&mut tcp_buf).await {
                                if n == 0 {
                                    break;
                                }
                            }
                            udp_task.abort();
                        }
                        _ => {}
                    }
                });
            }
        });

        (addr, stats, handle)
    }

    #[tokio::test]
    async fn test_socks_tcp_pool_lazy_init_and_prehandshake_hit() {
        let (addr, stats, handle) = start_mock_socks5(true).await;
        let cred = Some(UserKey::new("user", "pass"));
        let pool = SocksTcpPool::new(addr, cred, 2, Duration::from_secs(5), None);

        // 1. 初始化空载 0 连接
        assert_eq!(pool.idle_len().await, 0);
        assert_eq!(stats.tcp_accepts.load(Ordering::SeqCst), 0);

        // 2. 首次建连：池空降级直连，并触发异步补池至 pool_size=2
        let dst: SocketAddr = "1.2.3.4:443".parse().unwrap();
        let mut s1 = pool.acquire_and_connect(dst, None).await.unwrap();
        s1.write_all(b"ping1").await.unwrap();
        let mut buf = [0u8; 16];
        let n = s1.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"ping1");

        // 等待异步补池完成
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(pool.idle_len().await, 2);
        let accepts_before_hit = stats.tcp_accepts.load(Ordering::SeqCst);
        let hello_before_hit = stats.hello_count.load(Ordering::SeqCst);

        // 3. 命中预握手池：跳过 Hello/Auth，直接发 CONNECT
        let mut s2 = pool.acquire_and_connect(dst, Some("example.com")).await.unwrap();
        s2.write_all(b"ping2").await.unwrap();
        let n = s2.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"ping2");

        // 命中瞬间已复用池中连接，connect_count 立即增加
        assert!(stats.connect_count.load(Ordering::SeqCst) >= 2);
        assert!(accepts_before_hit >= 3);
        assert!(hello_before_hit >= 3);

        handle.abort();
    }

    #[tokio::test]
    async fn test_socks_tcp_pool_idle_timeout_reclaim() {
        let (addr, _stats, handle) = start_mock_socks5(false).await;
        let pool = SocksTcpPool::new(addr, None, 2, Duration::from_millis(120), None);

        let dst: SocketAddr = "8.8.8.8:53".parse().unwrap();
        let _s = pool.acquire_and_connect(dst, None).await.unwrap();

        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(pool.idle_len().await > 0);

        // 超过 idle_timeout 后应自动回收归 0 且不再补池
        tokio::time::sleep(Duration::from_millis(220)).await;
        assert_eq!(pool.idle_len().await, 0);

        handle.abort();
    }

    #[tokio::test]
    async fn stalled_proxy_handshake_is_bounded_and_info_cannot_use_pool() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(5)).await;
            drop(stream);
        });
        let pool = SocksTcpPool::new(addr, None, 0, Duration::from_secs(1), None).with_handshake_timeout(Duration::from_millis(50));
        let result = tokio::time::timeout(
            Duration::from_secs(1),
            pool.acquire_and_connect("203.0.113.1:80".parse().unwrap(), None),
        )
        .await
        .unwrap();
        assert!(result.is_err());
        let pool = SocksTcpPool::new(addr, Some(UserKey::new("alice+info", "password")), 1, Duration::from_secs(1), None);
        assert!(pool.acquire_and_connect("203.0.113.1:80".parse().unwrap(), None).await.is_err());
        assert_eq!(pool.idle_len().await, 0);
        server.abort();
    }
}
