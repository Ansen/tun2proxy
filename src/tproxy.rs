use crate::socks_pool::UdpSessionKey;
use socket2::{Domain, Protocol, Socket, Type};
use socks5_impl::{StreamOperation, protocol::UdpHeader};
use std::{
    collections::HashMap,
    io::Result as IoResult,
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4},
    os::fd::{AsRawFd, RawFd},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, Interest},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::mpsc,
};
use tokio_util::sync::CancellationToken;

/// TPROXY 路由查表结果：包含该路由专属的 TCP 预握手池与共享 UDP 中继器
#[derive(Clone)]
pub struct TproxyRouteTarget {
    pub upstream: Arc<crate::router::ResolvedUpstream>,
}

/// TPROXY 路由查询抽象，便于与 `ProxyRouter` 无缝集成
pub trait TproxyRouteResolver: Send + Sync + 'static {
    /// 优先按 fwmark（SO_MARK）查询，未命中则按源 IP 查询
    fn resolve(&self, src_ip: IpAddr, fwmark: Option<u32>) -> Option<TproxyRouteTarget>;
    fn set_ready(&self, _ready: bool) {}
}

/// 封装原生 `setsockopt` 整型选项设置
fn set_sockopt_int(fd: RawFd, level: libc::c_int, optname: libc::c_int, val: libc::c_int) -> IoResult<()> {
    let ret = unsafe {
        libc::setsockopt(
            fd,
            level,
            optname,
            (&val as *const libc::c_int).cast::<libc::c_void>(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if ret != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// 创建支持 `IP_TRANSPARENT` + `SO_REUSEADDR` 的 IPv4 TPROXY TCP 监听套接字
fn bind_tproxy_tcp_listener(listen_addr: SocketAddr) -> IoResult<TcpListener> {
    let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
    socket.set_reuse_address(true)?;
    set_sockopt_int(socket.as_raw_fd(), libc::SOL_IP, libc::IP_TRANSPARENT, 1)?;
    socket.set_nonblocking(true)?;
    socket.bind(&listen_addr.into())?;
    socket.listen(1024)?;

    let std_listener = std::net::TcpListener::from(socket);
    TcpListener::from_std(std_listener)
}

/// 创建支持 `IP_TRANSPARENT` + `SO_REUSEADDR` + `IP_RECVORIGDSTADDR` 的 IPv4 TPROXY UDP 套接字
fn bind_tproxy_udp_socket(listen_addr: SocketAddr) -> IoResult<UdpSocket> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_reuse_address(true)?;
    let fd = socket.as_raw_fd();
    set_sockopt_int(fd, libc::SOL_IP, libc::IP_TRANSPARENT, 1)?;
    set_sockopt_int(fd, libc::SOL_IP, libc::IP_RECVORIGDSTADDR, 1)?;
    socket.set_nonblocking(true)?;
    socket.bind(&listen_addr.into())?;

    let std_udp = std::net::UdpSocket::from(socket);
    UdpSocket::from_std(std_udp)
}

/// 创建用于 UDP 透明回包的套接字：绑定 `orig_dst` 伪装源地址，并设置 `outbound_mark` 防止 nftables 环路
fn bind_transparent_reply_socket(orig_dst: SocketAddr, outbound_mark: Option<u32>) -> IoResult<std::net::UdpSocket> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_reuse_address(true)?;
    let fd = socket.as_raw_fd();
    set_sockopt_int(fd, libc::SOL_IP, libc::IP_TRANSPARENT, 1)?;
    if let Some(mark) = outbound_mark {
        set_sockopt_int(fd, libc::SOL_SOCKET, libc::SO_MARK, mark as libc::c_int)?;
    }
    socket.set_nonblocking(true)?;
    socket.bind(&orig_dst.into())?;
    Ok(std::net::UdpSocket::from(socket))
}

/// 使用 `libc::recvmsg` 从内核控制消息中提取数据包与 `IP_ORIGDSTADDR` 真实目标地址（IPv4）
fn recv_udp_with_orig_dst(socket: &UdpSocket, buf: &mut [u8]) -> IoResult<(usize, SocketAddr, SocketAddr)> {
    let fd = socket.as_raw_fd();
    let mut src_sin: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast::<libc::c_void>(),
        iov_len: buf.len(),
    };
    let mut cmsg_buf = [0usize; 32];

    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_name = (&mut src_sin as *mut libc::sockaddr_in).cast::<libc::c_void>();
    msg.msg_namelen = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.as_mut_ptr().cast::<libc::c_void>();
    msg.msg_controllen = std::mem::size_of_val(&cmsg_buf);

    let n = unsafe { libc::recvmsg(fd, &mut msg, 0) };
    if n < 0 {
        return Err(std::io::Error::last_os_error());
    }

    if msg.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0 {
        return Err(std::io::Error::other("truncated TPROXY UDP packet or metadata"));
    }
    if src_sin.sin_family as libc::c_int != libc::AF_INET {
        return Err(std::io::Error::other("TPROXY UDP recvmsg 收到非 IPv4 源地址"));
    }
    let client_addr = SocketAddr::V4(SocketAddrV4::new(
        Ipv4Addr::from(u32::from_be(src_sin.sin_addr.s_addr)),
        u16::from_be(src_sin.sin_port),
    ));

    let mut orig_dst = None;
    let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(&msg) };
    while !cmsg.is_null() {
        let hdr = unsafe { &*cmsg };
        if hdr.cmsg_level == libc::SOL_IP
            && hdr.cmsg_type == libc::IP_ORIGDSTADDR
            && hdr.cmsg_len >= unsafe { libc::CMSG_LEN(std::mem::size_of::<libc::sockaddr_in>() as u32) } as usize
        {
            let data_ptr = unsafe { libc::CMSG_DATA(cmsg) };
            let dst_sin = unsafe { std::ptr::read_unaligned(data_ptr.cast::<libc::sockaddr_in>()) };
            let ip = Ipv4Addr::from(u32::from_be(dst_sin.sin_addr.s_addr));
            let port = u16::from_be(dst_sin.sin_port);
            orig_dst = Some(SocketAddr::V4(SocketAddrV4::new(ip, port)));
            break;
        }
        cmsg = unsafe { libc::CMSG_NXTHDR(&msg, cmsg) };
    }

    let orig_dst = orig_dst.ok_or_else(|| std::io::Error::other("TPROXY UDP recvmsg 未获取到 IP_ORIGDSTADDR"))?;
    Ok((n as usize, client_addr, orig_dst))
}

/// Copy both directions with an idle deadline refreshed by either direction.
async fn copy_with_idle(client: &mut TcpStream, server: &mut TcpStream, timeout: Duration) -> crate::Result<()> {
    let (mut client_reader, mut client_writer) = client.split();
    let (mut server_reader, mut server_writer) = server.split();
    crate::copy_bidirectional_with_idle(
        &mut client_reader,
        &mut client_writer,
        &mut server_reader,
        &mut server_writer,
        timeout,
    )
    .await
}

async fn handle_tproxy_tcp_conn(
    mut client: TcpStream,
    peer: SocketAddr,
    target: TproxyRouteTarget,
    args: crate::Args,
) -> crate::Result<()> {
    client.set_nodelay(true)?;
    let info = crate::session_info::SessionInfo::new(peer, client.local_addr()?, crate::session_info::IpProtocol::Tcp);
    let (mut upstream, early) = crate::connect_tproxy_with_early_data(info, &target.upstream, &args).await?;
    if !early.is_empty() {
        client.write_all(&early).await?;
    }
    copy_with_idle(&mut client, &mut upstream, Duration::from_secs(args.tcp_timeout)).await
}

type UdpSessions = Arc<Mutex<HashMap<UdpSessionKey, mpsc::Sender<Vec<u8>>>>>;

struct UdpRegistration {
    key: UdpSessionKey,
    sessions: UdpSessions,
    sender: mpsc::Sender<Vec<u8>>,
}

impl Drop for UdpRegistration {
    fn drop(&mut self) {
        let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        if sessions.get(&self.key).is_some_and(|sender| sender.same_channel(&self.sender)) {
            sessions.remove(&self.key);
        }
    }
}

async fn handle_tproxy_udp_flow(
    key: UdpSessionKey,
    requests: mpsc::Receiver<Vec<u8>>,
    target: TproxyRouteTarget,
    args: crate::Args,
) -> crate::Result<()> {
    let reply = bind_transparent_reply_socket(key.dst_addr, args.socket_mark())?;
    reply.set_nonblocking(true)?;
    let reply = UdpSocket::from_std(reply)?;
    forward_tproxy_udp_flow(key, requests, target, args, reply).await
}

async fn forward_tproxy_udp_flow(
    key: UdpSessionKey,
    mut requests: mpsc::Receiver<Vec<u8>>,
    target: TproxyRouteTarget,
    args: crate::Args,
    reply: UdpSocket,
) -> crate::Result<()> {
    let idle_timeout = Duration::from_secs(args.udp_timeout);
    let mut deadline = tokio::time::Instant::now() + idle_timeout;
    if target.upstream.params.proxy_type == crate::ProxyType::None {
        let bind = SocketAddr::new(
            if key.dst_addr.is_ipv4() {
                Ipv4Addr::UNSPECIFIED.into()
            } else {
                std::net::Ipv6Addr::UNSPECIFIED.into()
            },
            0,
        );
        let socket = crate::socks_pool::create_outbound_udp_socket(bind, args.socket_mark()).await?;
        socket.connect(key.dst_addr).await?;
        let mut buf = vec![0; 65536];
        loop {
            tokio::select! {
                _ = tokio::time::sleep_until(deadline) => break,
                packet = requests.recv() => {
                    let Some(packet) = packet else { break; };
                    socket.send(&packet).await?;
                    deadline = tokio::time::Instant::now() + idle_timeout;
                }
                response = socket.recv(&mut buf) => {
                    let len = response?;
                    reply.send_to(&buf[..len], key.client_addr).await?;
                    crate::traffic_status::traffic_status_update(0, len)?;
                    deadline = tokio::time::Instant::now() + idle_timeout;
                }
            }
        }
        return Ok(());
    }
    if target.upstream.params.proxy_type != crate::ProxyType::Socks5 {
        return Err("this proxy does not support UDP".into());
    }
    let server_addr = target.upstream.server_addr.ok_or("missing upstream SOCKS5 address")?;
    let credentials = target
        .upstream
        .params
        .credentials
        .as_ref()
        .map(|cred| {
            crate::socks::credentials_for_session(
                cred,
                crate::session_info::SessionInfo::new(key.client_addr, key.dst_addr, crate::session_info::IpProtocol::Udp),
            )
        })
        .transpose()?;
    let (mut ctrl_tcp, relay_addr) = crate::socks_pool::with_connect_timeout(
        args.connect_timeout(),
        crate::socks_pool::handshake_udp_associate(server_addr, credentials.as_ref(), args.socket_mark()),
    )
    .await?;
    let bind_addr = SocketAddr::new(
        if relay_addr.is_ipv4() {
            Ipv4Addr::UNSPECIFIED.into()
        } else {
            std::net::Ipv6Addr::UNSPECIFIED.into()
        },
        0,
    );
    let socket = crate::socks_pool::create_outbound_udp_socket(bind_addr, args.socket_mark()).await?;
    socket.connect(relay_addr).await?;
    let address = crate::socks_pool::build_socks5_address(key.dst_addr, None);
    let header = UdpHeader::new(0, address);
    let header_len = header.len();
    let mut send_buf = [0u8; 4352];
    let mut recv_buf = vec![0u8; 65536];
    let mut ctrl_probe = [0u8; 16];
    loop {
        tokio::select! {
            _ = tokio::time::sleep_until(deadline) => break,
            read = ctrl_tcp.read(&mut ctrl_probe) => {
                match read {
                    Ok(n) if n > 0 => continue,
                    _ => break,
                }
            }
            packet = requests.recv() => {
                let Some(packet) = packet else { break; };
                let total_len = header_len + packet.len();
                if total_len > 65507 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "SOCKS5 UDP datagram exceeds maximum size",
                    )
                    .into());
                }
                if total_len <= send_buf.len() {
                    let mut cursor = std::io::Cursor::new(&mut send_buf[..header_len]);
                    header.write_to_stream(&mut cursor)?;
                    send_buf[header_len..total_len].copy_from_slice(&packet);
                    socket.send(&send_buf[..total_len]).await?;
                } else {
                    let mut fallback = Vec::with_capacity(total_len);
                    header.write_to_stream(&mut fallback)?;
                    fallback.extend_from_slice(&packet);
                    socket.send(&fallback).await?;
                }
                deadline = tokio::time::Instant::now() + idle_timeout;
            }
            response = socket.recv(&mut recv_buf) => {
                let len = response?;
                let Some(data) = crate::extract_socks5_udp_payload(&recv_buf[..len], key.dst_addr, None) else {
                    continue;
                };
                reply.send_to(data, key.client_addr).await?;
                let _ = crate::traffic_status::traffic_status_update(0, data.len());
                deadline = tokio::time::Instant::now() + idle_timeout;
            }
        }
    }
    let _ = ctrl_tcp.shutdown().await;
    Ok(())
}

struct ReadinessGuard<R: TproxyRouteResolver>(Arc<R>);
impl<R: TproxyRouteResolver> Drop for ReadinessGuard<R> {
    fn drop(&mut self) {
        self.0.set_ready(false);
    }
}

/// IPv4 TPROXY listener. Kernel skb marks choose the interception table; route
/// selection here uses the original source IP, not the listener's SO_MARK.
pub async fn run_tproxy_server<R: TproxyRouteResolver>(
    listen_addr: SocketAddr,
    resolver: Arc<R>,
    args: crate::Args,
    shutdown: CancellationToken,
) -> crate::Result<()> {
    args.validate_runtime()
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidInput, err))?;
    if listen_addr.is_ipv6() {
        return Err("TPROXY currently supports IPv4 only".into());
    }
    let tcp = bind_tproxy_tcp_listener(listen_addr)?;
    let udp = bind_tproxy_udp_socket(listen_addr)?;
    resolver.set_ready(true);
    let _readiness = ReadinessGuard(Arc::clone(&resolver));
    let sessions: UdpSessions = Arc::new(Mutex::new(HashMap::new()));
    let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut tasks = tokio::task::JoinSet::new();
    let mut buf = vec![0; 65536];
    log::info!("TPROXY TCP+UDP listening on {listen_addr}");
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => break,
            _ = tasks.join_next(), if !tasks.is_empty() => {},
            accepted = tcp.accept() => {
                let (stream, peer) = match accepted {
                    Ok(accepted) => accepted,
                    Err(err) => { log::warn!("TPROXY accept failed: {err}"); tokio::time::sleep(Duration::from_millis(20)).await; continue; }
                };
                let Some(target) = resolver.resolve(peer.ip(), None) else { continue; };
                let Some(permit) = crate::SessionCountGuard::try_new(count.clone(), args.max_sessions) else { continue; };
                let args = args.clone();
                tasks.spawn(async move {
                    let _permit = permit;
                    if let Err(err) = handle_tproxy_tcp_conn(stream, peer, target, args).await { log::debug!("TPROXY TCP session ended: {err}"); }
                });
            }
            ready = udp.readable() => {
                ready?;
                // Limit a batch so a continuous packet stream cannot starve
                // cancellation, completed tasks or TCP accepts.
                for _ in 0..64 {
                    let received = udp.try_io(Interest::READABLE, || recv_udp_with_orig_dst(&udp, &mut buf));
                    let (len, client_addr, dst_addr) = match received {
                        Ok(packet) => packet,
                        Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => break,
                        Err(err) => { log::debug!("TPROXY recvmsg failed: {err}"); break; }
                    };
                    let key = UdpSessionKey { client_addr, dst_addr };
                    let existing = sessions.lock().unwrap_or_else(|e| e.into_inner()).get(&key).cloned();
                    if let Some(sender) = existing {
                        let _ = sender.try_send(buf[..len].to_vec());
                        crate::traffic_status::traffic_status_update(len, 0)?;
                        continue;
                    }
                    let Some(target) = resolver.resolve(client_addr.ip(), None) else { continue; };
                    let Some(permit) = crate::SessionCountGuard::try_new(count.clone(), args.max_sessions) else { continue; };
                    let (sender, requests) = mpsc::channel(16);
                    let registration = UdpRegistration { key, sessions: Arc::clone(&sessions), sender: sender.clone() };
                    sessions.lock().unwrap_or_else(|e| e.into_inner()).insert(key, sender.clone());
                    let _ = sender.try_send(buf[..len].to_vec());
                    let args = args.clone();
                    tasks.spawn(async move {
                        let _permit = permit;
                        let _registration = registration;
                        if let Err(err) = handle_tproxy_udp_flow(key, requests, target, args).await { log::debug!("TPROXY UDP session ended: {err}"); }
                    });
                    crate::traffic_status::traffic_status_update(len, 0)?;
                }
                tokio::task::yield_now().await;
            }
        }
    }
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::router::{ResolvedUpstream, RouterConfig};
    use socks5_impl::{
        Address, AsyncStreamOperation,
        protocol::{AuthMethod, Reply, Request, Response, handshake},
    };

    fn args(url: &str) -> crate::Args {
        crate::Args {
            proxy: Some(crate::ProxyParameters::try_from(url).unwrap()),
            setup: false,
            socks_pool_size: 0,
            udp_relay_reuse: false,
            proxy_connect_timeout: 1,
            tcp_timeout: 1,
            udp_timeout: 1,
            ..Default::default()
        }
    }

    async fn target(url: &str) -> TproxyRouteTarget {
        TproxyRouteTarget {
            upstream: Arc::new(
                ResolvedUpstream::resolve(
                    "127.0.0.1".parse().unwrap(),
                    1000,
                    0,
                    None,
                    url.to_string(),
                    &RouterConfig {
                        socks_pool_size: 0,
                        udp_relay_reuse: false,
                        ..Default::default()
                    },
                )
                .await
                .unwrap(),
            ),
        }
    }

    #[tokio::test]
    async fn tcp_without_pools_keeps_coalesced_server_bytes_and_half_close() {
        let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("socks5://{}", proxy.local_addr().unwrap());
        let mock = tokio::spawn(async move {
            let (mut stream, _) = proxy.accept().await.unwrap();
            handshake::Request::retrieve_from_async_stream(&mut stream).await.unwrap();
            handshake::Response::new(AuthMethod::NoAuth)
                .write_to_async_stream(&mut stream)
                .await
                .unwrap();
            Request::retrieve_from_async_stream(&mut stream).await.unwrap();
            let mut reply = Vec::new();
            socks5_impl::StreamOperation::write_to_stream(&Response::new(Reply::Succeeded, Address::unspecified_v4()), &mut reply).unwrap();
            reply.extend_from_slice(b"banner");
            stream.write_all(&reply).await.unwrap();
            let mut data = [0; 4];
            stream.read_exact(&mut data).await.unwrap();
            assert_eq!(&data, b"ping");
            stream.write_all(b"pong").await.unwrap();
            stream.shutdown().await.unwrap();
        });
        let target = target(&url).await;
        assert!(target.upstream.socks_pool.is_none());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
        let (stream, peer) = listener.accept().await.unwrap();
        let worker = tokio::spawn(handle_tproxy_tcp_conn(stream, peer, target, args(&url)));
        let mut banner = [0; 6];
        client.read_exact(&mut banner).await.unwrap();
        assert_eq!(&banner, b"banner");
        client.write_all(b"ping").await.unwrap();
        client.shutdown().await.unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        assert_eq!(response, b"pong");
        worker.await.unwrap().unwrap();
        mock.await.unwrap();
    }

    #[tokio::test]
    async fn udp_workers_isolate_stalled_handshake_and_expire_when_idle() {
        let bad = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bad_url = format!("socks5://{}", bad.local_addr().unwrap());
        let stalled = tokio::spawn(async move {
            let (stream, _) = bad.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(10)).await;
            drop(stream);
        });
        let (good, _, mock) = crate::socks_pool::tests::start_mock_socks5(false).await;
        let good_url = format!("socks5://{good}");
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let key = UdpSessionKey {
            client_addr: client.local_addr().unwrap(),
            dst_addr: "203.0.113.1:27015".parse().unwrap(),
        };
        let (bad_tx, bad_rx) = mpsc::channel(1);
        let (good_tx, good_rx) = mpsc::channel(1);
        let bad_worker = tokio::spawn(forward_tproxy_udp_flow(
            key,
            bad_rx,
            target(&bad_url).await,
            args(&bad_url),
            UdpSocket::bind("127.0.0.1:0").await.unwrap(),
        ));
        bad_tx.send(b"stalled".to_vec()).await.unwrap();
        let good_worker = tokio::spawn(forward_tproxy_udp_flow(
            key,
            good_rx,
            target(&good_url).await,
            args(&good_url),
            UdpSocket::bind("127.0.0.1:0").await.unwrap(),
        ));
        good_tx.send(b"healthy".to_vec()).await.unwrap();
        let mut data = [0; 64];
        let len = tokio::time::timeout(Duration::from_millis(500), client.recv(&mut data))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&data[..len], b"healthy");
        tokio::time::timeout(Duration::from_secs(2), good_worker)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(bad_worker.await.unwrap().is_err());
        stalled.abort();
        mock.abort();
    }

    #[tokio::test]
    async fn cancelled_udp_registration_cannot_remove_a_replacement() {
        let sessions = Arc::new(Mutex::new(HashMap::new()));
        let key = UdpSessionKey {
            client_addr: "127.0.0.1:10001".parse().unwrap(),
            dst_addr: "203.0.113.1:27015".parse().unwrap(),
        };
        let (old_sender, _old_receiver) = mpsc::channel(1);
        let registration = UdpRegistration {
            key,
            sessions: Arc::clone(&sessions),
            sender: old_sender.clone(),
        };
        sessions.lock().unwrap().insert(key, old_sender);
        let worker = tokio::spawn(async move {
            let _registration = registration;
            std::future::pending::<()>().await;
        });
        let (new_sender, _new_receiver) = mpsc::channel(1);
        sessions.lock().unwrap().insert(key, new_sender.clone());
        worker.abort();
        let _ = worker.await;
        assert!(sessions.lock().unwrap().get(&key).unwrap().same_channel(&new_sender));
    }
}
