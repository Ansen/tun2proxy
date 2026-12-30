use crate::Args;
use std::os::raw::{c_char, c_int, c_ushort};

/// # Safety
/// Run the tun2proxy component with command line arguments
/// Parameters:
/// - cli_args: The command line arguments,
///   e.g. `tun2proxy-bin --setup --proxy socks5://127.0.0.1:1080 --bypass 98.76.54.0/24 --dns over-tcp --verbosity trace`
/// - tun_mtu: The MTU of the TUN device, e.g. 1500
/// - packet_information: Whether exists packet information in packet from TUN device
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tun2proxy_run_with_cli_args(cli_args: *const c_char, tun_mtu: c_ushort, packet_information: bool) -> c_int {
    let Ok(cli_args) = unsafe { std::ffi::CStr::from_ptr(cli_args) }.to_str() else {
        log::error!("Failed to convert CLI arguments to string");
        return -5;
    };
    let Some(args) = shlex::split(cli_args) else {
        log::error!("Failed to split CLI arguments");
        return -6;
    };
    let Ok(args) = <Args as ::clap::Parser>::try_parse_from(args) else {
        log::error!("Failed to parse CLI arguments");
        return -7;
    };
    general_run_for_api(args, tun_mtu, packet_information)
}

static TUN_QUIT: std::sync::Mutex<Option<tokio_util::sync::CancellationToken>> = std::sync::Mutex::new(None);

struct RunTokenGuard;

impl Drop for RunTokenGuard {
    fn drop(&mut self) {
        match TUN_QUIT.lock() {
            Ok(mut lock) => {
                lock.take();
            }
            Err(err) => log::error!("failed to clear tun2proxy quit token: {err}"),
        }
    }
}

pub(crate) fn tun2proxy_stop_internal() -> c_int {
    if let Ok(lock) = TUN_QUIT.lock()
        && let Some(shutdown_token) = lock.as_ref()
    {
        shutdown_token.cancel();
        return 0;
    }
    -1
}

pub fn general_run_for_api(args: Args, tun_mtu: u16, packet_information: bool) -> c_int {
    log::set_max_level(args.verbosity);
    if let Err(err) = log::set_boxed_logger(Box::<crate::dump_logger::DumpLogger>::default()) {
        log::debug!("set logger error: {err}");
    }

    let shutdown_token = tokio_util::sync::CancellationToken::new();
    if let Ok(mut lock) = TUN_QUIT.lock() {
        if lock.is_some() {
            log::error!("tun2proxy already started");
            return -1;
        }
        *lock = Some(shutdown_token.clone());
    } else {
        log::error!("failed to lock tun2proxy quit token");
        return -2;
    }
    let _run_token_guard = RunTokenGuard;

    let Ok(rt) = tokio::runtime::Builder::new_multi_thread().enable_all().build() else {
        log::error!("failed to create tokio runtime with");
        return -3;
    };
    let args_clone = args.clone();
    let (timer_cancel_tx, timer_cancel_rx) = std::sync::mpsc::channel();
    let (res, timer_handle) = rt.block_on(async move {
        let ret = general_run_async(args_clone, tun_mtu, packet_information, shutdown_token).await;
        // Spawn a std thread to force exit after timeout so it isn't cancelled
        // when the tokio runtime is dropped.
        let timer_handle = std::thread::spawn(move || {
            if timer_cancel_rx.recv_timeout(crate::FORCE_EXIT_TIMEOUT).is_err() {
                // Delay some seconds then try to exit current process if not exited yet, normally this case should not happen
                log::info!("Forcing exit now.");
                std::process::exit(-1);
            }
            log::info!("Exit timer cancelled. Exiting normally without forcing exit.");
        });
        tokio::time::sleep(std::time::Duration::from_micros(100)).await;
        (ret, timer_handle)
    });
    drop(rt);
    let _ = timer_cancel_tx.send(());
    let _ = timer_handle.join();
    log::info!("General run for API exiting normally.");

    match res {
        Ok(sessions) => {
            log::debug!("tun2proxy exited normally, current session count: {sessions}");
            0
        }
        Err(e) => {
            log::error!("failed to run tun2proxy with error: {e:?}");
            -4
        }
    }
}

/// Run the tun2proxy component with some arguments.
pub async fn general_run_async(
    args: Args,
    tun_mtu: u16,
    _packet_information: bool,
    shutdown_token: tokio_util::sync::CancellationToken,
) -> std::io::Result<usize> {
    args.validate_runtime()
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidInput, err))?;
    let _shutdown_guard = shutdown_token.clone().drop_guard();
    let connect_timeout = args.connect_timeout();
    let mut args = args;
    let _proxy_addr = if let Some(ref mut proxy) = args.proxy {
        if let Some(addr) = proxy.addr.as_ref()
            && let Some(addr) = tokio::time::timeout(connect_timeout, addr.resolve_using_tokio())
                .await
                .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "proxy DNS lookup timed out"))??
                .next()
        {
            proxy.addr = Some(addr.into());
            Some(addr)
        } else {
            None
        }
    } else {
        None
    };

    #[cfg(target_os = "linux")]
    let outbound_mark = args.outbound_mark;
    #[cfg(not(target_os = "linux"))]
    let outbound_mark = 0xff_u32;

    // 若启用多代理路由文件、地址池、多 TUN、TPROXY 或 Admin 服务，则初始化 ProxyRouter
    let use_router =
        args.routes_file.is_some() || args.ip_pool.is_some() || args.proxy.is_none() || args.multi_tun || args.admin_listen.is_some();
    #[cfg(target_os = "linux")]
    let use_router = use_router || args.tproxy_listen.is_some();

    let router = if use_router {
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
            crate::router::ProxyRouter::from_file(config)
                .await
                .map_err(|e| std::io::Error::other(format!("加载路由配置失败: {e}")))?
        } else {
            crate::router::ProxyRouter::new(config)
        };
        // 若未提供 --routes-file 但提供了 --proxy，将其注册为默认路由
        if r.get_default_route().is_none()
            && let Some(ref proxy) = args.proxy
        {
            r.add_route(
                &proxy.to_string(),
                args.ip_pool.is_none().then_some(std::net::Ipv4Addr::UNSPECIFIED.into()),
                None,
                true,
            )
            .await
            .map_err(|e| std::io::Error::other(format!("注册默认代理路由失败: {e}")))?;
        }
        Some(std::sync::Arc::new(r))
    } else {
        None
    };

    // Bind synchronously with startup: a missing management listener is a
    // startup error, not a detached log message while forwarding continues.
    if let (Some(admin_addr), Some(admin_router)) = (args.admin_listen, router.clone()) {
        let listener = tokio::net::TcpListener::bind(admin_addr).await?;
        let config = crate::admin::AdminConfig {
            token: args.admin_token.clone(),
        };
        let admin_shutdown = shutdown_token.clone();
        tokio::spawn(async move {
            if let Err(err) = crate::admin::serve_admin_listener_with_config(listener, admin_router, config, admin_shutdown.clone()).await {
                log::error!("Admin service failed: {err}");
                admin_shutdown.cancel();
            }
        });
    }

    // Unix 下监听 SIGHUP 信号执行增量 Diff 热重载
    #[cfg(unix)]
    if let Some(sighup_router) = router.clone()
        && args.routes_file.is_some()
    {
        let sighup_shutdown = shutdown_token.clone();
        tokio::spawn(async move {
            use tokio::signal::unix::{SignalKind, signal};
            match signal(SignalKind::hangup()) {
                Ok(mut stream) => loop {
                    tokio::select! {
                        _ = sighup_shutdown.cancelled() => break,
                        sig = stream.recv() => {
                            if sig.is_none() {
                                break;
                            }
                            log::info!("收到 SIGHUP 信号，触发路由增量热重载...");
                            match sighup_router.reload_from_file().await {
                                Ok(report) => log::info!(
                                    "SIGHUP 热重载完成: kept={}, added={}, removed={}, total={}",
                                    report.kept, report.added, report.removed, report.total
                                ),
                                Err(err) => log::error!("SIGHUP 热重载失败: {err}"),
                            }
                        }
                    }
                },
                Err(err) => log::warn!("注册 SIGHUP 信号监听失败: {err}"),
            }
        });
    }

    let is_multi_proxy = crate::route_setup::is_multi_proxy_mode(&args);
    if is_multi_proxy && args.setup && args.ip_pool.is_none() && !args.multi_tun {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "多代理模式下使用 --setup 必须同时指定 --ip-pool，严禁未指定地址池时配置路由以防误劫持整机默认路由",
        ));
    }

    // 模式 ①：Linux TPROXY 备用模式（无需创建 TUN 设备）
    #[cfg(target_os = "linux")]
    if let Some(tproxy_addr) = args.tproxy_listen {
        let _multi_route_guard = if args.setup {
            let ip_pool = args
                .ip_pool
                .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "TPROXY --setup 需要 --ip-pool"))?;
            Some(crate::route_setup::setup_multi_routes_with_mark(ip_pool, None, args.route_table, args.outbound_mark, false).await?)
        } else {
            if let Some(ip_pool) = args.ip_pool {
                crate::route_setup::log_manual_route_hints(ip_pool, None, args.route_table, true, args.outbound_mark);
            }
            None
        };
        let tproxy_router = router.ok_or_else(|| std::io::Error::other("TPROXY 模式需要初始化 ProxyRouter"))?;
        crate::tproxy::run_tproxy_server(tproxy_addr, tproxy_router, args.clone(), shutdown_token)
            .await
            .map_err(std::io::Error::from)?;
        return Ok(0);
    }

    // 模式 ②：单进程多 TUN 模式（1 个代理账号对应 1 个独立 TUN 网卡，绝不劫持整机路由）
    if args.multi_tun {
        let multi_router = router.ok_or_else(|| std::io::Error::other("多 TUN 模式需要初始化 ProxyRouter"))?;
        return crate::multi_tun::run_multi_tun(args, tun_mtu, _packet_information, multi_router, shutdown_token).await;
    }

    let mut tun_config = tun::Configuration::default();

    #[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
    {
        use tproxy_config::{TUN_GATEWAY, TUN_IPV4, TUN_NETMASK};
        tun_config.address(TUN_IPV4).netmask(TUN_NETMASK).mtu(tun_mtu).up();
        tun_config.destination(TUN_GATEWAY);
    }

    #[cfg(unix)]
    if let Some(fd) = args.tun_fd {
        tun_config.raw_fd(fd);
        if let Some(v) = args.close_fd_on_drop {
            tun_config.close_fd_on_drop(v);
        };
    } else if let Some(ref tun) = args.tun {
        tun_config.tun_name(tun);
    }
    #[cfg(windows)]
    if let Some(ref tun) = args.tun {
        tun_config.tun_name(tun);
    }

    #[cfg(target_os = "linux")]
    let existing_tun = args.tun_fd.is_some() || args.tun.as_deref().is_some_and(crate::route_setup::interface_exists);
    #[cfg(target_os = "linux")]
    tun_config.platform_config(|cfg| {
        #[allow(deprecated)]
        cfg.packet_information(true);
        // Reconfiguring an external interface can flush even unrelated policy
        // routes before the route guard sees them. Only configure new devices.
        cfg.ensure_root_privileges(args.setup && !(is_multi_proxy && existing_tun));
    });

    #[cfg(target_os = "windows")]
    tun_config.platform_config(|cfg| {
        cfg.device_guid(12324323423423434234_u128);
    });

    #[cfg(any(target_os = "ios", target_os = "macos"))]
    tun_config.platform_config(|cfg| {
        cfg.packet_information(_packet_information);
    });

    #[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
    #[allow(unused_variables)]
    let mut tproxy_args = tproxy_config::TproxyArgs::new()
        .tun_dns(args.dns_addr)
        .proxy_addr(_proxy_addr.unwrap_or_else(|| std::net::SocketAddr::from(([0, 0, 0, 0], 0))))
        .bypass_ips(&args.bypass)
        .ipv6_default_route(args.ipv6_enabled);

    let device = tun::create_as_async(&tun_config)?;

    #[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
    let mut resolved_tun_name: Option<String> = None;

    #[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
    if let Ok(tun_name) = tun::AbstractDevice::tun_name(&*device) {
        // Above line is equivalent to: `use tun::AbstractDevice; if let Ok(tun_name) = device.tun_name() {`
        tproxy_args = tproxy_args.tun_name(&tun_name);
        resolved_tun_name = Some(tun_name);
    }

    // TproxyState implements the Drop trait to restore network configuration,
    // so we need to assign it to a variable, even if it is not used.
    #[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
    let mut restore: Option<tproxy_config::TproxyState> = None;
    #[allow(unused_variables)]
    let mut _multi_route_guard: Option<crate::route_setup::MultiRouteGuard> = None;

    if is_multi_proxy {
        // 安全铁律：多代理模式绝对禁止调用 tproxy_config::tproxy_setup 劫持整机默认路由
        if let Some(ip_pool) = args.ip_pool {
            #[cfg(target_os = "linux")]
            {
                let tun_name = resolved_tun_name.as_deref().or(args.tun.as_deref()).unwrap_or("tun0");
                if args.setup {
                    _multi_route_guard = Some(
                        crate::route_setup::setup_multi_routes_with_mark(
                            ip_pool,
                            Some(tun_name.to_string()),
                            args.route_table,
                            args.outbound_mark,
                            true,
                        )
                        .await?,
                    );
                } else {
                    crate::route_setup::log_manual_route_hints(ip_pool, Some(tun_name), args.route_table, false, args.outbound_mark);
                }
            }
            #[cfg(not(target_os = "linux"))]
            {
                #[cfg(any(target_os = "windows", target_os = "macos"))]
                let tun_hint = resolved_tun_name.as_deref().or(args.tun.as_deref());
                #[cfg(not(any(target_os = "windows", target_os = "macos")))]
                let tun_hint = args.tun.as_deref();

                if args.setup {
                    log::warn!(
                        "多代理模式 --setup 自动管理 AnyIP 与策略路由仅支持 Linux 平台，当前平台将跳过自动路由配置（不会劫持整机路由）"
                    );
                } else {
                    crate::route_setup::log_manual_route_hints(ip_pool, tun_hint, 100, false, 0);
                }
            }
        }
    } else {
        #[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
        if args.setup {
            restore = Some(tproxy_config::tproxy_setup(&tproxy_args).await?);
        }
    }

    #[cfg(all(target_os = "linux", feature = "unshare"))]
    {
        let mut admin_command_args = args.admin_command.iter();
        if let Some(command) = admin_command_args.next() {
            let child = tokio::process::Command::new(command)
                .args(admin_command_args)
                .kill_on_drop(true)
                .spawn();

            match child {
                Err(err) => {
                    log::warn!("Failed to start admin process: {err}");
                }
                Ok(mut child) => {
                    tokio::spawn(async move {
                        if let Err(err) = child.wait().await {
                            log::warn!("Admin process terminated: {err}");
                        }
                    });
                }
            };
        }
    }

    let join_handle = tokio::spawn(crate::run_with_router(
        device,
        tun_mtu,
        args.clone(),
        router,
        shutdown_token.clone(),
    ));

    match join_handle.await? {
        Ok(sessions) => {
            #[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
            tproxy_config::tproxy_remove(restore).await?;

            let max_sessions = args.max_sessions;
            if args.exit_on_fatal_error && sessions >= max_sessions {
                let info = format!("Forced exit due to max sessions reached ({sessions}/{max_sessions})");
                return Err(std::io::Error::other(info));
            }
            Ok(sessions)
        }
        Err(err) => Err(std::io::Error::from(err)),
    }
}

/// # Safety
///
/// Shutdown the tun2proxy component.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tun2proxy_stop() -> c_int {
    tun2proxy_stop_internal()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn run_token_guard_clears_global_state_after_stop() {
        let token = tokio_util::sync::CancellationToken::new();
        {
            let mut lock = TUN_QUIT.lock().unwrap();
            assert!(lock.is_none());
            *lock = Some(token.clone());
        }

        let guard = RunTokenGuard;
        assert_eq!(tun2proxy_stop_internal(), 0);
        assert!(token.is_cancelled());
        assert!(TUN_QUIT.lock().unwrap().is_some());

        drop(guard);
        assert!(TUN_QUIT.lock().unwrap().is_none());
    }

    #[tokio::test]
    async fn multi_proxy_setup_without_ip_pool_is_rejected() {
        let args = Args {
            routes_file: Some(std::path::PathBuf::from("nonexistent_routes.txt")),
            setup: true,
            ip_pool: None,
            ..Default::default()
        };

        // 先测 is_multi_proxy_mode 为 true
        assert!(crate::route_setup::is_multi_proxy_mode(&args));

        // 若未提供 routes_file（仅无 --proxy）也应拒绝 --setup
        let args2 = Args {
            setup: true,
            ip_pool: None,
            ..Default::default()
        };
        let err = general_run_async(args2, 1500, false, tokio_util::sync::CancellationToken::new())
            .await
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }
}
