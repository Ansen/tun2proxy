use crate::{
    Args,
    proxy_handler::{ProxyHandler, ProxyHandlerManager},
    router::{ProxyRouter, ResolvedUpstream, RouteChangeEvent},
    session_info::SessionInfo,
};
use arc_swap::ArcSwap;
use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, Ipv4Addr},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};
use tokio::sync::{Mutex, Semaphore, broadcast};
use tokio_util::sync::CancellationToken;

/// 单个 TUN 网卡绑定的可原子热切换上游代理管理器
///
/// 通过 `ArcSwap<ResolvedUpstream>` 托管当前上游：
/// 当 `PUT /routes` 原地更换上游 SOCKS5 时，仅原子替换此处引用，
/// 无需销毁重建 TUN 网卡，存量连接继续持有旧 `Arc` 跑完不掉线，新连接立即走新代理。
pub struct SingleUpstreamProxyManager {
    upstream: Arc<ArcSwap<ResolvedUpstream>>,
}

impl SingleUpstreamProxyManager {
    pub fn new(upstream: Arc<ResolvedUpstream>) -> Self {
        Self {
            upstream: Arc::new(ArcSwap::new(upstream)),
        }
    }

    /// 原子加载当前上游快照
    #[inline]
    pub fn load(&self) -> Arc<ResolvedUpstream> {
        self.upstream.load_full()
    }

    /// 原地原子替换为新的上游代理（零中断、不重建网卡）
    pub fn swap(&self, new_upstream: Arc<ResolvedUpstream>) {
        self.upstream.store(new_upstream);
    }

    /// 共享内部 `ArcSwap` 句柄
    pub fn shared_upstream(&self) -> Arc<ArcSwap<ResolvedUpstream>> {
        Arc::clone(&self.upstream)
    }
}

#[async_trait::async_trait]
impl ProxyHandlerManager for SingleUpstreamProxyManager {
    async fn new_proxy_handler(
        &self,
        info: SessionInfo,
        domain_name: Option<String>,
        udp_associate: bool,
    ) -> std::io::Result<Arc<Mutex<dyn ProxyHandler>>> {
        let upstream = self.upstream.load();
        upstream.manager.new_proxy_handler(info, domain_name, udp_associate).await
    }
}

/// 单个运行中的 TUN 实例句柄
struct TunInstance {
    tun_name: String,
    upstream: Arc<ArcSwap<ResolvedUpstream>>,
    cancel: CancellationToken,
    handle: tokio::task::JoinHandle<()>,
}

/// 根据上游路由节点构建独立的 `/32` TUN 网卡配置（彻底避免多网卡网段冲突）
fn build_tun_config(tun_name: &str, src_ip: IpAddr, mtu: u16, setup: bool, _packet_information: bool) -> tun::Configuration {
    let mut cfg = tun::Configuration::default();
    cfg.tun_name(tun_name).mtu(mtu).up();

    #[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
    if let IpAddr::V4(v4) = src_ip {
        cfg.address(v4).netmask(Ipv4Addr::new(255, 255, 255, 255));
    }

    #[cfg(target_os = "linux")]
    cfg.platform_config(move |p| {
        #[allow(deprecated)]
        p.packet_information(true);
        p.ensure_root_privileges(setup && !crate::route_setup::interface_exists(tun_name));
    });

    #[cfg(not(target_os = "linux"))]
    let _ = setup;

    #[cfg(any(target_os = "ios", target_os = "macos"))]
    cfg.platform_config(move |p| {
        p.packet_information(_packet_information);
    });

    cfg
}

/// 创建并启动单个 TUN 网卡及其转发协程
async fn spawn_tun_instance(
    upstream: Arc<ResolvedUpstream>,
    args: Args,
    mtu: u16,
    packet_information: bool,
    global_task_count: Arc<AtomicUsize>,
    parent_shutdown: CancellationToken,
) -> std::io::Result<TunInstance> {
    let tun_name = upstream
        .tun_name
        .clone()
        .unwrap_or_else(|| format!("{}{}", args.tun_prefix, upstream.slot_idx));
    let src_ip = upstream.src_ip;

    let tun_cfg = build_tun_config(&tun_name, src_ip, mtu, args.setup, packet_information);
    let device =
        tun::create_as_async(&tun_cfg).map_err(|e| std::io::Error::other(format!("创建 TUN 网卡 '{tun_name}' ({src_ip}/32) 失败: {e}")))?;

    #[cfg(target_os = "linux")]
    let route_guard = if args.setup {
        let table_id = crate::route_setup::allocate_safe_route_table(args.route_table, upstream.slot_idx)?;
        match crate::route_setup::setup_multi_routes_with_mark(
            crate::route_setup::host_cidr(src_ip),
            Some(tun_name.clone()),
            table_id,
            args.outbound_mark,
            false,
        )
        .await
        {
            Ok(guard) => {
                log::debug!("多 TUN 策略路由已就绪: {tun_name} ({src_ip}/32) -> table {table_id}");
                Some(guard)
            }
            Err(err) => {
                return Err(std::io::Error::other(format!(
                    "配置 TUN '{tun_name}' ({src_ip}/32) 策略路由表 {table_id} 失败: {err}"
                )));
            }
        }
    } else {
        None
    };

    let child_cancel = parent_shutdown.child_token();
    let mgr = Arc::new(SingleUpstreamProxyManager::new(Arc::clone(&upstream)));
    let shared_upstream = mgr.shared_upstream();

    let tun_label = tun_name.clone();
    let task_cancel = child_cancel.clone();
    let handle = tokio::spawn(async move {
        #[cfg(target_os = "linux")]
        let _route_guard = route_guard;

        log::info!(
            "[MULTI-TUN] 启动网卡 {} ({}/32) -> {}",
            tun_label,
            src_ip,
            upstream.masked_proxy_url
        );

        if let Err(err) = crate::run_with_single_upstream(device, mtu, args, mgr, global_task_count, task_cancel).await {
            log::error!("[MULTI-TUN] 网卡 {tun_label} ({src_ip}/32) 运行异常退出: {err}");
        } else {
            log::info!("[MULTI-TUN] 网卡 {tun_label} ({src_ip}/32) 已停止");
        }
    });

    Ok(TunInstance {
        tun_name,
        upstream: shared_upstream,
        cancel: child_cancel,
        handle,
    })
}

/// 单进程多 TUN 运行管理器
///
/// 在单个 Tokio 运行时中为每条代理路由维护一个独立 TUN 网卡（`/32` 独立地址），
/// 并实时响应 `ProxyRouter` 的 `Added` / `Updated` / `Removed` 增量热更新事件。
pub async fn run_multi_tun(
    args: Args,
    mtu: u16,
    packet_information: bool,
    router: Arc<ProxyRouter>,
    shutdown_token: CancellationToken,
) -> std::io::Result<usize> {
    args.validate_runtime()
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidInput, err))?;
    let mut rx = router.subscribe_changes();
    let global_task_count = Arc::new(AtomicUsize::new(0));
    let mut instances: HashMap<IpAddr, TunInstance> = HashMap::new();
    let mut failed_ips: HashSet<IpAddr> = HashSet::new();

    // 第一阶段：按并发度上限平滑批量拉起初始 TUN 网卡，避免内核 RTNL 锁风暴
    let initial_upstreams = router.list_upstreams();
    let concurrency = args.tun_start_concurrency.max(1);
    let sem = Arc::new(Semaphore::new(concurrency));
    let mut boot_tasks = tokio::task::JoinSet::new();

    log::info!(
        "[MULTI-TUN] 开始初始化 {} 个 TUN 网卡（并发度={}，setup={}）...",
        initial_upstreams.len(),
        concurrency,
        args.setup
    );

    #[cfg(not(target_os = "linux"))]
    if args.setup {
        log::warn!("[MULTI-TUN] 非 Linux 平台已跳过单 TUN 策略路由自动配置（绝不劫持整机路由）。");
    }

    for upstream in initial_upstreams {
        let permit = Arc::clone(&sem).acquire_owned().await.map_err(std::io::Error::other)?;
        let args_c = args.clone();
        let count_c = Arc::clone(&global_task_count);
        let cancel_c = shutdown_token.clone();
        let src_ip = upstream.src_ip;
        boot_tasks.spawn(async move {
            let _permit = permit;
            let res = spawn_tun_instance(upstream, args_c, mtu, packet_information, count_c, cancel_c).await;
            (src_ip, res)
        });
    }

    while let Some(joined) = boot_tasks.join_next().await {
        match joined {
            Ok((src_ip, Ok(inst))) => {
                instances.insert(src_ip, inst);
            }
            Ok((src_ip, Err(err))) => {
                log::error!("[MULTI-TUN] 初始化网卡失败 (src_ip={src_ip})，跳过继续: {err}");
                failed_ips.insert(src_ip);
            }
            Err(err) => {
                log::error!("[MULTI-TUN] 启动任务异常: {err}");
            }
        }
    }

    router.set_tun_metrics(instances.len(), failed_ips.len());
    log::info!(
        "[MULTI-TUN] 初始化完成: 运行中 {} 个，失败 {} 个",
        instances.len(),
        failed_ips.len()
    );

    router.set_dataplane_ready(true);
    let mut monitor = tokio::time::interval(std::time::Duration::from_millis(500));

    // 第二阶段：监听路由增量变更事件，动态增删或原地热切换上游
    loop {
        tokio::select! {
            _ = shutdown_token.cancelled() => {
                log::info!("[MULTI-TUN] 收到退出信号，正在优雅关闭 {} 个 TUN 实例...", instances.len());
                break;
            }
            _ = monitor.tick() => {
                let stopped: Vec<_> = instances.iter().filter(|(_, inst)| inst.handle.is_finished()).map(|(ip, _)| *ip).collect();
                for ip in stopped {
                    if let Some(inst) = instances.remove(&ip) { let _ = inst.handle.await; }
                    failed_ips.insert(ip);
                }
                router.set_tun_metrics(instances.len(), failed_ips.len());
            }
            event = rx.recv() => {
                match event {
                    Ok(RouteChangeEvent::Added(upstream)) => {
                        let src_ip = upstream.src_ip;
                        if let Some(existing) = instances.get(&src_ip) {
                            existing.upstream.store(Arc::clone(&upstream));
                            log::info!("[MULTI-TUN] 网卡 {} ({src_ip}) 已原地热切换上游 -> {}", existing.tun_name, upstream.masked_proxy_url);
                            continue;
                        }
                        match spawn_tun_instance(
                            upstream,
                            args.clone(),
                            mtu,
                            packet_information,
                            Arc::clone(&global_task_count),
                            shutdown_token.clone(),
                        ).await {
                            Ok(inst) => {
                                failed_ips.remove(&src_ip);
                                instances.insert(src_ip, inst);
                            }
                            Err(err) => {
                                log::error!("[MULTI-TUN] 动态创建网卡失败 (src_ip={src_ip}): {err}");
                                failed_ips.insert(src_ip);
                            }
                        }
                        router.set_tun_metrics(instances.len(), failed_ips.len());
                    }
                    Ok(RouteChangeEvent::Updated(upstream)) => {
                        let src_ip = upstream.src_ip;
                        if let Some(existing) = instances.get(&src_ip) {
                            // 核心亮点：原地原子替换上游，不重建网卡、不断存量游戏连接
                            existing.upstream.store(Arc::clone(&upstream));
                            log::info!(
                                "[MULTI-TUN] 网卡 {} ({src_ip}) 原地热更新上游（不断存量连接）-> {}",
                                existing.tun_name,
                                upstream.masked_proxy_url
                            );
                        } else {
                            // 若之前创建失败，借更新机会重新尝试拉起
                            match spawn_tun_instance(
                                upstream,
                                args.clone(),
                                mtu,
                                packet_information,
                                Arc::clone(&global_task_count),
                                shutdown_token.clone(),
                            ).await {
                                Ok(inst) => {
                                    failed_ips.remove(&src_ip);
                                    instances.insert(src_ip, inst);
                                }
                                Err(err) => {
                                    log::error!("[MULTI-TUN] 重试创建网卡失败 (src_ip={src_ip}): {err}");
                                    failed_ips.insert(src_ip);
                                }
                            }
                        }
                        router.set_tun_metrics(instances.len(), failed_ips.len());
                    }
                    Ok(RouteChangeEvent::Removed { src_ip, tun_name, .. }) => {
                        failed_ips.remove(&src_ip);
                        if let Some(inst) = instances.remove(&src_ip) {
                            log::info!(
                                "[MULTI-TUN] 正在移除网卡 {} ({src_ip})...",
                                tun_name.as_deref().unwrap_or(&inst.tun_name)
                            );
                            inst.cancel.cancel();
                            let _ = inst.handle.await;
                        }
                        router.set_tun_metrics(instances.len(), failed_ips.len());
                    }
                    Err(broadcast::error::RecvError::Lagged(skipped)) => {
                        log::warn!("[MULTI-TUN] 路由事件队列滞后丢弃 {skipped} 条，执行全量状态对齐...");
                        reconcile_instances(
                            &router,
                            &mut instances,
                            &mut failed_ips,
                            &args,
                            mtu,
                            packet_information,
                            &global_task_count,
                            &shutdown_token,
                        ).await;
                        router.set_tun_metrics(instances.len(), failed_ips.len());
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        }
    }

    // 优雅关闭全部运行中的 TUN 实例，确保每个 SingleTunRouteGuard 都被 Drop 清理
    router.set_dataplane_ready(false);
    for inst in instances.values() {
        inst.cancel.cancel();
    }
    for (_, inst) in instances {
        let _ = inst.handle.await;
    }
    router.set_tun_metrics(0, 0);

    Ok(global_task_count.load(Ordering::Relaxed))
}

/// 当事件队列滞后时，将运行中 TUN 实例集合与 `ProxyRouter` 当前快照做全量对齐
#[allow(clippy::too_many_arguments)]
async fn reconcile_instances(
    router: &Arc<ProxyRouter>,
    instances: &mut HashMap<IpAddr, TunInstance>,
    failed_ips: &mut HashSet<IpAddr>,
    args: &Args,
    mtu: u16,
    packet_information: bool,
    global_task_count: &Arc<AtomicUsize>,
    shutdown_token: &CancellationToken,
) {
    let desired = router.list_upstreams();
    let desired_ips: HashSet<IpAddr> = desired.iter().map(|u| u.src_ip).collect();

    // 1. 移除已不在路由表中的 TUN
    let to_remove: Vec<IpAddr> = instances.keys().copied().filter(|ip| !desired_ips.contains(ip)).collect();
    for ip in to_remove {
        if let Some(inst) = instances.remove(&ip) {
            inst.cancel.cancel();
            let _ = inst.handle.await;
        }
    }
    failed_ips.retain(|ip| desired_ips.contains(ip));

    // 2. 更新已有 TUN 的上游或创建缺失的 TUN
    for upstream in desired {
        let ip = upstream.src_ip;
        if let Some(inst) = instances.get(&ip) {
            if inst.upstream.load().proxy_url != upstream.proxy_url {
                inst.upstream.store(Arc::clone(&upstream));
            }
        } else {
            match spawn_tun_instance(
                upstream,
                args.clone(),
                mtu,
                packet_information,
                Arc::clone(global_task_count),
                shutdown_token.clone(),
            )
            .await
            {
                Ok(inst) => {
                    failed_ips.remove(&ip);
                    instances.insert(ip, inst);
                }
                Err(err) => {
                    log::error!("[MULTI-TUN] 对齐阶段创建网卡失败 (src_ip={ip}): {err}");
                    failed_ips.insert(ip);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::router::RouterConfig;

    #[tokio::test]
    async fn single_upstream_manager_in_place_swap_preserves_old_arc() {
        let cfg = RouterConfig::default();
        let ip: IpAddr = "10.128.0.1".parse().unwrap();
        let u1 = Arc::new(
            ResolvedUpstream::resolve(ip, 1000, 0, Some("tun0".to_string()), "socks5://127.0.0.1:1080".to_string(), &cfg)
                .await
                .unwrap(),
        );
        let u2 = Arc::new(
            ResolvedUpstream::resolve(ip, 1000, 0, Some("tun0".to_string()), "socks5://127.0.0.1:1081".to_string(), &cfg)
                .await
                .unwrap(),
        );

        let mgr = SingleUpstreamProxyManager::new(Arc::clone(&u1));
        let held_by_old_conn = mgr.load();
        assert_eq!(held_by_old_conn.proxy_url, "socks5://127.0.0.1:1080");

        // 原地热切换上游
        mgr.swap(Arc::clone(&u2));

        // 存量连接持有的旧 Arc 依然指向旧上游，新连接立即指向新上游
        assert_eq!(held_by_old_conn.proxy_url, "socks5://127.0.0.1:1080");
        assert_eq!(mgr.load().proxy_url, "socks5://127.0.0.1:1081");
    }
}
