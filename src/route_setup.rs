use std::net::IpAddr;
use tproxy_config::IpCidr;

/// 判断当前是否处于多代理路由模式
///
/// 安全铁律：多代理模式下绝对禁止调用 `tproxy_config::tproxy_setup` 劫持整机默认路由。
pub(crate) fn is_multi_proxy_mode(args: &crate::Args) -> bool {
    #[cfg(target_os = "linux")]
    let has_tproxy = args.tproxy_listen.is_some();
    #[cfg(not(target_os = "linux"))]
    let has_tproxy = false;

    args.routes_file.is_some() || args.ip_pool.is_some() || args.proxy.is_none() || args.multi_tun || has_tproxy
}

/// 为多 TUN 模式的第 `slot_idx` 个网卡分配安全的 Linux 策略路由表编号
///
/// 自动跳过 Linux 内核保留路由表编号：253 (default)、254 (main)、255 (local)。
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn validate_route_table(table: u32) -> std::io::Result<()> {
    if table == 0 || table == u32::MAX || (253..=255).contains(&table) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "route table must be nonzero, nonreserved and below u32::MAX",
        ));
    }
    Ok(())
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn allocate_safe_route_table(base: u32, slot_idx: usize) -> std::io::Result<u32> {
    validate_route_table(base)?;
    let slot = u32::try_from(slot_idx).map_err(|_| std::io::Error::other("route table index overflows"))?;
    let mut candidate = base
        .checked_add(slot)
        .ok_or_else(|| std::io::Error::other("route table range overflows"))?;
    if base < 253 && candidate >= 253 {
        candidate = candidate
            .checked_add(3)
            .ok_or_else(|| std::io::Error::other("route table range overflows"))?;
    }
    validate_route_table(candidate)?;
    Ok(candidate)
}

#[cfg(target_os = "linux")]
pub(crate) fn interface_exists(name: &str) -> bool {
    std::ffi::CString::new(name).is_ok_and(|name| unsafe { libc::if_nametoindex(name.as_ptr()) != 0 })
}

/// 将单个 IP 转为 `/32`（IPv4）或 `/128`（IPv6）主机 CIDR
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn host_cidr(ip: IpAddr) -> IpCidr {
    let prefix = if ip.is_ipv4() { 32 } else { 128 };
    format!("{ip}/{prefix}").parse().expect("主机 CIDR 必然合法")
}

/// 构造 `ip route replace local <ip_pool> dev lo` 参数
pub(crate) fn build_anyip_replace_args(ip_pool: IpCidr) -> Vec<String> {
    let mut args = Vec::new();
    if matches!(ip_pool, IpCidr::V6(_)) {
        args.push("-6".to_string());
    }
    args.extend([
        "route".to_string(),
        "replace".to_string(),
        "local".to_string(),
        ip_pool.to_string(),
        "dev".to_string(),
        "lo".to_string(),
    ]);
    args
}

/// 构造 `ip route del local <ip_pool> dev lo` 参数
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn build_anyip_del_args(ip_pool: IpCidr) -> Vec<String> {
    let mut args = Vec::new();
    if matches!(ip_pool, IpCidr::V6(_)) {
        args.push("-6".to_string());
    }
    args.extend([
        "route".to_string(),
        "del".to_string(),
        "local".to_string(),
        ip_pool.to_string(),
        "dev".to_string(),
        "lo".to_string(),
    ]);
    args
}

/// 构造 `ip rule add from <ip_pool> lookup <route_table>` 参数
pub(crate) fn build_rule_add_args(ip_pool: IpCidr, route_table: u32) -> Vec<String> {
    let mut args = Vec::new();
    if matches!(ip_pool, IpCidr::V6(_)) {
        args.push("-6".to_string());
    }
    args.extend([
        "rule".to_string(),
        "add".to_string(),
        "from".to_string(),
        ip_pool.to_string(),
        "lookup".to_string(),
        route_table.to_string(),
    ]);
    args
}

/// 构造 `ip rule del from <ip_pool> lookup <route_table>` 参数
#[cfg(test)]
pub(crate) fn build_rule_del_args(ip_pool: IpCidr, route_table: u32) -> Vec<String> {
    let mut args = Vec::new();
    if matches!(ip_pool, IpCidr::V6(_)) {
        args.push("-6".to_string());
    }
    args.extend([
        "rule".to_string(),
        "del".to_string(),
        "from".to_string(),
        ip_pool.to_string(),
        "lookup".to_string(),
        route_table.to_string(),
    ]);
    args
}

/// 构造单 TUN 模式 `ip route replace default dev <tun_name> table <route_table>` 参数
pub(crate) fn build_table_default_replace_args(tun_name: &str, route_table: u32, is_v6: bool) -> Vec<String> {
    let mut args = Vec::new();
    if is_v6 {
        args.push("-6".to_string());
    }
    args.extend([
        "route".to_string(),
        "replace".to_string(),
        "default".to_string(),
        "dev".to_string(),
        tun_name.to_string(),
        "table".to_string(),
        route_table.to_string(),
    ]);
    args
}

/// 构造单 TUN 模式 `ip route del default dev <tun_name> table <route_table>` 参数
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn build_table_default_del_args(tun_name: &str, route_table: u32, is_v6: bool) -> Vec<String> {
    let mut args = Vec::new();
    if is_v6 {
        args.push("-6".to_string());
    }
    args.extend([
        "route".to_string(),
        "del".to_string(),
        "default".to_string(),
        "dev".to_string(),
        tun_name.to_string(),
        "table".to_string(),
        route_table.to_string(),
    ]);
    args
}

/// 构造 TPROXY 模式 `ip route replace local default dev lo table <route_table>` 参数
pub(crate) fn build_tproxy_table_replace_args(route_table: u32, is_v6: bool) -> Vec<String> {
    let mut args = Vec::new();
    if is_v6 {
        args.push("-6".to_string());
    }
    args.extend([
        "route".to_string(),
        "replace".to_string(),
        "local".to_string(),
        "default".to_string(),
        "dev".to_string(),
        "lo".to_string(),
        "table".to_string(),
        route_table.to_string(),
    ]);
    args
}

/// 构造 TPROXY 模式 `ip route del local default dev lo table <route_table>` 参数
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn build_tproxy_table_del_args(route_table: u32, is_v6: bool) -> Vec<String> {
    let mut args = Vec::new();
    if is_v6 {
        args.push("-6".to_string());
    }
    args.extend([
        "route".to_string(),
        "del".to_string(),
        "local".to_string(),
        "default".to_string(),
        "dev".to_string(),
        "lo".to_string(),
        "table".to_string(),
        route_table.to_string(),
    ]);
    args
}

/// 检查 `ip rule list` 输出中是否已存在对应的 `from <ip_pool> lookup <route_table>` 规则
#[cfg(test)]
pub(crate) fn rule_exists_in_output(list_output: &str, ip_pool: IpCidr, route_table: u32) -> bool {
    let from_pat = format!("from {ip_pool}");
    let lookup_pat = format!("lookup {route_table}");
    let table_pat = format!("table {route_table}");
    list_output.lines().any(|line| {
        let trimmed = line.trim();
        trimmed.contains(&from_pat) && (trimmed.contains(&lookup_pat) || trimmed.contains(&table_pat))
    })
}

/// Only objects successfully created by this instance are removed on exit.
#[derive(Debug)]
pub struct MultiRouteGuard {
    #[cfg(target_os = "linux")]
    owned: Vec<Vec<String>>,
    #[cfg(target_os = "linux")]
    global_lock_path: std::path::PathBuf,
    #[cfg(target_os = "linux")]
    _table_lease: std::fs::File,
}

impl MultiRouteGuard {
    pub fn cleanup(&mut self) {
        #[cfg(target_os = "linux")]
        if !self.owned.is_empty() {
            // Serialize setup and cleanup in this network namespace. Each table
            // also has a lifetime lease, preventing concurrent ownership.
            let lock = match open_lock(&self.global_lock_path, false) {
                Ok(lock) => lock,
                Err(err) => {
                    log::warn!("cannot lock routing cleanup: {err}");
                    return;
                }
            };
            for args in self.owned.drain(..).rev() {
                run_ip_cleanup(&args);
            }
            drop(lock);
        }
    }
}

impl Drop for MultiRouteGuard {
    fn drop(&mut self) {
        self.cleanup();
    }
}

#[cfg(target_os = "linux")]
fn run_ip_cleanup(args: &[String]) {
    if let Err(err) = run_ip_sync(args) {
        log::warn!("routing cleanup failed: {err}");
    }
}

#[cfg(target_os = "linux")]
fn run_ip_sync(args: &[String]) -> std::io::Result<String> {
    let out = std::process::Command::new("ip").args(args).output()?;
    if !out.status.success() {
        let error = String::from_utf8_lossy(&out.stderr);
        // iproute2 reports this for an empty policy routing table.
        if args.iter().any(|arg| arg == "show") && error.contains("FIB table does not exist") {
            return Ok("[]".into());
        }
        return Err(std::io::Error::other(format!("ip {} failed: {}", args.join(" "), error.trim())));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

#[cfg(target_os = "linux")]
fn open_lock(path: &std::path::Path, nonblocking: bool) -> std::io::Result<std::fs::File> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.uid() != unsafe { libc::geteuid() } {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "routing lock is not owned by this user",
        ));
    }
    // Daemon mode may have a restrictive umask; cleanup must be able to reopen.
    file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            break;
        }
        let error = std::io::Error::last_os_error();
        if nonblocking || error.kind() != std::io::ErrorKind::WouldBlock {
            return Err(error);
        }
        if std::time::Instant::now() >= deadline {
            return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "routing lock timed out"));
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    Ok(file)
}

#[cfg(target_os = "linux")]
fn json_ip(args: &[String]) -> std::io::Result<Vec<serde_json::Value>> {
    serde_json::from_str(&run_ip_sync(args)?).map_err(std::io::Error::other)
}

#[cfg(target_os = "linux")]
fn numeric(value: &serde_json::Value) -> Option<u32> {
    value.as_u64().and_then(|n| n.try_into().ok()).or_else(|| {
        let text = value.as_str()?;
        match text {
            "main" => Some(254),
            "local" => Some(255),
            "default" => Some(253),
            _ => text
                .strip_prefix("0x")
                .and_then(|hex| u32::from_str_radix(hex, 16).ok())
                .or_else(|| text.parse().ok()),
        }
    })
}

#[cfg(target_os = "linux")]
fn ip_args(is_v6: bool, args: &[&str]) -> Vec<String> {
    let mut result = Vec::new();
    if is_v6 {
        result.push("-6".into());
    }
    result.extend(args.iter().map(|s| s.to_string()));
    result
}

#[cfg(target_os = "linux")]
fn lock_directory() -> std::path::PathBuf {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
    if unsafe { libc::geteuid() } == 0 {
        let dir = std::path::PathBuf::from("/run/tun2proxy");
        let ready = if dir.exists() {
            std::fs::symlink_metadata(&dir)
                .ok()
                .filter(|m| m.is_dir() && m.uid() == 0)
                .and_then(|_| std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).ok())
                .is_some()
        } else {
            std::fs::DirBuilder::new().mode(0o700).create(&dir).is_ok()
        };
        if ready {
            return dir;
        }
    }
    std::env::temp_dir()
}

#[cfg(target_os = "linux")]
fn ensure_rule(guard: &mut MultiRouteGuard, pool: IpCidr, table: u32, mark: Option<u32>, priority: u32) -> std::io::Result<()> {
    let is_v6 = matches!(pool, IpCidr::V6(_));
    let rules = json_ip(&ip_args(is_v6, &["-N", "-j", "rule", "list"]))?;
    for rule in &rules {
        let existing_mark = numeric(&rule["fwmark"]);
        let existing_table = numeric(&rule["table"]);
        if table == 254 {
            if existing_mark != mark {
                continue;
            }
        } else if existing_table == Some(254) {
            continue;
        }
        let Some(src) = rule["src"].as_str().filter(|src| *src != "all") else {
            continue;
        };
        let cidr = if !src.contains('/') {
            rule.get("srclen")
                .and_then(numeric)
                .map(|prefix| format!("{src}/{prefix}"))
                .unwrap_or_else(|| src.to_string())
        } else {
            src.to_string()
        };
        let existing_pool: IpCidr = cidr.parse().map_err(std::io::Error::other)?;
        let overlaps = existing_pool.contains(&pool.first_address()) || pool.contains(&existing_pool.first_address());
        if !overlaps {
            continue;
        }
        if existing_pool == pool && existing_table == Some(table) && existing_mark == mark {
            // External rules are adopted but never owned/deleted. Refuse selectors
            // that would narrow or otherwise change the expected policy.
            if rule.as_object().is_some_and(|fields| {
                fields.keys().all(|key| {
                    matches!(
                        key.as_str(),
                        "priority" | "src" | "srclen" | "table" | "fwmark" | "fwmask" | "protocol"
                    )
                })
            }) && rule.get("fwmask").is_none_or(|mask| numeric(mask) == Some(u32::MAX))
            {
                return Ok(());
            }
        }
        return Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "overlapping source policy rule already exists",
        ));
    }
    let mut add = ip_args(is_v6, &["rule", "add", "from", &pool.to_string()]);
    if let Some(mark) = mark {
        add.extend(["fwmark".into(), mark.to_string()]);
    }
    add.extend(["lookup".into(), table.to_string(), "pref".into(), priority.to_string()]);
    run_ip_sync(&add)?;
    let mut del = add;
    let index = usize::from(is_v6) + 1;
    del[index] = "del".into();
    guard.owned.push(del);
    Ok(())
}

#[cfg(target_os = "linux")]
fn setup_routes_sync(
    pool: IpCidr,
    tun: Option<String>,
    table: u32,
    tproxy: bool,
    anyip: bool,
    outbound_mark: u32,
) -> std::io::Result<MultiRouteGuard> {
    use std::os::unix::fs::MetadataExt;
    validate_route_table(table)?;
    if let Some(ref tun) = tun {
        crate::router::validate_tun_name(tun).map_err(std::io::Error::other)?;
    }
    let inode = std::fs::metadata("/proc/self/ns/net")?.ino();
    let prefix = format!("tun2proxy-routing-{inode}");
    let lock_dir = lock_directory();
    let global_path = lock_dir.join(format!("{prefix}-global.lock"));
    let table_path = lock_dir.join(format!("{prefix}-table-{table}.lock"));
    let table_lease = open_lock(&table_path, true)
        .map_err(|err| std::io::Error::new(err.kind(), format!("route table {table} is owned by another instance: {err}")))?;
    let global = open_lock(&global_path, false)?;
    let mut guard = MultiRouteGuard {
        owned: Vec::new(),
        global_lock_path: global_path,
        _table_lease: table_lease,
    };
    let is_v6 = matches!(pool, IpCidr::V6(_));
    let routes = json_ip(&ip_args(is_v6, &["-j", "route", "show", "table", &table.to_string()]))?;
    let expected_dev = tun.as_deref().unwrap_or("lo");
    let expected_type = if tproxy { "local" } else { "unicast" };
    let table_exists = !routes.is_empty();
    if routes.iter().any(|route| {
        route["dst"].as_str() != Some("default")
            || route["dev"].as_str() != Some(expected_dev)
            || route["type"].as_str().unwrap_or("unicast") != expected_type
    }) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            format!("route table {table} contains pre-existing routes; refusing to replace them"),
        ));
    }
    // Validate/create the source rule first. An overlapping instance cannot adopt
    // an AnyIP route and later depend on an object owned by a different table.
    if let Err(err) = ensure_rule(&mut guard, pool, table, tproxy.then_some(1), if tproxy { 150 } else { 200 }) {
        drop(global);
        return Err(err);
    }
    let setup = (|| {
        ensure_rule(&mut guard, pool, 254, Some(outbound_mark), 100)?;
        if anyip {
            let existing = json_ip(&ip_args(
                is_v6,
                &["-j", "route", "show", "table", "local", "exact", &pool.to_string()],
            ))?;
            if existing.is_empty() {
                let mut add = build_anyip_replace_args(pool);
                add[usize::from(is_v6) + 1] = "add".into();
                run_ip_sync(&add)?;
                guard.owned.push(build_anyip_del_args(pool));
            } else if existing
                .iter()
                .any(|route| route["type"].as_str() != Some("local") || route["dev"].as_str() != Some("lo"))
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    "conflicting AnyIP route already exists",
                ));
            }
        }
        if !table_exists {
            let mut add = if tproxy {
                build_tproxy_table_replace_args(table, is_v6)
            } else {
                build_table_default_replace_args(expected_dev, table, is_v6)
            };
            add[usize::from(is_v6) + 1] = "add".into();
            run_ip_sync(&add)?;
            guard.owned.push(if tproxy {
                build_tproxy_table_del_args(table, is_v6)
            } else {
                build_table_default_del_args(expected_dev, table, is_v6)
            });
        }
        Ok(())
    })();
    // Drop the namespace serialization lock before any error drops the guard,
    // since guard cleanup acquires that same lock.
    drop(global);
    setup?;
    Ok(guard)
}

#[cfg(target_os = "linux")]
pub async fn setup_multi_routes_with_mark(
    pool: IpCidr,
    tun: Option<String>,
    table: u32,
    outbound_mark: u32,
    anyip: bool,
) -> std::io::Result<MultiRouteGuard> {
    if outbound_mark == 0 {
        return Err(std::io::Error::other("outbound mark must be nonzero"));
    }
    let tproxy = tun.is_none();
    tokio::task::spawn_blocking(move || setup_routes_sync(pool, tun, table, tproxy, anyip, outbound_mark))
        .await
        .map_err(std::io::Error::other)?
}

/// 未启用 `--setup` 时打印精确的手动策略路由命令提示
pub fn log_manual_route_hints(ip_pool: IpCidr, tun_name: Option<&str>, route_table: u32, is_tproxy: bool, outbound_mark: u32) {
    let is_v6 = matches!(ip_pool, IpCidr::V6(_));
    let anyip_cmd = format!("ip {}", build_anyip_replace_args(ip_pool).join(" ")).replace(" replace ", " add ");
    let mut rule_args = build_rule_add_args(ip_pool, route_table);
    if is_tproxy {
        rule_args.extend(["fwmark".into(), "1".into()]);
    }
    rule_args.extend(["pref".into(), if is_tproxy { "150".into() } else { "200".into() }]);
    let rule_cmd = format!("ip {}", rule_args.join(" "));
    let table_cmd = if is_tproxy {
        format!("ip {}", build_tproxy_table_replace_args(route_table, is_v6).join(" "))
    } else {
        let dev = tun_name.unwrap_or("tun0");
        format!("ip {}", build_table_default_replace_args(dev, route_table, is_v6).join(" "))
    };

    log::info!("未启用 --setup，请手动执行以下策略路由命令（或添加 --setup 自动管理）：");
    if !is_tproxy {
        log::info!("  {anyip_cmd}");
    }
    if outbound_mark != 0 {
        log::info!(
            "  ip {}rule add from {ip_pool} fwmark {outbound_mark} lookup main pref 100",
            if is_v6 { "-6 " } else { "" }
        );
    }
    log::info!("  {rule_cmd}");
    log::info!("  {}", table_cmd.replace(" replace ", " add "));
    if is_tproxy {
        log::info!("  （TPROXY 模式还需在外部加载 nftables 防环路与 TPROXY 引流规则）");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    use std::str::FromStr;

    #[test]
    fn test_is_multi_proxy_mode_distinguishes_single_vs_multi() {
        let single = crate::Args::try_parse_from(["tun2proxy", "--proxy", "socks5://127.0.0.1:1080", "--setup"]).unwrap();
        assert!(!is_multi_proxy_mode(&single));

        let single_with_admin = crate::Args::try_parse_from([
            "tun2proxy",
            "--proxy",
            "socks5://127.0.0.1:1080",
            "--admin-listen",
            "127.0.0.1:9090",
            "--setup",
        ])
        .unwrap();
        assert!(!is_multi_proxy_mode(&single_with_admin));

        let multi_routes = crate::Args::try_parse_from(["tun2proxy", "--routes-file", "proxies.txt", "--setup"]).unwrap();
        assert!(is_multi_proxy_mode(&multi_routes));

        let multi_pool = crate::Args::try_parse_from([
            "tun2proxy",
            "--proxy",
            "socks5://127.0.0.1:1080",
            "--ip-pool",
            "10.128.0.0/23",
            "--setup",
        ])
        .unwrap();
        assert!(is_multi_proxy_mode(&multi_pool));
    }

    #[test]
    fn test_build_ipv4_route_commands() {
        let pool = IpCidr::from_str("10.128.0.0/23").unwrap();
        assert_eq!(
            build_anyip_replace_args(pool),
            vec!["route", "replace", "local", "10.128.0.0/23", "dev", "lo"]
        );
        assert_eq!(
            build_anyip_del_args(pool),
            vec!["route", "del", "local", "10.128.0.0/23", "dev", "lo"]
        );
        assert_eq!(
            build_rule_add_args(pool, 100),
            vec!["rule", "add", "from", "10.128.0.0/23", "lookup", "100"]
        );
        assert_eq!(
            build_rule_del_args(pool, 100),
            vec!["rule", "del", "from", "10.128.0.0/23", "lookup", "100"]
        );
        assert_eq!(
            build_table_default_replace_args("tun0", 100, false),
            vec!["route", "replace", "default", "dev", "tun0", "table", "100"]
        );
        assert_eq!(
            build_table_default_del_args("tun0", 100, false),
            vec!["route", "del", "default", "dev", "tun0", "table", "100"]
        );
        assert_eq!(
            build_tproxy_table_replace_args(100, false),
            vec!["route", "replace", "local", "default", "dev", "lo", "table", "100"]
        );
    }

    #[test]
    fn test_build_ipv6_route_commands() {
        let pool = IpCidr::from_str("fd00:128::/64").unwrap();
        assert_eq!(
            build_anyip_replace_args(pool),
            vec!["-6", "route", "replace", "local", "fd00:128::/64", "dev", "lo"]
        );
        assert_eq!(
            build_rule_add_args(pool, 200),
            vec!["-6", "rule", "add", "from", "fd00:128::/64", "lookup", "200"]
        );
        assert_eq!(
            build_table_default_replace_args("tun1", 200, true),
            vec!["-6", "route", "replace", "default", "dev", "tun1", "table", "200"]
        );
    }

    #[test]
    fn test_rule_exists_in_output() {
        let pool = IpCidr::from_str("10.128.0.0/23").unwrap();
        let output = "0:\tfrom all lookup local\n32765:\tfrom 10.128.0.0/23 lookup 100\n32766:\tfrom all lookup main\n";
        assert!(rule_exists_in_output(output, pool, 100));
        assert!(!rule_exists_in_output(output, pool, 200));
    }

    #[test]
    fn test_allocate_safe_route_table_skips_reserved() {
        // 正常大于 255 起点时线性递增
        assert_eq!(allocate_safe_route_table(1000, 0).unwrap(), 1000);
        assert_eq!(allocate_safe_route_table(1000, 500).unwrap(), 1500);

        // 从 250 开始时自动跳过 253/254/255 保留表
        assert_eq!(allocate_safe_route_table(250, 0).unwrap(), 250);
        assert_eq!(allocate_safe_route_table(250, 2).unwrap(), 252);
        assert_eq!(allocate_safe_route_table(250, 3).unwrap(), 256);
        assert_eq!(allocate_safe_route_table(250, 4).unwrap(), 257);

        // 起点本身落在 253..=255 时也安全跳过
        assert!(allocate_safe_route_table(254, 0).is_err());
    }

    #[test]
    fn test_host_cidr_and_single_tun_commands() {
        let ip: IpAddr = "10.128.0.5".parse().unwrap();
        let cidr = host_cidr(ip);
        // tproxy_config::IpCidr 对 /32 主机地址格式化为裸 IP，与 Linux `ip rule list` 输出一致
        assert_eq!(cidr.to_string(), "10.128.0.5");
        assert_eq!(
            build_rule_add_args(cidr, 1005),
            vec!["rule", "add", "from", "10.128.0.5", "lookup", "1005"]
        );
        assert_eq!(
            build_table_default_replace_args("tun5", 1005, false),
            vec!["route", "replace", "default", "dev", "tun5", "table", "1005"]
        );
    }
}
