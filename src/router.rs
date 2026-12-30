use crate::{
    http::HttpManager,
    no_proxy::NoProxyManager,
    proxy_handler::{ProxyHandler, ProxyHandlerManager},
    session_info::SessionInfo,
    socks::SocksProxyManager,
    socks_pool::SocksTcpPool,
};
use arc_swap::ArcSwap;
use serde::{Deserialize, Serialize};
use socks5_impl::{ProxyParameters, ProxyType, protocol::Version};
use std::{
    collections::{BTreeSet, HashMap, HashSet},
    io::ErrorKind,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::sync::{Mutex, broadcast};
use tproxy_config::IpCidr;
use url::Url;

/// 单次展开 IPv6 CIDR 的最大地址数，防止大网段导致内存耗尽
pub(crate) const MAX_POOL_ADDRESSES: usize = 65536;
/// Linux 网络接口名最大字节数（IFNAMSIZ - 1）
pub const MAX_TUN_NAME_LEN: usize = 15;
/// 路由变更事件广播通道容量
const ROUTE_EVENT_CHANNEL_CAP: usize = 4096;
/// 控制面锁外并发 DNS 解析上限
const MAX_CONCURRENT_DNS_RESOLVES: usize = 32;

/// 路由配置条目（用于解析 proxies.txt 或 .json 配置文件）
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RouteConfigEntry {
    /// 可选显式指定的源 IP
    #[serde(default)]
    pub src_ip: Option<IpAddr>,
    /// 可选显式指定的 fwmark
    #[serde(default)]
    pub fwmark: Option<u32>,
    /// 可选显式指定的 TUN 网卡名（仅多 TUN 模式有效，长度 <= 15 字节）
    #[serde(default)]
    pub tun_name: Option<String>,
    /// 上游代理 URL（如 socks5://user:pass@1.2.3.4:1080）
    pub proxy: String,
    /// 是否作为默认兜底路由
    #[serde(default)]
    pub is_default: bool,
}

/// 对外展示的路由信息（密码已脱敏）
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RouteInfo {
    pub src_ip: IpAddr,
    pub fwmark: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tun_name: Option<String>,
    pub proxy: String,
    pub is_default: bool,
}

/// 路由器统计信息
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RouterStats {
    pub total_routes: usize,
    pub pool_total: usize,
    pub pool_available: usize,
    pub pool_allocated: usize,
    pub has_default: bool,
    pub reload_count: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_tuns: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failed_tuns: Option<usize>,
}

/// 路由变更增量事件（供 MultiTunManager 等订阅方实时同步）
#[derive(Clone)]
pub enum RouteChangeEvent {
    Added(Arc<ResolvedUpstream>),
    Updated(Arc<ResolvedUpstream>),
    Removed {
        src_ip: IpAddr,
        tun_name: Option<String>,
        slot_idx: usize,
    },
}

/// 增量热重载结果报告
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReloadReport {
    pub kept: usize,
    pub added: usize,
    pub removed: usize,
    pub total: usize,
    pub updated: usize,
}

/// 路由器配置参数
#[derive(Debug, Clone)]
pub struct RouterConfig {
    pub routes_file: Option<PathBuf>,
    pub ip_pool: Option<IpCidr>,
    pub fwmark_base: u32,
    pub socks_pool_size: usize,
    pub socks_pool_idle_timeout: u64,
    pub udp_relay_reuse: bool,
    pub udp_relay_idle_timeout: u64,
    pub outbound_mark: u32,
    pub mark_outbound: bool,
    pub proxy_connect_timeout: u64,
    /// 是否启用单进程多 TUN 模式
    pub multi_tun: bool,
    /// 多 TUN 模式默认网卡名前缀
    pub tun_prefix: String,
}

impl Default for RouterConfig {
    fn default() -> Self {
        Self {
            routes_file: None,
            ip_pool: None,
            fwmark_base: 1000,
            socks_pool_size: 1,
            socks_pool_idle_timeout: 30,
            udp_relay_reuse: true,
            udp_relay_idle_timeout: 60,
            outbound_mark: 0xff,
            mark_outbound: true,
            proxy_connect_timeout: 10,
            multi_tun: false,
            tun_prefix: "tun".to_string(),
        }
    }
}

pub(crate) fn validate_allocation_config(ip_pool: Option<IpCidr>, fwmark_base: u32) -> crate::Result<()> {
    if fwmark_base == 0 || fwmark_base == u32::MAX {
        return Err("fwmark base must be between 1 and u32::MAX - 1".into());
    }
    if let Some(pool) = ip_pool {
        let span = match (pool.first_address(), pool.last_address()) {
            (IpAddr::V4(first), IpAddr::V4(last)) => u128::from(u32::from(last)) - u128::from(u32::from(first)),
            (IpAddr::V6(first), IpAddr::V6(last)) => u128::from(last) - u128::from(first),
            _ => return Err("invalid IP pool".into()),
        };
        if span >= MAX_POOL_ADDRESSES as u128 {
            return Err(format!("IP pool must contain at most {MAX_POOL_ADDRESSES} addresses").into());
        }
        fwmark_base.checked_add(span as u32 + 1).ok_or("fwmark range overflows")?;
    }
    Ok(())
}

impl RouterConfig {
    pub fn validate(&self) -> crate::Result<()> {
        validate_allocation_config(self.ip_pool, self.fwmark_base)?;
        if self.socks_pool_size > 32 || self.proxy_connect_timeout == 0 || (self.mark_outbound && self.outbound_mark == 0) {
            return Err("SOCKS pool size must be <= 32 and proxy connect timeout must be > 0".into());
        }
        if let Some(pool) = self.ip_pool {
            let span = match (pool.first_address(), pool.last_address()) {
                (IpAddr::V4(first), IpAddr::V4(last)) => u32::from(last) - u32::from(first),
                (IpAddr::V6(first), IpAddr::V6(last)) => (u128::from(last) - u128::from(first)) as u32,
                _ => 0,
            };
            if self.mark_outbound && (self.fwmark_base..=self.fwmark_base + span).contains(&self.outbound_mark) {
                return Err("IP pool fwmark range overlaps outbound mark".into());
            }
        }
        if self.multi_tun {
            validate_tun_name(&format!("{}0", self.tun_prefix))?;
        }
        Ok(())
    }
}

/// 校验 Linux TUN 网卡名合法性（非空、长度 <= 15 字节、不含空白和斜杠）
pub fn validate_tun_name(name: &str) -> crate::Result<()> {
    if name.is_empty() || name == "." || name == ".." || name.len() > MAX_TUN_NAME_LEN {
        return Err(crate::Error::from(format!(
            "TUN 网卡名 '{name}' 长度无效（需 1..={MAX_TUN_NAME_LEN} 字节）"
        )));
    }
    if name.chars().any(|c| c.is_whitespace() || c == '/' || c == '\0') {
        return Err(crate::Error::from(format!("TUN 网卡名 '{name}' 包含非法字符")));
    }
    Ok(())
}

/// IP 与 fwmark（及可选 TUN 网卡名）稳定分配器
///
/// 负责解析 `--ip-pool`（跳过网络地址与广播地址）与 `--fwmark-base`，
/// 并维护 `proxy_url <-> (src_ip, fwmark, slot_idx, tun_name)` 的稳定映射与空闲池。
#[derive(Debug, Clone)]
pub struct IpAllocator {
    ip_pool: Option<IpCidr>,
    init_error: Option<String>,
    fwmark_base: u32,
    multi_tun: bool,
    tun_prefix: String,
    /// 池内未分配的空闲 IP（使用 BTreeSet 保证确定性有序分配）
    free_ips: BTreeSet<IpAddr>,
    /// 池内 IP 对应的固定 (slot_idx, fwmark)，确保回收再分配后 mark 与默认 tun 名依然稳定
    pool_ip_meta: HashMap<IpAddr, (usize, u32)>,
    /// 已分配映射：proxy_url -> (src_ip, fwmark)
    url_to_alloc: HashMap<String, (IpAddr, u32)>,
    /// 已分配反向索引：src_ip -> proxy_url
    ip_to_url: HashMap<IpAddr, String>,
    /// 已分配反向索引：fwmark -> src_ip
    mark_to_ip: HashMap<u32, IpAddr>,
    /// 已分配槽位索引：src_ip -> slot_idx
    ip_to_slot: HashMap<IpAddr, usize>,
    /// 多 TUN 模式下已分配网卡名：src_ip -> tun_name
    ip_to_tun: HashMap<IpAddr, String>,
    /// 多 TUN 模式下网卡名反向索引：tun_name -> src_ip
    tun_to_ip: HashMap<String, IpAddr>,
    /// 池外显式 IP 使用的递增 fwmark 游标
    next_extra_fwmark: u32,
    /// 池外显式 IP 使用的递增 slot_idx 游标
    next_extra_slot: usize,
    /// 池内总可用 IP 数量
    total_pool_ips: usize,
}

impl IpAllocator {
    /// 创建 IP 分配器，展开 CIDR 池并跳过网络/广播地址
    pub fn new(ip_pool: Option<IpCidr>, fwmark_base: u32) -> Self {
        Self::new_with_tun(ip_pool, fwmark_base, false, "tun".to_string())
    }

    /// 创建支持可选多 TUN 网卡名分配的 IP 分配器
    pub fn new_with_tun(ip_pool: Option<IpCidr>, fwmark_base: u32, multi_tun: bool, tun_prefix: String) -> Self {
        let mut free_ips = BTreeSet::new();
        let mut pool_ip_meta = HashMap::new();

        let init_error = validate_allocation_config(ip_pool, fwmark_base).err().map(|err| err.to_string());
        if let Some(cidr) = ip_pool.filter(|_| init_error.is_none()) {
            let expanded = expand_cidr_usable_ips(cidr);
            for (idx, ip) in expanded.into_iter().enumerate() {
                let mark = fwmark_base.saturating_add(idx as u32);
                free_ips.insert(ip);
                pool_ip_meta.insert(ip, (idx, mark));
            }
        }

        let total_pool_ips = free_ips.len();
        let next_extra_fwmark = fwmark_base.saturating_add(total_pool_ips as u32);
        let next_extra_slot = total_pool_ips;

        Self {
            ip_pool,
            init_error,
            fwmark_base,
            multi_tun,
            tun_prefix,
            free_ips,
            pool_ip_meta,
            url_to_alloc: HashMap::new(),
            ip_to_url: HashMap::new(),
            mark_to_ip: HashMap::new(),
            ip_to_slot: HashMap::new(),
            ip_to_tun: HashMap::new(),
            tun_to_ip: HashMap::new(),
            next_extra_fwmark,
            next_extra_slot,
            total_pool_ips,
        }
    }

    /// 自动为代理 URL 分配一个空闲 `(src_ip, fwmark)`；若已存在则直接返回原映射
    pub fn allocate_auto(&mut self, proxy_url: &str) -> crate::Result<(IpAddr, u32)> {
        let (ip, mark, _, _) = self.allocate_auto_with_tun(proxy_url, None)?;
        Ok((ip, mark))
    }

    /// 自动为代理 URL 分配空闲 `(src_ip, fwmark, slot_idx, tun_name)`
    pub fn allocate_auto_with_tun(
        &mut self,
        proxy_url: &str,
        explicit_tun: Option<&str>,
    ) -> crate::Result<(IpAddr, u32, usize, Option<String>)> {
        if let Some(ref err) = self.init_error {
            return Err(err.clone().into());
        }
        if let Some(&(ip, mark)) = self.url_to_alloc.get(proxy_url) {
            let slot_idx = self.ip_to_slot.get(&ip).copied().unwrap_or(0);
            let tun_name = self.ip_to_tun.get(&ip).cloned();
            if let Some(req_tun) = explicit_tun
                && tun_name.as_deref() != Some(req_tun)
            {
                return Err(crate::Error::from(format!(
                    "代理已绑定网卡 {:?}，无法同时指定为 '{req_tun}'",
                    tun_name
                )));
            }
            return Ok((ip, mark, slot_idx, tun_name));
        }

        let ip = self
            .free_ips
            .pop_first()
            .ok_or_else(|| crate::Error::from("IP 池已耗尽，无法自动分配新的源 IP"))?;

        let slot_idx = self.resolve_slot_for_ip(ip);
        let mark = match self.resolve_mark_for_ip(ip, None) {
            Ok(m) => m,
            Err(e) => {
                self.free_ips.insert(ip);
                return Err(e);
            }
        };
        let tun_name = match self.resolve_tun_name_for_ip(ip, slot_idx, explicit_tun) {
            Ok(t) => t,
            Err(e) => {
                self.free_ips.insert(ip);
                return Err(e);
            }
        };

        self.insert_mapping(proxy_url.to_string(), ip, mark, slot_idx, tun_name.clone());
        Ok((ip, mark, slot_idx, tun_name))
    }

    /// 为代理 URL 显式分配指定的 `src_ip`（及可选 `fwmark`）
    pub fn allocate_explicit(&mut self, src_ip: IpAddr, proxy_url: &str, fwmark: Option<u32>) -> crate::Result<(IpAddr, u32)> {
        let (ip, mark, _, _) = self.allocate_explicit_with_tun(src_ip, proxy_url, fwmark, None)?;
        Ok((ip, mark))
    }

    /// 为代理 URL 显式分配指定的 `src_ip`（及可选 `fwmark`、`tun_name`）
    pub fn allocate_explicit_with_tun(
        &mut self,
        src_ip: IpAddr,
        proxy_url: &str,
        fwmark: Option<u32>,
        explicit_tun: Option<&str>,
    ) -> crate::Result<(IpAddr, u32, usize, Option<String>)> {
        if let Some(ref err) = self.init_error {
            return Err(err.clone().into());
        }
        if let Some(existing_url) = self.ip_to_url.get(&src_ip)
            && existing_url != proxy_url
        {
            return Err(crate::Error::from(format!("源 IP {src_ip} 已被其他代理占用")));
        }

        if let Some(&(old_ip, old_mark)) = self.url_to_alloc.get(proxy_url) {
            let old_slot = self.ip_to_slot.get(&old_ip).copied().unwrap_or(0);
            let old_tun = self.ip_to_tun.get(&old_ip).cloned();
            if old_ip == src_ip
                && (fwmark.is_none() || fwmark == Some(old_mark))
                && (explicit_tun.is_none() || explicit_tun == old_tun.as_deref())
            {
                return Ok((old_ip, old_mark, old_slot, old_tun));
            }
            return Err("proxy URL already has an allocation; use PUT for an in-place update".into());
        }

        let removed_from_free = self.free_ips.remove(&src_ip);
        let slot_idx = self.resolve_slot_for_ip(src_ip);
        let mark = match self.resolve_mark_for_ip(src_ip, fwmark) {
            Ok(m) => m,
            Err(e) => {
                if removed_from_free {
                    self.free_ips.insert(src_ip);
                }
                return Err(e);
            }
        };
        let tun_name = match self.resolve_tun_name_for_ip(src_ip, slot_idx, explicit_tun) {
            Ok(t) => t,
            Err(e) => {
                if removed_from_free {
                    self.free_ips.insert(src_ip);
                }
                return Err(e);
            }
        };

        self.insert_mapping(proxy_url.to_string(), src_ip, mark, slot_idx, tun_name.clone());
        Ok((src_ip, mark, slot_idx, tun_name))
    }

    /// 替换指定 `src_ip` 对应的代理 URL（用于按 src_ip 原地更新，保持 src_ip、fwmark、slot_idx 与 tun_name 不变）
    pub fn replace_url_for_ip(&mut self, src_ip: IpAddr, new_proxy_url: &str, fwmark: Option<u32>) -> crate::Result<(IpAddr, u32)> {
        let (ip, mark, _, _) = self.replace_url_for_ip_with_tun(src_ip, new_proxy_url, fwmark, None)?;
        Ok((ip, mark))
    }

    /// 替换指定 `src_ip` 对应的代理 URL，同时保留原 `slot_idx` 与 `tun_name`（避免重建 TUN 网卡）
    pub fn replace_url_for_ip_with_tun(
        &mut self,
        src_ip: IpAddr,
        new_proxy_url: &str,
        fwmark: Option<u32>,
        explicit_tun: Option<&str>,
    ) -> crate::Result<(IpAddr, u32, usize, Option<String>)> {
        if let Some(&(other_ip, _)) = self.url_to_alloc.get(new_proxy_url)
            && other_ip != src_ip
        {
            return Err("proxy URL is already assigned to another source IP".into());
        }
        // Validate every potentially failing operation on a candidate allocator.
        let mut candidate = self.clone();
        let old = candidate.get_by_ip(src_ip).map(|(_, mark)| {
            (
                mark,
                candidate.ip_to_slot.get(&src_ip).copied().unwrap_or(0),
                candidate.ip_to_tun.get(&src_ip).cloned(),
            )
        });
        if let Some((_, _, ref old_tun)) = old
            && explicit_tun.is_some_and(|tun| Some(tun) != old_tun.as_deref())
        {
            return Err("an existing TUN name cannot be changed by PUT; delete and add the route".into());
        }
        candidate.release_by_ip(src_ip);
        if let Some((_, slot, _)) = old {
            candidate.ip_to_slot.insert(src_ip, slot);
        }
        let mark = fwmark.or(old.as_ref().map(|(mark, _, _)| *mark));
        let tun = explicit_tun.or(old.as_ref().and_then(|(_, _, tun)| tun.as_deref()));
        let result = candidate.allocate_explicit_with_tun(src_ip, new_proxy_url, mark, tun)?;
        *self = candidate;
        Ok(result)
    }

    /// 按 `src_ip` 释放映射并回收 IP、fwmark 与 tun_name 到空闲池
    pub fn release_by_ip(&mut self, src_ip: IpAddr) -> Option<(String, u32)> {
        let url = self.ip_to_url.remove(&src_ip)?;
        let (_, mark) = self.url_to_alloc.remove(&url)?;
        self.mark_to_ip.remove(&mark);
        self.ip_to_slot.remove(&src_ip);
        if let Some(tun) = self.ip_to_tun.remove(&src_ip) {
            self.tun_to_ip.remove(&tun);
        }
        if self.pool_ip_meta.contains_key(&src_ip) {
            self.free_ips.insert(src_ip);
        }
        Some((url, mark))
    }

    /// 按 `proxy_url` 释放映射并回收 IP 到空闲池
    pub fn release_by_url(&mut self, proxy_url: &str) -> Option<(IpAddr, u32)> {
        let (ip, mark) = self.url_to_alloc.remove(proxy_url)?;
        self.ip_to_url.remove(&ip);
        self.mark_to_ip.remove(&mark);
        self.ip_to_slot.remove(&ip);
        if let Some(tun) = self.ip_to_tun.remove(&ip) {
            self.tun_to_ip.remove(&tun);
        }
        if self.pool_ip_meta.contains_key(&ip) {
            self.free_ips.insert(ip);
        }
        Some((ip, mark))
    }

    pub fn get_by_url(&self, proxy_url: &str) -> Option<(IpAddr, u32)> {
        self.url_to_alloc.get(proxy_url).copied()
    }

    pub fn get_by_ip(&self, src_ip: IpAddr) -> Option<(&str, u32)> {
        let url = self.ip_to_url.get(&src_ip)?;
        let &(_, mark) = self.url_to_alloc.get(url)?;
        Some((url.as_str(), mark))
    }

    pub fn available_count(&self) -> usize {
        self.free_ips.len()
    }

    pub fn allocated_count(&self) -> usize {
        self.ip_to_url.len()
    }

    pub fn total_pool_count(&self) -> usize {
        self.total_pool_ips
    }

    pub fn ip_pool(&self) -> Option<IpCidr> {
        self.ip_pool
    }

    pub fn fwmark_base(&self) -> u32 {
        self.fwmark_base
    }

    fn insert_mapping(&mut self, proxy_url: String, ip: IpAddr, mark: u32, slot_idx: usize, tun_name: Option<String>) {
        self.url_to_alloc.insert(proxy_url.clone(), (ip, mark));
        self.ip_to_url.insert(ip, proxy_url);
        self.mark_to_ip.insert(mark, ip);
        self.ip_to_slot.insert(ip, slot_idx);
        if let Some(tun) = tun_name {
            self.tun_to_ip.insert(tun.clone(), ip);
            self.ip_to_tun.insert(ip, tun);
        }
    }

    fn resolve_slot_for_ip(&mut self, ip: IpAddr) -> usize {
        if let Some(&slot) = self.ip_to_slot.get(&ip) {
            return slot;
        }
        if let Some(&(slot, _)) = self.pool_ip_meta.get(&ip) {
            return slot;
        }
        let slot = self.next_extra_slot;
        self.next_extra_slot = self.next_extra_slot.saturating_add(1);
        slot
    }

    fn resolve_tun_name_for_ip(&self, ip: IpAddr, slot_idx: usize, explicit_tun: Option<&str>) -> crate::Result<Option<String>> {
        if !self.multi_tun && explicit_tun.is_none() {
            return Ok(None);
        }
        let candidate = match explicit_tun {
            Some(name) => name.to_string(),
            None => format!("{}{slot_idx}", self.tun_prefix),
        };
        validate_tun_name(&candidate)?;
        if let Some(&owner) = self.tun_to_ip.get(&candidate)
            && owner != ip
        {
            return Err(crate::Error::from(format!("TUN 网卡名 '{candidate}' 已被 {owner} 占用")));
        }
        Ok(Some(candidate))
    }

    fn resolve_mark_for_ip(&mut self, ip: IpAddr, explicit_mark: Option<u32>) -> crate::Result<u32> {
        if let Some(mark) = explicit_mark {
            if let Some(&owner) = self.mark_to_ip.get(&mark)
                && owner != ip
            {
                return Err(crate::Error::from(format!("fwmark {mark} 已被 {owner} 占用")));
            }
            return Ok(mark);
        }

        if let Some(&(_, fixed_mark)) = self.pool_ip_meta.get(&ip)
            && !self.mark_to_ip.contains_key(&fixed_mark)
        {
            return Ok(fixed_mark);
        }

        while self.mark_to_ip.contains_key(&self.next_extra_fwmark) {
            self.next_extra_fwmark = self.next_extra_fwmark.checked_add(1).ok_or("fwmark space exhausted")?;
        }
        let mark = self.next_extra_fwmark;
        self.next_extra_fwmark = self.next_extra_fwmark.checked_add(1).ok_or("fwmark space exhausted")?;
        Ok(mark)
    }
}

/// 展开 CIDR 中的可用主机 IP，跳过 IPv4 网络地址和广播地址
fn expand_cidr_usable_ips(cidr: IpCidr) -> Vec<IpAddr> {
    match (cidr.first_address(), cidr.last_address()) {
        (IpAddr::V4(first), IpAddr::V4(last)) => {
            let start = u32::from(first);
            let end = u32::from(last);
            if end < start {
                return Vec::new();
            }
            let (usable_start, usable_end) = if end - start >= 2 {
                (start + 1, end - 1)
            } else {
                // /31 或 /32 网段保留全部地址
                (start, end)
            };
            (usable_start..=usable_end).map(|v| IpAddr::V4(Ipv4Addr::from(v))).collect()
        }
        (IpAddr::V6(first), IpAddr::V6(last)) => {
            let start = u128::from(first);
            let end = u128::from(last);
            if end < start {
                return Vec::new();
            }
            let usable_start = if end - start >= 1 { start + 1 } else { start };
            let count = (end - usable_start).saturating_add(1).min(MAX_POOL_ADDRESSES as u128) as usize;
            (0..count)
                .map(|offset| IpAddr::V6(Ipv6Addr::from(usable_start + offset as u128)))
                .collect()
        }
        _ => Vec::new(),
    }
}

fn redact_proxy_error(message: &str, proxy_url: &str) -> String {
    let mut result = message.replace(proxy_url, &mask_proxy_password(proxy_url));
    if let Ok(params) = ProxyParameters::try_from(proxy_url)
        && let Some(key) = params.credentials
        && !key.password.is_empty()
    {
        result = result.replace(&key.password, "***");
    }
    result
}

/// 对代理 URL 中的密码进行脱敏处理
pub fn mask_proxy_password(proxy_url: &str) -> String {
    if let Ok(mut parsed) = Url::parse(proxy_url) {
        if parsed.password().is_some() {
            let _ = parsed.set_password(Some("***"));
        }
        return parsed.to_string();
    }

    // URL 解析失败时的兜底脱敏：替换 scheme://user:pass@host 中的 pass
    if let Some(scheme_pos) = proxy_url.find("://") {
        let after_scheme = &proxy_url[scheme_pos + 3..];
        if let Some(at_pos) = after_scheme.rfind('@') {
            let userinfo = &after_scheme[..at_pos];
            if let Some(colon_pos) = userinfo.find(':') {
                let prefix = &proxy_url[..scheme_pos + 3 + colon_pos + 1];
                let suffix = &after_scheme[at_pos..];
                return format!("{prefix}***{suffix}");
            }
        }
    }
    proxy_url.to_string()
}

/// 从文件读取并解析多格式路由配置（支持 proxies.txt 与 .json）
pub fn parse_routes_file(path: &Path) -> crate::Result<Vec<RouteConfigEntry>> {
    let content =
        std::fs::read_to_string(path).map_err(|e| crate::Error::from(format!("读取路由配置文件 {} 失败: {e}", path.display())))?;
    let is_json = path
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("json"));
    parse_routes_content(&content, is_json)
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum JsonRouteItem {
    Url(String),
    Object(RouteConfigEntry),
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct JsonRoutesWrapper {
    #[serde(default)]
    default: Option<String>,
    routes: Vec<JsonRouteItem>,
}

/// 解析路由配置文本内容（支持纯文本与 JSON）
pub fn parse_routes_content(content: &str, is_json: bool) -> crate::Result<Vec<RouteConfigEntry>> {
    let trimmed = content.trim();
    if trimmed.is_empty() {
        return Err("empty route configuration; use [] or {\"routes\":[]} to explicitly clear routes".into());
    }

    let treat_as_json = is_json || trimmed.starts_with('{') || trimmed.starts_with('[');
    if treat_as_json {
        return parse_json_routes(trimmed);
    }
    let entries = parse_text_routes(content)?;
    if entries.is_empty() {
        return Err("route configuration contains no entries; use [] or {\"routes\":[]} to explicitly clear routes".into());
    }
    Ok(entries)
}

fn parse_json_routes(trimmed: &str) -> crate::Result<Vec<RouteConfigEntry>> {
    if trimmed.starts_with('[') {
        let items: Vec<JsonRouteItem> =
            serde_json::from_str(trimmed).map_err(|e| crate::Error::from(format!("解析 JSON 路由数组失败: {e}")))?;
        return Ok(items
            .into_iter()
            .map(|item| match item {
                JsonRouteItem::Url(proxy) => RouteConfigEntry {
                    src_ip: None,
                    fwmark: None,
                    tun_name: None,
                    proxy,
                    is_default: false,
                },
                JsonRouteItem::Object(entry) => entry,
            })
            .collect());
    }

    let wrapper: JsonRoutesWrapper =
        serde_json::from_str(trimmed).map_err(|e| crate::Error::from(format!("解析 JSON 路由对象失败: {e}")))?;
    let mut entries = Vec::with_capacity(wrapper.routes.len() + usize::from(wrapper.default.is_some()));
    if let Some(default_proxy) = wrapper.default {
        entries.push(RouteConfigEntry {
            src_ip: None,
            fwmark: None,
            tun_name: None,
            proxy: default_proxy,
            is_default: true,
        });
    }
    for item in wrapper.routes {
        match item {
            JsonRouteItem::Url(proxy) => entries.push(RouteConfigEntry {
                src_ip: None,
                fwmark: None,
                tun_name: None,
                proxy,
                is_default: false,
            }),
            JsonRouteItem::Object(entry) => entries.push(entry),
        }
    }
    Ok(entries)
}

fn parse_text_routes(content: &str) -> crate::Result<Vec<RouteConfigEntry>> {
    let mut entries = Vec::new();
    for (line_idx, raw_line) in content.lines().enumerate() {
        let line_no = line_idx + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        // 收集非注释 token（遇到以 # 开头的 token 即视为行尾注释）
        let mut tokens = Vec::new();
        for tok in line.split_whitespace() {
            if tok.starts_with('#') {
                break;
            }
            tokens.push(tok);
        }
        if tokens.is_empty() {
            continue;
        }

        match tokens.as_slice() {
            [proxy] => {
                entries.push(RouteConfigEntry {
                    src_ip: None,
                    fwmark: None,
                    tun_name: None,
                    proxy: (*proxy).to_string(),
                    is_default: false,
                });
            }
            [first, proxy] => {
                if first.eq_ignore_ascii_case("default") {
                    entries.push(RouteConfigEntry {
                        src_ip: None,
                        fwmark: None,
                        tun_name: None,
                        proxy: (*proxy).to_string(),
                        is_default: true,
                    });
                } else if let Ok(src_ip) = first.parse::<IpAddr>() {
                    entries.push(RouteConfigEntry {
                        src_ip: Some(src_ip),
                        fwmark: None,
                        tun_name: None,
                        proxy: (*proxy).to_string(),
                        is_default: false,
                    });
                } else {
                    // 支持两列格式：`tun_hk01 socks5://...`（首列为显式 TUN 网卡名）
                    validate_tun_name(first)
                        .map_err(|e| crate::Error::from(format!("第 {line_no} 行 '{first}' 既不是有效源 IP 也不是有效 TUN 网卡名: {e}")))?;
                    entries.push(RouteConfigEntry {
                        src_ip: None,
                        fwmark: None,
                        tun_name: Some((*first).to_string()),
                        proxy: (*proxy).to_string(),
                        is_default: false,
                    });
                }
            }
            [ip_tok, mark_tok, proxy] => {
                let src_ip: IpAddr = ip_tok
                    .parse()
                    .map_err(|e| crate::Error::from(format!("第 {line_no} 行源 IP '{ip_tok}' 解析失败: {e}")))?;
                let fwmark: u32 = mark_tok
                    .parse()
                    .map_err(|e| crate::Error::from(format!("第 {line_no} 行 fwmark '{mark_tok}' 解析失败: {e}")))?;
                entries.push(RouteConfigEntry {
                    src_ip: Some(src_ip),
                    fwmark: Some(fwmark),
                    tun_name: None,
                    proxy: (*proxy).to_string(),
                    is_default: false,
                });
            }
            _ => {
                return Err(crate::Error::from(format!(
                    "第 {line_no} 行格式无效，期望 1~3 列（proxy、src_ip proxy 或 tun_name proxy）"
                )));
            }
        }
    }
    Ok(entries)
}

/// 已解析的上游代理路由节点
pub struct ResolvedUpstream {
    pub src_ip: IpAddr,
    pub fwmark: u32,
    /// 槽位索引（用于多 TUN 模式下派生唯一策略路由表号）
    pub slot_idx: usize,
    /// 多 TUN 模式下的独立网卡名（例如 tun0）
    pub tun_name: Option<String>,
    pub proxy_url: String,
    pub masked_proxy_url: String,
    pub params: ProxyParameters,
    pub server_addr: Option<SocketAddr>,
    pub(crate) manager: Arc<dyn ProxyHandlerManager>,
    /// 按需懒加载 SOCKS5 TCP 预握手连接池（仅 SOCKS5 节点启用）
    pub socks_pool: Option<SocksTcpPool>,
}

async fn parse_and_resolve_proxy(proxy_url: &str, timeout: Duration) -> crate::Result<(ProxyParameters, Option<SocketAddr>)> {
    let params = ProxyParameters::try_from(proxy_url).map_err(|e| {
        crate::Error::from(format!(
            "代理 URL {} 解析失败: {}",
            mask_proxy_password(proxy_url),
            redact_proxy_error(&e.to_string(), proxy_url)
        ))
    })?;
    let server_addr = if let Some(addr) = params.addr.as_ref() {
        tokio::time::timeout(timeout, addr.resolve_using_tokio())
            .await
            .map_err(|_| std::io::Error::new(ErrorKind::TimedOut, "proxy DNS lookup timed out"))??
            .next()
    } else {
        None
    };
    if params.proxy_type != ProxyType::None && server_addr.is_none() {
        return Err(crate::Error::from(format!(
            "无法解析代理服务器地址: {}",
            mask_proxy_password(proxy_url)
        )));
    }
    Ok((params, server_addr))
}

async fn resolve_proxies_concurrently(
    urls: Vec<String>,
    timeout: Duration,
) -> crate::Result<HashMap<String, (ProxyParameters, Option<SocketAddr>)>> {
    let mut resolved = HashMap::with_capacity(urls.len());
    if urls.is_empty() {
        return Ok(resolved);
    }
    let sem = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_DNS_RESOLVES));
    let mut set = tokio::task::JoinSet::new();
    for url in urls {
        let sem = Arc::clone(&sem);
        set.spawn(async move {
            let _permit = sem
                .acquire_owned()
                .await
                .map_err(|e| crate::Error::from(format!("DNS 并发限制信号量异常: {e}")))?;
            let pair = parse_and_resolve_proxy(&url, timeout).await?;
            Ok::<_, crate::Error>((url, pair))
        });
    }
    while let Some(joined) = set.join_next().await {
        match joined {
            Ok(Ok((url, pair))) => {
                resolved.insert(url, pair);
            }
            Ok(Err(err)) => {
                set.abort_all();
                return Err(err);
            }
            Err(err) => {
                set.abort_all();
                return Err(crate::Error::from(format!("代理 DNS 解析任务异常: {err}")));
            }
        }
    }
    Ok(resolved)
}

impl ResolvedUpstream {
    /// 基于已解析的地址同步构造上游节点（可在持锁临界区内安全调用）
    #[allow(clippy::too_many_arguments)]
    fn from_resolved(
        src_ip: IpAddr,
        fwmark: u32,
        slot_idx: usize,
        tun_name: Option<String>,
        proxy_url: String,
        params: ProxyParameters,
        server_addr: Option<SocketAddr>,
        config: &RouterConfig,
    ) -> Self {
        let manager = build_proxy_handler_manager(&params, server_addr);
        let masked_proxy_url = mask_proxy_password(&proxy_url);

        let outbound_mark = config.mark_outbound.then_some(config.outbound_mark);
        let socks_pool = if params.proxy_type == ProxyType::Socks5 {
            server_addr.and_then(|addr| {
                (config.socks_pool_size > 0 && !crate::socks_pool::needs_session_credentials(params.credentials.as_ref())).then(|| {
                    SocksTcpPool::new(
                        addr,
                        params.credentials.clone(),
                        config.socks_pool_size,
                        Duration::from_secs(config.socks_pool_idle_timeout),
                        outbound_mark,
                    )
                    .with_handshake_timeout(Duration::from_secs(config.proxy_connect_timeout))
                })
            })
        } else {
            None
        };

        Self {
            src_ip,
            fwmark,
            slot_idx,
            tun_name,
            proxy_url,
            masked_proxy_url,
            params,
            server_addr,
            manager,
            socks_pool,
        }
    }

    /// 构建上游节点并解析代理地址
    pub async fn resolve(
        src_ip: IpAddr,
        fwmark: u32,
        slot_idx: usize,
        tun_name: Option<String>,
        proxy_url: String,
        config: &RouterConfig,
    ) -> crate::Result<Self> {
        let (params, server_addr) = parse_and_resolve_proxy(&proxy_url, Duration::from_secs(config.proxy_connect_timeout)).await?;
        Ok(Self::from_resolved(
            src_ip,
            fwmark,
            slot_idx,
            tun_name,
            proxy_url,
            params,
            server_addr,
            config,
        ))
    }

    pub fn to_info(&self, is_default: bool) -> RouteInfo {
        RouteInfo {
            src_ip: self.src_ip,
            fwmark: self.fwmark,
            tun_name: self.tun_name.clone(),
            proxy: self.masked_proxy_url.clone(),
            is_default,
        }
    }
}

fn build_proxy_handler_manager(params: &ProxyParameters, server_addr: Option<SocketAddr>) -> Arc<dyn ProxyHandlerManager> {
    let key = params.credentials.clone();
    match params.proxy_type {
        ProxyType::Socks5 => Arc::new(SocksProxyManager::new(server_addr.unwrap(), Version::V5, key)),
        ProxyType::Socks4 => Arc::new(SocksProxyManager::new(server_addr.unwrap(), Version::V4, key)),
        ProxyType::Http => Arc::new(HttpManager::new(server_addr.unwrap(), key)),
        ProxyType::None => Arc::new(NoProxyManager::new()),
        ProxyType::Mixed => Arc::new(SocksProxyManager::new(server_addr.unwrap(), Version::V5, key)),
    }
}

/// 不可变路由表快照（供 ArcSwap 无锁 O(1) 读取）
#[derive(Default)]
pub struct RouteTable {
    pub by_ip: HashMap<IpAddr, Arc<ResolvedUpstream>>,
    pub by_mark: HashMap<u32, Arc<ResolvedUpstream>>,
    pub default: Option<Arc<ResolvedUpstream>>,
}

struct RouterMutableState {
    allocator: IpAllocator,
}

/// 无锁多代理路由器
///
/// 数据面通过 `ArcSwap<RouteTable>` 实现 O(1) 无锁查表；
/// 控制面通过 `Mutex` 串行化增量 Diff 与增删改操作，并原子发布新快照，
/// 确保热更新期间存量连接持有的旧 `Arc<ResolvedUpstream>` 零中断。
pub struct ProxyRouter {
    table: ArcSwap<RouteTable>,
    state: Mutex<RouterMutableState>,
    config: RouterConfig,
    reload_count: AtomicU64,
    events: broadcast::Sender<RouteChangeEvent>,
    /// 多 TUN 模式下的运行中与失败网卡统计
    active_tuns: AtomicUsize,
    failed_tuns: AtomicUsize,
    dataplane_ready: AtomicBool,
}

impl ProxyRouter {
    /// 创建空路由器
    pub fn new(config: RouterConfig) -> Self {
        let allocator = IpAllocator::new_with_tun(config.ip_pool, config.fwmark_base, config.multi_tun, config.tun_prefix.clone());
        let (events, _) = broadcast::channel(ROUTE_EVENT_CHANNEL_CAP);
        Self {
            table: ArcSwap::from_pointee(RouteTable::default()),
            state: Mutex::new(RouterMutableState { allocator }),
            config,
            reload_count: AtomicU64::new(0),
            events,
            active_tuns: AtomicUsize::new(0),
            failed_tuns: AtomicUsize::new(0),
            dataplane_ready: AtomicBool::new(false),
        }
    }

    /// 订阅路由增量变更事件（供 MultiTunManager 同步增删改 TUN）
    pub fn subscribe_changes(&self) -> broadcast::Receiver<RouteChangeEvent> {
        self.events.subscribe()
    }

    /// 获取当前所有上游节点快照（按 src_ip 排序）
    pub fn list_upstreams(&self) -> Vec<Arc<ResolvedUpstream>> {
        let table = self.table.load();
        let mut list: Vec<Arc<ResolvedUpstream>> = table.by_ip.values().cloned().collect();
        list.sort_by_key(|u| u.src_ip);
        list
    }

    /// 更新多 TUN 运行统计（仅 MultiTunManager 调用）
    pub fn set_tun_metrics(&self, active: usize, failed: usize) {
        self.active_tuns.store(active, Ordering::Relaxed);
        self.failed_tuns.store(failed, Ordering::Relaxed);
    }

    pub fn is_multi_tun(&self) -> bool {
        self.config.multi_tun
    }

    pub fn set_dataplane_ready(&self, ready: bool) {
        self.dataplane_ready.store(ready, Ordering::Release);
    }

    pub fn is_ready(&self) -> bool {
        self.dataplane_ready.load(Ordering::Acquire)
            && (!self.config.multi_tun
                || (self.failed_tuns.load(Ordering::Relaxed) == 0
                    && self.active_tuns.load(Ordering::Relaxed) == self.table.load().by_ip.len()))
    }

    pub(crate) fn select_upstream(&self, src_ip: IpAddr) -> Option<Arc<ResolvedUpstream>> {
        let table = self.table.load();
        table.by_ip.get(&src_ip).cloned().or_else(|| table.default.clone())
    }

    fn validate_entry(&self, entry: &RouteConfigEntry) -> crate::Result<()> {
        if entry
            .fwmark
            .is_some_and(|mark| mark == 0 || (self.config.mark_outbound && mark == self.config.outbound_mark))
        {
            return Err("route fwmark must be nonzero and differ from the outbound mark".into());
        }
        if let Some(ip) = entry.src_ip
            && let Some(pool) = self.config.ip_pool
            && !pool.contains(&ip)
        {
            return Err("explicit source IP must belong to the configured IP pool".into());
        }
        if self.config.multi_tun && entry.src_ip.is_some_and(|ip| ip.is_ipv6()) {
            return Err("multi-TUN currently requires IPv4 source addresses".into());
        }
        if let Some(ref tun) = entry.tun_name {
            validate_tun_name(tun)?;
        }
        Ok(())
    }

    /// 从配置文件初始化路由器
    pub async fn from_file(config: RouterConfig) -> crate::Result<Self> {
        config.validate()?;
        let router = Self::new(config);
        if router.config.routes_file.is_some() {
            router.reload_from_file().await?;
        }
        Ok(router)
    }

    /// 无锁 O(1) 按源 IP 查表
    #[inline]
    pub fn get_route_by_ip(&self, ip: IpAddr) -> Option<Arc<ResolvedUpstream>> {
        self.table.load().by_ip.get(&ip).cloned()
    }

    /// 无锁 O(1) 按 fwmark 查表
    #[inline]
    pub fn get_route_by_mark(&self, mark: u32) -> Option<Arc<ResolvedUpstream>> {
        self.table.load().by_mark.get(&mark).cloned()
    }

    /// 无锁获取默认兜底路由
    #[inline]
    pub fn get_default_route(&self) -> Option<Arc<ResolvedUpstream>> {
        self.table.load().default.clone()
    }

    /// 从配置的 `routes_file` 执行增量 Diff 热重载
    pub async fn reload_from_file(&self) -> crate::Result<ReloadReport> {
        let path = self
            .config
            .routes_file
            .as_ref()
            .ok_or_else(|| crate::Error::from("未配置 routes_file，无法执行文件重载"))?;
        let entries = parse_routes_file(path)?;
        self.apply_entries(entries).await
    }

    /// 在 `self.state` 锁外预解析所有未知代理 URL（带并发上限），返回 `url -> (params, server_addr)` 映射。
    async fn prepare_resolved_map(
        &self,
        urls: impl IntoIterator<Item = String>,
    ) -> crate::Result<HashMap<String, (ProxyParameters, Option<SocketAddr>)>> {
        let snapshot = self.table.load_full();
        let mut resolved_map: HashMap<String, (ProxyParameters, Option<SocketAddr>)> = snapshot
            .by_ip
            .values()
            .map(|u| (u.proxy_url.clone(), (u.params.clone(), u.server_addr)))
            .collect();
        let mut seen_new = HashSet::new();
        let mut to_resolve = Vec::new();
        for url in urls {
            if !resolved_map.contains_key(&url) && seen_new.insert(url.clone()) {
                to_resolve.push(url);
            }
        }
        let freshly_resolved = resolve_proxies_concurrently(to_resolve, Duration::from_secs(self.config.proxy_connect_timeout)).await?;
        resolved_map.extend(freshly_resolved);
        Ok(resolved_map)
    }

    /// 执行增量 Diff 更新路由表：
    /// 1. 在 `self.state` 锁外有界并发完成所有新 URL 的解析与 DNS 查询，绝不阻塞只读控制面；
    /// 2. 持锁后仅做纯内存的候选 IPAM 校验与 `ArcSwap` 原子发布；
    /// 3. 已存在的 proxy（且未改变显式 src_ip/fwmark）严格保留原 src_ip、fwmark 与原 `Arc<ResolvedUpstream>`。
    pub async fn apply_entries(&self, entries: Vec<RouteConfigEntry>) -> crate::Result<ReloadReport> {
        self.config.validate()?;
        let mut urls = HashSet::new();
        let mut ips = HashSet::new();
        let mut tuns = HashSet::new();
        let mut default_seen = false;
        for entry in &entries {
            self.validate_entry(entry)?;
            if !urls.insert(entry.proxy.clone())
                || entry.src_ip.is_some_and(|ip| !ips.insert(ip))
                || entry.tun_name.as_ref().is_some_and(|tun| !tuns.insert(tun.clone()))
            {
                return Err("duplicate proxy URL, source IP or TUN name in route configuration".into());
            }
            if entry.is_default && default_seen {
                return Err("only one default route is allowed".into());
            }
            default_seen |= entry.is_default;
        }

        let resolved_map = self.prepare_resolved_map(entries.iter().map(|e| e.proxy.clone())).await?;

        let mut guard = self.state.lock().await;
        let old_table = self.table.load_full();
        let mut allocator = guard.allocator.clone();
        let old_by_url: HashMap<_, _> = old_table
            .by_ip
            .values()
            .map(|upstream| (upstream.proxy_url.clone(), Arc::clone(upstream)))
            .collect();
        let old_by_tun: HashMap<_, _> = old_table
            .by_ip
            .values()
            .filter_map(|upstream| upstream.tun_name.as_ref().map(|tun| (tun.clone(), Arc::clone(upstream))))
            .collect();
        let mut planned = Vec::with_capacity(entries.len());
        let mut retained = HashSet::new();
        let mut kept = 0;
        for entry in entries {
            let existing = if let Some(ip) = entry.src_ip {
                old_table.by_ip.get(&ip).cloned()
            } else if let Some(ref tun) = entry.tun_name {
                old_by_tun.get(tun).cloned()
            } else {
                old_by_url.get(&entry.proxy).cloned()
            };
            if let Some(ref old) = existing
                && !retained.insert(old.src_ip)
            {
                return Err("route entries resolve to the same source IP".into());
            }
            planned.push((entry, existing));
        }
        // Release only the candidate state. Keeping metadata in the plan lets a
        // changed URL retain the same source IP, fwmark, slot and TUN identity.
        for old in old_table.by_ip.values() {
            allocator.release_by_ip(old.src_ip);
        }
        let mut new_table = RouteTable::default();
        let mut changes = Vec::new();
        let mut updated = 0;
        let mut added = 0;
        planned.sort_by_key(|(entry, old)| entry.src_ip.is_none() && old.is_none());
        for (entry, old) in planned {
            let src_ip = entry.src_ip.or(old.as_ref().map(|u| u.src_ip));
            let mark = entry.fwmark.or(old.as_ref().map(|u| u.fwmark));
            let tun = entry.tun_name.clone().or_else(|| old.as_ref().and_then(|u| u.tun_name.clone()));
            if let Some(ref old) = old {
                allocator.ip_to_slot.insert(old.src_ip, old.slot_idx);
            }
            let (ip, mark, slot, tun) = if let Some(ip) = src_ip {
                allocator.allocate_explicit_with_tun(ip, &entry.proxy, mark, tun.as_deref())?
            } else if let Some(mark) = mark {
                let ip = *allocator.free_ips.first().ok_or("IP pool exhausted")?;
                allocator.allocate_explicit_with_tun(ip, &entry.proxy, Some(mark), tun.as_deref())?
            } else {
                allocator.allocate_auto_with_tun(&entry.proxy, tun.as_deref())?
            };
            if self.config.mark_outbound && mark == self.config.outbound_mark {
                return Err("route fwmark conflicts with outbound mark".into());
            }
            let unchanged = old
                .as_ref()
                .is_some_and(|u| u.proxy_url == entry.proxy && u.src_ip == ip && u.fwmark == mark && u.tun_name == tun);
            let upstream = if unchanged {
                kept += 1;
                old.clone().unwrap()
            } else {
                let (params, server_addr) = resolved_map
                    .get(&entry.proxy)
                    .cloned()
                    .ok_or_else(|| crate::Error::from(format!("代理 URL 未预解析: {}", mask_proxy_password(&entry.proxy))))?;
                Arc::new(ResolvedUpstream::from_resolved(
                    ip,
                    mark,
                    slot,
                    tun,
                    entry.proxy,
                    params,
                    server_addr,
                    &self.config,
                ))
            };
            if !unchanged {
                if old.as_ref().is_some_and(|u| u.src_ip == ip && u.tun_name == upstream.tun_name) {
                    updated += 1;
                    changes.push(RouteChangeEvent::Updated(Arc::clone(&upstream)));
                } else {
                    added += 1;
                    changes.push(RouteChangeEvent::Added(Arc::clone(&upstream)));
                }
            }
            if new_table.by_ip.insert(ip, Arc::clone(&upstream)).is_some()
                || new_table.by_mark.insert(mark, Arc::clone(&upstream)).is_some()
            {
                return Err("duplicate allocated source IP or fwmark".into());
            }
            if entry.is_default {
                new_table.default = Some(upstream);
            }
        }
        let removed: Vec<_> = old_table
            .by_ip
            .values()
            .filter(|old| {
                !new_table
                    .by_ip
                    .get(&old.src_ip)
                    .is_some_and(|new| new.tun_name == old.tun_name && retained.contains(&old.src_ip))
            })
            .cloned()
            .collect();
        let report = ReloadReport {
            kept,
            added,
            removed: removed.len(),
            total: new_table.by_ip.len(),
            updated,
        };
        // No await between committing the allocator and publishing the table.
        guard.allocator = allocator;
        self.table.store(Arc::new(new_table));
        self.reload_count.fetch_add(1, Ordering::Relaxed);
        for old in removed {
            let _ = self.events.send(RouteChangeEvent::Removed {
                src_ip: old.src_ip,
                tun_name: old.tun_name.clone(),
                slot_idx: old.slot_idx,
            });
        }
        for change in changes {
            let _ = self.events.send(change);
        }
        Ok(report)
    }

    /// 新增单条路由（支持自动分配或显式指定 IP）
    pub async fn add_route(
        &self,
        proxy_url: &str,
        src_ip: Option<IpAddr>,
        fwmark: Option<u32>,
        is_default: bool,
    ) -> crate::Result<RouteInfo> {
        self.add_route_with_tun(proxy_url, src_ip, fwmark, None, is_default).await
    }

    /// 新增单条路由（支持可选显式 `tun_name`）
    pub async fn add_route_with_tun(
        &self,
        proxy_url: &str,
        src_ip: Option<IpAddr>,
        fwmark: Option<u32>,
        tun_name: Option<String>,
        is_default: bool,
    ) -> crate::Result<RouteInfo> {
        let mut results = self
            .add_routes_batch(vec![RouteConfigEntry {
                src_ip,
                fwmark,
                tun_name,
                proxy: proxy_url.to_string(),
                is_default,
            }])
            .await?;
        Ok(results.remove(0))
    }

    /// 批量新增路由
    pub async fn add_routes_batch(&self, items: Vec<RouteConfigEntry>) -> crate::Result<Vec<RouteInfo>> {
        if items.is_empty() {
            return Ok(Vec::new());
        }

        self.config.validate()?;
        for item in &items {
            self.validate_entry(item)?;
        }
        let resolved_map = self.prepare_resolved_map(items.iter().map(|i| i.proxy.clone())).await?;

        let mut guard = self.state.lock().await;
        let old_table = self.table.load_full();
        let mut allocator = guard.allocator.clone();
        let mut new_table = RouteTable {
            by_ip: old_table.by_ip.clone(),
            by_mark: old_table.by_mark.clone(),
            default: old_table.default.clone(),
        };
        let mut added = Vec::with_capacity(items.len());
        let mut events = Vec::new();
        for item in items {
            let allocation = if let Some(ip) = item.src_ip {
                allocator.allocate_explicit_with_tun(ip, &item.proxy, item.fwmark, item.tun_name.as_deref())?
            } else if let Some(mark) = item.fwmark {
                let ip = allocator
                    .get_by_url(&item.proxy)
                    .map(|(ip, _)| ip)
                    .or_else(|| allocator.free_ips.first().copied())
                    .ok_or("IP pool exhausted")?;
                allocator.allocate_explicit_with_tun(ip, &item.proxy, Some(mark), item.tun_name.as_deref())?
            } else {
                allocator.allocate_auto_with_tun(&item.proxy, item.tun_name.as_deref())?
            };
            let (src_ip, fwmark, slot_idx, tun_name) = allocation;
            if self.config.mark_outbound && fwmark == self.config.outbound_mark {
                return Err("route fwmark conflicts with outbound mark".into());
            }
            if let Some(existing) = new_table.by_ip.get(&src_ip) {
                if existing.proxy_url != item.proxy || existing.fwmark != fwmark || existing.tun_name != tun_name {
                    return Err("existing route must be changed using PUT".into());
                }
                if item.is_default {
                    new_table.default = Some(Arc::clone(existing));
                }
                added.push(existing.to_info(new_table.default.as_ref().is_some_and(|u| u.src_ip == src_ip)));
                continue;
            }
            let (params, server_addr) = resolved_map
                .get(&item.proxy)
                .cloned()
                .ok_or_else(|| crate::Error::from(format!("代理 URL 未预解析: {}", mask_proxy_password(&item.proxy))))?;
            let upstream = Arc::new(ResolvedUpstream::from_resolved(
                src_ip,
                fwmark,
                slot_idx,
                tun_name,
                item.proxy,
                params,
                server_addr,
                &self.config,
            ));
            new_table.by_ip.insert(src_ip, Arc::clone(&upstream));
            new_table.by_mark.insert(fwmark, Arc::clone(&upstream));
            if item.is_default {
                new_table.default = Some(Arc::clone(&upstream));
            }
            added.push(upstream.to_info(item.is_default));
            events.push(upstream);
        }
        guard.allocator = allocator;
        self.table.store(Arc::new(new_table));
        for upstream in events {
            let _ = self.events.send(RouteChangeEvent::Added(upstream));
        }
        Ok(added)
    }

    /// 按 `src_ip` 原地更新上游代理（保持 src_ip、fwmark 与 tun_name 不变，存量连接持有的旧 Arc 不断）
    pub async fn upsert_route(&self, src_ip: IpAddr, proxy_url: &str, fwmark: Option<u32>) -> crate::Result<RouteInfo> {
        self.upsert_route_with_tun(src_ip, proxy_url, fwmark, None).await
    }

    /// 按 `src_ip` 原地更新上游代理（支持可选 `tun_name`）
    pub async fn upsert_route_with_tun(
        &self,
        src_ip: IpAddr,
        proxy_url: &str,
        fwmark: Option<u32>,
        tun_name: Option<&str>,
    ) -> crate::Result<RouteInfo> {
        self.config.validate()?;
        self.validate_entry(&RouteConfigEntry {
            src_ip: Some(src_ip),
            proxy: proxy_url.to_string(),
            fwmark,
            tun_name: tun_name.map(str::to_owned),
            is_default: false,
        })?;
        let resolved_map = self.prepare_resolved_map(std::iter::once(proxy_url.to_string())).await?;
        let mut guard = self.state.lock().await;
        let mut allocator = guard.allocator.clone();
        let old_table = self.table.load_full();
        let existed_before = old_table.by_ip.contains_key(&src_ip);

        let (resolved_ip, resolved_mark, slot_idx, resolved_tun) =
            allocator.replace_url_for_ip_with_tun(src_ip, proxy_url, fwmark, tun_name)?;

        if self.config.mark_outbound && resolved_mark == self.config.outbound_mark {
            return Err("route fwmark conflicts with outbound mark".into());
        }
        if let Some(old) = old_table.by_ip.get(&src_ip)
            && old.proxy_url == proxy_url
            && old.fwmark == resolved_mark
            && old.tun_name == resolved_tun
        {
            return Ok(old.to_info(old_table.default.as_ref().is_some_and(|u| u.src_ip == src_ip)));
        }
        let (params, server_addr) = resolved_map
            .get(proxy_url)
            .cloned()
            .ok_or_else(|| crate::Error::from(format!("代理 URL 未预解析: {}", mask_proxy_password(proxy_url))))?;
        let upstream = Arc::new(ResolvedUpstream::from_resolved(
            resolved_ip,
            resolved_mark,
            slot_idx,
            resolved_tun,
            proxy_url.to_string(),
            params,
            server_addr,
            &self.config,
        ));

        let mut new_table = RouteTable {
            by_ip: old_table.by_ip.clone(),
            by_mark: old_table.by_mark.clone(),
            default: old_table.default.clone(),
        };

        // 如果旧路由的 fwmark 与新 fwmark 不同，移除旧 mark 索引
        if let Some(old_upstream) = old_table.by_ip.get(&resolved_ip)
            && old_upstream.fwmark != resolved_mark
        {
            new_table.by_mark.remove(&old_upstream.fwmark);
        }

        let is_default = new_table.default.as_ref().is_some_and(|d| d.src_ip == resolved_ip);
        if is_default {
            new_table.default = Some(Arc::clone(&upstream));
        }

        new_table.by_ip.insert(resolved_ip, Arc::clone(&upstream));
        new_table.by_mark.insert(resolved_mark, Arc::clone(&upstream));

        guard.allocator = allocator;
        self.table.store(Arc::new(new_table));
        if existed_before {
            let _ = self.events.send(RouteChangeEvent::Updated(Arc::clone(&upstream)));
        } else {
            let _ = self.events.send(RouteChangeEvent::Added(Arc::clone(&upstream)));
        }
        Ok(upstream.to_info(is_default))
    }

    /// 按 `src_ip` 删除路由并回收 IP
    pub async fn remove_route_by_ip(&self, src_ip: IpAddr) -> crate::Result<RouteInfo> {
        let mut guard = self.state.lock().await;
        self.remove_route_locked(&mut guard, src_ip)
    }

    fn remove_route_locked(&self, state: &mut RouterMutableState, src_ip: IpAddr) -> crate::Result<RouteInfo> {
        let old_table = self.table.load_full();
        let existing = old_table.by_ip.get(&src_ip).cloned().ok_or("source IP route not found")?;
        let mut new_table = RouteTable {
            by_ip: old_table.by_ip.clone(),
            by_mark: old_table.by_mark.clone(),
            default: old_table.default.clone(),
        };
        new_table.by_ip.remove(&src_ip);
        new_table.by_mark.remove(&existing.fwmark);
        let was_default = new_table.default.as_ref().is_some_and(|u| u.src_ip == src_ip);
        if was_default {
            new_table.default = None;
        }
        state.allocator.release_by_ip(src_ip);
        self.table.store(Arc::new(new_table));
        let _ = self.events.send(RouteChangeEvent::Removed {
            src_ip,
            tun_name: existing.tun_name.clone(),
            slot_idx: existing.slot_idx,
        });
        Ok(existing.to_info(was_default))
    }

    /// Resolve and remove under the same control-plane lock, avoiding ABA deletes.
    pub async fn remove_route_by_proxy(&self, proxy_url: &str) -> crate::Result<RouteInfo> {
        let mut guard = self.state.lock().await;
        let table = self.table.load_full();
        let mut matches = table
            .by_ip
            .values()
            .filter(|u| u.proxy_url == proxy_url || u.masked_proxy_url == proxy_url);
        let ip = matches.next().ok_or("proxy route not found")?.src_ip;
        if matches.next().is_some() {
            return Err("masked URL is ambiguous; delete using source IP".into());
        }
        self.remove_route_locked(&mut guard, ip)
    }

    /// 列出所有当前路由（密码已脱敏，按 src_ip 排序）
    pub fn list_routes(&self) -> Vec<RouteInfo> {
        let table = self.table.load();
        let default_ip = table.default.as_ref().map(|d| d.src_ip);
        let mut routes: Vec<RouteInfo> = table.by_ip.values().map(|u| u.to_info(default_ip == Some(u.src_ip))).collect();
        routes.sort_by_key(|r| r.src_ip);
        routes
    }

    /// 获取路由器统计信息
    pub async fn stats(&self) -> RouterStats {
        let guard = self.state.lock().await;
        let table = self.table.load();
        let (active_tuns, failed_tuns) = if self.config.multi_tun {
            (
                Some(self.active_tuns.load(Ordering::Relaxed)),
                Some(self.failed_tuns.load(Ordering::Relaxed)),
            )
        } else {
            (None, None)
        };
        RouterStats {
            total_routes: table.by_ip.len(),
            pool_total: guard.allocator.total_pool_count(),
            pool_available: guard.allocator.available_count(),
            pool_allocated: guard.allocator.allocated_count(),
            has_default: table.default.is_some(),
            reload_count: self.reload_count.load(Ordering::Relaxed),
            active_tuns,
            failed_tuns,
        }
    }
}

#[async_trait::async_trait]
impl ProxyHandlerManager for ProxyRouter {
    async fn new_proxy_handler(
        &self,
        info: SessionInfo,
        domain_name: Option<String>,
        udp_associate: bool,
    ) -> std::io::Result<Arc<Mutex<dyn ProxyHandler>>> {
        let src_ip = info.src.ip();
        let upstream = self
            .select_upstream(src_ip)
            .ok_or_else(|| std::io::Error::new(ErrorKind::NotFound, format!("未命中任何代理路由 (src_ip={src_ip})")))?;

        upstream.manager.new_proxy_handler(info, domain_name, udp_associate).await
    }
}

#[cfg(target_os = "linux")]
impl crate::tproxy::TproxyRouteResolver for ProxyRouter {
    fn set_ready(&self, ready: bool) {
        self.set_dataplane_ready(ready);
    }
    fn resolve(&self, src_ip: IpAddr, fwmark: Option<u32>) -> Option<crate::tproxy::TproxyRouteTarget> {
        let upstream = fwmark
            .and_then(|mark| self.get_route_by_mark(mark))
            .or_else(|| self.get_route_by_ip(src_ip))
            .or_else(|| self.get_default_route())?;

        Some(crate::tproxy::TproxyRouteTarget { upstream })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    #[test]
    fn ip_allocator_skips_network_and_broadcast_and_recycles() {
        // 10.128.0.0/23 共有 512 个地址，跳过 .0.0 与 .1.255，应有 510 个可用 IP
        let pool = IpCidr::from_str("10.128.0.0/23").unwrap();
        let mut alloc = IpAllocator::new(Some(pool), 1000);
        assert_eq!(alloc.total_pool_count(), 510);
        assert_eq!(alloc.available_count(), 510);

        let (ip1, mark1) = alloc.allocate_auto("socks5://127.0.0.1:10001").unwrap();
        assert_eq!(ip1, IpAddr::V4(Ipv4Addr::new(10, 128, 0, 1)));
        assert_eq!(mark1, 1000);

        // 释放后再次分配应回收复用
        alloc.release_by_ip(ip1).unwrap();
        assert_eq!(alloc.available_count(), 510);
        let (ip1_reused, mark1_reused) = alloc.allocate_auto("socks5://127.0.0.1:10002").unwrap();
        assert_eq!(ip1_reused, ip1);
        assert_eq!(mark1_reused, mark1);
    }

    #[test]
    fn parse_text_and_json_routes() {
        let txt = r#"
# 注释行
socks5://user:secret@127.0.0.1:1080
10.128.0.50 socks5://127.0.0.1:1081 # 行尾注释
default http://127.0.0.1:8080
"#;
        let entries = parse_routes_content(txt, false).unwrap();
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].src_ip, None);
        assert_eq!(entries[0].proxy, "socks5://user:secret@127.0.0.1:1080");
        assert_eq!(entries[1].src_ip, Some("10.128.0.50".parse().unwrap()));
        assert_eq!(entries[1].proxy, "socks5://127.0.0.1:1081");
        assert!(entries[2].is_default);

        let json = r#"[
            {"proxy": "socks5://127.0.0.1:2001"},
            {"src_ip": "10.128.0.99", "fwmark": 2099, "proxy": "socks5://127.0.0.1:2002"}
        ]"#;
        let json_entries = parse_routes_content(json, true).unwrap();
        assert_eq!(json_entries.len(), 2);
        assert_eq!(json_entries[1].fwmark, Some(2099));
    }

    #[test]
    fn mask_proxy_password_hides_secret() {
        assert_eq!(
            mask_proxy_password("socks5://alice:my_secret@10.0.0.1:1080"),
            "socks5://alice:***@10.0.0.1:1080"
        );
        assert_eq!(mask_proxy_password("socks5://10.0.0.1:1080"), "socks5://10.0.0.1:1080");
    }

    #[tokio::test]
    async fn malformed_route_configuration_cannot_clear_live_routes() {
        let router = regression_router();
        router.add_route("socks5://127.0.0.1:1080", None, None, false).await.unwrap();
        let before = router.list_routes();
        let before_stats = router.stats().await;
        for content in [
            r#"{"routs":[{"proxy":"socks5://127.0.0.1:1080"}]}"#,
            r#"{"routes":[],"unexpected":true}"#,
            r#"{"routes":[{"proxy":"socks5://127.0.0.1:1080","src_ipp":"10.128.0.1"}]}"#,
            r#"{"default":"socks5://127.0.0.1:1080"}"#,
            "{}",
            "",
            "  \n  ",
        ] {
            let parsed = parse_routes_content(content, true);
            if let Ok(entries) = &parsed {
                router.apply_entries(entries.clone()).await.unwrap();
            }
            assert_eq!(router.list_routes(), before, "configuration cleared routes: {content}");
            assert_eq!(router.stats().await, before_stats);
            assert!(parsed.is_err(), "configuration should be rejected: {content}");
        }
        assert!(parse_routes_content("# temporarily truncated configuration\n", false).is_err());
    }

    #[tokio::test]
    async fn clearing_routes_requires_an_explicit_empty_list() {
        let router = regression_router();
        for content in ["[]", r#"{"routes":[]}"#] {
            router.add_route("socks5://127.0.0.1:1080", None, None, false).await.unwrap();
            let entries = parse_routes_content(content, true).unwrap();
            assert!(entries.is_empty());
            router.apply_entries(entries).await.unwrap();
            assert!(router.list_routes().is_empty());
            assert_eq!(router.stats().await.pool_allocated, 0);
        }
    }

    #[tokio::test]
    async fn diff_reload_500_proxies_zero_drift() {
        let pool = IpCidr::from_str("10.128.0.0/23").unwrap();
        let config = RouterConfig {
            ip_pool: Some(pool),
            fwmark_base: 1000,
            ..Default::default()
        };
        let router = ProxyRouter::new(config);

        // 1. 初始分配 500 条代理（使用 2 个 C 段 10.128.0.0/23）
        let initial_entries: Vec<RouteConfigEntry> = (0..500)
            .map(|i| RouteConfigEntry {
                src_ip: None,
                fwmark: None,
                tun_name: None,
                proxy: format!("socks5://user{i}:pass{i}@127.0.0.1:{}", 10000 + i),
                is_default: i == 0,
            })
            .collect();

        let report1 = router.apply_entries(initial_entries.clone()).await.unwrap();
        assert_eq!(report1.added, 500);
        assert_eq!(report1.total, 500);

        // 记录前 500 条中每个 proxy -> (src_ip, fwmark, Arc指针地址)
        let mut baseline = HashMap::new();
        for entry in &initial_entries {
            let route = router
                .list_routes()
                .into_iter()
                .find(|r| r.proxy == mask_proxy_password(&entry.proxy))
                .unwrap();
            let arc_ptr = Arc::as_ptr(&router.get_route_by_ip(route.src_ip).unwrap()) as usize;
            baseline.insert(entry.proxy.clone(), (route.src_ip, route.fwmark, arc_ptr));
        }

        // 2. 删除中间 50 条（索引 200..250），并在末尾新增 50 条（索引 500..550）
        let mut updated_entries = Vec::with_capacity(500);
        for (i, entry) in initial_entries.iter().enumerate() {
            if !(200..250).contains(&i) {
                updated_entries.push(entry.clone());
            }
        }
        for i in 500..550 {
            updated_entries.push(RouteConfigEntry {
                src_ip: None,
                fwmark: None,
                tun_name: None,
                proxy: format!("socks5://user{i}:pass{i}@127.0.0.1:{}", 10000 + i),
                is_default: false,
            });
        }

        let report2 = router.apply_entries(updated_entries).await.unwrap();
        assert_eq!(report2.kept, 450);
        assert_eq!(report2.removed, 50);
        assert_eq!(report2.added, 50);
        assert_eq!(report2.total, 500);

        // 3. 断言剩余 450 条的 src_ip、fwmark 与 Arc<ResolvedUpstream> 指针 100% 未漂移
        for (i, entry) in initial_entries.iter().enumerate() {
            let (old_ip, old_mark, old_ptr) = baseline[&entry.proxy];
            if (200..250).contains(&i) {
                // 被删除的 50 个 IP 应该已被新代理复用，且不再指向旧代理 URL
                let reused = router.get_route_by_ip(old_ip).unwrap();
                assert_ne!(reused.proxy_url, entry.proxy);
            } else {
                let by_ip = router.get_route_by_ip(old_ip).expect("保留路由的 src_ip 不应漂移");
                let by_mark = router.get_route_by_mark(old_mark).expect("保留路由的 fwmark 不应漂移");
                assert_eq!(by_ip.proxy_url, entry.proxy);
                assert_eq!(by_ip.fwmark, old_mark);
                assert_eq!(Arc::as_ptr(&by_ip) as usize, old_ptr, "应沿用原 Arc<ResolvedUpstream>");
                assert_eq!(Arc::as_ptr(&by_mark) as usize, old_ptr);
            }
        }
    }

    #[tokio::test]
    async fn multi_tun_allocation_zero_drift_and_events() {
        let pool = IpCidr::from_str("10.128.0.0/23").unwrap();
        let config = RouterConfig {
            ip_pool: Some(pool),
            fwmark_base: 1000,
            multi_tun: true,
            tun_prefix: "tun".to_string(),
            ..Default::default()
        };
        let router = ProxyRouter::new(config);
        let mut rx = router.subscribe_changes();

        // 1. 初始分配 500 条代理，应自动生成 tun0..tun499 且不重复
        let initial_entries: Vec<RouteConfigEntry> = (0..500)
            .map(|i| RouteConfigEntry {
                src_ip: None,
                fwmark: None,
                tun_name: None,
                proxy: format!("socks5://127.0.0.1:{}", 20000 + i),
                is_default: false,
            })
            .collect();
        let rep1 = router.apply_entries(initial_entries.clone()).await.unwrap();
        assert_eq!(rep1.added, 500);

        let mut baseline = HashMap::new();
        for u in router.list_upstreams() {
            assert!(u.tun_name.as_deref().unwrap().starts_with("tun"));
            baseline.insert(u.proxy_url.clone(), (u.src_ip, u.tun_name.clone().unwrap(), u.slot_idx));
        }
        // 清空初始 500 条 Added 事件
        for _ in 0..500 {
            assert!(matches!(rx.try_recv().unwrap(), RouteChangeEvent::Added(_)));
        }

        // 2. 删除中间 50 条、新增 50 条，验证剩余 450 条 tun_name 与 src_ip 零漂移
        let mut updated: Vec<RouteConfigEntry> = initial_entries
            .iter()
            .enumerate()
            .filter(|(i, _)| !(100..150).contains(i))
            .map(|(_, e)| e.clone())
            .collect();
        for i in 500..550 {
            updated.push(RouteConfigEntry {
                src_ip: None,
                fwmark: None,
                tun_name: None,
                proxy: format!("socks5://127.0.0.1:{}", 20000 + i),
                is_default: false,
            });
        }
        let rep2 = router.apply_entries(updated).await.unwrap();
        assert_eq!(rep2.kept, 450);
        assert_eq!(rep2.removed, 50);
        assert_eq!(rep2.added, 50);

        for (i, entry) in initial_entries.iter().enumerate() {
            if !(100..150).contains(&i) {
                let (ip, tun, slot) = &baseline[&entry.proxy];
                let cur = router.get_route_by_ip(*ip).unwrap();
                assert_eq!(cur.tun_name.as_deref(), Some(tun.as_str()));
                assert_eq!(cur.slot_idx, *slot);
            }
        }

        // 消费 50 Removed + 50 Added 事件
        for _ in 0..50 {
            assert!(matches!(rx.try_recv().unwrap(), RouteChangeEvent::Removed { .. }));
        }
        for _ in 0..50 {
            assert!(matches!(rx.try_recv().unwrap(), RouteChangeEvent::Added(_)));
        }

        // 3. 原地更新某 IP 上游代理：保留原 tun_name，发出 Updated 事件
        let (target_ip, target_tun, _) = baseline[&initial_entries[0].proxy].clone();
        let info = router.upsert_route(target_ip, "socks5://127.0.0.1:39999", None).await.unwrap();
        assert_eq!(info.tun_name.as_deref(), Some(target_tun.as_str()));
        match rx.try_recv().unwrap() {
            RouteChangeEvent::Updated(u) => {
                assert_eq!(u.src_ip, target_ip);
                assert_eq!(u.tun_name.as_deref(), Some(target_tun.as_str()));
                assert_eq!(u.proxy_url, "socks5://127.0.0.1:39999");
            }
            _ => panic!("期望收到 RouteChangeEvent::Updated 事件"),
        }

        // 4. 校验超长 tun_name（>15字节）与冲突 tun_name 被拒绝
        assert!(
            router
                .add_route_with_tun(
                    "socks5://127.0.0.1:40001",
                    None,
                    None,
                    Some("this_tun_name_is_too_long".to_string()),
                    false,
                )
                .await
                .is_err()
        );
        assert!(
            router
                .add_route_with_tun("socks5://127.0.0.1:40002", None, None, Some(target_tun), false,)
                .await
                .is_err()
        );
    }
    fn regression_router() -> ProxyRouter {
        ProxyRouter::new(RouterConfig {
            ip_pool: Some("10.128.0.0/29".parse().unwrap()),
            ..Default::default()
        })
    }

    fn regression_entry(proxy: &str, ip: Option<IpAddr>) -> RouteConfigEntry {
        RouteConfigEntry {
            proxy: proxy.into(),
            src_ip: ip,
            fwmark: None,
            tun_name: None,
            is_default: false,
        }
    }

    #[tokio::test]
    async fn failed_reload_and_batch_leave_old_allocations_intact() {
        let router = regression_router();
        let a = router.add_route("socks5://127.0.0.1:10001", None, None, false).await.unwrap();
        let b = router.add_route("socks5://127.0.0.1:10002", None, None, false).await.unwrap();
        let before = router.list_routes();
        let stats = router.stats().await;
        assert!(
            router
                .apply_entries(vec![
                    regression_entry("socks5://127.0.0.1:10001", None),
                    regression_entry("invalid://user:SECRET@host", None)
                ])
                .await
                .is_err()
        );
        assert_eq!(router.list_routes(), before);
        assert_eq!(router.stats().await, stats);
        assert!(
            router
                .add_routes_batch(vec![
                    regression_entry("socks5://127.0.0.1:10003", None),
                    regression_entry("invalid://x", None)
                ])
                .await
                .is_err()
        );
        assert_eq!(router.stats().await, stats);
        let c = router.add_route("socks5://127.0.0.1:10003", None, None, false).await.unwrap();
        assert_ne!(c.src_ip, a.src_ip);
        assert_ne!(c.src_ip, b.src_ip);
        assert_eq!(router.get_route_by_ip(b.src_ip).unwrap().proxy_url, "socks5://127.0.0.1:10002");
    }

    #[tokio::test]
    async fn invalid_put_and_duplicate_url_do_not_change_live_indexes() {
        let router = regression_router();
        let a = router.add_route("socks5://127.0.0.1:10001", None, None, false).await.unwrap();
        let b = router.add_route("socks5://127.0.0.1:10002", None, None, false).await.unwrap();
        let before = router.list_routes();
        let stats = router.stats().await;
        assert!(router.upsert_route(a.src_ip, "invalid://x", None).await.is_err());
        assert_eq!(
            router
                .add_route("socks5://127.0.0.1:10001", None, None, false)
                .await
                .unwrap()
                .src_ip,
            a.src_ip
        );
        assert!(
            router
                .add_route("socks5://127.0.0.1:10001", Some(b.src_ip), None, false)
                .await
                .is_err()
        );
        assert!(router.upsert_route(b.src_ip, "socks5://127.0.0.1:10001", None).await.is_err());
        assert_eq!(router.list_routes(), before);
        assert_eq!(router.stats().await, stats);
    }

    #[tokio::test]
    async fn explicit_ip_reload_replaces_upstream_without_removing_tun() {
        let router = ProxyRouter::new(RouterConfig {
            multi_tun: true,
            ..regression_router().config.clone()
        });
        let a = router.add_route("socks5://127.0.0.1:10001", None, None, false).await.unwrap();
        let old = router.get_route_by_ip(a.src_ip).unwrap();
        let mut events = router.subscribe_changes();
        let report = router
            .apply_entries(vec![regression_entry("socks5://127.0.0.1:10002", Some(a.src_ip))])
            .await
            .unwrap();
        assert_eq!((report.kept, report.added, report.updated, report.removed), (0, 0, 1, 0));
        let new = router.get_route_by_ip(a.src_ip).unwrap();
        assert_eq!((new.fwmark, new.slot_idx, &new.tun_name), (old.fwmark, old.slot_idx, &old.tun_name));
        assert!(matches!(events.try_recv().unwrap(), RouteChangeEvent::Updated(_)));
        assert!(events.try_recv().is_err());
        assert_eq!(old.proxy_url, "socks5://127.0.0.1:10001");
        assert_eq!(router.stats().await.pool_allocated, 1);
    }

    #[test]
    fn allocation_limits_reject_large_pools_and_mark_overflow() {
        assert!(validate_allocation_config(Some("0.0.0.0/0".parse().unwrap()), 1000).is_err());
        assert!(validate_allocation_config(Some("fd00::/64".parse().unwrap()), 1000).is_err());
        assert!(validate_allocation_config(Some("10.0.0.0/23".parse().unwrap()), u32::MAX - 100).is_err());
        let mut allocator = IpAllocator::new(Some("0.0.0.0/0".parse().unwrap()), 1000);
        assert!(allocator.allocate_auto("socks5://127.0.0.1:1080").is_err());
    }

    #[tokio::test]
    async fn proxy_parse_errors_never_echo_passwords() {
        let router = regression_router();
        let error = router
            .add_route("invalid://user:SECRET@127.0.0.1:1000", None, None, false)
            .await
            .unwrap_err()
            .to_string();
        assert!(!error.contains("SECRET"), "{error}");
    }
    #[tokio::test]
    async fn single_proxy_admin_router_works_without_socket_mark_capabilities() {
        let (addr, _, mock) = crate::socks_pool::tests::start_mock_socks5(false).await;
        let router = ProxyRouter::new(RouterConfig {
            mark_outbound: false,
            ..Default::default()
        });
        let route = router
            .add_route(&format!("socks5://{addr}"), Some("0.0.0.0".parse().unwrap()), None, true)
            .await
            .unwrap();
        let upstream = router.get_route_by_ip(route.src_ip).unwrap();
        let dst = "203.0.113.1:80".parse().unwrap();
        let stream = upstream.socks_pool.as_ref().unwrap().acquire_and_connect(dst, None).await.unwrap();
        drop(stream);
        let handler = upstream
            .manager
            .new_proxy_handler(
                SessionInfo::new("127.0.0.1:10001".parse().unwrap(), dst, crate::session_info::IpProtocol::Udp),
                None,
                true,
            )
            .await
            .unwrap();
        assert_eq!(handler.lock().await.get_server_addr(), addr);
        mock.abort();
    }

    #[tokio::test]
    async fn concurrent_dns_resolution_bounds_errors_and_does_not_block_stats() {
        let router = Arc::new(ProxyRouter::new(RouterConfig {
            ip_pool: Some("10.128.0.0/29".parse().unwrap()),
            proxy_connect_timeout: 2,
            ..Default::default()
        }));
        router.add_route("socks5://127.0.0.1:10001", None, None, false).await.unwrap();
        let before = router.list_routes();

        let reload_router = Arc::clone(&router);
        let reload_task = tokio::spawn(async move {
            reload_router
                .apply_entries(vec![
                    regression_entry("socks5://127.0.0.1:10001", None),
                    regression_entry("socks5://user:TOP_SECRET@nonexistent.invalid:1080", None),
                ])
                .await
        });
        // 即使解析任务在后台进行，stats() 也不应被锁长时间阻塞
        let stats = tokio::time::timeout(Duration::from_millis(200), router.stats())
            .await
            .expect("stats() 不应被锁外 DNS 解析阻塞");
        assert_eq!(stats.total_routes, 1);

        let err = reload_task.await.unwrap().unwrap_err().to_string();
        assert!(!err.contains("TOP_SECRET"), "{err}");
        assert_eq!(router.list_routes(), before);
    }
}
