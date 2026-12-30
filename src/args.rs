use crate::Result;
use socks5_impl::ProxyParameters;
use std::net::IpAddr;
use std::str::FromStr;
use tproxy_config::IpCidr;

#[macro_export]
macro_rules! version_info {
    () => {
        concat!(env!("CARGO_PKG_VERSION"), " (", env!("GIT_HASH"), " ", env!("BUILD_TIME"), ")")
    };
}

fn about_info() -> &'static str {
    concat!("Tunnel interface to proxy.\nVersion: ", version_info!())
}

#[derive(Debug, Clone, clap::Parser, serde::Serialize, serde::Deserialize)]
#[command(author, version = version_info!(), about = about_info(), long_about = None)]
pub struct Args {
    /// Proxy URL in the form proto://[username[:password]@]host:port,
    /// where proto is one of socks4, socks5, http.
    /// Username and password are encoded in percent encoding. For example:
    /// socks5://myname:pass%40word@127.0.0.1:1080
    #[arg(short, long, value_parser = |s: &str| ProxyParameters::try_from(s), value_name = "URL")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proxy: Option<ProxyParameters>,

    /// 多代理路由配置文件路径（支持纯文本或 JSON 格式）
    #[arg(long, value_name = "PATH")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub routes_file: Option<std::path::PathBuf>,

    /// 多代理源 IP 自动分配地址池（CIDR 格式，例如 10.128.0.0/23）
    #[arg(long, value_name = "CIDR")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip_pool: Option<IpCidr>,

    /// 多代理路由自动分配起始 fwmark 值
    #[arg(long, value_name = "MARK", default_value_t = 1000)]
    pub fwmark_base: u32,

    /// HTTP 管理 API 监听地址（例如 127.0.0.1:9090）
    #[arg(long, value_name = "ADDR")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub admin_listen: Option<std::net::SocketAddr>,

    /// Bearer token for the Admin API (required for non-loopback listeners).
    #[arg(long, env = "TUN2PROXY_ADMIN_TOKEN", hide_env_values = true)]
    #[serde(skip_serializing, default)]
    pub admin_token: Option<String>,

    /// Deadline for upstream TCP connection, DNS lookup and proxy handshake.
    #[arg(long, value_name = "SECONDS", default_value_t = 10)]
    pub proxy_connect_timeout: u64,

    /// SOCKS5 TCP 预热连接池大小（每个上游代理）
    #[arg(long, value_name = "SIZE", default_value_t = 1)]
    pub socks_pool_size: usize,

    /// SOCKS5 TCP 预热连接池空闲超时时间（秒）
    #[arg(long, value_name = "SECONDS", default_value_t = 30)]
    pub socks_pool_idle_timeout: u64,

    /// 是否启用 SharedUdpRelay 复用上游 UDP 中继通道
    #[arg(long, value_name = "BOOL", default_value_t = true, action = clap::ArgAction::Set)]
    pub udp_relay_reuse: bool,

    /// SharedUdpRelay 空闲超时时间（秒）
    #[arg(long, value_name = "SECONDS", default_value_t = 60)]
    pub udp_relay_idle_timeout: u64,

    /// Linux TPROXY 备用模式监听地址
    #[cfg(target_os = "linux")]
    #[arg(long, value_name = "ADDR")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tproxy_listen: Option<std::net::SocketAddr>,

    /// Linux 出站 socket SO_MARK 标记（防止回环进入 TUN/TPROXY）
    #[cfg(target_os = "linux")]
    #[arg(long, value_name = "MARK", default_value_t = 0xff)]
    pub outbound_mark: u32,

    /// Linux 多代理策略路由表编号
    #[cfg(target_os = "linux")]
    #[arg(long, value_name = "TABLE", default_value_t = 100)]
    pub route_table: u32,

    /// 启用单进程多 TUN 模式（1 个代理账号对应 1 个独立 TUN 网卡）
    #[arg(long)]
    pub multi_tun: bool,

    /// 多 TUN 模式下的默认网卡名前缀（例如 tun -> tun0, tun1, ...）
    #[arg(long, value_name = "PREFIX", default_value = "tun")]
    pub tun_prefix: String,

    /// 多 TUN 模式下批量创建网卡的并发度上限（避免内核 RTNL 锁风暴）
    #[arg(long, value_name = "NUM", default_value_t = 16)]
    pub tun_start_concurrency: usize,

    /// Name of the tun interface, such as tun0, utun4, etc.
    /// If this option is not provided, the OS will generate a random one.
    #[arg(short, long, value_name = "name", value_parser = validate_tun)]
    #[cfg_attr(unix, arg(conflicts_with = "tun_fd"))]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tun: Option<String>,

    /// File descriptor of the tun interface
    #[cfg(unix)]
    #[arg(long, value_name = "fd", conflicts_with = "tun")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tun_fd: Option<i32>,

    /// Close the received file descriptor on drop (requires --tun-fd).
    #[cfg(unix)]
    #[arg(long, value_name = "BOOL", conflicts_with = "tun", requires = "tun_fd")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub close_fd_on_drop: Option<bool>,

    /// Create a tun interface in a newly created unprivileged namespace
    /// while maintaining proxy connectivity via the global network namespace.
    #[cfg(all(target_os = "linux", feature = "unshare"))]
    #[arg(long)]
    pub unshare: bool,

    /// Create a pidfile of `unshare` process when using `--unshare`.
    #[cfg(all(target_os = "linux", feature = "unshare"))]
    #[arg(long, value_name = "path")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unshare_pidfile: Option<String>,

    /// File descriptor for UNIX datagram socket meant to transfer
    /// network sockets from global namespace to the new one.
    /// See `unshare(1)`, `namespaces(7)`, `sendmsg(2)`, `unix(7)`.
    #[cfg(all(target_os = "linux", feature = "unshare"))]
    #[arg(long, value_name = "fd", hide(true))]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub socket_transfer_fd: Option<i32>,

    /// Specify a command to run with root-like capabilities in the new namespace
    /// when using `--unshare`.
    /// This could be useful to start additional daemons, e.g. `openvpn` instance.
    #[cfg(all(target_os = "linux", feature = "unshare"))]
    #[arg(requires = "unshare")]
    pub admin_command: Vec<std::ffi::OsString>,

    /// IPv6 enabled
    #[arg(short = '6', long)]
    pub ipv6_enabled: bool,

    /// Routing and system setup, which decides whether to setup the routing and system configuration.
    /// This option requires root-like privileges on every platform.
    /// It is very important on Linux, see `capabilities(7)`.
    #[arg(short, long)]
    pub setup: bool,

    /// DNS handling strategy
    #[arg(short, long, value_name = "strategy", value_enum, default_value = "direct")]
    pub dns: ArgDns,

    /// DNS resolver address
    #[arg(long, value_name = "IP", default_value = "8.8.8.8")]
    pub dns_addr: IpAddr,

    /// IP address pool to be used by virtual DNS in CIDR notation.
    #[arg(long, value_name = "CIDR", default_value = "198.18.0.0/15")]
    pub virtual_dns_pool: IpCidr,

    /// IPs used in routing setup which should bypass the tunnel,
    /// in the form of IP or IP/CIDR. Multiple IPs can be specified,
    /// e.g. --bypass 3.4.5.0/24 --bypass 5.6.7.8
    #[arg(short, long, value_name = "IP/CIDR")]
    pub bypass: Vec<IpCidr>,

    /// MTU of the TUN device. Userspace TCP stack uses (MTU - 40) as the
    /// effective MSS for synthesized segments going to the kernel side, so
    /// lower this when the kernel forwards the traffic onwards through a
    /// link with a smaller MTU (e.g. a WireGuard tunnel at 1420) to avoid
    /// having the bigger segments silently dropped.
    #[arg(long, value_name = "bytes", default_value_t = tun::DEFAULT_MTU)]
    pub mtu: u16,

    /// TCP timeout in seconds
    #[arg(long, value_name = "seconds", default_value = "600")]
    pub tcp_timeout: u64,

    /// MSS advertised in the SYN-ACK to the kernel side. By default the userspace
    /// stack sends no MSS option, so the peer OS falls back to its own default
    /// (e.g. 512 on macOS), fragmenting large first segments such as a TLS
    /// ClientHello. Set this to the tunnel's (MTU - 40) to let the peer send big
    /// segments. `None` keeps the previous behaviour (no option advertised).
    #[arg(long, value_name = "bytes")]
    pub tcp_mss: Option<u16>,

    /// UDP timeout in seconds
    #[arg(long, value_name = "seconds", default_value = "10")]
    pub udp_timeout: u64,

    /// Daemonize for unix family or run as Windows service
    #[cfg(feature = "daemonize")]
    #[arg(long)]
    pub daemonize: bool,

    /// Exit immediately when fatal error occurs, useful for running as a service
    #[arg(long)]
    pub exit_on_fatal_error: bool,

    /// Maximum number of sessions to be handled concurrently
    #[arg(long, value_name = "number", default_value = "200")]
    pub max_sessions: usize,

    /// UDP gateway server address, forwards UDP packets via specified TCP server
    #[cfg(feature = "udpgw")]
    #[arg(long, value_name = "IP:PORT")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub udpgw_server: Option<std::net::SocketAddr>,

    /// Max connections for the UDP gateway, default value is 5
    #[cfg(feature = "udpgw")]
    #[arg(long, value_name = "number", requires = "udpgw_server")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub udpgw_connections: Option<usize>,

    /// Keepalive interval in seconds for the UDP gateway, default value is 30
    #[cfg(feature = "udpgw")]
    #[arg(long, value_name = "seconds", requires = "udpgw_server")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub udpgw_keepalive: Option<u64>,

    /// Verbosity level, possible values [off, error, warn, info, debug, trace]
    #[arg(short, long, value_name = "level", default_value = "info")]
    pub verbosity: log::LevelFilter,
}

fn validate_tun(p: &str) -> Result<String> {
    #[cfg(target_os = "macos")]
    if p.len() <= 4 || &p[..4] != "utun" {
        return Err(crate::Error::from("Invalid tun interface name, please use utunX"));
    }
    Ok(p.to_string())
}

impl Default for Args {
    fn default() -> Self {
        #[cfg(target_os = "linux")]
        let setup = false;
        #[cfg(not(target_os = "linux"))]
        let setup = true;
        Args {
            proxy: None,
            routes_file: None,
            ip_pool: None,
            fwmark_base: 1000,
            admin_listen: None,
            admin_token: None,
            proxy_connect_timeout: 10,
            socks_pool_size: 1,
            socks_pool_idle_timeout: 30,
            udp_relay_reuse: true,
            udp_relay_idle_timeout: 60,
            #[cfg(target_os = "linux")]
            tproxy_listen: None,
            #[cfg(target_os = "linux")]
            outbound_mark: 0xff,
            #[cfg(target_os = "linux")]
            route_table: 100,
            multi_tun: false,
            tun_prefix: "tun".to_string(),
            tun_start_concurrency: 16,
            tun: None,
            #[cfg(unix)]
            tun_fd: None,
            #[cfg(unix)]
            close_fd_on_drop: None,
            #[cfg(all(target_os = "linux", feature = "unshare"))]
            unshare: false,
            #[cfg(all(target_os = "linux", feature = "unshare"))]
            unshare_pidfile: None,
            #[cfg(all(target_os = "linux", feature = "unshare"))]
            socket_transfer_fd: None,
            #[cfg(all(target_os = "linux", feature = "unshare"))]
            admin_command: Vec::new(),
            ipv6_enabled: false,
            setup,
            dns: ArgDns::default(),
            dns_addr: "8.8.8.8".parse().unwrap(),
            bypass: vec![],
            mtu: tun::DEFAULT_MTU,
            tcp_timeout: 600,
            tcp_mss: None,
            udp_timeout: 10,
            verbosity: log::LevelFilter::Info,
            virtual_dns_pool: IpCidr::from_str("198.18.0.0/15").unwrap(),
            #[cfg(feature = "daemonize")]
            daemonize: false,
            exit_on_fatal_error: false,
            max_sessions: 200,
            #[cfg(feature = "udpgw")]
            udpgw_server: None,
            #[cfg(feature = "udpgw")]
            udpgw_connections: None,
            #[cfg(feature = "udpgw")]
            udpgw_keepalive: None,
        }
    }
}

impl Args {
    #[allow(clippy::let_and_return)]
    pub fn parse_args() -> Self {
        let args = <Self as ::clap::Parser>::parse();
        if let Err(msg) = args.validate() {
            eprintln!("{msg}");
            std::process::exit(-1);
        }
        args
    }

    /// 校验命令行参数组合是否合法
    pub fn validate(&self) -> std::result::Result<(), String> {
        self.validate_runtime()?;
        #[cfg(target_os = "linux")]
        if self.multi_tun && self.tproxy_listen.is_some() {
            return Err("Arguments '--multi-tun' and '--tproxy-listen' cannot be used together.".to_string());
        }
        if self.multi_tun {
            if self.routes_file.is_none() && self.admin_listen.is_none() {
                return Err("Missing required argument, '--multi-tun' requires '--routes-file' or '--admin-listen'.".to_string());
            }
            if self.tun_prefix.is_empty() || self.tun_prefix.len() > 10 {
                return Err("Invalid '--tun-prefix': length must be between 1 and 10 bytes (Linux IFNAMSIZ limit).".to_string());
            }
            if self.tun_start_concurrency == 0 {
                return Err("Invalid '--tun-start-concurrency': must be >= 1.".to_string());
            }
        } else if self.proxy.is_none() && self.routes_file.is_none() {
            return Err("Missing required argument, either '--proxy' or '--routes-file' must be provided.".to_string());
        }
        #[cfg(target_os = "linux")]
        if !self.setup && self.tun.is_none() && self.tun_fd.is_none() && self.tproxy_listen.is_none() && !self.multi_tun {
            return Err("Missing required argument, '--tun' must present when '--setup' is not used.".to_string());
        }
        Ok(())
    }

    /// Validation shared by the CLI and library entry points. Does not require
    /// a TUN name, since run() can be supplied an already open device.
    pub(crate) fn validate_runtime(&self) -> std::result::Result<(), String> {
        crate::router::validate_allocation_config(self.ip_pool, self.fwmark_base).map_err(|e| e.to_string())?;
        if self.socks_pool_size > 32
            || self.proxy_connect_timeout == 0
            || self.max_sessions == 0
            || self.udp_timeout == 0
            || self.tcp_timeout == 0
        {
            return Err("pool size must be <= 32; connect/UDP timeout and max sessions must be > 0".into());
        }
        if self
            .admin_token
            .as_ref()
            .is_some_and(|token| token.is_empty() || token.bytes().any(|b| b.is_ascii_whitespace() || b.is_ascii_control()))
        {
            return Err("admin token must be a nonempty HTTP bearer token".into());
        }
        if self.admin_listen.is_some_and(|addr| !addr.ip().is_loopback()) && self.admin_token.is_none() {
            return Err("non-loopback Admin API requires --admin-token or TUN2PROXY_ADMIN_TOKEN".into());
        }
        #[cfg(target_os = "linux")]
        {
            crate::route_setup::validate_route_table(self.route_table).map_err(|e| e.to_string())?;
            if crate::route_setup::is_multi_proxy_mode(self) && self.outbound_mark == 0 {
                return Err("multi-proxy mode requires a nonzero outbound mark".into());
            }
            if self.tproxy_listen.is_some()
                && (self.multi_tun || self.ipv6_enabled || self.ip_pool.is_some_and(|pool| matches!(pool, IpCidr::V6(_))))
            {
                return Err("TPROXY supports IPv4 only and conflicts with multi-TUN".into());
            }
            if self.tproxy_listen.is_some_and(|addr| addr.is_ipv6()) || (self.tproxy_listen.is_some() && self.dns != ArgDns::Direct) {
                return Err("TPROXY requires an IPv4 listener and direct DNS strategy".into());
            }
            if self.tproxy_listen.is_some() && self.outbound_mark == 1 {
                return Err("TPROXY intercept mark 1 must differ from outbound mark".into());
            }
            if self.setup && crate::route_setup::is_multi_proxy_mode(self) && self.ip_pool.is_none() && !self.multi_tun {
                return Err("multi-proxy --setup requires --ip-pool".into());
            }
            #[cfg(feature = "unshare")]
            if (self.unshare || self.socket_transfer_fd.is_some()) && (self.multi_tun || self.tproxy_listen.is_some()) {
                return Err("multi-TUN/TPROXY do not support namespace socket transfer".into());
            }
            if self.multi_tun {
                if self.ip_pool.is_some_and(|pool| matches!(pool, IpCidr::V6(_))) {
                    return Err("multi-TUN currently supports IPv4 source pools only".into());
                }
                crate::router::validate_tun_name(&format!("{}0", self.tun_prefix)).map_err(|e| e.to_string())?;
                if !(1..=256).contains(&self.tun_start_concurrency) {
                    return Err("TUN startup concurrency must be between 1 and 256".into());
                }
            }
        }
        #[cfg(feature = "udpgw")]
        if self.udpgw_server.is_some() && (crate::route_setup::is_multi_proxy_mode(self)) {
            return Err("UDPGW with multi-proxy routing is not supported; use SOCKS5 UDP".into());
        }
        Ok(())
    }

    pub(crate) fn connect_timeout(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.proxy_connect_timeout)
    }

    pub(crate) fn socket_mark(&self) -> Option<u32> {
        #[cfg(target_os = "linux")]
        if crate::route_setup::is_multi_proxy_mode(self) {
            return Some(self.outbound_mark);
        }
        None
    }

    pub fn proxy(&mut self, proxy: ProxyParameters) -> &mut Self {
        self.proxy = Some(proxy);
        self
    }

    pub fn dns(&mut self, dns: ArgDns) -> &mut Self {
        self.dns = dns;
        self
    }

    #[cfg(feature = "udpgw")]
    pub fn udpgw_server(&mut self, udpgw: std::net::SocketAddr) -> &mut Self {
        self.udpgw_server = Some(udpgw);
        self
    }

    #[cfg(feature = "udpgw")]
    pub fn udpgw_connections(&mut self, udpgw_connections: usize) -> &mut Self {
        self.udpgw_connections = Some(udpgw_connections);
        self
    }

    #[cfg(unix)]
    pub fn tun_fd(&mut self, tun_fd: Option<i32>) -> &mut Self {
        self.tun_fd = tun_fd;
        self
    }

    #[cfg(unix)]
    pub fn close_fd_on_drop(&mut self, close_fd_on_drop: bool) -> &mut Self {
        self.close_fd_on_drop = Some(close_fd_on_drop);
        self
    }

    pub fn verbosity(&mut self, verbosity: log::LevelFilter) -> &mut Self {
        self.verbosity = verbosity;
        self
    }

    pub fn tun(&mut self, tun: String) -> &mut Self {
        self.tun = Some(tun);
        self
    }

    pub fn dns_addr(&mut self, dns_addr: IpAddr) -> &mut Self {
        self.dns_addr = dns_addr;
        self
    }

    pub fn bypass(&mut self, bypass: IpCidr) -> &mut Self {
        self.bypass.push(bypass);
        self
    }

    pub fn ipv6_enabled(&mut self, ipv6_enabled: bool) -> &mut Self {
        self.ipv6_enabled = ipv6_enabled;
        self
    }

    pub fn setup(&mut self, setup: bool) -> &mut Self {
        self.setup = setup;
        self
    }
}

/// DNS query handling strategy
/// - Virtual: Use a virtual DNS server to handle DNS queries, also known as Fake-IP mode
/// - OverTcp: Use TCP to send DNS queries to the DNS server
/// - Direct: Do not handle DNS by relying on DNS server bypassing
#[repr(C)]
#[derive(Default, Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, clap::ValueEnum, serde::Serialize, serde::Deserialize)]
pub enum ArgDns {
    Virtual = 0,
    OverTcp,
    #[default]
    Direct,
}

#[cfg(target_os = "android")]
impl TryFrom<jni::sys::jint> for ArgDns {
    type Error = crate::Error;
    fn try_from(value: jni::sys::jint) -> Result<Self> {
        match value {
            0 => Ok(ArgDns::Virtual),
            1 => Ok(ArgDns::OverTcp),
            2 => Ok(ArgDns::Direct),
            _ => Err(crate::Error::from("Invalid DNS strategy")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn test_parse_single_proxy_compat() {
        let args = Args::try_parse_from(["tun2proxy", "--proxy", "socks5://127.0.0.1:1080", "--setup"]).unwrap();
        assert!(args.proxy.is_some());
        assert!(args.routes_file.is_none());
        assert_eq!(args.fwmark_base, 1000);
        assert_eq!(args.socks_pool_size, 1);
        assert_eq!(args.socks_pool_idle_timeout, 30);
        assert!(args.udp_relay_reuse);
        assert_eq!(args.udp_relay_idle_timeout, 60);
        assert!(args.validate().is_ok());
    }

    #[test]
    fn test_parse_multi_proxy_args() {
        let args = Args::try_parse_from([
            "tun2proxy",
            "--routes-file",
            "proxies.txt",
            "--ip-pool",
            "10.128.0.0/23",
            "--fwmark-base",
            "2000",
            "--admin-listen",
            "127.0.0.1:9090",
            "--socks-pool-size",
            "4",
            "--socks-pool-idle-timeout",
            "45",
            "--udp-relay-reuse=false",
            "--udp-relay-idle-timeout",
            "120",
            "--setup",
        ])
        .unwrap();
        assert!(args.proxy.is_none());
        assert_eq!(args.routes_file, Some(std::path::PathBuf::from("proxies.txt")));
        assert_eq!(args.ip_pool, Some(IpCidr::from_str("10.128.0.0/23").unwrap()));
        assert_eq!(args.fwmark_base, 2000);
        assert_eq!(args.admin_listen, Some("127.0.0.1:9090".parse().unwrap()));
        assert_eq!(args.socks_pool_size, 4);
        assert_eq!(args.socks_pool_idle_timeout, 45);
        assert!(!args.udp_relay_reuse);
        assert_eq!(args.udp_relay_idle_timeout, 120);
        assert!(args.validate().is_ok());
    }

    #[test]
    fn test_validate_requires_proxy_or_routes_file() {
        let args = Args::try_parse_from(["tun2proxy", "--setup"]).unwrap();
        assert!(args.validate().is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_parse_route_table_arg() {
        let default_args = Args::try_parse_from(["tun2proxy", "--routes-file", "proxies.txt", "--setup"]).unwrap();
        assert_eq!(default_args.route_table, 100);

        let custom_args = Args::try_parse_from(["tun2proxy", "--routes-file", "proxies.txt", "--route-table", "200", "--setup"]).unwrap();
        assert_eq!(custom_args.route_table, 200);
    }

    #[test]
    fn test_parse_multi_tun_args() {
        let args = Args::try_parse_from([
            "tun2proxy",
            "--multi-tun",
            "--tun-prefix",
            "game",
            "--tun-start-concurrency",
            "32",
            "--routes-file",
            "proxies.txt",
            "--ip-pool",
            "10.128.0.0/23",
        ])
        .unwrap();
        assert!(args.multi_tun);
        assert_eq!(args.tun_prefix, "game");
        assert_eq!(args.tun_start_concurrency, 32);
        assert!(args.validate().is_ok());

        // 仅提供 --multi-tun 和 --admin-listen 也合法（支持空启动后 API 动态创建 TUN）
        let api_only = Args::try_parse_from([
            "tun2proxy",
            "--multi-tun",
            "--admin-listen",
            "127.0.0.1:9090",
            "--ip-pool",
            "10.128.0.0/23",
        ])
        .unwrap();
        assert!(api_only.validate().is_ok());

        // 前缀超长应拒绝
        let bad_prefix = Args::try_parse_from([
            "tun2proxy",
            "--multi-tun",
            "--tun-prefix",
            "verylongprefix",
            "--routes-file",
            "proxies.txt",
        ])
        .unwrap();
        assert!(bad_prefix.validate().is_err());

        // 并发度为 0 应拒绝
        let bad_conc = Args::try_parse_from([
            "tun2proxy",
            "--multi-tun",
            "--tun-start-concurrency",
            "0",
            "--routes-file",
            "proxies.txt",
        ])
        .unwrap();
        assert!(bad_conc.validate().is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_multi_tun_conflicts_with_tproxy() {
        let args = Args::try_parse_from([
            "tun2proxy",
            "--multi-tun",
            "--tproxy-listen",
            "127.0.0.1:12345",
            "--routes-file",
            "proxies.txt",
        ])
        .unwrap();
        assert!(args.validate().is_err());
    }
}
