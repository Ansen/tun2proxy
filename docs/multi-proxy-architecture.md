# 多代理架构与运行说明

本文描述当前实现和验收方法。单进程可加载多条代理映射，但“支持 500 条配置”不代表已经验证了 500 条真实代理的吞吐、延迟或长期稳定性。生产容量以相同硬件上的实际压测为准。

最新的代码修复范围及剩余上线阻断见 [2026-12-16 修复记录](production-fixes-2026-12-16.md)；旧审查记录不是当前上线批准。

## 支持范围

| 模式 | 分流依据 | TCP | UDP | 自动路由 | 状态 |
| --- | --- | --- | --- | --- | --- |
| 单代理 | `--proxy` | HTTP / SOCKS4 / SOCKS5 / direct | SOCKS5 / direct / 可选 UDPGW | 保留上游单代理 `--setup` 行为 | 兼容入口 |
| 单 TUN 多代理 | 原始源 IP | HTTP / SOCKS4 / SOCKS5 / direct | SOCKS5 / direct | Linux，必须指定 IP 池 | 主要交付路径，需要业务压测 |
| 多 TUN | 每个 TUN 固定一条上游 | 同上 | 同上 | Linux，每个接口独立表 | 适合必须绑定独立接口的集成；需要单独验收 |
| TPROXY | 原始源 IPv4 | HTTP / SOCKS4 / SOCKS5 / direct | SOCKS5 / direct | Linux，nftables 由外部管理 | 实验性（未获生产批准：透明 UDP 回包待重构并在真 `nft_tproxy` 内核验收） |

TPROXY 的入站 fwmark 用于内核引流；程序按原始源 IP 选择上游。accepted Socket 的 `SO_MARK` 不被当作原 skb 的标记。TPROXY 不支持 Virtual DNS、DNS over TCP、IPv6 或 namespace socket transfer；多 TUN 不支持 IPv6 源 IP 和 namespace socket transfer。多代理不支持共用单代理 UDPGW 连接池，这些组合会被拒绝。

`--admin-listen` 单独用于管理已有单代理时，不改变该单代理的路由模式。使用 `--proxy --setup` 仍然采用上游的全机流量配置方式；需要仅处理业务 IP 池时，应采用 `--routes-file --ip-pool` 多代理方式。

## 会话与热更新

数据面每条新会话只选择一次 `ResolvedUpstream`，其 handler、TCP pool 和 UDP 配置来自同一快照。配置更新不会把同一会话的 handler 和连接池拼接到不同代理上。

控制面在互斥锁中克隆候选分配器、解析配置和建立候选路由表；全部成功后提交分配器并发布 `ArcSwap` 快照。无效 URL、DNS 失败、重复条目、池满和取消不会改变旧有效状态。默认一条代理 URL 对应一个源 IP，POST 同一 URL 是幂等操作；同一 URL 绑定不同 IP 会报错。密码变更后的 URL 是不同的代理身份。

文件热重载采用以下稳定身份：显式 `src_ip` 优先，其次显式 `tun_name`，未指定两者时按代理 URL 保留映射。未变化节点保留原 `Arc` 和热态资源。更换上游并保留源 IP/网卡时发送 Updated 事件；多 TUN 原地替换上游，不删除网卡。要在换密码、换出口时保留自动分配的 IP，应把该 IP 写回配置或使用 PUT。

删除路由后，单 TUN 已建立的连接继续使用旧上游，新连接不再匹配该路由；多 TUN 删除会关闭该接口及其会话。地址回收到池中后可再次分配，调用方应先停止旧客户端使用该地址，再删除或重新分配。修改磁盘配置会覆盖 API 的临时变更；API 不自动写回配置文件。

## TCP 与 UDP 的延迟和资源策略

- TCP 出站启用 `TCP_NODELAY`。普通 SOCKS5 凭据支持懒加载 Hello/Auth 预握手池，池命中时仅发送 CONNECT；池空时仍需要完整连接和握手，不能按热态延迟计算冷启动。
- `+info` TCP 凭据使用原会话认证路径，不进入预握手池。UDP 在各自 association 中生成 `username|udp|src_ip|src_port`，不会把字面 `+info` 发给上游。
- **每条独立 UDP 流拥有独立的控制 TCP 和上游 UDP 端点**。TUN UDP 统一复用 `handle_udp_associate_session`，直接使用栈上固定缓冲 `[u8; 4352]`（超长包回退堆缓冲），已移除冗余的 `SharedUdpRelay` / `PooledBuf` 每包 `Mutex` 缓冲池；`--udp-relay-reuse` 与 `--udp-relay-idle-timeout` 保留为兼容参数。
- UDP Socket 连接到协商的 relay，内核过滤其他发包者；不支持的 SOCKS5 UDP 分片被丢弃，并监控控制 TCP 断开以立即回收会话。Virtual DNS 的真实 IP/域名回包恢复到原虚拟目标地址。
- `--proxy-connect-timeout` 限制代理地址解析、TCP 连接和握手等待。TCP 转发与 TPROXY 共享 `copy_bidirectional_with_idle`，空闲超时同时覆盖上游半开与静默断连。UDP/TCP 会话限额由所有 TUN/TPROXY 会话共同遵守。TPROXY 首包进入有界会话队列，单个坏上游不会阻塞全局 UDP 接收循环。
- UDP 会话退出或被取消时关闭控制连接和收包任务；TPROXY 会话表同时回收。空闲回收后的下次发包需要重新握手，没有冷态“0 RTT”保证。

## Linux 单 TUN 多代理

将客户端源地址安排在 IP 池中，本地进程可以绑定这些 AnyIP 地址。若实际流量来自远端客户端，必须另外验证返回路由和本地 AnyIP 对返回路径的影响；下面示例针对本地绑定源 IP 的应用。

```bash
sudo ./target/release/tun2proxy-bin \
  --tun tun0 --setup --route-table 100 \
  --routes-file /etc/tun2proxy/routes.json \
  --ip-pool 10.128.0.0/23 \
  --admin-listen 127.0.0.1:9090 \
  --proxy-connect-timeout 10 \
  --socks-pool-size 1 --socks-pool-idle-timeout 30 \
  --udp-relay-reuse true --udp-relay-idle-timeout 60 \
  --tcp-timeout 600 --udp-timeout 120 \
  --max-sessions 10000
```

`10000` 是示例限额，不是经压测得出的容量。根据业务负载设置进程 FD 限额和 socket 缓冲；不要直接全局套用高缓存配置后宣称延迟一定改善。

`--setup` 只在指定表中添加 TUN 默认路由，添加源地址策略及源地址限定的 outbound-mark bypass 规则，并配置本地 AnyIP。表号 0、253、254、255、溢出范围以及与其他实例冲突的表均被拒绝。已有 TUN 由外部负责地址、MTU 和 up 状态，程序不会重新配置它以免内核刷新既有路由。已有表中的不同路由不被 replace 覆盖；等价的外部规则可以采用，但退出不删除它们。守卫只清理本实例成功创建的规则；setup/cleanup 按网络命名空间串行化，表使用跨进程文件锁。

这些守卫只处理正常退出、错误返回和 Rust 取消的清理。SIGKILL、断电或系统崩溃不能运行 Drop，运维仍应检查残留规则。root 运行时表锁文件位于 `/run/tun2proxy/`（权限 `0700`），非 root 的 `unshare` 测试环境回退至临时目录，用网络命名空间 inode 与表号区分实例。同一网络命名空间内的实例需使用一致的运行用户和锁目录；容器共享 host 网络时也必须共享锁目录。不要在实例运行中清理这些锁文件。

省略 `--setup` 时由外部维护路由，可采用以下示例，并先检查冲突：

```bash
ip route add local 10.128.0.0/23 dev lo
ip route add default dev tun0 table 100
ip rule add from 10.128.0.0/23 fwmark 255 lookup main pref 100
ip rule add from 10.128.0.0/23 lookup 100 pref 200
```

## 多 TUN

```bash
sudo ./target/release/tun2proxy-bin \
  --multi-tun --tun-prefix game --tun-start-concurrency 16 \
  --setup --route-table 1000 \
  --routes-file /etc/tun2proxy/routes.json --ip-pool 10.128.0.0/23 \
  --admin-listen 127.0.0.1:9090 --max-sessions 10000
```

每个接口配置独立 `/32` 地址，根据稳定 slot 选择独立策略表，跨过保留表并检查编号溢出。创建失败和运行中任务退出会更新 `failed_tuns`，使 `/ready` 返回 503；PUT/配置更新可重新尝试此前失败的接口。需要准备足够的接口、FD 和内核资源，并测试批量创建和退出的时间。

## TPROXY

这是转发远端 IPv4 客户端的示例。必须配置返回客户端的主路由；**TPROXY 自动配置不添加 AnyIP**，避免把返回远端客户端的包送入本地回环。

```nft
 table inet tun2proxy_tproxy {
   chain prerouting {
     type filter hook prerouting priority mangle; policy accept;
     meta mark 255 return
     iifname "clients0" ip saddr 10.128.0.0/23 meta l4proto { tcp, udp } \
       tproxy ip to :12345 meta mark set 1 accept
   }
 }
```

```bash
sudo ./target/release/tun2proxy-bin \
  --tproxy-listen 0.0.0.0:12345 --setup --route-table 101 \
  --routes-file /etc/tun2proxy/routes.json --ip-pool 10.128.0.0/23 \
  --admin-listen 127.0.0.1:9090 --proxy-connect-timeout 10 \
  --udp-timeout 120 --max-sessions 10000
```

自动添加 `from <pool> fwmark 1 lookup 101 pref 150` 和 `local default dev lo table 101`。nftables 由运维部署及清理；不要覆盖其他服务的截获表/标记。监听和透明回包需要 Linux 网络 capability。TCP 池大小 0、UDP reuse=false 不会让另一协议失去路由匹配；HTTP/SOCKS4 的 UDP 本身不受支持。

## 配置文件

```json
[
  {"src_ip":"10.128.0.1", "proxy":"socks5://user1:pass1@203.0.113.10:1080"},
  {"src_ip":"10.128.0.2", "fwmark":1001, "proxy":"socks5://user2:pass2@203.0.113.11:1080"}
]
```

纯文本也支持 `proxy`、`src_ip proxy`、`src_ip fwmark proxy` 和 `tun_name proxy`；单列需要 IP 池自动分配。JSON 支持 URL 数组、对象数组，以及 `{"default":"...", "routes":[...]}`。显式源 IP 必须属于配置的池；一个文件只能有一个默认路由，重复 URL/IP/网卡名会报错。IP 池最多包含 65536 个地址；fwmark 基值和范围必须有效且不与出站标记冲突。

JSON 顶层、路由条目及 Admin POST/PUT 请求拒绝未知字段。JSON 包装对象必须显式包含 `routes`，即使只设置 `default` 也要带 `"routes":[]`。空文件、仅空白/注释的文本和 `{}` 都是错误；文件重载失败保留旧路由与 IPAM。删除全部路由需明确提交 `[]` 或 `{"routes":[]}`。建议先写临时文件，再原子替换配置文件，避免重载读取到半份文件。

IPv4 `/23` 有 510 个可分配主机地址，跳过整个网段的首尾地址。IPv6 大池不会截断为看似成功的部分分配，而是报错。网卡名不能是 `.`/`..`、空白、斜杠或超过 15 字节的名称。

## UDP、Virtual DNS 与 daemon 边界

TUN UDP 回包采用不分片的原子数据报策略：IPv4 最大载荷为 `MTU - 28`，IPv6 为 `MTU - 48`。超限在写入协议栈之前报错并结束该会话，不截断、不拆成多个 UDP 数据报；尚未实现 IP 分片或 ICMP Packet Too Big 反馈。MTU 1500 下分别允许 1472/1452 字节，游戏或隧道业务应据此配置自身载荷。增大 TUN MTU 需要同时验证真实后续链路，不能当作所有超大 UDP 的通用解法。

UDP 收包缓冲覆盖普通 IPv4/IPv6 数据报大小，避免原先的 4096 字节截断。缓冲按会话分配，内存预算需计入每条转发会话最多两个 64 KiB 缓冲以及协议栈/代理队列；这不意味着协议栈已具备完整过载保护。

Virtual DNS 使用配置 CIDR 的完整首尾范围，包括 `/32` 和 `/128` 单地址池。池耗尽或达到 65536 条映射上限时返回错误，绝不覆盖活跃映射；过期映射可回收。此容量是地址映射数量限制，不是整个协议栈的内存上限。

生产优先由 systemd/容器管理前台进程和日志。Unix `--daemonize` 改为在独占的 `/tmp/tun2proxy-<启动进程 PID>/` 下新建 `stdout.log` 和 `stderr.log`，启动前打印目录位置；目录权限 0700、文件权限 0600。目录或文件已存在（含符号链接）则拒绝启动，不覆盖旧日志。使用绝对配置路径；目录保留便于排障，确认对应进程已退出后再按需清理。

## Admin API 与重载

回环地址可用于受信本机管理；其他监听地址必须配置 Bearer Token。HTTP 本身不提供加密，跨机器管理应在受保护网络或 TLS 反向代理之后使用。令牌可通过环境变量 `TUN2PROXY_ADMIN_TOKEN` 设置，或使用 `--admin-token`；不写入 Args 的 JSON 输出。

| 接口 | 用途 |
| --- | --- |
| GET `/health` | 进程管理面存活，不代表代理出口可达 |
| GET `/ready` | 数据面已启动且多 TUN 无失败；未就绪返回 503，不主动探测上游 |
| GET `/routes` | 脱敏的映射列表 |
| GET `/stats` | IPAM、路由数量和多 TUN 状态 |
| POST `/routes` | 单条或批量幂等新增；失败整体保留旧状态 |
| PUT `/routes` | 根据源 IP 更换上游；原地改网卡名被拒绝 |
| DELETE `/routes?src_ip=...` | 删除源 IP 映射 |
| DELETE `/routes?proxy=...` | 按 URL 删除；脱敏 URL 有歧义时必须指定 IP |
| POST `/reload` | 从磁盘文件重新构建映射 |

配置 Token 时上述接口均要求 `Authorization: Bearer <token>`。API 最大 64 个并发连接，请求头最大 64KiB、请求体最大 1MiB；读取期限 5s、完整请求期限 30s，拒绝重复 Content-Length、chunked 和不完整请求体。

Unix 文件热重载使用 SIGHUP；SIGINT/SIGTERM 用于退出。失败重载保留旧配置。日志中查看 kept/updated/added/removed；API 修改如需重启后保留，调用方需同步持久化文件。

## 构建与验收

```bash
cargo test --locked --all-features
cargo check --locked --no-default-features
cargo check --locked --no-default-features --features udpgw
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo fmt --all -- --check
cargo build --locked --bin tun2proxy-bin
python3 tests/netns_regression.py
# 需要 nft_tproxy 支持：
python3 tests/netns_regression.py --with-tproxy
```

网络回归脚本在独立命名空间中使用本地 mock 代理，验证真实 TUN 会话隔离、源 IP 分流、Virtual DNS、+info、SIGHUP 长连接、路由所有权；可选 TPROXY 测试使用 veth 连接第二个客户端命名空间。禁止绕过脚本的命名空间检查直接在宿主机运行内部模式。CI 若禁用普通用户命名空间，可由 `sudo unshare --net ... --inside` 运行。

Docker 的 Alpine 和 Ubuntu 镜像安装 iproute2；为兼容发布脚本，默认 target 仍叫 `tun2proxy-scratch`，但它现在继承 Alpine，并非 OS-less 镜像。所有镜像的 `--setup` 权限、挂载、路由清理仍须实际运行验证。

上线前补充真实代理规模下的冷热首包、RTT P50/P95/P99、jitter、丢包、CPU/RSS/FD/task 及资源回收数据；与旧容器方案同机对照，并做 24–72 小时持续流量和故障注入。源码回归通过不能替代容量验收。回滚先撤销本业务的截获规则，恢复经过演练的旧代理路径，再停止新进程；只有实演后才能给出恢复时间承诺。
