# 上线准备审查与修复记录（2026-12-04）

> 历史记录：下文保留当时的结论、问题编号与旧行号，不代表当前生产就绪状态。2026-12-16 的复审又发现配置误清空、UDP 数据报拆分、TPROXY 反压、Virtual DNS 地址越界和 daemon 日志安全问题。当前修复范围、验证命令与未完成事项见 [2026-12-16 修复记录](production-fixes-2026-12-16.md)。

修复后结论：本次发现的核心代码缺陷已修复，并加入可重复的回归检查。单 TUN 与多 TUN 已通过实际转发验证，可以进入受控联调和业务压测；尚不能据此直接认定满足生产容量和长期稳定性要求。TPROXY 的实际 nftables 链路和 Docker 运行环境仍需在支持的部署环境验收。下文的审查问题与旧行号记录修复前状态，当前实现见多代理运行说明。

本次审查针对本地工作区，基线提交为 `0429101`，包含尚未提交的二开代码。排除换行符差异后，已有文件的实质改动集中于 `Cargo.toml`、`src/args.rs`、`src/general_api.rs`、`src/lib.rs`，另有六个新模块和架构文档。审查覆盖上述改动、上游 SOCKS/HTTP 与 DNS 接口、CI、Dockerfile 和现有测试。最初审查只增加本记录；随后应用户要求进行了代码修复。原始审查内容保留为修复依据，结果记录在下节。

验证环境：Rust/Cargo 1.100.1，Linux 5.15.153.1 WSL2。网络复现使用 `unshare --user --map-root-user --net` 创建独立网络命名空间，未修改宿主机路由。验证对象是本次重新构建的 debug 二进制；没有获得生产机器上的性能数据。

## 修复结果

| 范围 | 已完成的改动与验证 |
| --- | --- |
| R1 / R5 / R6 | 每条 UDP 流独立 association；移除目标广播索引；连接协商的 relay；检查分片；恢复 Virtual DNS 地址；取消时 RAII 关闭控制连接与任务。mock 回归及真实 TUN 会话隔离/域名转发已通过 |
| R2 | 候选 IPAM 与路由表统一提交；失败 reload/PUT/batch 不改旧状态；拒绝重复 URL 绑定与索引冲突；同 IP/网卡文件更新发 Updated，保留旧连接 |
| R3 / R4 | 拒绝保留/溢出表，冲突表不覆盖；仅清理本实例创建的规则；网络命名空间和表锁；已有网卡不重新配置。真实保留表、冲突表、外部规则采用/退出测试已通过 |
| R7 / 非特权兼容 | TCP +info 绕过池，UDP 按流展开源信息；单代理及仅开启 Admin 时不强制 SO_MARK。普通用户本地 TCP/UDP 回归与真实 TUN +info 已通过 |
| R8 | TPROXY 使用独立有界会话队列、统一会话限额和 JoinSet；握手与会话期限；UDP 表取消/空闲回收；关闭池不影响另一协议。TCP early data/半关闭、UDP 坏上游隔离/回收、取消 ABA 回归已通过 |
| 信号 | Unix 文件模式 SIGHUP 只重载；SIGINT/SIGTERM 退出，无文件模式保留优雅 SIGHUP 退出。修复 ctrlc2 termination 与 SIGHUP 的冲突，真实长连接重载已通过 |
| 管理面 | 非回环监听要求 Token，全部接口可 Bearer 认证；请求大小/期限/64 并发限制；严格 framing；绑定失败阻止启动；/ready 区分数据面就绪，多 TUN 任务退出更新失败状态 |
| 构建与发布 | Linux process feature 不再依赖 unshare；ctrlc2 按 feature/平台启用；CI 实际执行 Rust 测试和 Linux 网络回归；Alpine/Ubuntu 镜像安装 iproute2，默认 target 继承 Alpine |
| 文档 | 重写模式支持、独立 UDP 端点、路由所有权、更新/删除语义、鉴权、验收和回滚说明；删除未经测量的 0 RTT/零分配/数千代理性能承诺 |

网络验收使用新构建的 release 二进制，原始记录 `/tmp/tun2proxy-release-netns-results.log`：

```text
PASS: single-TUN UDP isolation, source routing, Virtual DNS, +info, failed PUT and live SIGHUP
PASS: multi-TUN UDP isolation, source routing, Virtual DNS, +info, failed PUT and live SIGHUP
PASS: reserved tables rejected; conflicting and adopted external routing state preserved
```

可复用检查为 `tests/netns_regression.py`，所有网络操作限制在新建命名空间中。本轮功能测试为 62 项（库 57 项、udpgw-server 5 项），全部通过。最终编译检查结果如下；它们验证功能和编译，不代表容量验收。

| 最终检查 | 结果 |
| --- | --- |
| Rust 全 feature 测试 | 62 项通过 |
| rustfmt | 通过 |
| Linux / Windows 全 target、全 feature Clippy（-D warnings） | 通过 |
| 无默认 feature / 仅 udpgw feature 编译 | 通过 |
| release 构建与网络回归 | 最终流水线已通过；单 TUN、多 TUN 与系统路由保留全部通过 |

原始输出位于 `/tmp/tun2proxy-fix-tests.log` 和 `/tmp/tun2proxy-final-*.log`；临时目录可能被清理，关键功能用例已保存在仓库测试文件中。

本机 WSL2 5.15 内核拒绝创建 `nft_tproxy` 规则（No such file or directory），因此 `--with-tproxy` 的内核端到端用例未通过环境准备阶段，不能记作端到端通过。相关会话处理逻辑已经过本地 TCP/UDP 单元回归；应在支持 nft_tproxy 的 Linux 上执行该用例。Docker daemon 不可用，镜像只完成 Dockerfile 修复，尚未运行验收。500+ 真代理的长时间负载、P99/jitter/丢包与故障切换仍需生产规格机器测量。

## 修复前审查验证结果

| 检查 | 结果 | 含义 |
| --- | --- | --- |
| `cargo test --locked --all-features` | 通过：库 44 项，udpgw-server 5 项 | 已有测试覆盖的行为通过 |
| `cargo build --locked --bin tun2proxy-bin` | 通过，有可见性 warning | Linux 默认构建可用 |
| `cargo fmt --all -- --check` | 失败 | 当前无法通过仓库格式门禁 |
| `cargo clippy --locked --all-targets --all-features -- -D warnings` | 失败 | 包括 public 字段暴露 crate-private trait，以及多个 Clippy 错误 |
| `cargo check --locked --no-default-features` | 失败 | `route_setup.rs:279` 使用未启用的 `tokio::process` |
| `cargo check --locked --target x86_64-pc-windows-gnu --all-features` | 通过，有可见性 warning | 仅证明 Windows 交叉编译检查通过 |
| 8 个审查复现断言 | 全部失败，均触发所检查的缺陷 | 见下文，不等同于已有 49 项测试失败 |
| 独立命名空间中的实际 TUN UDP 转发 | 复现串包 | A 客户端收到 B 客户端的回包 |
| 独立命名空间中的 `--route-table 254` | 复现主默认路由覆盖 | 退出后原默认路由未恢复 |
| 独立命名空间中的已有表 100 / AnyIP / ip rule | 复现已有规则被删除 | 程序退出清理了启动前就存在的规则 |

8 个复现断言分别检查：失败 reload 保留 IPAM、失败 PUT 保留原 URL 分配、相同 URL 更换源 IP 后状态一致、拒绝主路由表、同目标 UDP 客户端隔离、拒绝非 relay 发包者、Virtual DNS UDP 回包匹配、`+info` 凭据处理。复现使用项目实际 `ProxyRouter`；连接池复现通过 `#[path]` 直接加载当前 `src/socks_pool.rs`，本地 mock SOCKS5 服务端完成真实 TCP/UDP 握手。

复现代码和原始结果保存在临时目录 `/tmp/tun2proxy-review-nrp8hqdb`：`src/review.rs`、`probes.log`、`netns_probe.py`、`netns_runtime.log`、`route_guard_probe.py`。临时目录可能随系统清理消失，关键结果和依据记录于本文。

本机复现命令（Rust 检查预期因缺陷断言失败而返回非零；网络脚本仅在新建的隔离命名空间中运行）：

```bash
CARGO_TARGET_DIR="$PWD/target" cargo test --offline --manifest-path /tmp/tun2proxy-review-nrp8hqdb/Cargo.toml review_ -- --nocapture
unshare --user --map-root-user --net python3 /tmp/tun2proxy-review-nrp8hqdb/netns_probe.py
unshare --user --map-root-user --net python3 /tmp/tun2proxy-review-nrp8hqdb/route_guard_probe.py 254
unshare --user --map-root-user --net python3 /tmp/tun2proxy-review-nrp8hqdb/route_guard_probe.py 100
```

## 修复前发现的阻断问题

### R1 / P1：共享 UDP 丢失客户端隔离，且改变上游看到的客户端端点

依据：`src/socks_pool.rs:445`、`:447`、`:558`、`:661`、`:670`；默认开启来自 `src/args.rs` 的 `udp_relay_reuse = true`。

同一路由仅有一个共享 UDP Socket。回包按远端 `IP:port` 查 `dst_index`，随后遍历该目标对应的所有客户端会话并逐一发送。这会把一个客户端的包复制给同代理下访问相同目标的其他客户端。即使一条代理仅对应一名玩家，同一玩家的多个源端口也可能受影响。

实际 TUN 复现输出：

```text
first A: (b'A', ('203.0.113.1', 27015))
first B: (b'B', ('203.0.113.1', 27015))
BUG: client A received client B response: (b'B', ('203.0.113.1', 27015))
```

此外，两条客户端流到上游都变成同一个 UDP 源端点，远端游戏服务器也无法按原有端点区分客户端。SOCKS5 UDP 回包不携带原客户端会话 ID，因此只修改 HashMap 键或选择“最近客户端”无法解决问题。应为可独立通信的客户端源端点/会话提供独立 UDP association，或者使用双方支持的带会话 ID 的网关协议。

在修复前，TUN 实验可用 `--udp-relay-reuse false` 回到独立会话路径；这只是规避本项，其他阻断仍然存在。TPROXY 当前不能直接采用该规避方式，见 R8。

### R2 / P1：失败热重载、失败 PUT 与同 URL 移动会破坏 IPAM 一致性

依据：`src/router.rs:1029`、`:1047`、`:1068`、`:1084`、`:1245`、`:1260`；分配器中的 `:297`、`:349`、`:393`。

`apply_entries` 发布新路由表之前已释放旧 IP 并修改真实分配器。中途新增 URL 无效、DNS 失败或地址耗尽时，函数返回错误，但旧路由表仍在转发、IPAM 却已变化。两个有效旧路由的复现结果为 `total_routes = 2`、`pool_allocated = 1`。后续自动新增可能占用仍在转发的 IP 并覆盖旧路由。

PUT 同样先替换分配器 URL，解析失败时对已有路由不恢复旧状态。复现：原代理分配 `10.128.0.1`，无效 PUT 返回错误后，再次添加原代理被分配为 `10.128.0.2`。

POST 同一 URL、显式改到另一源 IP 时，分配器释放旧映射，但 `add_routes_batch` 保留旧路由表条目，复现同样得到 `2` 条路由、`1` 条分配。PUT 使用另一已有路由的 URL 也缺少完整的唯一性约束。

应在独立候选状态上解析、校验和分配，全部成功后统一提交分配器与路由快照；失败不改变当前状态。明确一条代理 URL 是否允许绑定多源 IP，并使所有索引服从同一约束。补充失败后继续 CRUD、重复 URL、池耗尽和请求取消的回归测试。

### R3 / P1：未拒绝保留路由表，能够覆盖宿主机默认路由

依据：`src/args.rs:309`、`src/route_setup.rs:120`、`:294`。文档相反承诺见 `docs/multi-proxy-architecture.md:187`。

单 TUN 和 TPROXY 模式直接使用用户提供的 `route_table`，未拒绝 `254/main`、`255/local`、`253/default` 和 `0`。多 TUN 的 `allocate_safe_route_table` 没有保护其他模式，也未完整处理编号溢出。

在独立命名空间中预置主默认路由，再使用 `--route-table 254 --setup`：

```text
before default: default dev oldroute0 scope link
during default: default dev reviewtun0 scope link
after default: <empty>
```

这会切断主机正常出口，退出还会丢失原默认路由。应在任何网络修改之前拒绝保留表、冲突表和溢出的表号，并在库入口再次校验，不能仅依赖 CLI。

### R4 / P1：路由守卫删除预先存在的系统配置，不能安全恢复

依据：`src/route_setup.rs:239`、`:244`、`:245`、`:301`、`:303`、`:312`；单 TUN 独立守卫见 `:405`。

setup 用 `replace` 覆盖已有路由，检测到已存在的规则时不新增；但退出统一删除 AnyIP、source rule 和表默认路由。守卫没有记录规则所有权，也没有备份被覆盖的旧路由。

预先存在 AnyIP、`from 10.128.0.0/29 lookup 100` 和 `default dev oldroute0 table 100` 的复现中，程序改成自己的 TUN，退出后原 source rule、AnyIP 和默认路由全部消失。失败清理的部分分支也会删除原规则；`rule list` 自身失败时还可能遗留已创建的 AnyIP。

应使用独占的表/优先级与可识别的路由归属，拒绝冲突或准确记录旧状态；只清理本实例创建的对象，恢复确实由本实例覆盖的对象。覆盖启动失败、正常退出和同机多个实例，不应依靠 `replace` 加无条件 `del` 实现恢复。

### R5 / P1：共享 UDP 接收不校验发包者

依据：`src/socks_pool.rs:594`、`:596`、`:649`。

Socket 未连接到 relay，`recv_from` 的 `_from` 被忽略。来自任意其他 UDP Socket 的、可解析的 SOCKS5 数据包都会进入回包分发。复现用不同于真正 relay 的本地 Socket，伪造目标地址后成功向客户端接收队列注入负载。

应连接 UDP Socket 到授权 relay 或逐包严格校验来源，并校验 SOCKS5 UDP 分片字段、地址和包边界。

### R6 / P1：Virtual DNS 与共享 UDP 的回包索引不匹配

依据：`src/lib.rs:686`、`:1106`、`src/socks_pool.rs:516`、`:657`、`:663`。

会话注册时索引的是虚拟目标，例如 `198.18.0.2:27015`；发包时将目标替换为域名交给 SOCKS5 服务端解析。服务端回包的真实地址，例如 `203.0.113.2:27015`，不在该索引里，包被丢弃；域名类型回包还会在 `SocketAddr::try_from` 处被丢弃。

复现完成正常 UDP ASSOCIATE 并收到了 mock relay 回包，但客户端接收超时。应结合会话独立的 UDP 端点恢复原虚拟地址对应关系，并验证多个域名解析到同一真实 IP 的情况。

### R7 / P1（兼容功能）：默认连接池破坏 `+info` 认证

依据：`src/socks_pool.rs:235`、`:308`、`:326`、`:361`；原逻辑为 `src/socks.rs:177`。

`supports_prehandshake` 对 `+info` 仅跳过复用和补池，后续仍执行 `prehandshake_socks5`，直接发送原始 `alice+info`。它没有客户端源地址/端口参数，无法生成 README 承诺的 `alice|tcp|src_ip|src_port`。共享 UDP 同样绕过原会话认证。

mock SOCKS5 服务端实际收到 `alice+info`，复现断言失败。应让此类凭据完整走原会话认证路径，并禁止无法承载会话身份的共享中继。兼容该功能前不能宣称原单代理行为“100% 兼容”。

### R8 / P1（TPROXY 模式）：坏上游可阻塞全局 UDP，缺少会话限额和回收

代码审查依据：`src/tproxy.rs:209`、`:229`、`:296`、`:321`；`src/socks_pool.rs:347`、`:355`、`:382`；`src/router.rs:1426`。

全局 UDP 读取循环直接等待 `relay.send_to`，首次发送在其中等待完整 TCP/SOCKS5 握手。新握手路径没有显式超时，服务端接受 TCP 后不回复 Hello 即可让此循环停止处理其他路由的 UDP。`--tcp-timeout` 只配置 TUN 用户态 TCP 栈，没有覆盖这些等待。

TPROXY 的 UDP 会话表和透明回包任务没有独立空闲 TTL；共享 tunnel 60s 回收并不删除会话表。TCP 每次 accept 无上限 spawn，TPROXY 没有应用 `--max-sessions`。

resolver 同时对 `socks_pool` 和 `udp_relay` 使用 `?`：关闭任意一项会导致 TCP/UDP 都无法匹配路由，HTTP/SOCKS4 也无法进入此模式。读取 accepted Socket 的 `SO_MARK` 不等同于读取原入站 skb 的 fwmark，按 mark 分流还需真实内核联调。

本项未做完整 TPROXY 拦截端到端复现。建议生产首版只交付修复后的 TUN 模式；TPROXY 应完成握手超时、异步首包排队、独立限额/TTL、协议和参数校验、真实 nftables 标记测试后再验收。

## 修复前发现的其他交付风险

| 项目 | 依据与影响 | 建议 |
| --- | --- | --- |
| 单代理 Linux 非特权运行回归 | `src/lib.rs:427` 和 `src/socks_pool.rs:79` 默认强制设置 `SO_MARK`，原 README 预创建 TUN 后普通用户运行的路径需要额外 capability；即使 mark 为 0 仍调用 setsockopt | 区分需要标记的多代理模式与传统运行方式，明确权限并做普通用户端到端测试 |
| 热更新时多次加载不同快照 | `src/lib.rs:617` 和 `:624` 分别获取 handler 与 pool；多 TUN 同样先创建 handler 再加载当前上游 | 每条连接一次选择并持有同一 `ResolvedUpstream`，由它生成 handler、pool、relay |
| 文件换代理可能销毁多 TUN | `src/router.rs:1003` 只按 URL 找保留节点；相同 src_ip/tun_name 换 URL 产生 Removed + Added，`src/multi_tun.rs:332` 取消旧实例，而非 PUT 的原地 Updated | 明确源 IP/网卡稳定身份，文件 reload 对等价原地替换发 Updated；补真实长连接测试 |
| Admin 无认证、无读取期限/总并发限制 | `src/admin.rs:50` 任意监听地址，`:71` 每连接 spawn，`:130`、`:148` 无超时；写 API 可直接修改路由 | 若启用，仅限受保护的管理面；增加认证/Unix Socket 访问控制、读写超时、并发和请求限额 |
| 健康检查只能证明 HTTP 在响应 | `src/admin.rs:169` 固定返回 ok；`general_api.rs` 先启动 Admin 后初始化数据面；多 TUN 失败不退出、实例结束未持续监测 | readiness 区分数据面就绪、TUN 失败和上游状态；监测实例退出 |
| UDP 注销并非取消安全 | `src/lib.rs:1113` 注册后，循环内 `?` 可绕过 `:1151` 注销；`:806` abort_all 同样绕过 | 使用会话守卫或集中回收，验证异常 DNS 包、取消、重复五元组和路由删除后的资源水位 |
| 参数边界不足 | IPv4 CIDR 在 `src/router.rs:539` 全量展开，无规模上限；fwmark 使用 saturating_add，最大值冲突时 `:515` 循环可能无法前进 | 限制池大小、检查整数溢出，拒绝与系统截获标记冲突的参数 |
| 多代理 Docker 缺运行时工具 | 新 `route_setup` 执行外部 `ip`；默认 scratch 镜像仅复制 binary、etc、tmp，根本没有 ip；Ubuntu 阶段也没有显式安装 iproute2 | 为多代理镜像提供 iproute2 或改用 netlink，并分别验证各 Docker target |
| 密码脱敏未覆盖错误路径 | `src/router.rs:787` 把原始 URL 写入错误，`:293` 输出既有完整 URL | 对正常结果、解析错误、冲突错误和日志统一脱敏 |

## 修复前文档与测试不能支撑的承诺

1. **“500 至数千代理、极低延迟、替代容器”没有性能验收证据。** `diff_reload_500_proxies_zero_drift` 只是生成 500 个 loopback URL 并验证内存映射，没有承载 500 条真实代理或业务流量。现有 UDP 复用测试仅测同一客户端的两个不同目标，未测多个客户端的相同目标，正好漏掉 R1。
2. **“UDP 0 RTT”只适用于隧道已建立。** 冷启动和空闲回收后仍要 TCP 建连、Hello/Auth、UDP ASSOCIATE；应分别给出冷热首包延迟、命中率和 P95/P99。
3. **“热路径零堆分配、完全无锁”与实现不符。** `src/socks_pool.rs:661` 克隆目标 Vec，每包可能分配；buf pool、sessions、dst_index 和 active_tunnel 都有 Mutex。缓冲归还后 clear，再借用 resize 到 64KiB 会进行大范围清零；每个 relay 最多缓存 128 个这样的缓冲，仅缓存上限约 8MiB/relay。需要分配计数、内存和 PPS 实测，不能直接推导延迟收益。
4. **“绝不影响主路由、幂等退出清理、100% 兼容”有反例。** 对应 R3/R4/R7 和普通用户权限回归。应先修实现，再限定文档适用参数和权限。
5. **多 TUN 的定位自相矛盾。** 架构对比称已放弃且严禁生产启用，后续参数和 4.3.1 又把它作为可启动的兜底方案，应明确支持状态及验收范围。
6. **CI 没有执行 Rust 单元测试。** `.github/workflows/rust.yml:47` 使用 `cargo build --tests`，仅编译测试；应显式运行 `cargo test`，并增加目标 feature 组合。现有 Python 集成测试仅验证单代理外网 IP，未覆盖二开数据面。
7. **回滚步骤没有证明 30 秒内恢复业务。** 删除策略路由后是否能直连、是否恢复旧容器映射取决于客户端拓扑；需要实演并记录。文档推荐单 TUN 命令仍采用 `max-sessions = 200` 默认值，不能作为数万会话的生产配置。

## 修复顺序与上线验收

建议依次完成：R1/R5/R6 的 UDP 端点和回包设计；R2 的事务式配置更新；R3/R4 的系统路由隔离与恢复；R7 与普通用户兼容；构建门禁、管理面保护、取消和会话回收；随后限定首版支持范围并压测。TPROXY 与多 TUN 分别验收，不应把单 TUN 的测试结果沿用到其他模式。

以下为建议门槛，具体吞吐与延迟阈值应由业务 SLO 和生产硬件确定；这些数值不是本次测得的容量：

| 验收项 | 必须满足的条件 |
| --- | --- |
| 会话隔离 | 多客户端/多源端口访问相同游戏目标，不串包；上游看到正确的独立端点 |
| DNS 与协议 | IPv4/需要支持的 IPv6、Direct/Virtual/OverTCP、认证、DNS 改写、分片/边界行为按支持矩阵通过 |
| 更新一致性 | 正常和失败 reload/CRUD 后 IPAM 与路由一致；非法 URL、DNS 超时、池满、重复代理、并发和取消不改变旧有效状态 |
| 系统网络安全 | main/local/default 表不被误写；正常退出/启动失败只清本实例规则，原规则保留；同机多实例互不删除 |
| 故障隔离 | 单上游黑洞、握手不响应、认证失败、UDP 控制断开不拖慢其他路由；握手有期限和并发预算 |
| 资源与取消 | 活跃和空闲后的 RSS、FD、task、UDP session map、缓冲缓存可解释且有上限；反复新增/删除和取消无持续增长 |
| 真实负载 | 500 条及预期最大代理规模、真实并发会话和 PPS 测 CPU/RSS/FD、冷热首包、RTT P50/P95/P99、丢包、jitter，与现有容器方案同环境比较 |
| 稳定性 | 建议 24–72 小时持续流量，期间执行热更新、坏代理注入和退出重启；记录错误率与资源趋势 |
| 发布与回滚 | 所支持平台/feature/Docker target 的构建门禁通过；真实 readiness；演练切回旧业务路径并记录恢复时间 |

Docker daemon 本次不可连接，未执行容器运行验收；没有执行依赖真实外部代理凭据的原 Python 集成测试，也未验证 macOS/iOS/Android 或 Windows 的运行行为。未执行依赖漏洞审计（本机没有 cargo-audit）。这些属于未覆盖项，不据此声称存在漏洞或平台运行失败。

通过现有 49 项测试，说明二开已有可运行的基础实现；已复现的数据面和控制面反例说明它尚未达到生产交付条件。受控试用应限定在隔离网络和测试流量，正式灰度需先修复所采用模式的阻断项，再按上述验收放量。
