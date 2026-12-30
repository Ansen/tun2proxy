# 生产化首轮修复记录（2026-12-16）

## 当前状态

修复对象为基线提交 `0429101` 上的本地未提交工作区，版本号仍为 `0.8.7`；这不是已发布版本，也不是生产验收通过声明。本轮衔接会话 `01a27cfd-18b6-7782-a87c-f5a17cb83dae` 的复审，优先处理已复现的正确性缺陷及 root daemon 日志风险。此前的 [审查记录](release-readiness-review.md) 保留作历史依据。

## 已落实的修复

| 问题 | 当前行为 | 回归覆盖 |
| --- | --- | --- |
| 配置字段拼错清空路由 | 顶层/条目拒绝未知字段；包装对象必须有 `routes`；空文件、空白、注释文本及 `{}` 拒绝加载；仅明确空数组允许删除全部路由 | 保留路由/IPAM、显式清空、Admin POST/PUT 严格字段、真实 TUN 失败重载 |
| UDP 超 MTU 回包被 `write_all` 拆包 | 所有 TUN UDP 路径统一经过数据报封装：按 IPv4/IPv6 MTU 在写入前拒绝超限，仅执行一次写入并检查返回长度；收包不再固定为 4096 字节 | 2000 字节回包在 MTU 1500 下零发包拒绝；双栈 MTU 1500/9000/65535 完整载荷；真实 TUN 共享/独立 UDP 大包及拒绝后健康流 |
| TPROXY 单向反压堵住反向转发 | 两个方向独立读写，共享活动时间与空闲期限；部分写入逐次推进；一侧 EOF 只半关闭对应写端 | 16 MiB 反压、完整载荷、反向标记、半关闭后响应、空闲超时、单向活动续期 |
| Virtual DNS 单地址池越界 | 到末地址后回绕到首地址；完整扫描一圈即明确耗尽；最大 65536 条映射且不驱逐活跃条目；解析不破坏过期顺序 | IPv4/IPv6 单地址及最高地址、小池首尾、耗尽、过期回收、容量和顺序 |
| root daemon 日志跟随符号链接 | 原子创建实例私有目录，日志使用 `create_new`；已有文件/目录/符号链接全部拒绝；权限 0700/0600 | 原文件不截断、符号链接不跟随、目录及文件权限 |
| tag 发布不等待验证 | crate、镜像和二进制发布依赖同一源码的可复用 release checks；crate 另要求真实 `cargo package --locked` 验证；锁文件不再被忽略 | 本地对应 Rust/TUN 命令与工作流结构校验；实际 GitHub Actions 执行仍需远端确认 |

UDP 当前选择的是明确拒绝策略，不是协议栈 IP 分片修复。锁定的 Git `ipstack` 仍存在部分 UDP 写入行为，项目封装在进入该行为前拒绝超限。不要绕过封装直接调用其 `write_all`；未实现分片、PMTU 自动调节或 ICMP 反馈。

## 验证方法

先以仓库回归测试重现配置误清空、单地址池越界、小池耗尽和 TPROXY 反压失败，再应用修复。验证命令：

```bash
cargo fmt --all -- --check
cargo test --locked --offline --all-features
cargo clippy --locked --offline --all-targets --all-features -- -D warnings
cargo check --locked --offline --no-default-features
cargo check --locked --offline --no-default-features --features udpgw
cargo build --locked --offline --bin tun2proxy-bin
python3 tests/netns_regression.py --binary "$PWD/target/debug/tun2proxy-bin"
cargo package --locked --offline --no-verify --allow-dirty
```

网络脚本默认进入新的 user/network namespace，拒绝直接修改宿主机网络；要求 Linux 支持 user namespace、TUN 及 iproute2。带 `--with-tproxy` 的完整内核验收需支持 nftables TPROXY 的独立环境，不用普通 TUN 或复制函数测试替代。

本轮本地验证结果（Rust/Cargo 1.100.1，Linux WSL2）：

- 78 项 Rust 测试全部通过（库 71 项、主二进制 2 项、UDPGW 服务端 5 项）；Clippy、格式检查、两种非默认 feature 编译和主二进制构建通过。
- 新 user/network namespace 中，单 TUN、多 TUN 的源 IP 分流、UDP 隔离、Virtual DNS、失败 PUT/配置重载和存量 TCP 的 SIGHUP 回归通过；没有修改宿主机路由。
- 共享与独立 UDP 模式下，8000 字节载荷在 MTU 9000 下完整回传，MTU 1500 边界回包完整，超限回包不产生部分数据报，之后的新健康会话仍可转发；保留表/外部路由所有权回归通过。
- `cargo package --locked --offline --no-verify --allow-dirty` 仍失败，确认为 `ipstack` 缺少版本要求；不是把打包失败当作测试通过。没有在本轮运行实际 GitHub Actions、完整内核 TPROXY 或 Docker 验收。

## 未完成的上线闭环

- **crates.io 发布仍阻断**：`ipstack` 仅指定 Git revision，没有可验证的 crates.io 版本要求。不能随意加版本或换回旧版掩盖问题；需上游发布包含项目所依赖修复的版本，或正式维护可发布的协议栈分支，再从打包产物重新编译和回归。当前 crate 发布门禁会明确失败，镜像/二进制的验证门禁不依赖此打包步骤。
- **协议栈过载保护**：`ipstack` 内部仍有无界队列，应用 `max_sessions` 和 DNS 映射容量不构成全链路字节预算；还需入口准入、队列/字节限额、丢包指标及压测。
- **多 TUN 数据面一致性与恢复**：仍需 desired/applied generation、每路由状态、创建失败重试/退避；`/ready` 不能证明配置更新已经全部应用。
- **代理 DNS 与健康恢复**：多地址尝试、定期刷新、失败退避和控制面解析的有界并发尚未完成。
- **可靠退出**：外部 `ip` 命令超时、初始化取消传播、会话 drain 与残留规则恢复演练尚未完成。
- **可观测性与供应链**：会话/队列丢包/上游健康/时延指标、完整依赖和镜像扫描、工具链/镜像/构建工具版本固定仍需补齐。提交并维护 `Cargo.lock` 只是其中一部分。
- **实际运行验收**：真实 TPROXY 内核链路、Docker 运行、生产代理容量、24–72 小时长稳、故障注入及灰度回滚仍须在相应环境完成。

首批仍建议限制在 Linux 单 TUN 多代理的受控联调；多 TUN 和 TPROXY 分别验收。以上未完成事项不因本轮单元测试通过而解除。
