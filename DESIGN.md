# Römdal (`romdal`) 架构设计与安全规范

本文档定义 Römdal（`romdal`）的系统架构、信任边界、纵深防御规范与核心子系统工程实现标准。配套文档：

* 项目概览与快速上手：[README.md](./README.md)
* 任务、扩展包与内置命令参考：[CAPABILITIES.md](./CAPABILITIES.md)
* 可执行文件管理与版本分发指南：[RELEASE.md](./RELEASE.md)
* 新增命令安全开发指南：[HOWTO.md](./HOWTO.md)

---

## 1. 项目定位、安全模型与核心架构决策

### 1.1 项目定位

Römdal（代码及系统标识符统一使用小写无变音符形式 `romdal`）是一个面向受限网络与经典 Linux 环境（强制兼容 **CentOS 7 / Systemd 219 / glibc 2.17**）的零信任、纯拉取（Pull-only）任务调度与配置执行框架。当前核心业务场景为半自动 HTTP 文件验证与 SSL/TLS 证书轮换（`cert` 模块）。

### 1.2 系统架构与信任边界

系统划分为四个严格隔离的信任域：上层无状态管理控制台、独立控制面（`romdal-control`）、目标机低权限执行端（`romdal-agent`）以及目标机零网络特权执行器（`romdal-helper`）。

```mermaid
flowchart TB
    subgraph Zone1["信任域 1: 上层管理控制台 (Untrusted by Target Host)"]
        Console["Spring Boot / 运维控制台<br/>(任务编排与前端展示)"]
    end

    subgraph Zone2["信任域 2: 独立控制面 (romdal-control)"]
        Control["romdal-control<br/>(Northbound / Southbound / Bootstrap)"]
        DB[("SQLite WAL<br/>nodes / tasks / outbox_events / releases")]
        Control --- DB
    end

    subgraph Zone3["信任域 3: 目标机低权限进程 (User=romdal)"]
        Agent["romdal-agent<br/>(Pull-only 调度引擎 & SDK 校验)"]
        AgentState["/var/lib/romdal/<br/>(credentials.json / state.db / staging)"]
        Agent --- AgentState
    end

    subgraph Zone4["信任域 4: 目标机特权执行域 (Root, Zero-Network & Zero-DB)"]
        Helper["romdal-helper<br/>(无网络 / 无 DB / 独立二次装配)"]
        Policy["/etc/romdal-helper/<br/>(policies.d & allowed_signers, romdal 不可读)"]
        Target["宿主资源<br/>(Webroot / Certs / Binaries / Rollback)"]
        Helper -->|"Read-only"| Policy
        Helper -->|"O_NOFOLLOW + Atomic Rename + No-Shell Hook"| Target
    end

    Console -->|"Northbound REST<br/>Bearer admin_api_key"| Control
    Control -.->|"Outbox Async Webhook<br/>HMAC-SHA256 防重放"| Console
    Agent -->|"Outbound HTTPS<br/>X-Node-ID + Bearer node_token"| Control
    Agent -->|"sudo -n (空参数锁定)<br/>Anonymous Stdin/Stdout JSON (<=2MB)"| Helper
```

### 1.3 威胁模型与纵深防御矩阵

| 威胁场景 | 防御机制与工程约束 | 负责组件 |
| :--- | :--- | :--- |
| **控制面被攻陷 / 恶意参数注入** | 禁止通用 `exec-cmd`、`write-file`原语；业务参数采用 `source:"remote"` 与 `source:"local"` 正交隔离；`DisallowUnknownFields` + 无尾随 JSON 校验；夹带本地字段直接返回 `ERR_ILLEGAL_REMOTE_PARAM`；物理路径、属主与命令仅锚定于目标机本地只读策略 | `agent/pkg/sdk`、`romdal-agent`、`romdal-helper` |
| **网络窃听、劫持或 HTTP 降级** | 生产模式强制 `https://` 连接控制面，拦截 HTTPS→HTTP 重定向降级与明文下载链接；`--debug` / `debug_mode: true` 仅限联调并在每次启动/注册输出 `WARN` 级 `INSECURE_HTTP` 审计日志 | `romdal-agent`、`romdal-control` |
| **低权限 Agent 被控 / TOCTOU 调包** | `romdal-agent` 运行于专用无登录账号 `romdal`；通过 `sudo -n /usr/local/libexec/romdal-helper ""` 空参数锁定调用特权端，防止 `ps` 泄露参数；`sys.self_update` 将 `staging/` 中的清单、签名与归档包一次性全量读入内存后再验签解包 | `deploy/sudoers`、`romdal-helper` |
| **路径穿越与符号链接（Symlink）攻击** | 文件名强制裸文件名校验、总长 ≤ 128 字节且匹配 `^[a-zA-Z0-9_-]{1,128}(\.txt)?$`（仅允许无扩展名或单级小写 `.txt`）；所有目录与文件操作结合 `O_NOFOLLOW`、`O_CREATE\|O_EXCL`、`Lstat` 及文件描述符级 `fchmod`/`fchown`/`fsync` + `rename`；私钥创建即指定 `0600` | `romdal-helper` |
| **证书重载失败导致业务中断** | `cert.deploy` 先校验 X.509 链、私钥匹配及叶证书 SAN 覆盖全量策略域名，再不可变写入 `versions/<N>` 并原子切换 `versions/current`；持有 `.deploy.lock` 期间无 Shell 执行 `/usr/bin/systemctl reload nginx`，失败即在锁内自动回滚 | `romdal-helper`（`cert_ops.go`） |
| **自更新新版本启动即崩溃死锁** | 替换前对临时目录新二进制执行 `--self-check` 预检；Systemd `PermissionsStartOnly=true` + `ExecStartPre=/usr/local/libexec/romdal-boot-guard.sh` 在 `romdal-agent` 启动前以 `root` 检查 `pending_verify.json`，连续 3 次启动失败直接从 `rollback/` 恢复旧版 | `romdal-boot-guard.sh`、`romdal-helper` |
| **敏感私钥与凭据滞留泄露** | 任务进入终态（`ACKED`/`DEAD_LETTER`/`CANCELLED`）时 `ScrubSensitiveParams` 自动将 `private_key_pem`、`node_token`、`bootstrap_token`、`existing_node_token` 替换为 `"[REDACTED]"`；审计日志 `sensitiveKeys` 二次脱敏；数据库仅存 `node_token` SHA-256 哈希 | `romdal-control`、`pkg/logging`、`pkg/protocol` |

### 1.4 核心架构决策与判断依据

1. **纯拉取无入站端口**：被控节点不监听任何网络端口，全部通过主动出站单向 HTTPS 连接控制面，适应跨网段隔离与防火墙严格管控环境。
2. **权限最小化与零信任进程隔离**：执行端拆分为低权限主程序 `romdal-agent`（`User=romdal`）与零网络、零数据库依赖的特权执行器 `romdal-helper`（`root`），两者通过 `sudo -n` 配合无参数匿名 Stdin/Stdout 管道进行零信任 IPC 通信，`romdal-helper` 始终视 `romdal-agent` 为不可信调用方。
3. **声明式业务语义原语与正交参数**：严禁设计 `write-file`、`exec-cmd`、`shell` 等通用原语。所有指令抽象为强类型业务动作（如 `cert.challenge.mount`、`cert.deploy`），参数通过 Go Struct Tag 严格隔离控制面输入与本地只读配置。
4. **独立控制面与纯静态单二进制交付**：`romdal-control` 作为独立 Go 服务运行，内置纯 Go SQLite 驱动（`modernc.org/sqlite`，WAL 模式 + Outbox 事务表），全仓强制 `CGO_ENABLED=0` 静态编译，零外部 C 库或运行时依赖，一套二进制产物无缝兼容 CentOS 7（glibc 2.17）及现代 Linux；对外暴露南北向 REST API 与 Webhook 异步回推，供上层管理控制台集成；执行端分发单一全量编译二进制，通过目标机本地只读配置控制功能开关。
5. **复用 OpenSSH 基础设施进行离线制品验签**：利用运维现有的 OpenSSH Ed25519 密钥对（`ssh-keygen -Y sign`）与目标机本地 `/etc/romdal-helper/allowed_signers` 实现发版包离线验签，绑定 `romdal-release` 命名空间防跨用途重放，不引入 GPG 或外部 KMS 依赖。
6. **单 Token 节点生命周期（统一 `install` 与 `revoke`）**：刻意不引入在线 `sys.rekey`（纯拉取架构下，若旧 Token 已泄露则在线轮换无法阻止攻击者抢先拉取新 Token，反而增加双槽状态机与明文 Token 在任务表流转的风险）。节点全生命周期收敛为统一的在线引导脚本 `install.sh`（支持首次接入与安全增量合并）与 `revoke.sh`（立即吊销并彻底卸载）。

---

## 2. 仓库结构与代码组织（Monorepo）

仓库名 `romdal`，采用单一 Go Module 统一构建 `romdal-control`、`romdal-agent`、`romdal-helper` 三个纯静态可执行产物，确保共享协议结构体在编译期严格对齐：

```text
romdal/
├── go.mod
├── Makefile                            # CGO_ENABLED=0 构建三大二进制、运行测试及签名发版打包
├── DESIGN.md                           # 架构设计与安全规范（本文档）
├── CAPABILITIES.md                     # 支持的任务、扩展包、内部 IPC 与 CLI 参考
├── RELEASE.md                          # 可执行文件管理、托管与签名分发指南
├── HOWTO.md                            # 新增命令安全开发指南
├── pkg/
│   ├── version/                        # 语义化版本注入与严格 SemVer 比较（防降级）
│   ├── logging/                        # 统一单行 JSON 结构化日志（强制输出至 stderr，内置脱敏）
│   └── protocol/                       # 全系统共享契约（零外部重型依赖）
│       ├── envelope.go                 # TaskEnvelope、AckRequest、NodeCapabilities、ReleaseManifest 等
│       ├── ipc.go                      # romdal-agent 与 romdal-helper 之间的 Stdin/Stdout JSON 契约
│       ├── action.go                   # Action 命名校验与 enabled_actions 归一化
│       ├── bootstrap.go                # BootstrapConfig、PolicyDoc 解析与增量合并原语
│       ├── domain.go                   # 域名归一化与精确/单级通配符匹配
│       └── ssh_verify.go               # 纯 Go OpenSSH SSHSIG (allowed_signers) 解析与清单验签原语
├── control/                            # 独立控制面服务 (romdal-control)
│   ├── cmd/romdal-control/             # 服务端入口（支持 YAML/Flag 配置、原生 TLS 或反代 HTTP、优雅停机）
│   └── internal/
│       ├── southbound/                 # 南向节点端点 (/agent/v1/enroll, poll, ack, releases)
│       ├── northbound/                 # 北向管理 API (/api/v1/..., /healthz)
│       ├── bootstrap/                  # 在线引导端点 (/bootstrap/v1/install.sh, revoke.sh, bundle, revoke-ack)
│       ├── auth/                       # 短期 Bootstrap Token 核销、Node Bearer 鉴权与 Admin Key 中间件
│       ├── scheduler/                  # 任务队列状态机、能力校验、模式协同调度与节点失联巡检
│       ├── webhook/                    # SQLite Outbox 事务表与 HMAC-SHA256 异步事件回推
│       └── store/                      # modernc.org/sqlite (WAL) 初始化、迁移、单写串行收敛与脱敏
├── agent/                              # 目标机执行端 (romdal-agent & romdal-helper)
│   ├── cmd/
│   │   ├── romdal-agent/               # Rootless 主进程入口（脉冲、enroll、apply-bootstrap、--self-check 等）
│   │   └── romdal-helper/              # Root 特权执行器入口（零网络依赖，仅加载本地只读策略）
│   ├── pkg/sdk/                        # 扩展开发 SDK：泛型 Handler、CallHelper、source 标签正交装配器
│   ├── internal/
│   │   ├── engine/                     # 微内核调度：flock、双模退避、Executed Journal、增量合并落盘
│   │   ├── bridge/                     # sudo -n（空参数）+ Stdin/Stdout 管道封装与结构化返回解析
│   │   ├── helper/                     # 特权侧实现：策略加载、安全文件/证书落盘、内存态防 TOCTOU 自更新
│   │   └── sysmod/                     # 内置系统模块 (sys.mode, sys.upgrade)
│   └── modules/                        # 业务扩展模块目录
│       └── cert/                       # 证书轮换模块 (cert.challenge.mount, cert.deploy, cert.challenge.cleanup)
├── deploy/
│   ├── assets.go                       # Go embed 嵌入部署资产（供控制面引导脚本渲染下发）
│   ├── systemd/
│   │   ├── romdal-control.service      # 控制面常驻服务单元（Systemd 219 兼容加固）
│   │   ├── romdal-agent.service        # Systemd 219 兼容单元（PermissionsStartOnly=true，无 ProtectSystem=full）
│   │   └── romdal-agent.timer          # 1 分钟基础脉冲定时器
│   ├── sudoers/
│   │   └── romdal-agent                # CentOS 7 sudo 1.8.23 兼容的空参数锁定 sudoers 规则
│   ├── scripts/
│   │   └── romdal-boot-guard.sh        # 静态 POSIX Shell 启动回滚守卫（供 Systemd ExecStartPre 调用）
│   └── examples/                       # 部署与配置示例（minimal、full、nginx Systemd 单元）
└── test/
    └── e2e_test.go                     # 端到端集成测试（HTTPS + SQLite + Webhook + 真实二进制）
```

---

## 3. 目标机目录与权限隔离规范

部署时创建专用无登录权限的系统账号 `romdal`（`--system --shell /sbin/nologin --home-dir /var/lib/romdal`），严禁复用 `nobody`、`nginx` 等其他账号。目标机各路径的属主、权限与读写边界如下：

| 分类 | 路径 | 属主与权限 | `romdal` 用户权限 | 职责说明 |
| :--- | :--- | :--- | :--- | :--- |
| **二进制与系统单元** | `/usr/local/bin/romdal-agent` | `root:root` `0755` | 只读可执行 | 低权限主程序（Systemd 以 `User=romdal` 运行） |
| | `/usr/local/libexec/romdal-helper` | `root:root` `0755` | 仅经 `sudo -n` 执行 | 特权执行器（零网络、零 DB 依赖） |
| | `/usr/local/libexec/romdal-boot-guard.sh` | `root:root` `0755` | 不可写 | 静态 POSIX Shell 启动回滚守卫，**不随 `sys.upgrade` 替换** |
| | `/etc/systemd/system/romdal-agent.{service,timer}` | `root:root` `0644` | 只读 | Systemd 219 兼容定时脉冲单元 |
| | `/etc/sudoers.d/romdal-agent` | `root:root` `0440` | 不可读 | 空参数锁定 `sudoers` 提权策略 |
| **Agent 配置与私有运行目录** | `/etc/romdal/agent.yaml` | `root:romdal` `0640` | 只读 | 控制面地址、`enabled_actions`（`sys.*` 默认允许）、退避周期与 `burst_ttl` |
| | `/var/lib/romdal/` | `romdal:romdal` `0700` | 读写（唯一可写根目录） | Agent 私有运行目录 |
| | `/var/lib/romdal/agent.lock` | `romdal:romdal` `0600` | 读写 | 非阻塞 `flock` 进程互斥锁 |
| | `/var/lib/romdal/identity/credentials.json` | `romdal:romdal` `0600` | 读写 | `node_id`、`control_url` 与控制面签发的 32 字节 Bearer Token |
| | `/var/lib/romdal/state.db` | `romdal:romdal` `0600` | 读写 | 本地持久化状态机（临时文件 + `fsync` + `rename` 原子 JSON 快照） |
| | `/var/lib/romdal/staging/` | `romdal:romdal` `0700` | 读写 | 暂存下载的更新归档包、清单与签名文件 |
| **Helper 特权策略与锚点** | `/etc/romdal-helper/policies.d/*.yaml` | `root:root`（目录 `0700`） | **完全不可读** | 站点资源白名单策略（`source:"local"` 环境锚点） |
| | `/etc/romdal-helper/allowed_signers` | `root:root` `0600` | **完全不可读** | OpenSSH 标准格式信任公钥列表（安装/增量注册时由控制面全局配置下发，亦可由运维维护） |
| | `/var/lib/romdal-helper/challenges/` | `root:root` `0700` | **完全不可读** | `cert.challenge.mount` 登记的验证文件台账（`<task_id>.json`），供 `cert.challenge.cleanup` 精确核销 |
| | `/var/lib/romdal-helper/rollback/` | `root:root` `0700` | **完全不可读** | 自更新前上一版本的双二进制快照 |
| | `/var/lib/romdal-helper/pending_verify.json` | `root:root` `0600` | **完全不可读** | 自更新待健康验证状态标记（记录 `target_version`、`previous_version` 与 `boot_attempts`） |

> [!NOTE]
> `source:"local"` 策略参数虽持久化存储于远端控制面 `nodes.config_json`（供无状态上层控制台查询与编辑），但仅代表**运行期不可由远端任务修改**；它们只能通过控制面统一引导脚本 `install.sh`（首次安装或增量注册）由目标机 `root` 确认并落盘至 `/etc/romdal-helper/policies.d/`。

---

## 4. 关键子系统细节设计

### 4.1 Systemd 219 兼容与单进程状态机（`romdal-agent`）

#### 判断依据

Systemd 219（CentOS 7）不支持 `ProtectSystem=strict`、`ReadWritePaths=`、`DynamicUser=yes` 和 `LoadCredential=`，且开启 `NoNewPrivileges=true` 会阻断 `sudo` 提权。同时需严格规避 Mount Namespace 继承陷阱：**`romdal-agent` 通过 `sudo -n` 派生的 `romdal-helper` 子进程会继承父进程的 Linux Mount Namespace**——若在 `romdal-agent.service` 中配置 `ProtectSystem=full`，`/etc` 与 `/usr` 会被挂载为只读，直接导致 `cert.deploy` 写证书及 `sys.upgrade` 替换二进制报 `EROFS` 失败；若配置 `ProtectHome=true`，站点位于 `/home` 下时同样会被阻断。由于 `romdal-agent` 已以低权限 `User=romdal` 运行，标准 Unix DAC 权限已足以将其写入范围严格锁定在 `/var/lib/romdal/` 内。

此外，爆发模式要求 1 分钟级响应精度，而个别任务可能耗时超过 1 分钟，因此不能在 `Type=oneshot` 中设置短超时强杀进程，也不应派生脱离主进程生命周期的后台子进程。

#### 实现细节

1. **Systemd 定时与服务单元**（[deploy/systemd/](./deploy/systemd/)）：
   * `romdal-agent.timer`：配置 `OnBootSec=1min`、`OnUnitActiveSec=1min`、`AccuracySec=10s`、`Persistent=true`。
   * `romdal-agent.service`：配置 `Type=oneshot`、`User=romdal`、`Group=romdal`、`WorkingDirectory=/var/lib/romdal`。
   * **显式不配置 `TimeoutStartSec`**：利用 Systemd 219 对 `oneshot` 默认无限等待及单实例排队特性，长任务运行期间 Systemd 自动排队后续脉冲，不并发重入、不强杀。
   * **沙箱与提权守卫**：保留 `PrivateTmp=true`；**严禁配置 `ProtectSystem=full` 与 `ReadWriteDirectories=`**；默认不启用 `ProtectHome`（仅在确认托管站点路径绝不包含 `/home` 时按需开启）。利用 `PermissionsStartOnly=true` 配置 `ExecStartPre=/usr/local/libexec/romdal-boot-guard.sh`，使启动守卫以 `root` 身份先于 `ExecStart` 运行，而主程序仍以 `romdal` 身份运行。

2. **CLI 约束与配置安全**（[agent/cmd/romdal-agent/main.go](./agent/cmd/romdal-agent/main.go)）：
   * 生产二进制固定读取 `/etc/romdal/agent.yaml`，**严禁**提供 `--config` 或环境变量覆盖配置文件路径。
   * 支持子命令与标志：默认无参执行单次脉冲（`RunOnce`）；`enroll --token <tok> [--force]`（零 `curl`/`jq` 依赖完成首次注册或增量重注册）；`apply-bootstrap`（供 `install.sh` 内部执行增量配置与策略合并）；`--allow-install-over <ver>`（防安装降级）；`--self-check`（校验 `agent.yaml` 解析）；`--version`。
   * 传输安全：非调试模式强制要求 `control_url` 为 `https://`，并拦截 HTTPS→HTTP 重定向降级与明文下载链接。仅在显式开启 `--debug` 或 `debug_mode: true` 时允许直连 `http://`（每次启动与注册输出 `WARN` 级 `INSECURE_HTTP` 审计告警）。

3. **进程内调度引擎**（`agent/internal/engine`）：
   * **互斥锁**：启动首行对 `/var/lib/romdal/agent.lock` 加非阻塞 `flock`，防手工并发触发。
   * **健康门禁**：初始化阶段立即通过 Stdin 调用 `romdal-helper` 的 `sys.verify_health`，确认策略正常后解除自更新待验证状态。
   * **同步任务执行**：在 `task_timeout`（默认 `2m`）上下文超时内同步执行任务并上报 `Ack`。
   * **双模自适应退避**：
     * **巡航模式（`cruise`）**：默认模式。每 1 分钟被 Timer 唤醒后，比对 `now < next_poll_at` 则立即静默退出（零网络开销），实际每 `cruise_interval`（默认 `1h`）加随机 `cruise_jitter`（默认 `0~5m`）轮询控制面一次。
     * **爆发模式（`burst`）**：拉取到待执行任务或收到 `sys.mode(burst)` 指令后切入，后续每次 1 分钟唤醒均立即轮询控制面。收到显式 `sys.mode(cruise)` 后恢复巡航；内置本地最大持续时间兜底（`burst_ttl`，默认 `1h`），超时自动降级回巡航防止网络失联导致永久高频轮询。
   * **幂等执行日志（`ExecutedJournal`）**：本地 `state.db` 记录近 7 天已完成的 `task_id`。若因网络超时导致 `Ack` 未送达而重新拉取到同一任务，直接重发 `Ack`，不重复执行业务动作。
   * **死信熔断**：单条任务本地连续失败达 `max_task_retries`（默认 `5` 次）时，向控制面上报 `TERMINAL_FAILED` 终态并主动降级回巡航模式。

---

### 4.2 单一二进制、正交参数与零信任 IPC（`romdal-helper`）

#### 判断依据

维护多风味构建矩阵成本高，因此全网分发单一全量二进制，通过本地只读文件控制模块启用和资源映射。为防止控制面下发恶意路径覆盖系统关键文件，参数必须按来源彻底正交隔离，且 `romdal-helper` 必须视 `romdal-agent` 为不可信调用方。同时，`/etc/romdal-helper/policies.d/` 对 `romdal` 用户完全不可读，Agent 不能直接扫描策略目录，必须通过受控的只读元数据原语获取非敏感能力视图。

#### 实现细节

1. **双层本地门禁与非敏感能力上报**：
   * 第一层：`romdal-agent` 启动时读取 `/etc/romdal/agent.yaml` 的 `enabled_actions` 白名单（动作名必须满足 `^[a-z][a-z0-9_-]*(\.[a-z][a-z0-9_-]*)+$`，禁止通配符与 `sys.` 前缀；`sys.*` 默认允许无需声明）。轮询前通过 Stdin IPC 调用 `romdal-helper` 的 `sys.capabilities`（仅返回 `{"cert": ["example.com", "www.example.com"]}` 等**非敏感逻辑键列表**，严禁返回物理路径、属主或命令），并将 `enabled_actions`、`resources`、`agent_version`、`hostname`、`current_mode` 作为 `NodeCapabilities` 放入 `POST /agent/v1/poll` 的 **JSON Request Body** 中上报。
   * 第二层：`romdal-helper` 独立只读加载 `/etc/romdal-helper/policies.d/*.yaml`，未配置对应逻辑键的请求直接拒绝并返回 `ERR_POLICY_NOT_FOUND`。

2. **正交参数声明与 SDK 校验**（[agent/pkg/sdk/assembler.go](./agent/pkg/sdk/assembler.go)）：
   * 指令结构体所有参数字段必须通过 Struct Tag 明确声明来源，不设同名覆盖：
     * `source:"remote"`：控制面传入的业务动态变量（如 `domain`、`file_name`、`token_body`、`fullchain_pem`、`private_key_pem`），严禁包含操作系统物理路径或命令；需要按逻辑键查找本地策略时标注 `role:"lookup_key"`。
     * `source:"local"`：目标机本地策略加载的环境锚点（如 `domains`、`challenge_dir`、`cert_dir`、`challenge_owner`、`cert_owner`）。
   * 解析控制面 JSON 时启用 `DisallowUnknownFields` 并校验无尾随 JSON 数据；若发现控制面夹带任何 `source:"local"` 字段，直接返回 `ERR_ILLEGAL_REMOTE_PARAM` 拒绝执行。

3. **零信任跨进程管道与 `sudoers` 锁定**（[deploy/sudoers/romdal-agent](./deploy/sudoers/romdal-agent)）：

```text
Defaults:romdal !requiretty, env_reset, !setenv, secure_path="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
romdal ALL=(root) NOPASSWD: /usr/local/libexec/romdal-helper ""
```

   * 末尾 `""` 严禁传递任何命令行参数，防止通过 `ps` 泄露敏感内容或触发未预期参数分支（IPC 模式下传入未知参数退出码为 `2`）。
   * `romdal-agent` 仅将 `action`、`request_id`、`task_id` 与 `remote_params` 序列化为 JSON 写入 Stdin。`romdal-helper` 使用 `io.LimitReader` 限制输入上限（`2MB`），启用 `DisallowUnknownFields` 解码并检查无尾随 JSON 数据，随后以 `root` 身份独立读取本地只读策略完成二次装配。`romdal-helper` 严禁发起任何网络请求或读写控制面/Agent 状态文件。

4. **领域深校验、防符号链接与原子落盘**（`agent/internal/helper`）：
   * **文件名防路径穿越**：校验非空、非 `.` / `..`、`filepath.Base(name) == name`、不含 `/` / `\` / `\0`、总长不超过 `128` 字节，且严格匹配内置正则 `^[a-zA-Z0-9_-]{1,128}(\.txt)?$`（允许可选小写 `.txt` 扩展名，拒绝点文件与双扩展名，否则返回 `ERR_INVALID_FILENAME`）。
   * **防符号链接与 fd 级权限控制**：落盘路径校验父目录及目标文件，使用 `O_NOFOLLOW`、`O_CREATE|O_EXCL`、`Lstat` 及文件描述符级 `fchmod`/`fchown`/`fsync` + `rename`；私钥临时文件在创建打开瞬间即指定 `0600` 权限，避免任何微秒级权限暴露。
   * **证书校验、版本化原子切换与重载回滚（`cert.deploy`）**：使用 `crypto/x509` 与 `crypto/tls.X509KeyPair` 解析证书链，验证证书合法性、公钥与私钥匹配（`ERR_CERT_KEY_MISMATCH`），且叶证书 `DNSNames` SAN 覆盖请求域名及策略声明的全部 `domains`（`ERR_CERT_DOMAIN_MISMATCH`）。通过 `<cert_dir>/.deploy.lock`（`flock`）串行化同站点并发部署；在 `<cert_dir>/versions/.staging-<pid>-<rand>`（`0700`）中以 `O_CREATE|O_EXCL|O_NOFOLLOW` 写入证书（`0644`）与私钥（`0600`）并设置属主后原子 `rename` 为不可变版本目录 `<cert_dir>/versions/<N>`；随后通过同目录临时软链 + 单次 `rename(2)` 原子切换 `versions/current -> <N>`，并在 `<cert_dir>/` 根目录维护静态相对软链（`fullchain.pem -> versions/current/fullchain.pem`、`privkey.pem -> versions/current/privkey.pem`）。保持 `.deploy.lock` 期间固定执行 `/usr/bin/systemctl reload nginx`（无 Shell，30s 超时）；若重载失败则在锁内自动将 `versions/current` 回退至上一版本（首次部署同步清理根目录软链）并删除失败版本目录 `versions/<N>`，返回 `ERR_NGINX_RELOAD_FAILED`。历史成功版本全部保留不自动清理。
   * **台账化安全清理（`cert.challenge.cleanup`）**：依据远端传入的 `mount_task_id` 在 `.challenges.lock` 互斥锁保护下读取 `/var/lib/romdal-helper/challenges/<mount_task_id>.json` 台账，确认无其他活跃挂载引用同一目标路径并 `Lstat` 确认目标为普通文件（拒绝符号链接与目录）后安全删除文件并核销台账。

---

### 4.3 基于 OpenSSH 的离线验签自更新与双层回滚（`sys.upgrade`）

#### 判断依据

复用现有运维 SSH 密钥基础设施，无需额外部署 PKI 或硬件密钥。同时必须防备两类极端风险：一是低权限 `romdal-agent` 在 `staging/` 目录实施 TOCTOU 调包攻击；二是新版本二进制在特定老旧内核上启动即崩溃（早于 IPC 健康检查），导致无法自举递增计数器的死锁。完整发版与运维操作步骤参见 [RELEASE.md](./RELEASE.md)。

#### 自更新与双层回滚状态流转

```mermaid
flowchart TD
    A["romdal-agent 拉取 sys.upgrade 任务<br/>下载并暂存至 /var/lib/romdal/staging/"] --> B["IPC 调用 romdal-helper (sys.self_update)"]
    B --> C["一次性全量读入内存 (防 TOCTOU)<br/>Manifest<=1MB, Sig<=64KB, Bundle<=64MB"]
    C --> D["OpenSSH SSHSIG 验签 (ns=romdal-release)<br/>+ 严格 SemVer 防降级 + SHA-256 校验"]
    D --> E["安全解压至 root 0700 临时目录<br/>双二进制 --self-check 预检"]
    E -- "预检失败" --> F["清理临时目录, 正式路径零变动<br/>返回 ERR_PREFLIGHT_FAILED"]
    E -- "预检通过" --> G["备份旧版至 rollback/<br/>写 pending_verify.json (boot_attempts=0)<br/>同文件系统原子 rename 覆盖双二进制"]
    G --> H["下次 Systemd Timer 唤醒"]
    H --> I["ExecStartPre (root): romdal-boot-guard.sh"]
    I -- "boot_attempts >= 3" --> J["自动从 rollback/ 原子恢复旧版<br/>删除 pending_verify.json + 输出 CRITICAL 日志"]
    I -- "boot_attempts < 3" --> K["递增 boot_attempts 落盘<br/>启动新版 romdal-agent"]
    K --> L["Agent 初始化调用 sys.verify_health"]
    L -- "策略健康" --> M["删除 pending_verify.json<br/>正式锁定新版本"]
    L -- "启动即崩溃或校验失败" --> N["保留标记, 下次唤醒累计至第 3 次回滚"]
```

#### 实现细节

1. **签名发布包**：发版流水线将 `romdal-agent`、`romdal-helper` 与 `manifest.json`（含 `version`、`bundle_sha256`、`files` 哈希映射及 `created_at`）打包为 `romdal-bundle-vX.Y.Z.tar.gz`，执行 `ssh-keygen -Y sign -f <privkey> -n romdal-release manifest.json` 生成 `manifest.json.sig`。
2. **纯 Go `SSHSIG` 验签、防 TOCTOU 与替换前预检**（[pkg/protocol/ssh_verify.go](./pkg/protocol/ssh_verify.go)、[agent/internal/helper/update_ops.go](./agent/internal/helper/update_ops.go)）：
   * `romdal-helper` 校验传入文件名位于 `/var/lib/romdal/staging/` 且为非符号链接常规文件后，**一次性将清单（≤1MB）、签名（≤64KB）与归档包（≤64MB）全量读入内存**，后续所有验签、哈希校验与解包操作均基于内存字节切片完成。
   * 读取 `/etc/romdal-helper/allowed_signers`（支持注释、多 principal、`namespaces` 与有效期选项），按 OpenSSH `PROTOCOL.sshsig` 线协议解析 `-----BEGIN SSH SIGNATURE-----` PEM 块（校验 `SSHSIG` 魔数、版本 1、`sha256`/`sha512` 与 `romdal-release` 命名空间），确认 `manifest.Version` 严格大于当前运行版本（`ERR_DOWNGRADE_REJECTED`），校验归档包 SHA-256。
   * 安全解包至 `root:root 0700` 临时目录：仅放行 `romdal-agent`、`romdal-helper`、`manifest.json`，拒绝 `..`、符号链接、硬链接、设备节点与 SUID/SGID 位，并逐文件比对 SHA-256。
   * **替换前离线预检**：直接执行临时目录中的 `new-helper --self-check` 与 `new-agent --self-check`，任一失败立即中止并清理临时目录（`ERR_PREFLIGHT_FAILED`）。
   * 预检通过后备份当前双二进制至 `/var/lib/romdal-helper/rollback/`，写入 `/var/lib/romdal-helper/pending_verify.json`（`boot_attempts: 0`），再通过同文件系统临时文件写入 + `fsync` + `rename` 原子覆盖正式路径（规避 `ETXTBSY`）。
3. **双层启动健康门禁与自动回滚**：
   * **静态守卫（`ExecStartPre`）**：[deploy/scripts/romdal-boot-guard.sh](./deploy/scripts/romdal-boot-guard.sh) 在 `romdal-agent` 启动前以 `root` 身份检查 `pending_verify.json`；当 `boot_attempts >= 3` 时从 `rollback/` 原子恢复旧版双二进制、清理标记并输出 `CRITICAL` 级 JSON 日志；否则递增 `boot_attempts` 并落盘。
   * **运行期锁定（`sys.verify_health`）**：`romdal-agent` 启动后立即调用 `sys.verify_health`，校验本地策略完整性通过后删除 `pending_verify.json` 正式锁定新版本。

---

### 4.4 独立控制面与 SQLite 存储设计（`romdal-control`）

#### 判断依据

控制面作为独立单二进制服务运行，内置纯 Go `modernc.org/sqlite`（WAL 模式）零外部依赖交付，确保中小规模下高并发轮询稳定无锁冲突且原生兼容 CentOS 7；通过标准北向 REST API 与 Outbox Webhook 与上层管理控制台解耦集成。

#### 实现细节

1. **认证、统一引导与节点生命周期**（`control/internal/auth` & `control/internal/bootstrap`）：
   * **首次注册（`POST /agent/v1/enroll`）**：核销短期一次性 `bootstrap_token`，生成全局唯一 `node_id` 与 32 字节密码学随机 `node_token`（数据库仅存 SHA-256 哈希）。
   * **日常南向鉴权**：Agent 在 Header 携带 `X-Node-ID` 与 `Authorization: Bearer <node_token>`。
   * **统一在线引导与增量注册（`install.sh`）**：不存在离线安装脚本。全局 `public_url` 与 `allowed_signers` 统一配置在 `romdal-control`；目标机首次执行 `install.sh` 生成新 `node_id` 并持久化 `config_json`；若目标机已存在同 `control_url` 的 `credentials.json`，`install.sh` 自动调用 `romdal-agent apply-bootstrap` 执行增量合并（`enabled_actions` 并集、`policies` 新域名追加/同域名集合 Upsert/部分 SAN 重叠拒绝、`--allow-install-over` 防二进制降级、失败自动回滚），随后 `romdal-agent enroll` 在 `agent.lock` 保护下携带原 `node_id` 与旧 `node_token` 向控制面同事务完成增量合并、轮换 `node_token` 并推送 `node.reenrolled`（含 `"incremental": true`）。
   * **吊销与彻底卸载（`revoke.sh`）**：调用 `POST /api/v1/nodes/{node_id}/revoke` 立即清空 `token_hash`、置为 `REVOKED` 秒级封禁并触发 `node.revoked`；目标机执行 `revoke.sh` 停止服务并彻底卸载二进制、配置、策略与 `romdal` 用户后，回调 `POST /bootstrap/v1/revoke-ack` 触发 `node.uninstalled`。
   * **节点活性巡检（`RunLivenessMonitor`）**：周期性检查节点 `last_seen_at`，超过 `2 * (cruise_interval + cruise_jitter)`（默认 `2h10m`）未拉取即标记为 `INACTIVE` 并触发 `node.inactive`（拦截新任务投递与域名发现，但保留凭证），节点恢复拉取后自动切回 `ACTIVE` 并触发 `node.active`。
   * **北向与 Webhook 鉴权**：上层控制台调用 `/api/v1/*` 携带 `Authorization: Bearer <admin_api_key>`（恒定时间比对）；`romdal-control` 仅以明文 HTTP 运行（默认监听 `127.0.0.1:8080`），生产环境统一部署于前置 Nginx（公网 CA 终结 TLS）之后。Webhook 推送附带 `X-Romdal-Timestamp`、`X-Romdal-Event-ID`、`X-Romdal-Event-Type` 与 `X-Romdal-Signature: sha256=<HMAC-SHA256(secret, timestamp + "." + raw_body)>` 防重放。

2. **SQLite 配置与核心表结构**（[control/internal/store/store.go](./control/internal/store/store.go)）：
   * 连接强制 `SetMaxOpenConns(1)` 配合 `writeMu` 串行收敛所有写事务，启用 `PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA busy_timeout=5000; PRAGMA foreign_keys=ON;`，彻底消除 `SQLITE_BUSY`。
   * 核心表结构：

| 表名 | 主键 | 核心字段 | 说明 |
| :--- | :--- | :--- | :--- |
| `nodes` | `node_id` | `hostname`, `token_hash`, `status` (`ACTIVE`/`INACTIVE`/`REVOKED`), `capabilities_json`, `config_json`, `current_mode` (`cruise`/`burst`), `agent_version`, `last_seen_at`, `created_at` | 节点身份、持久化配置与能力视图唯一数据源 |
| `bootstrap_tokens` | `token_hash` | `action` (`install`/`revoke`), `target_node_id`, `tags_json`, `config_json`, `expires_at`, `used_at`, `created_at` | 短期一次性引导与吊销令牌 |
| `tasks` | `task_id` | `node_id`, `task_type`, `priority` (`sys.*`=100, 业务=0), `remote_params_json`, `result_json`, `status` (`PENDING`/`DISPATCHED`/`ACKED`/`DEAD_LETTER`/`CANCELLED`), `retry_count`, `last_error`, `created_at`, `dispatched_at`, `acked_at` | 任务队列与状态流转；终态自动脱敏敏感参数 |
| `outbox_events` | `event_id` | `event_type`, `payload_json`, `delivery_status` (`PENDING`/`DELIVERED`/`FAILED`), `retry_count`, `next_retry_at`, `created_at` | 与状态变更同事务写入的异步 Webhook 发件箱 |
| `releases` | `version` | `bundle_path`, `bundle_sha256`, `manifest_json`, `signature_pem`, `created_at` | 已签名发版包元数据与本地托管索引 |

   * **终态敏感凭据脱敏**：任务进入终态（`ACKED`、`DEAD_LETTER`、`CANCELLED`）时，自动调用 `protocol.ScrubSensitiveParams` 将 `tasks.remote_params_json` 中的 `private_key_pem`、`node_token`、`bootstrap_token`、`existing_node_token` 替换为 `"[REDACTED]"`。

3. **队列调度、能力校验与 Outbox 回推**（`control/internal/scheduler` & `control/internal/webhook`）：
   * **投递校验与模式协同**：`POST /api/v1/tasks` 投递任务时，生成唯一 `task_id`，校验节点 `ACTIVE` 状态及 `capabilities_json`（`sys.*` 对所有活跃节点放行；业务动作检查 `enabled_actions`；`cert.challenge.mount` 与 `cert.deploy` 检查 `resources.cert` 是否匹配目标 `domain`，精确优先并支持单级通配符回退；`cert.challenge.cleanup` 校验 `remote_params.mount_task_id` 对应的挂载任务存在、类型为 `cert.challenge.mount` 且归属同一 `node_id`）。若 `auto_burst=true` 且节点处于 `cruise`，同事务在队首插入高优先级（`priority=100`）`sys.mode(burst)` 指令，同时 `poll` 响应可携带 `desired_mode` 提示。
   * **北向节点发现**：`GET /api/v1/nodes` 支持 `?domain=<domain>` 与 `?action=<task_type>` 筛选具备对应能力且处于 `ACTIVE` 状态的节点。
   * **无租约即时重投**：`POST /agent/v1/poll` 按 `priority DESC, created_at ASC` 领取未终态任务（`status IN ('PENDING', 'DISPATCHED')`），控制面不设租约锁与重试上限；配合宿主机 `flock` 单实例约束与 Agent 7 天 `ExecutedJournal`，确保丢包或重启不丢任务、不重复执行。
   * **状态流转与 Outbox 事件**：`Ack` 上报 `SUCCEEDED` 转 `ACKED`（发 `task.acked`）、`RETRYING` 保持 `DISPATCHED` 仅更新 `retry_count` 与 `last_error`、`TERMINAL_FAILED` 转 `DEAD_LETTER`（发 `task.dead_letter`）。终态更新与 `outbox_events` 写入在同一 SQLite 事务内完成，后台协程按指数退避推送至控制台 Webhook（全部 10 类事件：`node.enrolled`、`node.reenrolled`、`node.revoked`、`node.uninstalled`、`node.inactive`、`node.active`、`task.created`、`task.acked`、`task.dead_letter`、`task.cancelled`）。

4. **API 端点总览**：

| 分组 | 方法与路径 | 鉴权方式 | 说明 |
| :--- | :--- | :--- | :--- |
| **南向（Southbound）** | `POST /agent/v1/enroll` | 一次性 `bootstrap_token` | 节点首次注册或同 `control_url` 增量重注册 |
| | `POST /agent/v1/poll` | `X-Node-ID` + `Bearer <node_token>` | 上报 `NodeCapabilities` 并拉取待执行任务 |
| | `POST /agent/v1/ack` | `X-Node-ID` + `Bearer <node_token>` | 回报任务执行结果（`SUCCEEDED`/`RETRYING`/`TERMINAL_FAILED`） |
| | `GET /agent/v1/releases/{version}` | `X-Node-ID` + `Bearer <node_token>` | 获取发布包清单、签名与下载链接 |
| | `GET /agent/v1/releases/{version}/bundle` | `X-Node-ID` + `Bearer <node_token>` | 下载控制面本地托管的签名归档包 |
| **北向（Northbound）** | `GET /healthz` | 免鉴权 | 控制面存活探针 |
| | `POST /api/v1/bootstrap-tokens` | `Bearer <admin_api_key>` | 签发一次性安装/增量注册令牌 |
| | `GET /api/v1/nodes`、`GET /api/v1/nodes/{node_id}` | `Bearer <admin_api_key>` | 查询节点列表（支持 `?domain=` / `?action=`）与详情 |
| | `POST /api/v1/nodes/{node_id}/revoke` | `Bearer <admin_api_key>` | 立即吊销节点凭证并返回一键卸载命令 |
| | `POST /api/v1/nodes/{node_id}/mode` | `Bearer <admin_api_key>` | 下发高优先级 `sys.mode` 切换指令 |
| | `POST /api/v1/tasks`、`GET /api/v1/tasks/{task_id}`、`POST /api/v1/tasks/{task_id}/cancel` | `Bearer <admin_api_key>` | 投递单任务、查询状态（终态脱敏）及取消待执行任务 |
| | `POST /api/v1/releases` | `Bearer <admin_api_key>` | 注册签名发布包元数据 |
| **引导（Bootstrap）** | `GET /bootstrap/v1/install.sh`、`GET /bootstrap/v1/revoke.sh` | 一次性 `token` Query | 渲染并下发一键安装/增量合并或彻底卸载脚本 |
| | `GET /bootstrap/v1/bundle`、`POST /bootstrap/v1/revoke-ack` | 一次性 `token` Query | 引导期下载归档包；宿主机卸载完成回调确认 |

---

## 5. 内置业务模块契约（`modules/cert`）

针对半自动 HTTP 文件验证与证书轮换场景，系统内置三个原子业务指令（完整参数表与错误码参见 [CAPABILITIES.md](./CAPABILITIES.md)，新增模块或动作开发流程参见 [HOWTO.md](./HOWTO.md)）：

1. **`cert.challenge.mount`**
   * `remote_params`：`domain`（`role:"lookup_key"`，非通配符）、`file_name`、`token_body`。
   * `local_policy`：`domains`、`challenge_dir`、`file_mode`、`challenge_owner`。
   * **安全不变量**：校验文件名防穿越、总长 ≤ 128 字节且匹配 `^[a-zA-Z0-9_-]{1,128}(\.txt)?$`，在 `.challenges.lock` 锁内先写入 `/var/lib/romdal-helper/challenges/<task_id>.json` 台账，再通过 `O_NOFOLLOW` / `O_CREATE|O_EXCL` 原子写入验证文件至 `challenge_dir/file_name`（写入失败自动回滚台账）。

2. **`cert.deploy`**
   * `remote_params`：`domain`（`role:"lookup_key"`）、`fullchain_pem`、`private_key_pem`。
   * `local_policy`：`domains`、`cert_dir`、`cert_owner`。
   * **安全不变量**：验证 X.509 证书链、私钥匹配及叶证书 SAN 对请求域名与策略全部 `domains` 的覆盖；在 `<cert_dir>/.deploy.lock` 锁内不可变写入 `<cert_dir>/versions/<N>/`（证书 `0644`、私钥 `0600`），单次 `rename(2)` 原子切换 `versions/current -> <N>` 并维护根目录静态相对软链（保留历史成功版本）；随后无 Shell 执行 `/usr/bin/systemctl reload nginx`（30s 超时），失败则自动回退 `versions/current` 并清理本次失败版本目录，返回 `ERR_NGINX_RELOAD_FAILED`。

3. **`cert.challenge.cleanup`**
   * `remote_params`：`mount_task_id`（需清理的 `cert.challenge.mount` 任务 ID）。
   * `local_policy`：无需依赖 `policies.d`（直接依据 `/var/lib/romdal-helper/challenges/<mount_task_id>.json` 台账定位）。
   * **安全不变量**：校验 `mount_task_id` 格式合法性并加锁读取台账，检查无其他活跃挂载引用同一目标路径后，`Lstat` 确认目标为普通文件（拒绝符号链接与目录）后安全删除文件并核销台账。

---

## 6. 审计日志与可观测性规范

1. **输出流严格分离**（[pkg/logging/logger.go](./pkg/logging/logger.go)）：`romdal-agent` 与 `romdal-helper` 统一向 `stderr` 输出单行 JSON 日志（由 Systemd `journald` 收集），严禁向 `stdout` 输出非协议杂音（`romdal-helper` 的 `stdout` 专用于返回 `IPCResponse` JSON）。
2. **全链路结构化字段**：每条日志包含 `ts`、`level`（`INFO`/`WARN`/`ERROR`/`CRITICAL`）、`component`、`msg`，并按上下文携带 `request_id`、`task_id`、`action`、`target_key`、`result`、`duration_ms`、`error_code` 与 `extra`，确保低权限调度与 `root` 动作可精确审计关联。
3. **敏感信息双层防泄露**：日志层 `sensitiveKeys`（`private_key_pem`、`node_token`、`bootstrap_token`、`token`、`authorization`、`admin_api_key`、`webhook_secret`）在输出前递归替换为 `"[REDACTED]"`；存储层在任务进入终态时同步通过 `ScrubSensitiveParams` 脱敏 `tasks.remote_params_json`。
