# Römdal (`romdal`) 架构与工程实现规范

## 1. 项目定位与核心设计目标

Römdal（代码及系统标识符统一使用小写无变音符形式 `romdal`）是一个面向受限网络与经典 Linux 环境（强制兼容 CentOS 7 / Systemd 219 / glibc 2.17）的零信任、纯拉取（Pull-only）任务调度与配置执行框架，一期核心业务场景为半自动 HTTP 文件验证与 SSL/TLS 证书轮换。

### 核心设计决策与判断依据

1. 纯拉取无入站端口：被控节点不监听任何网络端口，全部通过主动出站单向 HTTPS 连接控制面，适应跨网段隔离与防火墙严格管控环境。
2. 权限最小化与零信任进程隔离：即使控制面或网络链路被攻陷，攻击者也无法获取目标主机任意命令执行或任意文件写入权限。执行端拆分为低权限主程序 `romdal-agent` 与受限特权执行器 `romdal-helper`，两者通过 `sudo -n` 配合匿名 Stdin/Stdout 管道进行零信任 IPC 通信。
3. 声明式业务语义原语：禁止设计 `write-file`、`exec-cmd` 等通用原语。所有指令抽象为强类型业务动作（如 `cert.challenge.mount`、`cert.deploy`），参数通过 Go Struct Tag 严格隔离控制面输入与本地只读配置。
4. 独立控制面与纯静态单二进制交付：控制面 `romdal-control` 作为独立 Go 服务运行，一期内置纯 Go SQLite 驱动（`modernc.org/sqlite`，WAL 模式），全仓强制 `CGO_ENABLED=0` 静态编译，零外部 C 库或运行时依赖，一套二进制产物无缝兼容 CentOS 7（glibc 2.17）及现代 Linux；对外暴露南北向 REST API 与 Webhook 异步回推，供上层管理控制台（如 Spring Boot 业务系统）集成；执行端采用单一全量编译二进制，通过目标机本地只读配置文件控制功能模块开关。
5. 复用现有 OpenSSH 基础设施进行离线制品验签：利用运维人员现有的 OpenSSH Ed25519 密钥对（`ssh-keygen -Y sign`）与目标机本地 `/etc/romdal-helper/allowed_signers` 实现发版包离线验签，绑定 `romdal-release` 命名空间防重放，不引入 GPG 或外部 KMS 依赖。

---

## 2. 仓库结构与代码组织（Monorepo）

仓库名 `romdal`，采用单一 Go Module 统一构建三个静态可执行产物，确保共享协议结构体在编译期严格对齐：

```text
romdal/
├── go.mod
├── Makefile                            # CGO_ENABLED=0 构建 romdal-control、romdal-agent、romdal-helper 及签名发布归档包
├── pkg/
│   ├── version/                        # 语义化版本注入与严格 SemVer 比较（防降级）
│   ├── logging/                        # 统一单行 JSON 结构化日志（强制输出至 stderr）
│   └── protocol/                       # 全系统共享契约（零外部重型依赖）
│       ├── envelope.go                 # TaskEnvelope、AckRequest、NodeCapabilities、ReleaseManifest 等
│       ├── ipc.go                      # romdal-agent 与 romdal-helper 之间的 Stdin/Stdout JSON 契约
│       └── ssh_verify.go               # 纯 Go OpenSSH SSHSIG (allowed_signers) 解析与清单验签原语
├── control/                            # 独立控制面服务 (romdal-control)
│   ├── cmd/romdal-control/             # 服务端入口（支持原生 HTTPS TLS 与优雅停机）
│   └── internal/
│       ├── southbound/                 # 南向节点端点 (/agent/v1/enroll, poll, ack, releases)
│       ├── northbound/                 # 北向管理 API (/api/v1/..., /healthz)，供上层管理控制台调用
│       ├── auth/                       # 短期 Bootstrap Token 核销、Node Bearer 鉴权与 Admin Key 中间件
│       ├── scheduler/                  # 任务队列状态机、优先级与租约重投、模式协同调度、死信隔离
│       ├── webhook/                    # SQLite Outbox 事务表与 HMAC-SHA256 异步事件回推
│       └── store/                      # modernc.org/sqlite (WAL) 初始化、迁移、单写串行收敛与敏感字段脱敏
├── agent/                              # 目标机执行端 (romdal-agent & romdal-helper)
│   ├── cmd/
│   │   ├── romdal-agent/               # Rootless 主进程入口（默认单次脉冲、enroll、--self-check、--version）
│   │   └── romdal-helper/              # Root 特权执行器入口（零网络依赖，仅加载本地只读策略）
│   ├── pkg/sdk/                        # 扩展开发 SDK：泛型 Handler、CallHelper、source 标签正交装配器
│   ├── internal/
│   │   ├── engine/                     # 微内核调度：flock、双模退避、Executed Journal、任务超时控制
│   │   ├── bridge/                     # sudo -n（无参数）+ Stdin/Stdout 管道封装与结构化返回解析
│   │   ├── helper/                     # 特权侧实现：策略分层加载、安全文件/证书落盘、内存态防 TOCTOU 自更新与健康门禁
│   │   └── sysmod/                     # 内置系统模块 (sys.mode, sys.upgrade)
│   └── modules/                        # 业务扩展模块目录
│       ├── cert/                       # 证书轮换模块 (cert.challenge.mount, cert.deploy, cert.rollback, cert.challenge.cleanup)
│       └── nginx/                      # Nginx 服务模块 (nginx.reload)
└── deploy/
    ├── systemd/
    │   ├── romdal-agent.service        # Systemd 219 兼容单元（PermissionsStartOnly=true + 无 ProtectSystem=full）
    │   └── romdal-agent.timer          # 1 分钟基础脉冲定时器
    ├── sudoers/
    │   └── romdal-agent                # CentOS 7 sudo 1.8.23 兼容的空参数锁定 sudoers 规则
    ├── scripts/
    │   └── romdal-boot-guard.sh        # 静态 POSIX Shell 启动回滚守卫（供 Systemd ExecStartPre 调用）
    └── examples/
        ├── README.md                   # 最小与完整示例对比及部署说明
        ├── minimal/                    # 最小可运行示例（Nginx 终结 TLS，控制面不配置 TLS 证书）
        │   ├── control.yaml
        │   ├── nginx-control.conf
        │   ├── agent.yaml
        │   └── site-example.yaml
        └── full/                       # 完整配置参考示例（含全部字段与默认值注释）
            ├── control.yaml
            ├── agent.yaml
            └── site-example.yaml
```

---

## 3. 目标机目录与权限隔离规范

部署时创建专用无登录权限的系统账号 `romdal`（`--system --shell /sbin/nologin --home-dir /var/lib/romdal`），严禁复用 `nobody`、`nginx` 等其他账号。

1. 二进制、守卫脚本与 Systemd 单元
* `/usr/local/bin/romdal-agent`（`root:root`，`0755`）：低权限主程序。
* `/usr/local/libexec/romdal-helper`（`root:root`，`0755`）：特权执行器。
* `/usr/local/libexec/romdal-boot-guard.sh`（`root:root`，`0755`）：独立静态 POSIX Shell 启动回滚守卫脚本（不随 `sys.upgrade` 替换，专责防止新版本启动即崩溃导致无法自举回滚）。
* `/etc/systemd/system/romdal-agent.timer` 与 `romdal-agent.service`（`root:root`，`0644`）。

2. Agent 配置与私有状态目录
* `/etc/romdal/agent.yaml`（`root:romdal`，`0640`）：控制面 HTTPS 地址、CA 证书路径、`enabled_actions` 动作白名单（`sys.*` 默认允许无需声明）、巡航周期与爆发 TTL 配置。Agent 仅拥有只读权限。
* `/var/lib/romdal/`（`romdal:romdal`，`0700`）：Agent 唯一可写运行目录。
* `identity/credentials.json`（`0600`）：存放 `node_id` 与控制面签发的 32 字节 Bearer Token。
* `state.db`（`0600`）：本地持久化状态机（单文件原子 JSON 快照，通过临时文件 + `fsync` + `rename` 落盘，Agent 侧零外部数据库依赖）。
* `staging/`（`0700`）：暂存下载的更新归档包、清单与签名文件。

3. Helper 特权策略与离线更新锚点（`romdal` 用户完全不可读）
* `local` 参数（`/etc/romdal-helper/policies.d/`）：存储在远端控制面（`nodes.config_json`，供无状态 Spring Boot 控制台查询编辑），仅代表**运行期不可由远端任务修改**，只能通过控制面引导安装（`install.sh`）或原地重注册（`reenroll.sh`）下发至目标机 `root` 只读目录。
* `/etc/romdal-helper/allowed_signers`（`root:root`，`0600`）：OpenSSH 标准格式信任公钥列表，由运维人员手动增删维护。
* `/var/lib/romdal-helper/rollback/`（`root:root`，`0700`）：存放自更新前上一版本的双二进制快照。
* `/var/lib/romdal-helper/pending_verify.json`（`root:root`，`0600`）：自更新待健康验证状态标记（记录 `boot_attempts` 与目标版本号）。

---

## 4. 关键子系统细节设计

### 4.1 Systemd 219 兼容与单进程状态机（`romdal-agent`）

#### 判断依据

Systemd 219（CentOS 7）不支持 `ProtectSystem=strict`、`ReadWritePaths=`、`DynamicUser=yes` 和 `LoadCredential=`，且开启 `NoNewPrivileges=true` 会阻断 `sudo` 提权。同时需特别规避 Mount Namespace 继承陷阱：**`romdal-agent` 通过 `sudo -n` 派生的 `romdal-helper` 子进程会继承父进程的 Linux Mount Namespace**，若在 `romdal-agent.service` 中配置 `ProtectSystem=full`，`/etc` 与 `/usr` 会被挂载为只读，直接导致 `cert.deploy` 写证书及 `sys.upgrade` 替换二进制报 `EROFS` 失败；若配置 `ProtectHome=true`，站点位于 `/home` 下时同样会被阻断。由于 `romdal-agent` 已以低权限 `User=romdal` 运行，标准 Unix DAC 权限已足以将其写入范围严格锁定在 `/var/lib/romdal/` 内，无需启用 `ProtectSystem=full`。

此外，爆发模式要求 1 分钟级响应精度，而个别任务可能耗时超过 1 分钟，因此不能在 `Type=oneshot` 中设置短超时强杀进程，也不应派生脱离主进程生命周期的后台子进程。

#### 实现细节

1. `romdal-agent.timer`：
* 配置 `OnBootSec=1min`、`OnUnitActiveSec=1min`、`AccuracySec=10s`、`Persistent=true`。

2. `romdal-agent.service`：
* 配置 `Type=oneshot`、`User=romdal`、`Group=romdal`、`WorkingDirectory=/var/lib/romdal`。
* 显式不配置 `TimeoutStartSec`（利用 Systemd 219 对 `oneshot` 默认无限等待及单实例排队特性，长任务运行期间 Systemd 自动排队后续脉冲，不并发重入、不强杀）。
* 沙箱与提权守卫配置：保留 `PrivateTmp=true`；**严禁配置 `ProtectSystem=full` 与 `ReadWriteDirectories=`**；默认不启用 `ProtectHome`（仅在确认托管站点路径绝不包含 `/home` 时可按需开启）。利用 Systemd 219 原生支持的 `PermissionsStartOnly=true` 配置 `ExecStartPre=/usr/local/libexec/romdal-boot-guard.sh`（使启动守卫以 `root` 身份先于 `ExecStart` 运行，而 `ExecStart` 主程序仍以 `romdal` 身份运行）。

3. 内置子命令与进程内调度引擎（`internal/engine`）：
* 子命令支持：默认无参运行单次 Timer 脉冲；`enroll --token <tok> [--force]`（零 `curl`/`jq` 依赖，复用本地 CA 证书配置完成首次注册或应急重注册）；`--self-check`（只读校验 `agent.yaml` 配置解析，供自更新预检）；`--version`。
* 互斥锁：启动首行对 `/var/lib/romdal/agent.lock` 加非阻塞 `flock`，防手工并发触发。
* 健康门禁：初始化阶段立即通过 Stdin 调用 `romdal-helper` 的 `sys.verify_health`，确认配置与策略正常后解除自更新待验证状态。
* 同步任务执行：在 `task_timeout`（默认 2 分钟）上下文超时内同步执行任务并上报 `Ack`。
* 双模自适应退避：
  * 巡航模式（Cruise）：默认模式。每 1 分钟被 Timer 唤醒后，比对 `now < next_poll_at` 则立即静默退出（零网络开销），实际每 1 小时（加随机抖动）轮询控制面一次。
  * 爆发模式（Burst）：拉取到任何待执行任务或收到 `sys.mode(burst)` 指令后切入，后续每次 1 分钟唤醒均立即轮询控制面。收到显式 `sys.mode(cruise)` 后恢复巡航；内置本地最大持续时间兜底（`burst_ttl`，默认 6 小时），超时自动降级回巡航防止网络失联导致永久高频轮询。
* 幂等执行日志（Executed Journal）：本地状态记录近 7 天已完成的 `task_id`。若因网络超时导致 `Ack` 未送达而重新拉取到同一任务，直接重发 `Ack`，不重复执行业务动作。
* 死信熔断：单条任务本地连续失败达上限（默认 5 次）时，向控制面上报 `TERMINAL_FAILED` 终态并主动降级回巡航模式。

---

### 4.2 单一二进制、正交参数与零信任 IPC（`romdal-helper`）

#### 判断依据

维护多风味构建矩阵成本高，因此全网分发单一全量二进制，通过本地只读文件控制模块启用和资源映射。为防止控制面下发恶意路径覆盖系统关键文件，参数必须按来源彻底正交隔离，且 `romdal-helper` 必须视 `romdal-agent` 为不可信调用方。同时，`/etc/romdal-helper/policies.d/` 对 `romdal` 用户完全不可读，Agent 不能直接扫描策略目录，必须通过受控的只读元数据原语获取非敏感能力视图。

#### 实现细节

1. 双层本地门禁与能力上报：
* 第一层：`romdal-agent` 启动时读取 `/etc/romdal/agent.yaml` 的 `enabled_actions` 白名单，仅注册允许的业务动作 handler（`sys.*` 默认允许）；轮询前通过 Stdin IPC 调用 `romdal-helper` 的只读原语 `sys.capabilities`（仅返回 `{ "cert": ["example.com", "www.example.com"] }` 等**非敏感逻辑键列表**，严禁返回物理路径、属主或 Hook 命令），并将 `enabled_actions`、`resources`、`agent_version`、`hostname`、`current_mode` 作为 `NodeCapabilities` 放入 `POST /agent/v1/poll` 的 **JSON Request Body** 中上报（严禁塞入 HTTP Header 以免触发代理长度限制或日志泄露）。
* 第二层：`romdal-helper` 独立只读加载 `/etc/romdal-helper/policies.d/*.yaml`，未在 `policies.d/` 中配置对应逻辑键的请求直接拒绝并返回 `ERR_POLICY_NOT_FOUND`。

2. 正交参数声明（`agent/pkg/sdk`）：
* 指令结构体通过 Struct Tag 明确字段来源，不设同名覆盖：
  * `source:"remote"`：控制面传入的业务动态变量（如 `domain`、`file_name`、`token_body`、`fullchain_pem`、`private_key_pem`），禁止包含任何操作系统物理路径或命令。
  * `source:"local"`：目标机本地策略加载的环境锚点（如 `domains`、`challenge_dir`、`cert_dir`、`challenge_owner`、`cert_owner`）。
* 装配器解析控制面 JSON 时启用 `DisallowUnknownFields` 并校验无尾随 JSON 数据；若发现控制面夹带任何 `source:"local"` 字段，直接返回 `ERR_ILLEGAL_REMOTE_PARAM` 拒绝执行。

3. 零信任跨进程管道（`internal/bridge` -> `romdal-helper`）：
* `sudoers` 锁定（兼容 CentOS 7 `sudo 1.8.23` 标准语法）：

```text
Defaults:romdal !requiretty, env_reset, !setenv, secure_path="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
romdal ALL=(root) NOPASSWD: /usr/local/libexec/romdal-helper ""
```

  末尾 `""` 严禁传递任何命令行参数，防止通过 `ps` 泄露敏感内容或触发未预期参数分支。

* Stdin 协议与二次校验：`romdal-agent` 仅将 `action`、`request_id`、`task_id` 与 `remote_params` 序列化为 JSON 写入 Stdin。`romdal-helper` 使用 `io.LimitReader` 限制输入上限（2MB），启用 `DisallowUnknownFields` 解码并检查无尾随 JSON 数据，随后以 root 身份独立读取本地只读策略完成二次装配。
* 领域深校验、防符号链接与原子落盘：
  * 文件名防路径穿越：`name != ""`、`name != "." && name != ".."`、`filepath.Base(name) == name`、不含 `/` 及空字节，且严格匹配程序内置正则白名单（`^[a-zA-Z0-9_-]{8,128}$`）。
  * 防符号链接与文件描述符级权限控制：落盘路径校验父目录及目标文件，使用 `O_NOFOLLOW`、`Lstat` 及文件描述符级 `fchmod`/`fchown`/`fsync` + `rename`；私钥临时文件在创建打开瞬间即指定 `0600` 权限，避免任何微秒级权限暴露。
  * 证书校验与版本化原子切换（`cert.deploy` 与 `cert.rollback`）：使用 `crypto/x509` 与 `crypto/tls.X509KeyPair` 解析证书链，验证证书合法性、公钥与传入私钥严格匹配，且叶证书 SAN（`DNSNames`）覆盖请求域名及策略声明的全部 `domains`（否则返回 `ERR_CERT_DOMAIN_MISMATCH`）。通过 `<cert_dir>/.deploy.lock`（`flock`）串行化同站点并发部署；在 `<cert_dir>/versions/.staging-<pid>-<rand>`（`0700`）中以 `O_CREATE|O_EXCL|O_NOFOLLOW` 写入证书（`0644`）与私钥（`0600`）并设置属主后原子 `rename` 为不可变版本目录 `<cert_dir>/versions/<N>`；随后通过临时软链 + 单次 `rename(2)` 原子切换 `versions/current -> <N>`，并在 `<cert_dir>/` 根目录维护静态相对软链（`fullchain.pem -> versions/current/fullchain.pem`、`privkey.pem -> versions/current/privkey.pem`）。历史成功版本全部保留不自动清理；服务重载职责解耦至独立的 `nginx.reload` 任务，并在控制面通过线性链式编排（`on_success` / `on_failure`）衔接 `cert.rollback` 补偿回退。
  * 安全清理（`cert.challenge.cleanup`）：执行 `Lstat` 确认目标为普通文件（拒绝符号链接与目录）后安全删除。

---

### 4.3 基于 OpenSSH 的离线验签自更新与自动回滚（`sys.upgrade`）

#### 判断依据

复用现有运维 SSH 密钥基础设施，无需额外部署 PKI 或硬件密钥。同时必须防备两类极端风险：一是低权限 `romdal-agent` 在 `staging/` 目录实施 TOCTOU 调包攻击；二是新版本二进制在特定老旧内核上启动即崩溃（早于 IPC 健康检查），导致无法自举递增计数器的死锁。

#### 实现细节

1. 签名发布包：发版流水线将 `romdal-agent`、`romdal-helper` 与 `manifest.json`（含语义化版本 `version`、归档包 `bundle_sha256` 及文件哈希清单）打包为 `romdal-bundle-vX.Y.Z.tar.gz`，执行 `ssh-keygen -Y sign -f <privkey> -n romdal-release manifest.json` 生成 `manifest.json.sig`。

2. 纯 Go `SSHSIG` 验签、防 TOCTOU 与替换前预检：
* `romdal-agent` 下载归档包、清单与签名文件至 `/var/lib/romdal/staging/`，通过 Stdin 调用 `romdal-helper` 的 `sys.self_update` 动作。
* `romdal-helper` 校验传入路径位于 `/var/lib/romdal/staging/` 且为非符号链接普通文件后，**一次性将清单、签名与归档包全量读入内存**（设置大小上限，如清单 1MB、归档 64MB），后续所有验签、哈希校验与解包操作全部基于内存字节切片完成，彻底消除 TOCTOU。
* 读取 `/etc/romdal-helper/allowed_signers`（支持注释、多 principal、`namespaces` 与有效期选项），按 OpenSSH `PROTOCOL.sshsig` 线协议解析 `-----BEGIN SSH SIGNATURE-----` PEM 块（校验 `SSHSIG` 魔数、版本 1、`sha256`/`sha512` 与 `romdal-release` 命名空间），确认 `manifest.Version` 严格大于内置当前版本（防降级重放），校验归档包 SHA-256。
* 安全解包至 `root:root 0700` 临时目录：严格校验白名单相对路径，拒绝 `..`、符号链接、硬链接、设备节点与 SUID/SGID 位，并逐文件比对 `manifest.json` 中的 SHA-256。
* **替换前离线预检**：由 `romdal-helper` 直接执行临时目录中的 `new-helper --self-check` 与 `new-agent --self-check`（校验策略与配置解析），任一失败立即中止更新并清理临时目录，正式路径零变动。
* 预检通过后，将当前正在运行的双二进制完整备份至 `/var/lib/romdal-helper/rollback/`，写入 `/var/lib/romdal-helper/pending_verify.json`（`boot_attempts: 0`），再通过同文件系统 `rename()` 原子覆盖正式路径（避免覆盖运行中二进制触发 `ETXTBSY`）。

3. 双保险启动健康门禁与自动回滚：
* **防启动崩溃死锁守卫（Systemd `ExecStartPre`）**：在 `romdal-agent.service` 配置 `PermissionsStartOnly=true` 与 `ExecStartPre=/usr/local/libexec/romdal-boot-guard.sh`。每次 Systemd 唤醒时，该静态 POSIX Shell 脚本以 `root` 身份检查 `/var/lib/romdal-helper/pending_verify.json`：当 `boot_attempts >= 3` 时直接从 `/var/lib/romdal-helper/rollback/` 原子恢复上一正常版本快照、清理状态标记并输出 `CRITICAL` 级 JSON 日志；否则递增 `boot_attempts` 并落盘，确保新版本拥有 3 次完整启动机会且即使在到达 IPC 前即崩溃也能自愈。
* **运行期健康锁定（`sys.verify_health`）**：`romdal-agent` 成功启动后在初始化阶段立即通过 Stdin 调用 `romdal-helper` 的 `sys.verify_health`。`romdal-helper` 校验本地策略与配置完整性，通过后删除 `pending_verify.json` 正式锁定新版本；若失败则拒绝锁定并保留待验证标记，由 `romdal-boot-guard.sh` 在累计失败 3 次后触发回滚。

---

### 4.4 独立控制面与 SQLite 存储设计（`romdal-control`）

#### 判断依据

控制面作为独立单二进制服务运行，一期采用纯 Go `modernc.org/sqlite`（WAL 模式）零外部依赖交付，确保中小规模下高并发轮询稳定无锁冲突且原生兼容 CentOS 7；通过标准北向 REST API 与 Outbox Webhook 与上层 Spring Boot 管理控制台解耦集成。

#### 实现细节

1. 认证与引导（`internal/auth`）：
* 首次注册（`POST /agent/v1/enroll`）：核销短期一次性 `bootstrap_token`，生成全局唯一 `node_id` 与 32 字节密码学随机 `node_token`（数据库仅存 SHA-256 哈希）。
* 日常轮询（`/agent/v1/poll`、`/agent/v1/ack`、`/agent/v1/releases/...`）：校验单向 HTTPS 服务端证书，Agent 在 Header 携带 `X-Node-ID` 与 `Authorization: Bearer <node_token>`。
* 凭证吊销与一键重注册/卸载（单 Token 设计）：一期刻意不引入在线 `sys.rekey`（小规模纯拉取架构下，若旧 Token 已泄露则在线轮换无法阻止攻击者抢先拉取新 Token，反而增加双槽状态机与明文 Token 在任务表流转的风险）。节点凭据泄露或需更换时：
  * 统一在线安装：不存在离线安装脚本。全局 `public_url`（即下发给节点的 `control_url`）、`allowed_signers` 与可选 `ca_cert_pem` 统一配置在 `romdal-control`；调用 `POST /api/v1/bootstrap-tokens` 时必须提供 `config.policies`，控制面生成一次性引导令牌并返回 `curl -fsSL "https://.../bootstrap/v1/install.sh?token=<tok>" | sudo bash`，节点注册时将 `config_json` 持久化到 `nodes` 表（Spring Boot 控制台本身无状态，不额外存储配置）；
  * 原地重注册：调用 `POST /api/v1/nodes/{node_id}/reenroll-tokens` 默认同事务吊销旧凭证并签发 `reenroll` 令牌；省略的 `config` 字段自动复用 `nodes.config_json`（未传 `policies` 时保留目标机现有策略，传入新 `policies` 时先清空旧 `policies.d/*.yaml` 再全量写入），目标机执行 `reenroll.sh` 后原地复用原 `node_id` 恢复 `ACTIVE` 并轮换 `node_token`；
  * 两模式吊销：调用 `POST /api/v1/nodes/{node_id}/revoke`（支持 `mode: "revoke"` 停用清凭证 或 `mode: "uninstall"` 彻底卸载）立即清空 `token_hash` 并置 `REVOKED` 秒级封禁，目标机执行 `revoke.sh` 清理后回调 `POST /bootstrap/v1/revoke-ack` 触发 `node.host_revoked`/`node.uninstalled` Webhook。
* 北向与 Webhook 鉴权：上层管理控制台调用 `/api/v1/*` 时携带静态 `Authorization: Bearer <admin_api_key>`（服务端采用恒定时间比对）；控制面推送 Webhook 时附带 `X-Romdal-Timestamp`、`X-Romdal-Event-ID`、`X-Romdal-Event-Type` 与 `X-Romdal-Signature: sha256=<HMAC-SHA256(secret, timestamp + "." + raw_body)>` 防重放。

2. SQLite 配置与核心表结构（`internal/store`）：
* 连接启用 `PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA busy_timeout=5000; PRAGMA foreign_keys=ON;`，所有写操作经由单写互斥锁或串行通道收敛，彻底消除 `SQLITE_BUSY`。
* 核心表：
  * `nodes`：`node_id` (PK), `hostname`, `token_hash`, `status` (`ACTIVE`/`REVOKED`), `capabilities_json`, `config_json`, `current_mode` (`cruise`/`burst`), `agent_version`, `last_seen_at`, `created_at`
  * `bootstrap_tokens`：`token_hash` (PK), `action` (`install`/`reenroll`/`revoke`/`uninstall`), `target_node_id`, `tags_json`, `config_json`, `expires_at`, `used_at`, `created_at`
  * `tasks`：`task_id` (PK), `node_id`, `task_type`, `priority` (INT, `sys.*`=100, 业务任务=0), `remote_params_json`, `result_json`, `status` (`WAITING`/`PENDING`/`DISPATCHED`/`ACKED`/`DEAD_LETTER`/`CANCELLED`), `chain_id`, `parent_task_id`, `trigger_on` (`on_success`/`on_failure`), `retry_count`, `last_error`, `created_at`, `dispatched_at`, `acked_at`
  * `outbox_events`：`event_id` (PK), `event_type`, `payload_json`, `delivery_status` (`PENDING`/`DELIVERED`/`FAILED`), `retry_count`, `next_retry_at`, `created_at`
  * `releases`：`version` (PK), `bundle_url`, `bundle_path`, `bundle_sha256`, `manifest_json`, `signature_pem`, `created_at`
* 敏感凭据终态脱敏：任务进入终态（`ACKED`、`DEAD_LETTER`、`CANCELLED`）时，自动将 `tasks.remote_params_json` 中的 `private_key_pem` 替换为 `"[REDACTED]"`，避免私钥长期滞留数据库。

3. 队列调度、能力校验与 Outbox 回推（`internal/scheduler` & `internal/webhook`）：
* 投递校验与模式协同：上层控制台调用 `POST /api/v1/tasks` 投递任务时，控制面生成唯一 `task_id`，检查节点 `ACTIVE` 状态及 `capabilities_json`（`sys.*` 对所有活跃节点放行；业务动作检查 `enabled_actions` 是否包含该动作，对 `cert.*` 动作还检查 `resources.cert` 是否匹配目标 `domain`，精确优先并支持单级通配符回退）；若 `auto_burst=true` 且节点处于 `cruise`，同事务在队首插入高优先级（`priority=100`）的 `sys.mode(burst)` 指令，同时 `poll` 响应也可携带 `desired_mode` 提示。
* 北向按域名发现：`GET /api/v1/nodes?domain=<domain>` 支持上层控制台直接按域名筛选具备对应能力且处于 `ACTIVE` 状态的节点。
* 优先级拉取与挂起任务即时重投：`POST /agent/v1/poll` 按 `priority DESC, created_at ASC` 领取未终态任务（`status IN ('PENDING', 'DISPATCHED')`），控制面不设租约锁与重试上限；配合宿主机 `flock` 单实例约束与 Agent 7 天 Executed Journal，保证网络丢包或节点重启下不丢任务、不重复执行，且 Ack 丢包后下一次轮询即可立即补发。
* 任务状态流转、链式编排与 Outbox：任务重试计数与 DLQ 判定完全由 Agent 侧 `max_task_retries` 主导。`POST /api/v1/tasks` 支持递归 `on_success` / `on_failure` 线性链式编排（预检全链能力后单事务入库，子任务初始为 `WAITING`）。`Ack` 上报 `SUCCEEDED` 转 `ACKED`（发 `task.acked`，同事务激活 `on_success` 子任务并级联取消 `on_failure` 分支）、`RETRYING` 保持 `DISPATCHED` 仅更新 `retry_count` 与 `last_error`（不发 Webhook）、`TERMINAL_FAILED` 转 `DEAD_LETTER`（发 `task.dead_letter`，同事务激活 `on_failure` 补偿任务并通过 `AckResponse.desired_mode="burst"` 保持节点处于爆发模式，同时级联取消 `on_success` 分支）。终态更新与 `outbox_events` 写入在同一 SQLite 事务内完成，后台协程按指数退避推送至控制台 Webhook。

4. 南北向 REST API 契约与内建制品托管：
* 南向节点端点（`southbound`）：
  * `POST /agent/v1/enroll`
  * `POST /agent/v1/poll`
  * `POST /agent/v1/ack`
  * `GET /agent/v1/releases/{version}` 与 `GET /agent/v1/releases/{version}/bundle`（支持控制面本地目录托管签名归档包，适应完全无外网隔离环境）
* 北向管理端点（`northbound`）：
  * `POST /api/v1/bootstrap-tokens`
  * `GET /api/v1/nodes`、`GET /api/v1/nodes/{node_id}`、`POST /api/v1/nodes/{node_id}/reenroll-tokens`、`POST /api/v1/nodes/{node_id}/revoke`、`POST /api/v1/nodes/{node_id}/mode`
  * `POST /api/v1/tasks`、`GET /api/v1/tasks/{task_id}`、`POST /api/v1/tasks/{task_id}/cancel`、`GET /api/v1/task-chains/{chain_id}`
  * `POST /api/v1/releases`
  * `GET /healthz`
* 引导与宿主机清理端点（`bootstrap`，一次性令牌鉴权）：
  * `GET /bootstrap/v1/install.sh`、`GET /bootstrap/v1/reenroll.sh`、`GET /bootstrap/v1/revoke.sh`、`GET /bootstrap/v1/bundle`、`POST /bootstrap/v1/revoke-ack`

---

## 5. 一期内置业务模块契约（`modules/cert`）

针对半自动 HTTP 文件验证与证书轮换场景，实现三个原子业务指令：

1. `cert.challenge.mount`
* `remote_params`：`domain`（`role:"lookup_key"`，非通配符）、`file_name`、`token_body`
* `local_policy`：`domains`、`challenge_dir`、`file_mode`、`challenge_owner`
* 动作：校验文件名无路径穿越且匹配正则后，使用 `O_NOFOLLOW` 防符号链接原子写入验证文件至 `challenge_dir/file_name`。

2. `cert.deploy`
* `remote_params`：`domain`（`role:"lookup_key"`）、`fullchain_pem`、`private_key_pem`
* `local_policy`：`domains`、`cert_dir`、`cert_owner`
* 动作：解析验证 X.509 证书链、私钥匹配性及叶证书 SAN 对请求域名与策略全部 `domains` 的覆盖；在 `<cert_dir>/versions/<N>/` 中不可变写入证书（`0644`）与私钥（`0600`），通过单次 `rename(2)` 原子切换 `versions/current -> <N>` 并维护根目录静态相对软链（保留历史成功版本）。

3. `cert.rollback`
* `remote_params`：`domain`（`role:"lookup_key"`）、`target_version`（可选）
* `local_policy`：`domains`、`cert_dir`
* 动作：加 `.deploy.lock` 原子将 `versions/current` 切回指定版本或上一历史版本（保留全部版本目录供审计；无可用版本返回 `ERR_ROLLBACK_UNAVAILABLE`）。

4. `cert.challenge.cleanup`
* `remote_params`：`domain`（`role:"lookup_key"`，非通配符）、`file_name`
* `local_policy`：`domains`、`challenge_dir`
* 动作：校验路径合法性并 `Lstat` 确认目标为普通文件（非符号链接/目录）后安全删除 `challenge_dir/file_name` 下的过期验证文件。

5. `nginx.reload`（`modules/nginx`）
* `remote_params`：空（拒绝任何未知参数）
* 动作：直接执行 `/usr/bin/systemctl reload nginx`（无 Shell 注入，带 30s 超时），由目标机标准化的 `nginx.service` `ExecReload` 负责配置预检（`-t`）与优雅重载（`-s reload`），失败返回 `ERR_NGINX_RELOAD_FAILED`。

---

## 6. 审计日志与可观测性规范

1. 结构化日志：`romdal-agent` 与 `romdal-helper` 统一向 `stderr` 输出单行 JSON 日志（由 Systemd `journald` 收集），严禁向 `stdout` 输出非协议杂音（`romdal-helper` 的 `stdout` 专用于返回 IPC 响应 JSON）。
2. 全链路追踪：每次特权调用生成唯一 `request_id`，串联 `task_id`、`action`、`target_key`、`result`、`duration_ms` 与 `error_code`，确保低权限调度与 root 动作可精确审计关联。
3. 敏感信息防泄露：所有结构化日志严禁打印 `private_key_pem`、`node_token`、`bootstrap_token` 或未经脱敏的敏感 `remote_params` 内容。
