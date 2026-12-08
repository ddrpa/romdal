# Römdal 支持的任务、扩展包与内置命令参考

本文档汇总当前项目中已经实现的**控制面可下发任务**、**业务扩展包（Modules）**、**Agent ↔ Helper 内部特权 IPC 动作**以及**内置命令行工具（CLI）与运维脚本**，并说明各自的参数来源、约束与具体执行操作。

---

## 1. 概览与任务分类体系

Römdal 的任务与命令分为 4 个层次：

1. **内置系统任务（`sys` 模块）**：由 [agent/internal/sysmod/sysmod.go](../agent/internal/sysmod/sysmod.go) 实现，在 `romdal-agent` 中**始终强制启用**（`force=true`），不受 `agent.yaml` 中 `enabled_actions` 限制（`sys.*` 默认允许，无需额外声明）；控制面调度器会为其自动赋予高优先级（`priority = 100`）。
2. **业务扩展包任务（`agent/modules/*`）**：通过 `sdk.Module` 接口注册，必须在节点 `/etc/romdal/agent.yaml` 的 `enabled_actions` 中显式声明每一个允许的动作。参数采用**正交隔离**设计：
   * `source:"remote"`：由控制面在 `remote_params` 中下发。
   * `source:"local"`：仅从目标机只读策略目录 `/etc/romdal-helper/policies.d/*.yaml` 读取。若远端任务试图传入 `source:"local"` 字段，会被 `romdal-agent` / `romdal-helper` 直接拒绝并返回 `ERR_ILLEGAL_REMOTE_PARAM`。
   * 目前项目已实现的业务扩展包为 **`cert`** 与 **`nginx`**（纯动作模块，由 `enabled_actions` 按动作授权）。
3. **Agent ↔ Helper 内部特权 IPC 动作**：仅限本机 `romdal-agent` 通过 `sudo -n` 调用无参数的 `romdal-helper`，经由匿名 Stdin/Stdout 传输 JSON（请求体上限 `2MB`），**不可由控制面直接作为 `task_type` 下发**。
4. **内置命令行（CLI）与运维脚本**：包括 `romdal-agent`、`romdal-helper`、`romdal-control` 的命令行子命令与参数、`romdal-boot-guard.sh` 启动守卫脚本、控制面 `/bootstrap/v1/*` 引导脚本端点以及 `Makefile` 构建命令。

### 总览速查表

| 类别 | 标识 / 名称 | 归属 | 触发方式 | 核心作用 |
| :--- | :--- | :--- | :--- | :--- |
| 内置系统任务 | `sys.mode` | `sys` | 控制面 `POST /api/v1/nodes/{node_id}/mode` 或 `POST /api/v1/tasks` | 切换节点巡航（`cruise`）与爆发（`burst`）轮询模式 |
| 内置系统任务 | `sys.upgrade` | `sys` | 控制面 `POST /api/v1/tasks` | 拉取签名发布包并通过 `romdal-helper` 原子自更新 |
| 业务扩展包任务 | `cert.challenge.mount` | `cert` | 控制面 `POST /api/v1/tasks` | 原子挂载 ACME/HTTP 验证文件 |
| 业务扩展包任务 | `cert.deploy` | `cert` | 控制面 `POST /api/v1/tasks` | 校验并版本化不可变落盘 X.509 证书与私钥，单次 `rename` 原子切换 `versions/current` 软链（仅做证书落盘，不触发服务重载） |
| 业务扩展包任务 | `cert.rollback` | `cert` | 控制面 `POST /api/v1/tasks` | 原子将 `versions/current` 软链回退至指定版本或上一历史版本（保留全部版本目录） |
| 业务扩展包任务 | `cert.challenge.cleanup` | `cert` | 控制面 `POST /api/v1/tasks` | 安全校验并清理过期 HTTP 验证文件 |
| 业务扩展包任务 | `nginx.reload` | `nginx` | 控制面 `POST /api/v1/tasks` | 执行 `/usr/bin/systemctl reload nginx` 重载 Nginx 服务（通常作为 `cert.deploy` 的 `on_success` 下游编排任务） |
| 内部特权 IPC | `sys.capabilities` | `helper` | 本机 `romdal-agent` 注册/轮询时内部调用 | 扫描本地策略并返回非敏感逻辑资源键清单 |
| 内部特权 IPC | `sys.self_update` | `helper` | 本机 `romdal-agent` 执行 `sys.upgrade` 时内部调用 | OpenSSH 验签、防降级校验、安全解压、预检、备份与原子替换 |
| 内部特权 IPC | `sys.verify_health` | `helper` | 本机 `romdal-agent` 每次启动 `RunOnce` 时内部调用 | 校验本地策略健康度，健康时提交删除待验证更新标记 |

---

## 2. 内置系统任务（`sys` 模块）

定义位置：[agent/internal/sysmod/sysmod.go](../agent/internal/sysmod/sysmod.go)、[pkg/protocol/envelope.go](../pkg/protocol/envelope.go)。

### 2.1 `sys.mode` — 切换节点轮询模式

* **触发入口**：
  * `POST /api/v1/nodes/{node_id}/mode`（请求体 `{"mode": "cruise" | "burst"}`）
  * 或 `POST /api/v1/tasks`（`task_type: "sys.mode"`，控制面自动赋予 `priority = 100`）
* **参数（`protocol.SysModeParams`）**：

| 参数名 | 类型 | 来源 | 必填 | 说明 |
| :--- | :--- | :--- | :--- | :--- |
| `mode` | `string` | `source:"remote"` | 是 | 目标轮询模式，仅允许 `"cruise"` 或 `"burst"` |

* **执行操作**：
  1. 校验 `mode` 必须为 `cruise` 或 `burst`，否则返回 `ERR_INVALID_REQUEST`。
  2. 在 `romdal-agent` 进程内直接更新本地 `state.db`（不调用 `romdal-helper`）：
     * **切换为 `burst`**：清空 `next_poll_at`，并设置 `burst_expires_at = now + burst_ttl`（默认 `6h`）。超过 `burst_ttl` 未再刷新时，下次唤醒会自动降级回 `cruise`。
     * **切换为 `cruise`**：清空 `burst_expires_at`，并设置 `next_poll_at = now + cruise_interval + random(cruise_jitter)`（默认 `1h + 0~5m`）。在此时间点前由 Systemd Timer 唤醒会静默退出，不产生网络请求。
* **返回输出**：`{"mode": "<cruise|burst>"}`

---

### 2.2 `sys.upgrade` — 签名自更新

* **触发入口**：`POST /api/v1/tasks`（`task_type: "sys.upgrade"`，控制面自动赋予 `priority = 100`）
* **参数（`protocol.SysUpgradeParams`）**：

| 参数名 | 类型 | 来源 | 必填 | 说明 |
| :--- | :--- | :--- | :--- | :--- |
| `version` | `string` | `source:"remote"` | 是 | 目标发布版本的 SemVer 字符串（必须严格大于当前运行版本 `version.Version`） |

* **执行操作**：
  1. **`romdal-agent` 拉取与暂存**：调用控制面 `GET /agent/v1/releases/{version}` 获取 `manifest_json`、`signature_pem` 与 `bundle_url`，将 `manifest.json`、`manifest.json.sig` 和 `romdal-bundle-v<version>.tar.gz` 写入 `<state_dir>/staging/`（权限 `0600`），并在函数退出时清理这 3 个暂存文件。
  2. **调用特权 IPC**：通过 bridge 向 `romdal-helper` 发送 `sys.self_update` IPC 请求（仅传递上述 3 个纯文件名）。
  3. **`romdal-helper` 验签、防降级与原子替换**：
     * **防 TOCTOU 内存读取**：校验暂存文件名无路径分隔符或 dot 段，确认 `staging/` 为真实目录且文件为非常规文件之外的常规非符号链接文件，一次性读入内存（大小限制：`manifest.json` 1MB、`manifest.json.sig` 64KB、`bundle` 64MB）。
     * **OpenSSH SSHSIG 验签**：读取 `/etc/romdal-helper/allowed_signers`，以命名空间 `romdal-release` 验证 `manifest.json.sig` 对 `manifest.json` 的签名（失败返回 `ERR_SIG_INVALID`）。
     * **SemVer 防降级校验**：校验 `manifest.Version > version.Version`（否则返回 `ERR_DOWNGRADE_REJECTED`）。
     * **哈希与安全解压**：校验归档包整体 SHA-256，解压至 root 专属临时目录（`0700`）并校验逐文件 SHA-256；仅允许 `romdal-agent`、`romdal-helper` 与 `manifest.json`，拒绝路径穿越、SUID/SGID 位及符号链接等非常规条目。
     * **预检与备份**：分别执行新二进制的 `romdal-helper --self-check` 与 `romdal-agent --self-check`（失败返回 `ERR_PREFLIGHT_FAILED`）；备份现有二进制到 `/var/lib/romdal-helper/rollback/`；写入 `/var/lib/romdal-helper/pending_verify.json`（`boot_attempts: 0`）。
     * **原子替换**：通过同文件系统临时文件写入 + `fsync` + `rename` 原子替换 `romdal-helper` 与 `romdal-agent`；若中途替换失败则立即执行回滚。
* **返回输出**：`{"target_version", "previous_version", "signer_fingerprint", "pending_verify": true}`
* **常见错误码**：`ERR_SIG_INVALID`、`ERR_DOWNGRADE_REJECTED`、`ERR_HASH_MISMATCH`、`ERR_PREFLIGHT_FAILED`、`ERR_INVALID_FILENAME`、`ERR_SYMLINK_REJECTED`、`ERR_IPC_FAILED`

---

## 3. 业务扩展包任务：`cert` 模块

定义位置：[agent/modules/cert/module.go](../agent/modules/cert/module.go)、[agent/modules/cert/types.go](../agent/modules/cert/types.go)、[agent/internal/helper/cert_ops.go](../agent/internal/helper/cert_ops.go)。

* **启用前提**：
  1. 目标机 `/etc/romdal/agent.yaml` 中配置 `enabled_actions` 包含所需动作（如 `cert.challenge.mount`、`cert.deploy`、`cert.rollback`、`cert.challenge.cleanup`）。
  2. 目标机 `/etc/romdal-helper/policies.d/*.yaml` 中通过 `cert:` 列表配置站点策略，且每条策略显式声明非空 `domains` 列表（单节点内不可重复声明同一归一化域名，支持多域名 SAN 与单级通配符 `*.example.com`）。
  3. 控制面调度器在 `POST /api/v1/tasks` 入队时会校验节点的 `enabled_actions` 是否包含该具体动作，以及 `remote_params.domain` 是否匹配节点上报的 `capabilities.resources.cert` 白名单（精确优先，支持单级通配符回退）。

### 3.1 `cert.challenge.mount` — 挂载 HTTP/ACME 验证文件

* **参数（`cert.ChallengeMountParams`）**：

| 参数名 | 类型 | 来源 | 必填 | 说明 |
| :--- | :--- | :--- | :--- | :--- |
| `domain` | `string` | `source:"remote"` | 是 | 站点域名（`role:"lookup_key"`），自动归一化；不可为字面通配符 |
| `file_name` | `string` | `source:"remote"` | 是 | 验证文件名；禁止空值、`.`、`..`、`/`、`\`、`\0`，必须为裸文件名且匹配内置正则 `^[a-zA-Z0-9_-]{8,128}$` |
| `token_body` | `string` | `source:"remote"` | 是 | 验证文件内容 |
| `domains` | `[]string` | `source:"local"` | 是 | 本地策略声明的站点域名列表（支持多域 SAN 与单级通配符） |
| `challenge_dir` | `string` | `source:"local"` | 是 | 本地验证目录（必须为绝对路径的真实目录，不可为符号链接） |
| `file_mode` | `os.FileMode` | `source:"local"` | 否 | 文件权限（支持八进制字符串如 `"0644"` 或整数），默认 `0644` |
| `challenge_owner` | `string` | `source:"local"` | 否 | 文件属主，格式为 `user` 或 `user:group` |

* **执行操作**：
  1. `romdal-agent` 校验远端正交参数及域名格式后通过 IPC 交由 `romdal-helper` 执行。
  2. `romdal-helper` 按 `domain`（精确优先、单级通配符回退）合并本地策略并校验 `file_name` 满足路径穿越防护及内置文件名正则 `^[a-zA-Z0-9_-]{8,128}$`（失败报 `ERR_INVALID_FILENAME`）。
  3. 校验 `challenge_dir` 为真实目录且目标路径非符号链接（否则报 `ERR_SYMLINK_REJECTED`）。
  4. 在 `challenge_dir` 同目录下以 `O_CREATE|O_EXCL|O_NOFOLLOW` 和目标权限创建临时文件，写入 `token_body`、执行 `chmod`、`chown`、`fsync`，再次 `Lstat` 确认目标未变为符号链接后原子 `rename` 至目标文件并 `fsync` 目录。
* **返回输出**：`{"domain", "path", "bytes"}`

---

### 3.2 `cert.deploy` — 部署证书与私钥

* **参数（`cert.CertDeployParams`）**：

| 参数名 | 类型 | 来源 | 必填 | 说明 |
| :--- | :--- | :--- | :--- | :--- |
| `domain` | `string` | `source:"remote"` | 是 | 站点域名（`role:"lookup_key"`），自动归一化；允许传入策略对应的通配符模式 |
| `fullchain_pem` | `string` | `source:"remote"` | 是 | 完整 X.509 证书链 PEM |
| `private_key_pem` | `string` | `source:"remote"` | 是 | 私钥 PEM（控制面在任务进入终态后会自动将其脱敏为 `[REDACTED]`） |
| `domains` | `[]string` | `source:"local"` | 是 | 本地策略声明的站点域名列表（用于路由与 X.509 SAN 覆盖强校验） |
| `cert_dir` | `string` | `source:"local"` | 是 | 版本化证书根目录（绝对路径真实目录，维护 `versions/{1,2,current -> 2}` 与根目录静态相对软链） |
| `cert_owner` | `string` | `source:"local"` | 否 | 证书、私钥及新建版本目录属主，格式为 `user` 或 `user:group` |

* **执行操作**：
  1. **证书链、私钥匹配与 X.509 SAN 域校验**：逐块解码 `fullchain_pem`（要求全部为 `CERTIFICATE` PEM 块且至少包含 1 张有效 X.509 证书），调用 `tls.X509KeyPair` 验证叶证书公钥与 `private_key_pem` 匹配（失败返回 `ERR_CERT_KEY_MISMATCH`）；同时严格校验叶证书 `DNSNames` SAN 必须完整覆盖请求 `domain` 及本地策略声明的全部 `domains`（失败返回 `ERR_CERT_DOMAIN_MISMATCH`）。
  2. **路径校验**：校验 `cert_dir` 为非 `/` 绝对路径。
  3. **目录初始化、互斥锁与预检**：确认或创建真实目录 `<cert_dir>` 与 `<cert_dir>/versions`（配置 `cert_owner` 时 `0750` 否则 `0755`），对 `<cert_dir>/.deploy.lock`（`0600`）加 `flock` 独占锁；预检根目录静态软链与 `versions/current` 合法性（若根目录存在普通文件或非预期软链则拒绝并返回 `ERR_SYMLINK_REJECTED`），计算下一递增版本号 `N = maxVersion + 1`。
  4. **不可变版本落盘**：在 `<cert_dir>/versions/.staging-<pid>-<rand>`（`0700`）中以 `O_CREATE|O_EXCL|O_NOFOLLOW` 写入证书（`0644`）与私钥（`0600`），完成 `fchmod`/`fchown`/`fsync` 后原子 `rename` 为 `<cert_dir>/versions/<N>`。
  5. **原子软链切换**：通过同目录临时软链 + 单次 `rename(2)` 原子切换 `versions/current -> <N>`，并在 `<cert_dir>/` 根目录按需创建静态相对软链 `fullchain.pem -> versions/current/fullchain.pem` 与 `privkey.pem -> versions/current/privkey.pem`。所有历史成功版本均保留不自动清理（若创建根目录软链自身失败则自动清理本次失败版本并恢复 `versions/current`）。
* **返回输出**：`{"domain", "matched_domains", "cert_dir", "version", "previous_version", "current_link", "version_dir", "cert_path", "key_path"}`

---

### 3.3 `cert.rollback` — 回退证书版本

* **参数（`cert.CertRollbackParams`）**：

| 参数名 | 类型 | 来源 | 必填 | 说明 |
| :--- | :--- | :--- | :--- | :--- |
| `domain` | `string` | `source:"remote"` | 是 | 站点域名（`role:"lookup_key"`） |
| `target_version` | `int` | `source:"remote"` | 否 | 目标版本号；省略或为 `0` 时自动回退到小于当前版本的最大历史版本 |
| `domains` | `[]string` | `source:"local"` | 是 | 本地策略声明的站点域名列表 |
| `cert_dir` | `string` | `source:"local"` | 是 | 版本化证书根目录 |

* **执行操作**：
  1. 对 `<cert_dir>/.deploy.lock` 加独占锁，校验根目录软链与 `versions/current` 合法性。
  2. 定位目标版本目录 `<cert_dir>/versions/<target_version>`（若无更早历史版本或目标版本不存在则返回 `ERR_ROLLBACK_UNAVAILABLE`），确认目标证书和私钥为常规非符号链接文件。
  3. 通过单次 `rename(2)` 原子将 `versions/current` 切换至 `<target_version>`，并保留所有版本目录供审计。
* **返回输出**：`{"domain", "matched_domains", "cert_dir", "previous_version", "version", "current_link", "version_dir", "cert_path", "key_path"}`

---

### 3.4 `cert.challenge.cleanup` — 清理过期验证文件

* **参数（`cert.ChallengeCleanupParams`）**：

| 参数名 | 类型 | 来源 | 必填 | 说明 |
| :--- | :--- | :--- | :--- | :--- |
| `domain` | `string` | `source:"remote"` | 是 | 站点域名（`role:"lookup_key"`），自动归一化；不可为字面通配符 |
| `file_name` | `string` | `source:"remote"` | 是 | 待清理验证文件名（裸文件名） |
| `domains` | `[]string` | `source:"local"` | 是 | 本地策略声明的站点域名列表 |
| `challenge_dir` | `string` | `source:"local"` | 是 | 本地验证目录（绝对路径真实目录） |

* **执行操作**：
  1. 校验 `file_name` 满足路径穿越防护与内置文件名正则 `^[a-zA-Z0-9_-]{8,128}$`，并确认 `challenge_dir` 为真实目录。
  2. `Lstat` 目标路径：
     * 若文件不存在，幂等返回 `removed: false`。
     * 若为符号链接或非常规文件，拒绝删除并返回 `ERR_SYMLINK_REJECTED`。
  3. 删除目标常规文件并返回 `removed: true`。
* **返回输出**：`{"domain", "path", "removed": <bool>}`

---

## 3.5 业务扩展包任务：`nginx` 模块

定义位置：[agent/modules/nginx/module.go](../agent/modules/nginx/module.go)、[agent/modules/nginx/types.go](../agent/modules/nginx/types.go)、[agent/internal/helper/nginx_ops.go](../agent/internal/helper/nginx_ops.go)。

* **启用前提**：目标机 `/etc/romdal/agent.yaml` 中配置 `enabled_actions` 包含 `nginx.reload`（无需额外配置 `policies.d` 本地策略）。

### `nginx.reload` — 预检并重载 Nginx

* **参数**：无（`remote_params` 必须为空或 `{}`，传入任意字段返回 `ERR_INVALID_REQUEST`）。
* **执行操作**：由 `romdal-helper` 直接调用固定绝对路径执行 `/usr/bin/systemctl reload nginx`（不使用 Shell，带 `30s` 超时），由目标机标准化的 `nginx.service` `ExecReload` 完成 `-t` 预检与 `-s reload`；失败返回 `ERR_NGINX_RELOAD_FAILED`。
* **返回输出**：`{"service": "nginx", "action": "reload", "reloaded": true}`

---

## 4. Agent ↔ Helper 内部特权 IPC 动作

定义位置：[pkg/protocol/ipc.go](../pkg/protocol/ipc.go)、[agent/internal/helper/dispatcher.go](../agent/internal/helper/dispatcher.go)。

`romdal-helper` 在 IPC 模式下接收 `IPCRequest`（`request_id`、`task_id`、`action`、`remote_params`），其中 `cert.challenge.mount`、`cert.deploy`、`cert.rollback`、`cert.challenge.cleanup`、`nginx.reload` 对应第 3 节的同名任务；其余 3 个 `sys.*` 动作仅限本机内部调用：

| IPC Action | 参数（`remote_params`） | 执行操作与返回 |
| :--- | :--- | :--- |
| `sys.capabilities` | 无 | 加载 `/etc/romdal-helper/policies.d`，仅提取并返回非敏感逻辑资源键清单（`{"resources": {"cert": ["example.com", "www.example.com", ...]}}`），供 `enroll` 与 `poll` 上报节点能力 |
| `sys.self_update` | `bundle_file`、`manifest_file`、`sig_file`（均为 `staging/` 下的纯文件名） | 由 `sys.upgrade` 触发，执行 OpenSSH 验签、SemVer 防降级、SHA-256 校验与安全解压、`--self-check` 预检、备份快照、`pending_verify.json` 写入及原子替换 |
| `sys.verify_health` | 无 | 在 `romdal-agent` 每次 `RunOnce` 启动时执行健康门禁：检查 `LoadPolicies` 是否正常解析。健康且存在 `pending_verify.json` 时删除该文件以提交更新（`committed: true`）；失败计数与自动回滚由 `romdal-boot-guard.sh` 单一负责 |

---

## 5. 内置命令行（CLI）与运维脚本

### 5.1 `romdal-agent`（[agent/cmd/romdal-agent/main.go](../agent/cmd/romdal-agent/main.go)）

| 命令形式 | 参数说明 | 执行操作 |
| :--- | :--- | :--- |
| `romdal-agent [flags]` | `--config`（默认 `/etc/romdal/agent.yaml`）<br>`--debug`（允许明文 `http://` 控制面，严禁用于生产） | 执行单次 Systemd Timer 脉冲（`RunOnce`）：`agent.lock` 非阻塞互斥锁 → `sys.verify_health` 启动门禁 → 恢复中断的分片任务 → 双模退避判断（`cruise` 未到点静默退出 / `burst_ttl` 超时降级）→ 上报能力并 `poll` → 7 天 `ExecutedJournal` 幂等重放或执行任务 → `ack` 回报 |
| `romdal-agent enroll [flags]` | `--token`（必填，一次性引导令牌）<br>`--config`（默认 `/etc/romdal/agent.yaml`）<br>`--force`（覆盖已有 `credentials.json`）<br>`--debug` | 查询本地 `sys.capabilities` 并调用 `POST /agent/v1/enroll` 完成节点注册，将 `node_id`、`node_token`、`control_url` 写入 `<state_dir>/identity/credentials.json`（`0600`） |
| `romdal-agent --self-check [flags]` | `--config`（默认 `/etc/romdal/agent.yaml`）<br>`--debug` | 预检配置加载与校验（若配置文件尚不存在则直接退出 0，供安装/自更新预检使用） |
| `romdal-agent --version` | 无 | 输出当前编译版本 `version.Version` |

### 5.2 `romdal-helper`（[agent/cmd/romdal-helper/main.go](../agent/cmd/romdal-helper/main.go)）

| 命令形式 | 参数说明 | 执行操作 |
| :--- | :--- | :--- |
| `romdal-helper`（无参数） | 通过 Stdin 传入单条 JSON `IPCRequest`（上限 2MB，拒绝未知字段与尾随数据） | 分发执行特权 IPC 动作，向 Stdout 输出单行 JSON `IPCResponse`（执行失败时退出码为 `1`；若传入未知命令行参数则退出码为 `2`） |
| `romdal-helper --self-check` | 无 | 校验 `/etc/romdal-helper/policies.d` 下所有策略 YAML 是否可正常解析 |
| `romdal-helper --version` | 无 | 输出当前编译版本 `version.Version` |

### 5.3 `romdal-control`（[control/cmd/romdal-control/main.go](../control/cmd/romdal-control/main.go)）

| 命令形式 | 主要参数 / 环境变量 | 执行操作 |
| :--- | :--- | :--- |
| `romdal-control [flags]` | `--config`（`control.yaml` 路径）<br>`--listen`（默认 `:8443`）<br>`--db`（默认 `/var/lib/romdal-control/romdal.db`）<br>`--admin-key`（或 `ROMDAL_ADMIN_API_KEY`，必填）<br>`--webhook-url`、`--webhook-secret`（或 `ROMDAL_WEBHOOK_SECRET`）<br>`--tls-cert`、`--tls-key`（需成对指定；均省略时以 HTTP 启动）<br>`--public-url`、`--install-artifacts-dir`<br>`--allowed-signers` / `--allowed-signers-file`<br>`--ca-cert-file` | 打开 SQLite（WAL 模式），挂载 `/api/v1/*` 北向管理接口、`/agent/v1/*` 南向节点接口、`/bootstrap/v1/*` 引导端点及 `/healthz`；若配置了 `webhook_url` 则启动异步 Outbox Webhook 推送协程 |
| `romdal-control --version` | 无 | 输出当前编译版本 `version.Version` |

### 5.4 运维守卫、引导脚本与构建命令

* **静态启动回滚守卫**（[deploy/scripts/romdal-boot-guard.sh](./deploy/scripts/romdal-boot-guard.sh)）：由 Systemd `ExecStartPre` 以 `root` 身份在 `romdal-agent` 启动前运行。当 `/var/lib/romdal-helper/pending_verify.json` 存在且 `boot_attempts >= 3` 时从 `/var/lib/romdal-helper/rollback/` 原子恢复旧版 `romdal-agent` 与 `romdal-helper`，否则递增 `boot_attempts` 并落盘。
* **控制面 Bootstrap 引导端点**（[control/internal/bootstrap/handler.go](../control/internal/bootstrap/handler.go)）：
  * `GET /bootstrap/v1/install.sh?token=<tok>`：目标机一键安装、初始化目录与策略、`--self-check`、`enroll` 并启用 `romdal-agent.timer`。
  * `GET /bootstrap/v1/reenroll.sh?token=<tok>`：原地重注册（复用原 `node_id`，可同步覆盖 `policies.d/*.yaml`）。
  * `GET /bootstrap/v1/revoke.sh?token=<tok>`：支持 `revoke`（仅清理本地凭证与状态）与 `uninstall`（停止服务并彻底卸载二进制、配置与用户），并回调 `POST /bootstrap/v1/revoke-ack`。
* **Makefile 构建与发版命令**（[Makefile](../Makefile)）：
  * `make build`（等价于 `build-control` + `build-agent` + `build-helper`，强制 `CGO_ENABLED=0` 静态编译至 `bin/`）
  * `make test`（运行 `go test -race ./...`）
  * `make clean`（清理 `bin/` 与 `dist/`）
  * `make release-bundle VERSION=<ver> [SIGN_KEY=<ed25519_key>]`（生成带 SHA-256 清单的 `dist/romdal-bundle-v<ver>.tar.gz`、`manifest.json` 及可选 `manifest.json.sig`）

---

## 6. 通用任务投递参数与标准错误码速查

### 6.1 北向投递信封（`POST /api/v1/tasks`）

定义位置：[control/internal/scheduler/scheduler.go](../control/internal/scheduler/scheduler.go)。

| 字段 | 类型 | 必填 | 说明 |
| :--- | :--- | :--- | :--- |
| `node_id` | `string` | 是 | 目标节点 ID（节点须处于 `ACTIVE` 状态） |
| `task_type` | `string` | 是 | 任务类型（如 `sys.mode`、`sys.upgrade`、`cert.challenge.mount`、`cert.deploy`、`cert.rollback`、`cert.challenge.cleanup`、`nginx.reload`） |
| `remote_params` | `object` | 按任务要求 | 仅允许对应任务的 `source:"remote"` 参数 |
| `auto_burst` | `bool` | 否 | 为 `true` 时在节点下一次 `poll` 时自动插队并切入 `burst` 模式 |
| `on_success` | `object` | 否 | 线性链式编排：当前任务进入 `ACKED` 后自动激活的子任务（支持递归嵌套 `on_success` / `on_failure`） |
| `on_failure` | `object` | 否 | 线性链式编排：当前任务进入 `DEAD_LETTER` 后自动激活的补偿任务（控制面同步下发 `desired_mode: "burst"` 保持爆发模式） |

### 6.2 标准协议错误码（[pkg/protocol/envelope.go](../pkg/protocol/envelope.go)）

| 错误码 | 含义 |
| :--- | :--- |
| `ERR_ILLEGAL_REMOTE_PARAM` | 远端试图注入仅限本地策略的 `source:"local"` 字段 |
| `ERR_POLICY_NOT_FOUND` | 未找到对应模块或 `domain` 的本地策略，或缺少必填本地字段 |
| `ERR_INVALID_FILENAME` | 文件名包含路径分隔符/空字节/dot 段，或不符合内置文件名正则 `^[a-zA-Z0-9_-]{8,128}$` |
| `ERR_SYMLINK_REJECTED` | 目标目录或目标/暂存文件为符号链接或非常规文件 |
| `ERR_CERT_KEY_MISMATCH` | X.509 证书链格式无效，或叶证书与私钥不匹配 |
| `ERR_CERT_DOMAIN_MISMATCH` | X.509 叶证书 SAN 未覆盖请求域名或本地策略声明的全部 `domains` |
| `ERR_NGINX_RELOAD_FAILED` | `nginx.reload` 执行 `nginx -t` 或 `systemctl reload nginx` 失败 |
| `ERR_ROLLBACK_UNAVAILABLE` | `cert.rollback` 无可用历史版本或指定版本号不存在 |
| `ERR_SIG_INVALID` | 发布包 `manifest.json.sig` OpenSSH 签名校验失败 |
| `ERR_DOWNGRADE_REJECTED` | 自更新目标版本不大于当前运行版本，拒绝降级 |
| `ERR_HASH_MISMATCH` | 归档包或内部文件 SHA-256 校验失败，或缺少必需文件 |
| `ERR_PREFLIGHT_FAILED` | 自更新前对新二进制执行 `--self-check` 预检失败 |
| `ERR_IPC_FAILED` | `romdal-agent` 通过 `sudo -n` 调用 `romdal-helper` 通信失败 |
| `ERR_INVALID_REQUEST` | JSON 格式非法、存在未知字段或缺少必填远端参数 |
| `ERR_ACTION_DISABLED` | 目标节点未启用该任务动作 |
| `ERR_INTERNAL` | 内部 I/O 或系统异常 |
