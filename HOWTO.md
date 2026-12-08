# Römdal 新增命令开发指南（HOWTO）

本文档面向 Römdal（`romdal`）开发者，说明如何在遵守**零信任进程隔离**、**正交参数装配**、**声明式业务语义原语**以及 **CentOS 7 / `CGO_ENABLED=0` 静态兼容**的前提下，为项目安全地添加新命令。

开始前建议配合阅读：
* 架构与安全规范：[DESIGN.md](./DESIGN.md)
* 现有任务与命令清单：[CAPABILITIES.md](./CAPABILITIES.md)
* 二进制构建与发布流程：[RELEASE.md](./RELEASE.md)

---

## 1. 命令分类与决策树

在编写代码前，先确定新命令属于以下哪一类。不同类别决定了是否需要本地策略、是否需要特权执行器 `romdal-helper` 以及在何处注册：

```mermaid
flowchart TD
    Start["需要添加新命令"] --> Q1{"是否仅在目标机本地执行<br/>(无需控制面下发任务)?"}
    Q1 -- "是" --> CLI["CLI 子命令 / 运维参数<br/>(参见第 5 节变体 D)"]
    Q1 -- "否 (由控制面下发)" --> Q2{"是否属于框架级内置能力<br/>(如模式切换 / 自更新)?"}
    Q2 -- "是" --> SysMod["内置系统命令 sys.*<br/>(参见第 5 节变体 C)"]
    Q2 -- "否 (业务扩展命令)" --> Q3{"是否需要 root 权限或读取<br/>/etc/romdal-helper/policies.d?"}
    Q3 -- "否" --> UnprivMod["非特权业务模块<br/>(仅在 romdal-agent 内执行, 变体 B)"]
    Q3 -- "是" --> Q4{"是否复用现有模块<br/>(如 cert) 的策略模型?"}
    Q4 -- "是" --> ExistingMod["已有模块新增动作<br/>(参见第 5 节变体 A)"]
    Q4 -- "否" --> NewPrivMod["新建特权业务模块<br/>(参见第 4 节完整实战)"]
```

| 命令类别 | 命名约定 | `enabled_actions` 门控 | 调度优先级 | 本地只读策略 (`policies.d`) | `romdal-helper` IPC |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **已有模块新增动作** | `<existing_mod>.<action>` | 逐动作白名单控制 | `0` | 复用已有策略 Schema | 通常需要 |
| **新建特权业务模块** | `<module>.<action>` | 逐动作白名单控制 | `0` | 需扩展策略 Schema 与能力上报 | 需要 |
| **新建非特权业务模块** | `<module>.<action>` | 逐动作白名单控制 | `0` | 不需要 | 不需要 |
| **内置系统命令（`sys.*`）** | `sys.<action>` | 默认放行（`force=true`，无需声明） | `100` | 不使用站点策略 | 按需调用内部 `sys.*` IPC |
| **内部特权 IPC 动作** | `sys.<internal_op>` | 仅限本机 Agent 内部触发，不可由控制面下发 | — | 按需读取 | 仅 Helper 实现 |

---

## 2. 动手前必读：设计红线与架构约束

### 2.1 声明式业务语义原语（严禁通用原语）

* **禁止**设计 `exec-cmd`、`write-file`、`shell` 等通用命令或文件写入原语。
* 每个命令必须抽象为强类型的业务动作（如 `cert.deploy`、`vhost.config.deploy`），仅接收完成该业务所需的最小化远端动态字段。

### 2.2 Action 命名规范

定义位置：[pkg/protocol/action.go](./pkg/protocol/action.go)（`ValidateActionName`）。

* 必须匹配正则：`^[a-z][a-z0-9_-]*(\.[a-z][a-z0-9_-]*)+$`（例如 `vhost.config.deploy`）。
* 至少包含一个 `.`，**禁止裸模块名**（如 `vhost`）与**通配符**（如 `vhost.*`）。
* 业务动作**禁止使用 `sys.` 前缀**：`NormalizeEnabledActions` 会自动过滤 `sys.*` 条目。

### 2.3 正交参数隔离与 SDK 类型边界

定义位置：[agent/pkg/sdk/assembler.go](./agent/pkg/sdk/assembler.go)。

所有携带参数的结构体字段**必须**显式声明 `source:"remote"` 或 `source:"local"`，禁止无 `source` 标签的字段：

* `source:"remote"`：控制面在 `remote_params` 中传入的动态业务输入。**严禁**包含操作系统物理路径、属主或可执行命令。需要按逻辑键查找本地策略时，在该字段上添加 `role:"lookup_key"`。
* `source:"local"`：仅由 `romdal-helper` 从 `/etc/romdal-helper/policies.d/*.yaml` 读取的环境锚点（如目标目录、属主、权限）。若控制面在 `remote_params` 中夹带任何 `source:"local"` 字段或未知字段，`ValidateRemoteParams` 与 `Assemble` 会直接拒绝并返回 `ERR_ILLEGAL_REMOTE_PARAM` / `ERR_INVALID_REQUEST`。

> [!WARNING]
> **SDK `assignValue` 类型限制**：当前 [agent/pkg/sdk/assembler.go](./agent/pkg/sdk/assembler.go) 中的 `assignValue` 仅支持将 `source:"local"` 字段装配为以下 Go 类型：
> * `string`
> * `os.FileMode`（支持八进制字符串如 `"0644"` 或整数）
> * `uint32`、`int`、`int64`
> * `bool`
> * `[]string`
>
> 若新模块的本地策略需要使用其他类型（如 `map[string]string` 或嵌套结构体），**必须同步扩展 `assignValue`**，否则 `sdk.Assemble` 会返回 `ERR_INTERNAL`。

### 2.4 敏感字段双处脱敏

若新命令的 `remote_params` 包含私钥、Token、密码等敏感信息，**必须同步更新两处脱敏逻辑**：

1. **数据库终态脱敏**（[pkg/protocol/envelope.go](./pkg/protocol/envelope.go)）：在 `ScrubSensitiveParams` 的敏感键列表中添加对应 JSON 字段名，确保任务进入 `ACKED`、`DEAD_LETTER`、`CANCELLED` 终态时在 SQLite 中替换为 `"[REDACTED]"`。
2. **审计日志脱敏**（[pkg/logging/logger.go](./pkg/logging/logger.go)）：在 `sensitiveKeys` 中添加对应小写字段名，防止 `Extra` 结构化日志泄露敏感内容。

### 2.5 幂等性、重试熔断与原子落盘

* **幂等执行**：`romdal-agent` 维护 7 天的 `ExecutedJournal`（防止 `Ack` 丢包导致任务重投时重复执行业务动作），但命令实现本身仍应尽量幂等（例如清理类动作在目标不存在时返回 `removed: false` 而非报错）。
* **重试与超时**：单任务默认超时 `task_timeout: 2m`，本地连续失败达 `max_task_retries`（默认 `5` 次）后上报 `TERMINAL_FAILED` 进入 `DEAD_LETTER` 并主动降级回 `cruise` 模式。IPC 单次请求体上限为 `protocol.MaxIPCRequestBytes`（2MB）。
* **防符号链接与原子性**：涉及宿主机文件写入或目录切换时，必须使用 `O_NOFOLLOW`、`O_CREATE|O_EXCL`、`os.Lstat`、文件描述符级 `fchmod`/`fchown`/`fsync` + `rename` + `syncDir`；同资源并发操作使用 `flock` 串行化；重载外部服务失败时必须自动回滚。

### 2.6 静态构建与运行时红线

* **全仓强制 `CGO_ENABLED=0`**：禁止引入需要 CGO 的依赖，必须兼容 CentOS 7（glibc 2.17）与 Systemd 219。
* **`romdal-helper` 零网络与零数据库依赖**：严禁在 `agent/internal/helper` 中发起网络请求或读写控制面/Agent 状态文件。
* **子进程禁 Shell**：调用系统命令必须使用绝对路径 + 参数切片（如 `exec.CommandContext(ctx, "/usr/sbin/nginx", "-t")`），**严禁**拼接 `sh -c`。
* **日志流分离**：`romdal-agent` 与 `romdal-helper` 日志统一输出至 `stderr`；`romdal-helper` 的 `stdout` 专用于输出单行 `IPCResponse` JSON，严禁向 `stdout` 打印任何调试信息。

---

## 3. 全链路执行流程与改动文件速查

一条特权业务命令从下发到完成的全链路如下：

```mermaid
sequenceDiagram
    participant Console as 上层控制台
    participant Control as romdal-control<br/>(Scheduler & Northbound)
    participant Agent as romdal-agent<br/>(Engine & Module)
    participant Helper as romdal-helper<br/>(Dispatcher & Ops)

    Console->>Control: POST /api/v1/tasks (task_type, remote_params)
    Control->>Control: validateNodeCapability<br/>(校验 ACTIVE + enabled_actions + resources)
    Control-->>Console: 201 Created (task_id)

    Agent->>Control: POST /agent/v1/poll (上报 NodeCapabilities)
    Control-->>Agent: PollResponse (TaskEnvelope)

    Agent->>Agent: 检查 ExecutedJournal & enabled_actions<br/>sdk.ValidateRemoteParams (拦截 source:"local" 注入)
    Agent->>Helper: sudo -n /usr/local/libexec/romdal-helper (Stdin IPCRequest)
    Helper->>Helper: LoadPolicies + sdk.Assemble (二次校验+本地策略装配)<br/>防符号链接原子落盘 + 无 Shell 执行 + 失败回滚
    Helper-->>Agent: Stdout IPCResponse (OK / ErrorCode + Data)

    Agent->>Control: POST /agent/v1/ack (SUCCEEDED / RETRYING / TERMINAL_FAILED)
    Control->>Control: ScrubSensitiveParams 脱敏 & 写 Outbox 事件
```

### 改动文件速查矩阵

| 文件路径 | 已有模块新动作 | 新建非特权模块 | 新建特权带策略模块 | 内置 `sys.*` | 说明 |
| :--- | :---: | :---: | :---: | :---: | :--- |
| [pkg/protocol/ipc.go](./pkg/protocol/ipc.go) | 必改 | 建议 | 必改 | 按需 | 定义 `Action*` 常量及内部 IPC 参数结构体 |
| [pkg/protocol/envelope.go](./pkg/protocol/envelope.go) | 按需 | 按需 | 按需 | 按需 | 新增 `Err*` 错误码；若含敏感字段则更新 `ScrubSensitiveParams` |
| [pkg/logging/logger.go](./pkg/logging/logger.go) | 按需 | 按需 | 按需 | 按需 | 若含敏感字段则更新 `sensitiveKeys` |
| [pkg/protocol/bootstrap.go](./pkg/protocol/bootstrap.go) | — | — | 必改 | — | 扩展 `PolicyDoc`、`ParsePolicyDoc` 与 `MergePolicyMaps` |
| [agent/internal/engine/bootstrap_apply.go](./agent/internal/engine/bootstrap_apply.go) | — | — | 必改 | — | 扩展 `loadExistingPoliciesDir` 同 stem `.yaml`/`.yml` 合并 |
| `agent/modules/<mod>/{types,module}.go` | 必改 | 必改 | 必改 | — | 定义正交结构体并实现 `sdk.Module` |
| [agent/internal/engine/engine.go](./agent/internal/engine/engine.go) | — | 必改 | 必改 | — | 在 `NewEngine` 注册新模块（`force=false`） |
| [agent/internal/sysmod/sysmod.go](./agent/internal/sysmod/sysmod.go) | — | — | — | 必改 | 实现内置 `sys.*` 动作（`force=true`） |
| [agent/internal/helper/policy.go](./agent/internal/helper/policy.go) | — | — | 必改 | — | 加载新模块策略、`Lookup*` 与 `ListCapabilities` |
| `agent/internal/helper/<mod>_ops.go` | 必改 (`cert_ops.go`) | — | 必改 | 按需 | `sdk.Assemble` 装配并执行特权操作 |
| [agent/internal/helper/dispatcher.go](./agent/internal/helper/dispatcher.go) | 必改 | — | 必改 | 按需 | 在 `ExecuteIPC` 注册动作分发分支 |
| [control/internal/scheduler/scheduler.go](./control/internal/scheduler/scheduler.go) | 必改 | 按需 | 必改 | 按需 | 在 `validateNodeCapability` 校验动作与资源能力 |
| [control/internal/bootstrap/handler.go](./control/internal/bootstrap/handler.go) | — | — | 必改 | — | 在 `ValidateConfig` / `ValidateInstallConfig` 校验策略 |
| [CAPABILITIES.md](./CAPABILITIES.md) & `deploy/examples/full/*` | 必改 | 必改 | 必改 | 必改 | 同步命令参考文档与完整配置示例 |

---

## 4. 端到端实战：从零添加特权业务命令

下面以新增虚构模块 `vhost` 及其特权动作 `vhost.config.deploy`（向本地策略锚定的目录原子写入声明式虚拟主机配置并重载服务，失败自动回滚）为例，演示完整的 6 步开发流程。

### 步骤 1：在共享协议层声明常量、错误码与策略模型（`pkg/protocol/`）

1. **声明 Action 常量**：在 [pkg/protocol/ipc.go](./pkg/protocol/ipc.go) 中添加常量：

```go
const (
    // ... 已有常量 ...
    ActionVhostConfigDeploy = "vhost.config.deploy"
)
```

2. **声明错误码与脱敏字段（按需）**：在 [pkg/protocol/envelope.go](./pkg/protocol/envelope.go) 中补充新错误码（如 `ErrVhostReloadFailed = "ERR_VHOST_RELOAD_FAILED"`）。如果 `remote_params` 存在敏感字段，同步加入 `ScrubSensitiveParams` 与 [pkg/logging/logger.go](./pkg/logging/logger.go) 的 `sensitiveKeys`。

3. **扩展本地策略 Schema 与增量合并**：
   * 在 [pkg/protocol/bootstrap.go](./pkg/protocol/bootstrap.go) 中扩展 `PolicyDoc`（当前仅包含 `Cert []map[string]any`）：
     ```go
     type PolicyDoc struct {
         Cert  []map[string]any `yaml:"cert,omitempty" json:"cert,omitempty"`
         Vhost []map[string]any `yaml:"vhost,omitempty" json:"vhost,omitempty"`
     }
     ```
   * 同步更新 `ParsePolicyDoc`（校验逻辑键如 `site` 非空、规范化与去重）以及 `MergePolicyMaps`（按逻辑键实现：互不相交时追加、集合完全一致时原地 Upsert 覆盖、存在部分重叠冲突时返回 `ErrPolicyConflict`）。
   * **易漏点**：检查 [agent/internal/engine/bootstrap_apply.go](./agent/internal/engine/bootstrap_apply.go) 中的 `loadExistingPoliciesDir`，当同一目录下同时存在同 stem 的 `.yaml` 与 `.yml` 时，确保新模块切片也会一起合并（当前仅合并了 `prevDoc.Cert`）。

---

### 步骤 2：在 Agent 侧实现业务模块并注册（`agent/modules/vhost/` & `agent/internal/engine/`）

1. **定义正交参数结构体**（新建 `agent/modules/vhost/types.go`）：

```go
package vhost

import "os"

// ConfigDeployParams 定义 vhost.config.deploy 的正交参数。
type ConfigDeployParams struct {
    Site       string      `json:"site" source:"remote" role:"lookup_key" required:"true"`
    ConfigBody string      `json:"config_body" source:"remote" required:"true"`
    ConfigDir  string      `json:"config_dir" source:"local" required:"true"`
    ConfigFile string      `json:"config_file" source:"local" required:"true"`
    FileMode   os.FileMode `json:"file_mode" source:"local"`
    Owner      string      `json:"owner" source:"local"`
}
```

2. **实现 `sdk.Module` 接口**（新建 `agent/modules/vhost/module.go`）：
   * Agent 侧仅负责用 `sdk.ValidateRemoteParams` 校验远端参数（在发起 IPC 前即拦截未知字段与 `source:"local"` 注入攻击）并做轻量格式校验，随后通过 `sdk.CallHelper` 转发给 `romdal-helper`：

```go
package vhost

import (
    "context"
    "encoding/json"
    "strings"

    "romdal/agent/pkg/sdk"
    "romdal/pkg/protocol"
)

type Module struct{}

func NewModule() *Module { return &Module{} }

func (m *Module) Name() string { return "vhost" }

func (m *Module) Actions() map[string]sdk.HandlerFunc {
    return map[string]sdk.HandlerFunc{
        protocol.ActionVhostConfigDeploy: func(ctx context.Context, tctx sdk.TaskContext, remoteParams json.RawMessage) (any, error) {
            siteKey, err := sdk.ValidateRemoteParams[ConfigDeployParams](remoteParams)
            if err != nil {
                return nil, err
            }
            if strings.TrimSpace(siteKey) == "" {
                return nil, sdk.NewError(protocol.ErrInvalidRequest, "site must not be empty")
            }
            return sdk.CallHelper(ctx, tctx, protocol.ActionVhostConfigDeploy, remoteParams)
        },
    }
}
```

3. **在调度引擎中注册模块**：打开 [agent/internal/engine/engine.go](./agent/internal/engine/engine.go)，在 `NewEngine` 中以 `force=false` 注册（受 `/etc/romdal/agent.yaml` 的 `enabled_actions` 逐动作白名单控制）：

```go
if err := e.registry.RegisterModule(vhost.NewModule(), false); err != nil {
    return nil, err
}
```

---

### 步骤 3：在 Helper 特权侧加载策略、上报能力并实现动作（`agent/internal/helper/`）

1. **加载策略与上报非敏感能力**（修改 [agent/internal/helper/policy.go](./agent/internal/helper/policy.go)）：
   * 在 `policyFile` 结构体增加 `Vhost []map[string]any \`yaml:"vhost"\``。
   * 在 `PolicyStore` 中增加 `vhostSites map[string]map[string]any`，并在 `LoadPolicies` 中校验逻辑键唯一性后写入。
   * 新增 `LookupVhost(rawSite string) (map[string]any, string, error)`，未找到时返回 `sdk.NewError(protocol.ErrPolicyNotFound, ...)`。
   * 更新 `ListCapabilities()`：**仅返回非敏感逻辑键列表**（`out["vhost"] = keys`），**严禁**返回 `config_dir`、`owner` 或任何本地路径/命令。
   * 如新动作需要调用系统命令（如重载服务），在 `helper.Config` 中增加可注入的 Runner（参考 `NginxReloadRunner`），并在 `DefaultConfig()` 与 `normalize()` 中设置生产默认实现，以便单元测试无 root 替换。

2. **实现特权动作**（新建 `agent/internal/helper/vhost_ops.go`）：
   * 调用 `sdk.Assemble[vhost.ConfigDeployParams](rawParams, ...)` 对控制面输入做零信任二次解析，并从 `PolicyStore` 装配 `source:"local"` 字段。
   * 校验目录为绝对路径且非符号链接（`ensureRealDir`）、文件名为裸文件名（`ValidateFilename`），使用 `atomicWriteNoSymlink`（`O_CREATE|O_EXCL|O_NOFOLLOW` + `fchmod`/`fchown`/`fsync` + `rename`）写入并按需回滚。
   * 返回 `(resultMap, targetKey, err)`，其中 `targetKey` 会自动写入 `romdal-helper` 的审计日志。

```go
package helper

import (
    "encoding/json"
    "path/filepath"

    "romdal/agent/modules/vhost"
    "romdal/agent/pkg/sdk"
    "romdal/pkg/protocol"
)

func VhostConfigDeploy(cfg Config, ps *PolicyStore, rawParams json.RawMessage) (map[string]any, string, error) {
    cfg.normalize()
    var resolvedKey string
    params, _, err := sdk.Assemble[vhost.ConfigDeployParams](rawParams, func(key string) (map[string]any, error) {
        fields, normKey, lookupErr := ps.LookupVhost(key)
        resolvedKey = normKey
        return fields, lookupErr
    })
    if err != nil {
        return nil, resolvedKey, err
    }
    if err := ValidateFilename(params.ConfigFile); err != nil {
        return nil, resolvedKey, err
    }
    mode := params.FileMode
    if mode == 0 {
        mode = 0644
    }
    dest := filepath.Join(params.ConfigDir, params.ConfigFile)
    if err := atomicWriteNoSymlink(dest, []byte(params.ConfigBody), mode, params.Owner, cfg.ChownFunc); err != nil {
        return nil, resolvedKey, err
    }
    // 如需重载服务且失败回滚，请参考 cert_ops.go 中 .deploy.lock + rollback() 模式
    return map[string]any{
        "site":  resolvedKey,
        "path":  dest,
        "bytes": len(params.ConfigBody),
    }, resolvedKey, nil
}
```

3. **在 IPC 分发器注册**：修改 [agent/internal/helper/dispatcher.go](./agent/internal/helper/dispatcher.go)，在 `ExecuteIPC` 的 `switch req.Action` 中添加分支：

```go
case protocol.ActionVhostConfigDeploy:
    ps, loadErr := LoadPolicies(cfg)
    if loadErr != nil {
        execErr = sdk.NewError(protocol.ErrInternal, loadErr.Error())
    } else {
        data, targetKey, execErr = VhostConfigDeploy(cfg, ps, req.RemoteParams)
    }
```

---

### 步骤 4：在控制面补充调度校验与引导校验（`control/internal/`）

1. **调度器能力校验**（[control/internal/scheduler/scheduler.go](./control/internal/scheduler/scheduler.go)）：
   * `SubmitTask` 会先检查节点处于 `ACTIVE` 状态，再调用 `validateNodeCapability`。
   * `validateNodeCapability` 已默认检查 `node.Capabilities.EnabledActions` 是否包含 `taskType`；请在 `switch module` 中添加 `case "vhost":`，校验允许的 `taskType`、`remote_params` 必填逻辑键，以及目标节点的 `node.Capabilities.Resources["vhost"]` 是否包含该逻辑键（不匹配返回 `ErrCapabilityDenied`，参数非法返回 `ErrInvalidTask`）。

2. **引导安装配置校验**（[control/internal/bootstrap/handler.go](./control/internal/bootstrap/handler.go)）：
   * 在 `ValidateConfig` 中调用更新后的 `protocol.ParsePolicyDoc`，校验收到的 `vhost` 策略格式与逻辑键跨文件唯一性。
   * 在 `ValidateInstallConfig` 中按需补充必填门禁（参考 `if protocol.HasActionPrefix(cfg.EnabledActions, "cert.") && len(cfg.Policies) == 0`）：例如当启用 `vhost.*` 动作时要求节点必须提供对应的 `vhost` 策略。

3. **北向管理接口**（[control/internal/northbound/handler.go](./control/internal/northbound/handler.go)）：
   * `POST /api/v1/tasks` 与 `GET /api/v1/nodes?action=<task_type>` **无需修改即可支持新命令**。
   * 仅当需要新增按新资源维度的节点筛选参数（类似 `GET /api/v1/nodes?domain=...`）或专用快捷接口（类似 `POST /api/v1/nodes/{node_id}/mode`）时，才需修改 `northbound`。

---

### 步骤 5：编写分层测试与构建验证

建议按以下 6 个层次补齐测试，参考对应现有测试文件的写法：

1. **协议与策略合并测试**（[pkg/protocol/bootstrap_test.go](./pkg/protocol/bootstrap_test.go)、[pkg/protocol/action_test.go](./pkg/protocol/action_test.go)）：验证 `MergePolicyMaps` 的追加、同集合 Upsert、部分重叠冲突（`ErrPolicyConflict`）及动作名校验。
2. **SDK 正交装配测试**（[agent/pkg/sdk/assembler_test.go](./agent/pkg/sdk/assembler_test.go)）：若扩展了 `assignValue` 新类型，补充类型转换与必填校验测试。
3. **Helper 无 root 单元测试**（[agent/internal/helper/helper_test.go](./agent/internal/helper/helper_test.go)）：使用 `callIPC` 与自定义注入 Hook（`ChownFunc`、Runner）覆盖：
   * `sys.capabilities` 仅返回逻辑键，不泄露物理路径；
   * 远端尝试传入 `source:"local"` 字段触发 `ERR_ILLEGAL_REMOTE_PARAM`；
   * 未配置策略返回 `ERR_POLICY_NOT_FOUND`；
   * 路径穿越、符号链接目标被 `ERR_INVALID_FILENAME` / `ERR_SYMLINK_REJECTED` 拦截；
   * 正常落盘与重载失败自动回滚。
4. **Engine 调度测试**（[agent/internal/engine/engine_test.go](./agent/internal/engine/engine_test.go)）：验证未在 `enabled_actions` 声明时返回 `ERR_ACTION_DISABLED`，已启用时正常执行并写入 7 天 `ExecutedJournal`。
5. **控制面测试**（[control/internal/scheduler/scheduler_test.go](./control/internal/scheduler/scheduler_test.go)、[control/internal/bootstrap/bootstrap_test.go](./control/internal/bootstrap/bootstrap_test.go)、[control/internal/northbound/handler_test.go](./control/internal/northbound/handler_test.go)）：验证未启用动作/无资源能力时被 `422` 拒绝，以及引导配置校验逻辑。
6. **端到端集成测试**（[test/e2e_test.go](./test/e2e_test.go)）：如需要覆盖真实二进制全链路，同步在测试内的 `shim-helper.sh` 中补充新动作与 `sys.capabilities` 响应。

运行全量测试与静态构建验证：

```bash
make test
make build
```

---

### 步骤 6：更新配置示例、文档并发布上线

1. 更新完整配置示例（[deploy/examples/full/agent.yaml](./deploy/examples/full/agent.yaml)、[deploy/examples/full/site-example.yaml](./deploy/examples/full/site-example.yaml)）以及命令参考文档 [CAPABILITIES.md](./CAPABILITIES.md)。
2. 遵循 [RELEASE.md](./RELEASE.md) 流程发布：
   * 构建并签名新版本包：`make release-bundle VERSION=<new_ver> SIGN_KEY=<ed25519_key>`；
   * 注册到控制面：`POST /api/v1/releases`；
   * 存量节点先通过 `sys.upgrade` 升级 `romdal-agent` 与 `romdal-helper` 二进制；
   * 再通过 `POST /api/v1/bootstrap-tokens` 下发增量 `install.sh`，安全追加新的 `enabled_actions` 与本地 `policies.d/*.yaml` 策略。

---

## 5. 其他常见变体指南

### 变体 A：向已有模块（如 `cert`）新增动作

如果新动作复用现有 `cert` 策略字段（无需新增 `policies.d` Schema），可跳过策略解析、合并与 `bootstrap/handler.go` 改动，仅需修改：

1. [pkg/protocol/ipc.go](./pkg/protocol/ipc.go)：新增 `ActionCert...` 常量；
2. [agent/modules/cert/types.go](./agent/modules/cert/types.go) 与 [agent/modules/cert/module.go](./agent/modules/cert/module.go)：新增参数结构体并在 `Actions()` 中注册；
3. [agent/internal/helper/cert_ops.go](./agent/internal/helper/cert_ops.go) 与 [agent/internal/helper/dispatcher.go](./agent/internal/helper/dispatcher.go)：实现特权逻辑并接入 `ExecuteIPC`；
4. [control/internal/scheduler/scheduler.go](./control/internal/scheduler/scheduler.go)：**务必**将新 `taskType` 加入 `case "cert":` 的内部白名单 `switch`，否则调度器会拒绝投递并报 `unknown cert task_type`；
5. 补充单元测试与 [CAPABILITIES.md](./CAPABILITIES.md)。

### 变体 B：新增非特权业务动作（无需 `romdal-helper`）

若新命令无需 root 权限、也无需读取 `/etc/romdal-helper/policies.d/`，可完全跳过 `helper/` 与 `PolicyDoc` 改动：

* 在 `agent/modules/<mod>/module.go` 中直接使用 `sdk.TypedHandler[Params](m.handleOp)` 注册处理函数（参照 [agent/internal/sysmod/sysmod.go](./agent/internal/sysmod/sysmod.go) 中 `sys.mode` 的写法），在 `romdal-agent` 进程内完成执行并返回结果。
* 在 [agent/internal/engine/engine.go](./agent/internal/engine/engine.go) 以 `force=false` 注册模块；在 [control/internal/scheduler/scheduler.go](./control/internal/scheduler/scheduler.go) 确认 `EnabledActions` 校验通过即可。

### 变体 C：新增内置系统命令（`sys.*`）与内部特权 IPC 动作

* **控制面可下发的 `sys.*` 命令**：实现在 [agent/internal/sysmod/sysmod.go](./agent/internal/sysmod/sysmod.go)，在 `NewEngine` 中以 `force=true` 注册，无需用户配置 `enabled_actions`，控制面 `SubmitTask` 会自动赋予 `priority = 100`。若需提权（如 `sys.upgrade`），由 `sysmod` 内部调用 `sdk.CallHelper` 触发对应的内部 IPC 动作（如 `sys.self_update`）。
* **仅限本机调用的内部 IPC 动作**（如 `sys.capabilities`、`sys.verify_health`、`sys.self_update`）：仅在 [pkg/protocol/ipc.go](./pkg/protocol/ipc.go) 与 [agent/internal/helper/dispatcher.go](./agent/internal/helper/dispatcher.go) 中定义，**不要**在 `sysmod.Actions()` 中暴露，控制面无法直接作为 `task_type` 下发执行。

### 变体 D：新增 CLI 子命令的注意事项

* `romdal-agent`（[agent/cmd/romdal-agent/main.go](./agent/cmd/romdal-agent/main.go)）：生产二进制固定读取 `/etc/romdal/agent.yaml`，**严禁**添加 `--config` 等可覆盖配置文件路径的命令行或环境变量参数。
* `romdal-helper`（[agent/cmd/romdal-helper/main.go](./agent/cmd/romdal-helper/main.go)）：受 [deploy/sudoers/romdal-agent](./deploy/sudoers/romdal-agent) 中 `/usr/local/libexec/romdal-helper ""` 空参数锁定限制，IPC 模式**严禁**接收任何命令行参数（未识别参数须以退出码 `2` 退出）；仅允许用于本地安装/自更新预检的只读标志（如 `--version`、`--self-check`）。
* `romdal-control`（[control/cmd/romdal-control/main.go](./control/cmd/romdal-control/main.go)）：通过标准 `flag` 挂载启动参数与环境配置。

---

## 6. 提交前安全与工程自检清单（PR Checklist）

提交代码前，请逐项核对：

- [ ] **无通用原语**：命令为强类型声明式业务动作，无 `exec-cmd`、`write-file`、`shell` 等通用执行能力。
- [ ] **Action 命名合法**：通过 `protocol.ValidateActionName`，业务命令不使用 `sys.` 前缀与 `*` 通配符。
- [ ] **正交参数隔离**：结构体全部字段均标注 `source:"remote"` 或 `source:"local"`；`source:"remote"` 不含物理路径/属主/命令；`source:"local"` 类型均受 `sdk.assignValue` 支持。
- [ ] **能力上报无泄露**：`PolicyStore.ListCapabilities` 仅返回非敏感逻辑键，未暴露路径、属主或配置细节。
- [ ] **敏感信息双处脱敏**：如新增 Token/私钥/密码等字段，已同步更新 `protocol.ScrubSensitiveParams` 与 `logging.sensitiveKeys`。
- [ ] **防符号链接与原子性**：宿主机写文件/建目录使用 `O_NOFOLLOW`、`O_CREATE|O_EXCL`、`Lstat`、`fsync` + `rename`；外部命令禁止经过 Shell 且带超时与失败回滚。
- [ ] **输出流规范**：`romdal-helper` 与 `romdal-agent` 所有日志写 `stderr`，`stdout` 仅用于 `romdal-helper` 返回 IPC JSON。
- [ ] **静态与兼容性**：`CGO_ENABLED=0` 构建通过，无 CGO 依赖，兼容 CentOS 7 / Systemd 219。
- [ ] **测试覆盖**：已补充协议、SDK、Helper（无 root）、Engine、Scheduler/Bootstrap 单元测试，且 `make test` 与 `make build` 全部通过。
- [ ] **文档与示例同步**：已更新 [CAPABILITIES.md](./CAPABILITIES.md) 及 `deploy/examples/full/*` 示例文件。
