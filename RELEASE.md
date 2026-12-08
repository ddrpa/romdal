# Römdal 可执行文件管理与版本分发指南

Römdal 将 `romdal-agent` 与 `romdal-helper` 作为**统一版本、纯静态编译的双二进制发布包（Bundle）**进行集中管理，并通过 **Bootstrap 一键引导安装**与**基于 OpenSSH 离线验签的 `sys.upgrade` 任务**向目标节点分发新版本。

---

## 1. 可执行文件构建与打包规范

### 1.1 静态全量构建

定义位置：[Makefile](../Makefile)。

* 全仓强制采用 `CGO_ENABLED=0 GOOS=linux GOARCH=amd64` 静态编译，并通过 `-trimpath -ldflags "-s -w -X romdal/pkg/version.Version=$(VERSION)"` 将语义化版本号编译进二进制，零外部 C 库或运行时依赖（原生兼容 CentOS 7 / glibc 2.17）。
* 全网只维护一套全量编译二进制（不按模块拆分风味构建矩阵），节点实际开放的业务能力由目标机本地只读配置 `/etc/romdal/agent.yaml` 中的 `enabled_actions` 白名单和 `/etc/romdal-helper/policies.d/` 策略决定。

### 1.2 签名发布包结构

执行 `make release-bundle` 后，会在 `dist/` 目录生成三个配套文件：

| 产物文件 | 说明 |
| :--- | :--- |
| `romdal-bundle-v<VERSION>.tar.gz` | 归档包，包含 `romdal-agent` 与 `romdal-helper` |
| `manifest.json` | 发布清单，记录语义化版本 `version`、归档包 `bundle_sha256`、归档内各文件的 SHA-256 映射 `files` 及 `created_at` |
| `manifest.json.sig` | 使用运维人员的 OpenSSH Ed25519 私钥对 `manifest.json` 签名的 PEM 签名文件（固定绑定 `romdal-release` 命名空间，防止跨用途重放） |

---

## 2. 控制面托管与版本索引

控制面 `romdal-control` 通过 SQLite 的 `releases` 表管理已注册的发布版本（见 [control/internal/store/store.go](../control/internal/store/store.go)），核心字段包括 `version`（主键）、`bundle_url`、`bundle_path`、`bundle_sha256`、`manifest_json` 与 `signature_pem`。

制品托管支持以下三种方式：

1. **控制面本地文件托管（推荐用于无外网隔离环境）**：
   * 将 `.tar.gz` 放置在控制面主机磁盘，并在注册版本时传入 `bundle_path`。
   * 控制面内置接口会直接读取该文件提供下载：存量节点升级走 `GET /agent/v1/releases/{version}/bundle`（[control/internal/southbound/handler.go](../control/internal/southbound/handler.go)），新节点安装走 `GET /bootstrap/v1/bundle`（[control/internal/bootstrap/handler.go](../control/internal/bootstrap/handler.go)）。
2. **外部 HTTPS 托管**：
   * 将 `.tar.gz` 上传至外部对象存储或静态文件服务器，在注册版本时传入 `bundle_url`（留空 `bundle_path`）。
   * 非调试模式下，`romdal-agent` 强制要求下载链接为 `https://`，并拦截 HTTP 重定向降级（[agent/internal/engine/client.go](../agent/internal/engine/client.go)）。
3. **首次安装兜底目录（`install_artifacts_dir`）**：
   * 在控制面配置文件（参考 [deploy/examples/full/control.yaml](./deploy/examples/full/control.yaml)）或启动参数 `--install-artifacts-dir` 中配置目录路径（内部需包含 `romdal-agent` 与 `romdal-helper`）。
   * 当 `releases` 表为空且新节点执行一键安装时，控制面会实时将该目录动态打包为 `.tar.gz` 并计算 SHA-256 下发（[control/internal/bootstrap/handler.go](../control/internal/bootstrap/handler.go)）。

---

## 3. 目标机目录布局与权限隔离

目标机通过专属无登录账号 `romdal` 与特权 `root` 账号实现严格的读写边界隔离：

| 路径 | 属主与权限 | 说明 |
| :--- | :--- | :--- |
| `/usr/local/bin/romdal-agent` | `root:root` `0755` | 低权限主程序（由 Systemd 以 `User=romdal` 运行，仅只读可执行） |
| `/usr/local/libexec/romdal-helper` | `root:root` `0755` | 特权执行器（`sudoers` 空参数锁定，仅 `root` 可写） |
| `/usr/local/libexec/romdal-boot-guard.sh` | `root:root` `0755` | 静态 POSIX Shell 启动回滚守卫，**不随 `sys.upgrade` 替换** |
| `/etc/romdal-helper/allowed_signers` | `root:root` `0600` | OpenSSH 标准格式信任公钥列表（在安装与重注册时由控制面下发） |
| `/var/lib/romdal/staging/` | `romdal:romdal` `0700` | `romdal-agent` 下载更新包、清单与签名的临时暂存目录 |
| `/var/lib/romdal-helper/rollback/` | `root:root` `0700` | 自更新前上一版本的双二进制备份快照 |
| `/var/lib/romdal-helper/pending_verify.json` | `root:root` `0600` | 自更新待健康验证状态标记（记录 `target_version`、`previous_version` 与 `boot_attempts`） |

---

## 4. 新版本发布与分发流程

### 第 1 步：构建并签名发布包

在构建机上执行 `make release-bundle` 并指定版本号与 OpenSSH Ed25519 私钥：

```bash
make release-bundle VERSION=0.2.0 SIGN_KEY=/path/to/release_ed25519
```

> [!IMPORTANT]
> 请确保控制面 `control.yaml` 中的 `allowed_signers`（或 `allowed_signers_file`）已包含对应公钥及 `romdal-release` principal，以便新装或重注册节点同步至 `/etc/romdal-helper/allowed_signers`。

### 第 2 步：注册版本到控制面

将 `dist/romdal-bundle-v0.2.0.tar.gz` 放到控制面本地目录（或上传至外部 HTTPS 存储）后，调用北向管理接口 `POST /api/v1/releases` 注册元数据（[control/internal/northbound/handler.go](../control/internal/northbound/handler.go)）：

* **控制面本地托管示例**：

```json
{
  "version": "0.2.0",
  "bundle_path": "/var/lib/romdal-control/releases/romdal-bundle-v0.2.0.tar.gz",
  "bundle_sha256": "<romdal-bundle-v0.2.0.tar.gz 的 SHA-256>",
  "manifest_json": { "...": "dist/manifest.json 原文" },
  "signature_pem": "-----BEGIN SSH SIGNATURE-----\n..."
}
```

* **外部 HTTPS 托管示例**：改传 `"bundle_url": "https://artifacts.example.com/romdal/romdal-bundle-v0.2.0.tar.gz"`，留空 `bundle_path`。

### 第 3 步：分发到目标节点

#### 场景 A：新节点首次安装（Bootstrap）

1. 调用 `POST /api/v1/bootstrap-tokens` 生成一次性安装命令（`curl -fsSL "https://.../bootstrap/v1/install.sh?token=<tok>" | sudo bash`）。
2. 版本选择规则：
   * 若在 `config.release_version` 中指定了版本号，则安装该指定版本；
   * 若省略 `config.release_version`，控制面自动从 `releases` 表中选出 **SemVer 最高版本**；
   * 若 `releases` 表为空，则回退使用 `install_artifacts_dir` 实时打包下发。
3. 目标机执行 `install.sh`（[control/internal/bootstrap/scripts.go](../control/internal/bootstrap/scripts.go)）完成归档包下载、SHA-256 校验、双二进制与守卫脚本安装、`--self-check` 预检、`enroll` 注册以及 `romdal-agent.timer` 启动。

> [!NOTE]
> 原地重注册脚本 `reenroll.sh` 仅刷新节点配置、`allowed_signers`、本地策略与节点凭证，**不会**替换二进制文件。

#### 场景 B：存量节点在线自更新（`sys.upgrade`）

通过北向接口 `POST /api/v1/tasks` 向目标节点投递内置 `sys.upgrade` 任务（控制面自动赋予高优先级 `priority = 100`；`sys.*` 默认放行，无需在 `enabled_actions` 声明；配合 `auto_burst: true` 可立即唤醒巡航节点加速拉取）：

```json
{
  "node_id": "<NODE_ID>",
  "task_type": "sys.upgrade",
  "auto_burst": true,
  "remote_params": {
    "version": "0.2.0"
  }
}
```

> [!TIP]
> 控制面任务投递接口面向单个 `node_id`。如需全网批量升级或灰度发布，请由上层管理控制台或运维脚本按批次查询节点并循环调用 `POST /api/v1/tasks`。

---

## 5. 节点侧自更新安全闭环与自动回滚

存量节点拉取到 `sys.upgrade` 任务后，由 [agent/internal/sysmod/sysmod.go](../agent/internal/sysmod/sysmod.go) 与 [agent/internal/helper/update_ops.go](../agent/internal/helper/update_ops.go) 协同完成以下安全闭环：

1. **Agent 拉取与暂存**：
   * `romdal-agent` 调用 `GET /agent/v1/releases/{version}` 获取 `manifest_json`、`signature_pem` 与 `bundle_url`，随后下载归档包，将三者以 `0600` 权限写入 `/var/lib/romdal/staging/`（执行结束时 `defer` 自动清理）。
   * 通过匿名 Stdin/Stdout IPC 调用 `romdal-helper` 的 `sys.self_update` 动作（仅传递 3 个纯文件名）。
2. **Helper 防 TOCTOU 内存读取与离线验签**：
   * 校验暂存文件名无路径穿越且为非符号链接的常规文件后，**一次性全量读入内存**（大小上限：`manifest.json` 1MB、`manifest.json.sig` 64KB、`bundle` 64MB），后续所有验签、哈希校验与解包均基于内存字节切片完成，彻底消除低权限用户的 TOCTOU 调包风险。
   * 读取 `/etc/romdal-helper/allowed_signers`，按 OpenSSH `PROTOCOL.sshsig` 线协议校验 `romdal-release` 命名空间签名。
   * 执行严格 SemVer 防降级校验：要求 `manifest.Version > version.Version`，拒绝同版本重放或降级。
3. **安全解包与替换前预检**：
   * 校验归档包整体 SHA-256；解压至 `root:root 0700` 临时目录，仅放行 `romdal-agent`、`romdal-helper` 与 `manifest.json`，拒绝 `..`、符号链接、硬链接及 SUID/SGID 位，并逐文件比对 `manifest.json` 中的 SHA-256。
   * 在临时目录直接运行新二进制的 `romdal-helper --self-check` 与 `romdal-agent --self-check`，任一失败立即中止并清理临时目录，正式路径零变动。
4. **快照备份与原子替换**：
   * 将当前运行中的双二进制备份至 `/var/lib/romdal-helper/rollback/`，并写入 `/var/lib/romdal-helper/pending_verify.json`（`boot_attempts: 0`）。
   * 通过同文件系统临时文件写入 + `fsync` + `rename` 原子覆盖 `romdal-helper` 与 `romdal-agent`（规避 `ETXTBSY`）；若中途替换失败立即执行回滚。
5. **双层健康门禁与自动回滚**：
   * **防启动崩溃死锁（`ExecStartPre` 静态守卫）**：[deploy/systemd/romdal-agent.service](../deploy/systemd/romdal-agent.service) 通过 `PermissionsStartOnly=true` 在每次唤醒时以 `root` 身份先运行 [deploy/scripts/romdal-boot-guard.sh](../deploy/scripts/romdal-boot-guard.sh)。若 `pending_verify.json` 存在则递增 `boot_attempts`；当 `boot_attempts >= 3` 时直接从 `rollback/` 原子恢复上一版本并输出 `CRITICAL` 级 JSON 日志，确保新版本在到达 IPC 前即崩溃时也能自愈。
   * **运行期健康锁定（`sys.verify_health`）**：新版 `romdal-agent` 成功拉起后在初始化阶段立即调用 `romdal-helper` 的 `sys.verify_health`。策略加载校验健康后删除 `pending_verify.json` 正式锁定新版本；若失败同样累计次数并在第 3 次触发回滚。

---

## 6. 常见错误码与运维注意事项

| 错误码 | 常见原因 | 排查方向 |
| :--- | :--- | :--- |
| `ERR_SIG_INVALID` | OpenSSH 签名验证失败 | 检查节点 `/etc/romdal-helper/allowed_signers` 公钥、principal 及 `romdal-release` 命名空间是否匹配 |
| `ERR_DOWNGRADE_REJECTED` | 目标版本不高于当前运行版本 | `sys.upgrade` 严格禁止同版本重放或降级，需发布更高 SemVer 版本 |
| `ERR_HASH_MISMATCH` | 归档包或内部文件 SHA-256 不一致 | 检查 `manifest.json`、归档包是否配套，或下载链路是否损坏 |
| `ERR_PREFLIGHT_FAILED` | 新二进制 `--self-check` 失败 | 检查新版本与目标机现有 `agent.yaml` 或 `policies.d/*.yaml` 的兼容性 |
| `ERR_INVALID_FILENAME` / `ERR_SYMLINK_REJECTED` | `staging/` 文件名非法或存在符号链接 | 排查 `/var/lib/romdal/staging/` 目录权限及归档包条目类型 |
| `ERR_IPC_FAILED` | `sudo -n` 调用 `romdal-helper` 失败 | 检查 `/etc/sudoers.d/romdal-agent` 配置及 `romdal-helper` 文件权限 |
