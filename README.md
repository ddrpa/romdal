# Römdal (`romdal`)

Römdal 是一个面向受限网络与经典 Linux 环境（原生兼容 **CentOS 7 / Systemd 219 / glibc 2.17**）的零信任、纯拉取（Pull-only）任务调度与配置执行框架，一期内置半自动 HTTP 文件验证与 SSL/TLS 证书轮换模块（`cert`）。

详细架构设计与安全规范请参见 [plan.md](./plan.md)，支持的所有任务、扩展包与内置命令请参见 [docs/tasks.md](./docs/tasks.md)，可执行文件管理与版本分发指南请参见 [docs/releases.md](./docs/releases.md)。

---

## 核心特性

* **纯拉取无入站端口**：被控节点不监听任何网络端口，仅通过主动出站单向 HTTPS 连接控制面，适应跨网段隔离与严格防火墙环境。
* **零信任进程隔离与正交参数**：
  * 低权限主进程 `romdal-agent`（`User=romdal`）与特权执行器 `romdal-helper`（`root`、零网络与零数据库依赖）通过 `sudo -n` 配合无参数匿名 Stdin/Stdout JSON 管道通信。
  * 禁止通用 `exec-cmd`/`write-file` 原语；业务参数通过 `source:"remote"` 与 `source:"local"` Go Struct Tag 严格隔离，物理路径、属主与重载动作仅由目标机本地只读策略 `/etc/romdal-helper/policies.d/` 定义。
* **纯静态编译（CentOS 7 友好）**：全仓强制 `CGO_ENABLED=0` 构建，控制面内置纯 Go SQLite 驱动（`modernc.org/sqlite`，WAL 模式 + Outbox 事务表），零外部 C 库或运行时依赖。
* **OpenSSH 离线验签自更新与双层回滚**：基于运维现有的 Ed25519 SSH 密钥（`ssh-keygen -Y sign` + `romdal-release` 命名空间）验证发版包，结合替换前 `--self-check` 预检、Systemd `ExecStartPre` 静态启动守卫（`romdal-boot-guard.sh`）与 `sys.verify_health` 门禁，连续 3 次启动失败自动回滚。
* **双模自适应退避**：默认巡航模式（`cruise`，1 小时轮询一次，1 分钟 Timer 唤醒未到点则静默退出，零网络开销）；投递任务（`auto_burst: true`）或收到任务后切入爆发模式（`burst`，1 分钟级响应，自带 `burst_ttl` 兜底降级）。

---

## 架构概览

```mermaid
flowchart LR
    Console["上层管理控制台<br/>(Spring Boot / 运维平台)"] -->|"Northbound REST<br/>Bearer admin_api_key"| Control["romdal-control<br/>(SQLite WAL + Outbox)"]
    Control -.->|"Async Webhook<br/>HMAC-SHA256"| Console

    Agent["romdal-agent<br/>(User=romdal, Pull-only)"] -->|"Outbound HTTPS<br/>X-Node-ID + Bearer node_token"| Control
    Agent -->|"sudo -n (无参数)<br/>Anonymous Stdin/Stdout JSON"| Helper["romdal-helper<br/>(Root, Zero-Network)"]

    Helper -->|"Read-only"| Policy["/etc/romdal-helper/<br/>policies.d & allowed_signers"]
    Helper -->|"Atomic Rename + Hook"| Target["Webroot / Certs /<br/>Binaries & Rollback"]
```

---

## 仓库结构

```text
romdal/
├── Makefile                    # CGO_ENABLED=0 静态构建、测试与签名发版打包
├── pkg/                        # 共享协议与基础库（version, logging, protocol, SSHSIG 验签）
├── control/                    # 独立控制面服务 romdal-control（SQLite WAL、调度器、Outbox Webhook、REST API）
├── agent/                      # 目标机执行端（romdal-agent 调度引擎、sdk 正交装配、cert 模块、romdal-helper）
├── deploy/                     # Systemd 219 单元、sudoers、boot-guard 及配置示例
└── test/                       # 端到端集成测试（HTTPS + SQLite + Webhook + 真实二进制）
```

---

## 编译与测试

环境要求：Go 1.24+（支持纯静态构建，无需 CGO）。

```bash
# 1. 构建全套静态二进制产物 (bin/romdal-control, bin/romdal-agent, bin/romdal-helper)
make build

# 2. 运行全量单元测试与端到端集成测试（含竞态检测）
make test

# 3. 打包并（可选）使用 OpenSSH Ed25519 私钥签名发布归档包
make release-bundle VERSION=0.2.0 SIGN_KEY=/path/to/release_ed25519
# 产物位于 dist/romdal-bundle-v0.2.0.tar.gz、dist/manifest.json、dist/manifest.json.sig
```

---

## 快速上手

### 1. 启动控制面 (`romdal-control`)

参考 [deploy/examples/minimal/control.yaml](./deploy/examples/minimal/control.yaml)（前置 Nginx 终结 TLS、控制面免 TLS 证书的最小配置，配套反代配置见 [nginx-control.conf](./deploy/examples/minimal/nginx-control.conf)）或 [deploy/examples/full/control.yaml](./deploy/examples/full/control.yaml)（完整参考配置）准备配置文件后启动（更多说明见 [deploy/examples/README.md](./deploy/examples/README.md)）：

```bash
./bin/romdal-control --config /etc/romdal-control/control.yaml
```

或通过命令行参数快速启动测试：

```bash
./bin/romdal-control \
  --listen :8443 \
  --db /var/lib/romdal-control/romdal.db \
  --admin-key "your-strong-admin-api-key" \
  --tls-cert /etc/romdal-control/server.crt \
  --tls-key /etc/romdal-control/server.key
```

### 2. 签发一次性引导令牌并获取一键安装命令

不存在离线安装脚本，所有节点安装均须通过控制面完成（`romdal-control` 作为唯一数据源在 `nodes` 表持久化节点配置与 `local` 策略，Spring Boot 控制台仅作为无状态操作界面）。

控制面全局配置（`public_url`、`allowed_signers`、`ca_cert_file`）在 `control.yaml` 中统一配置；节点安装时通过北向接口提交节点专属 `config`（**`policies` 必填**）：

```bash
curl -sS -X POST https://control.example.com:8443/api/v1/bootstrap-tokens \
  -H "Authorization: Bearer your-strong-admin-api-key" \
  -H "Content-Type: application/json" \
  -d '{
    "ttl_seconds": 900,
    "tags": {"env": "prod"},
    "config": {
      "enabled_actions": [
        "cert.challenge.mount",
        "cert.deploy",
        "cert.rollback",
        "cert.challenge.cleanup",
        "nginx.reload"
      ],
      "policies": {
        "example-com": {
          "cert": [
            {
              "domains": ["example.com", "www.example.com"],
              "challenge_dir": "/var/www/example.com/.well-known/acme-challenge",
              "file_mode": "0644",
              "challenge_owner": "root:nginx",
              "cert_dir": "/etc/nginx/ssl/example.com",
              "cert_owner": "root:nginx"
            }
          ]
        }
      }
    }
  }'
```

控制面返回 `bootstrap_token`、`script_url` 与可直接执行的 `command`：

```bash
curl -fsSL "https://control.example.com:8443/bootstrap/v1/install.sh?token=<BOOTSTRAP_TOKEN>" | sudo bash
```

### 3. 在目标机部署并注册

在目标机以 `root` 或 `sudo bash` 执行上述返回的一键命令即可自动完成：二进制拉取与 SHA-256 校验、`romdal` 账号与隔离目录初始化、全局 `control_url` / `ca.crt` / `allowed_signers` 与节点 `agent.yaml` / `policies.d/*.yaml` 落盘、`--self-check` 预检、`enroll` 注册（同时将节点 `config` 持久化至控制面 `nodes` 表）以及启用 `romdal-agent.timer`。

> [!NOTE]
> `source:"local"` 参数（如 `domains`、`challenge_dir`、`cert_dir`、`challenge_owner`、`cert_owner`）存储在远端控制面（`nodes.config_json`），仅代表**运行期不可由远端任务修改**，只能通过安装或原地重注册（`reenroll.sh`）由目标机 `root` 确认落盘。

### 4. 投递证书轮换任务示例

```bash
# 挂载 HTTP 验证文件（auto_burst=true 自动插队唤醒节点进入爆发模式）
curl -sS -X POST https://control.example.com:8443/api/v1/tasks \
  -H "Authorization: Bearer your-strong-admin-api-key" \
  -H "Content-Type: application/json" \
  -d '{
    "node_id": "<NODE_ID>",
    "task_type": "cert.challenge.mount",
    "auto_burst": true,
    "remote_params": {
      "domain": "www.example.com",
      "file_name": "acme-token-01",
      "token_body": "acme-token-01.thumbprint"
    }
  }'

# 部署证书并编排后续 nginx.reload 与失败补偿 cert.rollback
curl -sS -X POST https://control.example.com:8443/api/v1/tasks \
  -H "Authorization: Bearer your-strong-admin-api-key" \
  -H "Content-Type: application/json" \
  -d '{
    "node_id": "<NODE_ID>",
    "task_type": "cert.deploy",
    "auto_burst": true,
    "remote_params": {
      "domain": "example.com",
      "fullchain_pem": "-----BEGIN CERTIFICATE-----\n...",
      "private_key_pem": "-----BEGIN PRIVATE KEY-----\n..."
    },
    "on_success": {
      "task_type": "nginx.reload",
      "on_failure": {
        "task_type": "cert.rollback",
        "remote_params": {
          "domain": "example.com"
        }
      }
    }
  }'

# 清理过期验证文件
curl -sS -X POST https://control.example.com:8443/api/v1/tasks \
  -H "Authorization: Bearer your-strong-admin-api-key" \
  -H "Content-Type: application/json" \
  -d '{
    "node_id": "<NODE_ID>",
    "task_type": "cert.challenge.cleanup",
    "remote_params": {
      "domain": "www.example.com",
      "file_name": "acme-token-01"
    }
  }'
```

---

## 接口与 Webhook 速查

### 北向管理 API（需 `Authorization: Bearer <admin_api_key>`）

| 方法与路径 | 说明 |
| :--- | :--- |
| `GET /healthz` | 健康检查（免鉴权） |
| `POST /api/v1/bootstrap-tokens` | 签发短期一次性引导注册令牌（`config.policies` 必填；结合控制面全局配置生成一键安装命令） |
| `GET /api/v1/nodes` | 查询节点列表、能力视图与持久化配置（支持 `?domain=<domain>` 按域名筛选活跃节点） |
| `GET /api/v1/nodes/{node_id}` | 查询单个节点详情（含持久化 `config` 与 `policies`） |
| `POST /api/v1/nodes/{node_id}/reenroll-tokens` | 签发原地重注册令牌（默认立即吊销旧凭证，复用原 `node_id`；未传 `policies` 保留现有策略，传入 `policies` 则先清空再全量同步） |
| `POST /api/v1/nodes/{node_id}/revoke` | 立即吊销节点凭证（支持 `mode`: `revoke` / `uninstall`，返回宿主机清理命令） |
| `POST /api/v1/nodes/{node_id}/mode` | 下发高优先级 `sys.mode` 切换指令（`cruise`/`burst`） |
| `POST /api/v1/tasks` | 投递单任务或线性编排链（支持 `auto_burst`、`on_success` / `on_failure`） |
| `GET /api/v1/tasks/{task_id}` | 查询任务状态（终态自动脱敏 `private_key_pem`） |
| `POST /api/v1/tasks/{task_id}/cancel` | 取消任务（并级联取消其 `WAITING` 下游任务） |
| `GET /api/v1/task-chains/{chain_id}` | 查询编排链内所有任务状态 |
| `POST /api/v1/releases` | 注册签名发布包元数据（支持本地托管或外部 URL） |

### 南向节点 API（`enroll` 使用一次性令牌，其余需 `X-Node-ID` + `Bearer <node_token>`）

* `POST /agent/v1/enroll`
* `POST /agent/v1/poll`
* `POST /agent/v1/ack`
* `GET /agent/v1/releases/{version}`
* `GET /agent/v1/releases/{version}/bundle`

### Bootstrap 一键安装/重注册/吊销端点（一次性令牌鉴权）

* `GET /bootstrap/v1/install.sh?token=<tok>`
* `GET /bootstrap/v1/reenroll.sh?token=<tok>`
* `GET /bootstrap/v1/revoke.sh?token=<tok>`
* `GET /bootstrap/v1/bundle?token=<tok>`
* `POST /bootstrap/v1/revoke-ack`

### Webhook 异步回推校验

控制面通过 Outbox 事务表以指数退避推送事件（`node.enrolled`、`node.reenrolled`、`node.revoked`、`node.host_revoked`、`node.uninstalled`、`task.created`、`task.acked`、`task.dead_letter`、`task.cancelled`），请求头附带：
* `X-Romdal-Timestamp`：Unix 秒级时间戳
* `X-Romdal-Event-ID`：事件唯一 ID
* `X-Romdal-Event-Type`：事件类型
* `X-Romdal-Signature`：格式为 `sha256=<hex>`，签名原文为 `<timestamp>.<raw_body>`，使用 `webhook_secret` 计算 HMAC-SHA256。

---

## 日常运维与安全说明

### 目标机关键目录与权限

| 路径 | 属主与权限 | 说明 |
| :--- | :--- | :--- |
| `/etc/romdal/agent.yaml` | `root:romdal` `0640` | Agent 只读配置 |
| `/var/lib/romdal/` | `romdal:romdal` `0700` | Agent 唯一可写运行目录（`identity/credentials.json`、`state.db`、`staging/`） |
| `/etc/romdal-helper/policies.d/` | `root:root` `0700` | 站点资源白名单策略（`romdal` 用户不可读） |
| `/etc/romdal-helper/allowed_signers` | `root:root` `0600` | 发版验签 OpenSSH 公钥列表 |
| `/var/lib/romdal-helper/rollback/` | `root:root` `0700` | 自更新上一版本双二进制与默认策略快照 |
| `/usr/local/libexec/romdal-boot-guard.sh` | `root:root` `0755` | Systemd `ExecStartPre` 静态启动回滚守卫 |

### 节点吊销与原地重注册

一期采用单 Token 设计。若节点凭证怀疑泄露、需要下线或重新注册：
1. **吊销 / 卸载**：调用 `POST /api/v1/nodes/{node_id}/revoke`（可选 `{"mode": "revoke"}` 仅清凭证保留环境，或 `{"mode": "uninstall"}` 彻底卸载），服务端立即封禁旧凭证；在目标机执行返回的命令即可完成本地清理并回调确认：
   ```bash
   curl -fsSL "https://control.example.com:8443/bootstrap/v1/revoke.sh?token=<REVOKE_TOKEN>" | sudo bash
   ```
2. **原地重新注册（复用原 `node_id`）**：调用 `POST /api/v1/nodes/{node_id}/reenroll-tokens`（默认立即吊销旧凭证，`config` 可选；省略字段自动复用控制面持久化配置，若传入新 `policies` 则清空目标机旧 `policies.d/*.yaml` 后全量写入），在目标机执行返回的命令完成原地重注册：
   ```bash
   curl -fsSL "https://control.example.com:8443/bootstrap/v1/reenroll.sh?token=<REENROLL_TOKEN>" | sudo bash
   ```

### 查看审计日志

`romdal-agent` 与 `romdal-helper` 均向 `stderr` 输出单行 JSON 审计日志（自动脱敏私钥与 Token），可通过 `journalctl` 关联 `request_id` 与 `task_id` 检索：

```bash
journalctl -u romdal-agent.service -n 100 --no-pager
```

### 调试模式（允许 HTTP 通信）

生产环境默认强制要求 `romdal-agent` 通过 `https://` 连接控制面，并拦截非调试模式下的 HTTPS→HTTP 重定向降级与明文下载链接。

在本地开发或跨主机联调需要直连明文 `http://` 控制面时，可显式开启调试模式（**严禁用于生产环境**：开启后 `bootstrap_token`、`node_token` 及 `cert.deploy` 下发的私钥均会明文传输，每次启动与注册均会在 `stderr` 输出 `WARN` 级 `INSECURE_HTTP` 审计告警）：

1. **控制面引导方式**（推荐用于长期调试节点及 Systemd 定时器唤醒）：在 `romdal-control` 配置 `public_url: "http://..."`，并在调用 `POST /api/v1/bootstrap-tokens`（或 `reenroll-tokens`）时设置 `"debug_mode": true`，自动生成含 `debug_mode: true` 的 `/etc/romdal/agent.yaml`。
2. **命令行临时覆盖**：注册或手工单次执行时传入 `--debug`：
   ```bash
   romdal-agent enroll --config /etc/romdal/agent.yaml --token "<BOOTSTRAP_TOKEN>" --debug
   romdal-agent --config /etc/romdal/agent.yaml --debug
   ```
3. **控制面反向代理部署**：`romdal-control` 在省略 `tls_cert_file` 与 `tls_key_file` 时会以明文 HTTP 启动，适合部署在 Nginx 等终结 TLS 的反向代理后方；若仅配置其中一项则会启动报错退出。
