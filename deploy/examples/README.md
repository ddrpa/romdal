# Römdal 配置示例说明

本目录提供两套自洽的配置示例，分别对应**最小可运行部署**与**全量字段参考**。

> [!NOTE]
> 在生产环境中，受控节点上的 `/etc/romdal/agent.yaml` 与 `/etc/romdal-helper/policies.d/*.yaml` 通常由 `romdal-control` 的统一引导安装接口（`install.sh`，自动支持首次安装与增量注册）自动生成并落盘；这里的 `agent.yaml` 与 `site-example.yaml` 主要用于查阅字段含义、默认值及手工联调。

---

## 两套示例对比

| 维度 | [minimal/](./minimal)（最小可运行） | [full/](./full)（完整配置参考） |
| :--- | :--- | :--- |
| **TLS 终结位置** | 前置 Nginx 终结 TLS（[nginx-control.conf](./minimal/nginx-control.conf)） | 前置 Nginx 终结 TLS（[nginx-control.conf](./minimal/nginx-control.conf)） |
| **控制面监听** | 仅监听 `127.0.0.1:8080` 明文 HTTP | 仅监听 `127.0.0.1:8080` 明文 HTTP |
| **Agent CA 校验** | 直接信任操作系统默认根证书库（适用于公网 CA） | 直接信任操作系统默认根证书库（适用于公网 CA） |
| **Webhook 推送** | 关闭（省略 `webhook_url` / `webhook_secret`） | 开启 Outbox 异步 HMAC-SHA256 签名回推 |
| **自更新验签** | 关闭（省略 `allowed_signers*`） | 配置 `allowed_signers_file`（含内联 `allowed_signers` 注释） |
| **其他调优项** | 全部省略，使用程序内置默认值 | 显式列出全部受支持字段、默认值与枚举说明 |
| **适用场景** | 已有 Nginx/反代网关、快速上线、极简运维 | 对接控制台 Webhook、启用自更新、参数调优查阅 |

---

## 最小示例快速启动（Nginx 终结 TLS）

1. 将 [minimal/nginx-control.conf](./minimal/nginx-control.conf) 放入 Nginx 配置目录并填入域名与公网 CA 证书路径，重载 Nginx。
2. 参考 [minimal/control.yaml](./minimal/control.yaml) 准备控制面配置（确保 `db_path` 所在目录 `/var/lib/romdal-control` 已存在），启动控制面（生产常驻部署可参考 [romdal-control.service](../systemd/romdal-control.service)）：
   ```bash
   ./bin/romdal-control --config /etc/romdal-control/control.yaml
   ```
3. 通过 `POST /api/v1/releases` 注册发版包（`romdal-bundle-v<VERSION>.tar.gz`），再通过北向接口 `POST /api/v1/bootstrap-tokens` 提交节点策略（字段可参考 [minimal/site-example.yaml](./minimal/site-example.yaml)）并执行返回的一键安装命令。

---

## 按需组合建议

* **Nginx 终结 TLS + 启用 Webhook 与发版验签**：以 [minimal/control.yaml](./minimal/control.yaml) 为基础，从 [full/control.yaml](./full/control.yaml) 复制 `webhook_url`、`webhook_secret` 与 `allowed_signers_file`（或 `allowed_signers`）即可。
* **本地开发/测试直连 HTTP**：在 `agent.yaml` 中设置 `debug_mode: true`（或传入 `--debug`），配合 `http://` 控制面地址进行联调（生产环境严禁开启）。

---

## 控制面 Systemd 常驻部署

仓库在 [deploy/systemd/romdal-control.service](../systemd/romdal-control.service) 提供了兼容 CentOS 7 / Systemd 219 的控制面服务单元示例，与受控端 `romdal` 账号隔离：

1. **创建专用无登录系统账号**：
   ```bash
   sudo useradd --system --no-create-home --shell /sbin/nologin romdal-control
   ```
2. **准备二进制、配置与数据目录权限**：

   | 路径 | 属主与权限 | 说明 |
   | :--- | :--- | :--- |
   | `/usr/local/bin/romdal-control` | `root:root` `0755` | 静态编译控制面二进制 |
   | `/etc/romdal-control/` | `root:romdal-control` `0750` | 控制面配置目录 |
   | `/etc/romdal-control/control.yaml` | `root:romdal-control` `0640` | 控制面配置（保护 `admin_api_key` / `webhook_secret`） |
   | `/etc/romdal-control/allowed_signers` | `root:romdal-control` `0640` | 可选：发版验签公钥列表 |
   | `/var/lib/romdal-control/` | `romdal-control:romdal-control` `0700` | SQLite WAL 数据目录（`romdal.db*`） |
   | `/var/lib/romdal-control/releases/` | `root:romdal-control` `0750` | 本地托管发版包目录（`.tar.gz` 建议 `0640`，控制面只读） |

3. **安装并启用服务**：
   ```bash
   sudo cp deploy/systemd/romdal-control.service /etc/systemd/system/romdal-control.service
   sudo systemctl daemon-reload
   sudo systemctl enable --now romdal-control.service
   sudo journalctl -u romdal-control.service -n 100 --no-pager
   ```

> [!NOTE]
> `romdal-control.service` 启用了 `ProtectSystem=full` 与 `ProtectHome=true`（不调用 `sudo`），因此 `db_path` 与 `bundle_path` 切勿放在 `/home` 或 `/root` 下。

---

## 目标机 NGINX Systemd 标准化接入

`cert.deploy` 动作在切换证书软链后会在特权侧固定执行 `/usr/bin/systemctl reload nginx`，由 `nginx.service` 自身的 `ExecReload` 完成配置预检（`-t`）与重载（`-s reload`）：

* **手动编译 NGINX（从 `nohup` 迁移至 Systemd）**：参考 [nginx/nginx.service](./nginx/nginx.service)（已适配 CentOS 7 / Systemd 219 单行 `ExecReload`、`LimitNOFILE` 与非 `/tmp` `PIDFile` 约束）。
* **发行版（yum/EPEL）已有 `nginx.service`**：EPEL 默认 `ExecReload=/bin/kill -s HUP $MAINPID` 在配置有语法错误时仍返回 0；请将 [nginx/reload-check.conf](./nginx/reload-check.conf) 放置到 `/etc/systemd/system/nginx.service.d/reload-check.conf` 并执行 `systemctl daemon-reload`，确保配置异常时 `systemctl reload nginx` 同步失败并触发 `cert.deploy` 锁内自动回滚。
