# Römdal 配置示例说明

本目录提供两套自洽的配置示例，分别对应**最小可运行部署**与**全量字段参考**。

> [!NOTE]
> 在生产环境中，受控节点上的 `/etc/romdal/agent.yaml` 与 `/etc/romdal-helper/policies.d/*.yaml` 通常由 `romdal-control` 的一键安装/重注册接口（`install.sh` / `reenroll.sh`）自动生成并落盘；这里的 `agent.yaml` 与 `site-example.yaml` 主要用于查阅字段含义、默认值及手工联调。

---

## 两套示例对比

| 维度 | [minimal/](./minimal)（最小可运行） | [full/](./full)（完整配置参考） |
| :--- | :--- | :--- |
| **TLS 终结位置** | 前置 Nginx 终结 TLS（[nginx-control.conf](./minimal/nginx-control.conf)） | `romdal-control` 自身监听 `:8443` 并处理 TLS |
| **控制面证书配置** | 不配置 `tls_cert_file` / `tls_key_file`，仅监听 `127.0.0.1:8080` 明文 HTTP | 成对配置 `tls_cert_file` 与 `tls_key_file` |
| **Agent CA 校验** | 省略 `ca_cert_path`，直接信任操作系统默认根证书库（适用于公网 CA） | 配置 `ca_cert_path` 指向私有 CA（下发自 `ca_cert_file` / `ca_cert_pem`） |
| **Webhook 推送** | 关闭（省略 `webhook_url` / `webhook_secret`） | 开启 Outbox 异步 HMAC-SHA256 签名回推 |
| **自更新验签** | 关闭（省略 `allowed_signers*`） | 配置 `allowed_signers_file`（含内联 `allowed_signers` 注释） |
| **其他调优项** | 全部省略，使用程序内置默认值 | 显式列出全部受支持字段、默认值与枚举说明 |
| **适用场景** | 已有 Nginx/反代网关、快速上线、极简运维 | 自建私有 PKI、对接控制台 Webhook、启用自更新、参数调优查阅 |

---

## 最小示例快速启动（Nginx 终结 TLS）

1. 将 [minimal/nginx-control.conf](./minimal/nginx-control.conf) 放入 Nginx 配置目录并填入域名与公网 CA 证书路径，重载 Nginx。
2. 参考 [minimal/control.yaml](./minimal/control.yaml) 准备控制面配置（确保 `db_path` 所在目录 `/var/lib/romdal-control` 已存在），启动控制面：
   ```bash
   ./bin/romdal-control --config /etc/romdal-control/control.yaml
   ```
3. 通过 `POST /api/v1/releases` 注册发版包（`romdal-bundle-v<VERSION>.tar.gz`），再通过北向接口 `POST /api/v1/bootstrap-tokens` 提交节点策略（字段可参考 [minimal/site-example.yaml](./minimal/site-example.yaml)）并执行返回的一键安装命令。

---

## 按需组合建议

* **Nginx 终结 TLS + 启用 Webhook 与发版验签**：以 [minimal/control.yaml](./minimal/control.yaml) 为基础，从 [full/control.yaml](./full/control.yaml) 复制 `webhook_url`、`webhook_secret` 与 `allowed_signers_file`（或 `allowed_signers`）即可。
* **Nginx 使用自签/私有 CA**：保持 `tls_cert_file` / `tls_key_file` 留空，但在控制面额外配置 `ca_cert_file`（或 `ca_cert_pem`），安装脚本会自动将 CA 下发至节点 `/etc/romdal/ca.crt` 并写入 `agent.yaml` 的 `ca_cert_path`。

---

## 目标机 NGINX Systemd 标准化接入

`cert.deploy` 动作在切换证书软链后会在特权侧固定执行 `/usr/bin/systemctl reload nginx`，由 `nginx.service` 自身的 `ExecReload` 完成配置预检（`-t`）与重载（`-s reload`）：

* **手动编译 NGINX（从 `nohup` 迁移至 Systemd）**：参考 [nginx/nginx.service](./nginx/nginx.service)（已适配 CentOS 7 / Systemd 219 单行 `ExecReload`、`LimitNOFILE` 与非 `/tmp` `PIDFile` 约束）。
* **发行版（yum/EPEL）已有 `nginx.service`**：EPEL 默认 `ExecReload=/bin/kill -s HUP $MAINPID` 在配置有语法错误时仍返回 0；请将 [nginx/reload-check.conf](./nginx/reload-check.conf) 放置到 `/etc/systemd/system/nginx.service.d/reload-check.conf` 并执行 `systemctl daemon-reload`，确保配置异常时 `systemctl reload nginx` 同步失败并触发 `cert.deploy` 锁内自动回滚。
