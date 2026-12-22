# Gemini Local Harness MCP Server

在本机 Windows 上运行的轻量 **MCP Server（Streamable HTTP + 内置 OAuth 2.1 + 公网 HTTPS 443 隧道）**，用于接入官方 **Gemini 桌面端 / 网页端自定义连接器**，暴露原生文件、Shell、Git 与网络诊断工具，并与 `Gemini.exe` 生命周期自动联动。

> 完整开发与部署过程遇到的所有真实坑位与根治方案，见 **[完整踩坑与排障实录](docs/TROUBLESHOOTING.md)**。

## 架构概览

```mermaid
flowchart LR
  Gemini["官方 Gemini 桌面端 / 网页端"] -->|"HTTPS 443 (/mcp + OAuth 2.1)"| Tunnel["公网隧道 (ngrok / cloudflared / Tailscale)"]
  Tunnel -->|"http://127.0.0.1:3847"| Express["Express 5 HTTP 服务"]
  Express --> OAuth["内置 OAuth 2.1 服务 (PKCE S256 + DCR + 口令/PIN)"]
  Express --> MCP["Streamable HTTP MCP Server"]
  MCP --> Policy["PolicyEngine 安全边界 + JSONL 审计"]
  Policy --> Tools["19 个正交工具 (fs / shell / git / net)"]
  Watcher["Gemini.exe 生命周期守护"] -.->|"启停联动"| Express
  Watcher -.->|"启停联动"| Tunnel
```

## 核心特性

- **原生自定义连接器接入**：遵循 Streamable HTTP 协议（非旧版 SSE），完整暴露 `/.well-known/oauth-protected-resource`（含 `/mcp` 路径级与根路径兼容）、`/.well-known/oauth-authorization-server`、`/.well-known/openid-configuration`、`/register`、`/authorize`、`/token`（Refresh Token 轮换）、`/revoke`。
- **内置自托管 OAuth 2.1**：支持动态客户端注册（DCR，严格 `redirect_uri` 白名单）与静态凭据回退；浏览器授权页受本机管理员口令（`scrypt` 加盐哈希）或 6 位一次性配对 PIN 保护，带 CSRF 校验与失败 5 次锁定 10 分钟防爆破。
- **多穿透后端可选（标准 `443` 端口）**：默认支持 **`ngrok`（免费静态域名）**、`cloudflared-quick`、`cloudflared-named` 与 `tailscale`。
- **可配置权限边界与防提示词注入**：可在 `full-access`（默认全盘 + 敏感路径与高危命令黑名单）/ `workspace`（目录白名单，含 symlink/junction 防穿越）/ `read-only` 间切换；永久保护本服务自身 `data/` 凭据文件；所有调用写入 `logs/audit.jsonl`（敏感字段自动脱敏）。
- **随 `Gemini.exe` 自动启停**：无黑框闪烁的轻量守护进程按进程名监听 `Gemini.exe`（不写死版本号目录），打开 Gemini 时自动拉起隧道与 MCP 服务，退出超过防抖时间（默认 `15s`）后自动断开公网入口并清理后台子进程树。
- **兼容 Windows 默认限制**：所有用户脚本均为**纯 ASCII + 严格 CRLF** 的 `.cmd` + `node.exe` + `.vbs` 包装层，无需修改 PowerShell `ExecutionPolicy`。

## 19 个工具一览（按组可在 `config.json` 开关）

| 分组 | 数量 | 工具名 | 说明 |
| --- | --- | --- | --- |
| `fs` | 6 | `fs_read_file`、`fs_write_file`、`fs_edit_file`、`fs_list_dir`、`fs_grep_search`、`fs_manage_path` | 行号切片读取（拒二进制）、创建/覆盖/追加、原子多点补丁（保留 CRLF/LF）、目录遍历、优先 `git grep` 搜索、`stat`/`mkdir`/`copy`/`move`/`delete` |
| `shell` | 5 | `shell_run`、`shell_start_background`、`shell_read_output`、`shell_list_processes`、`shell_kill_process` | 默认 **Git Bash**（自动探测 `git --exec-path` + UTF-8 + `MSYS_NO_PATHCONV=1`），单次调用可切 `powershell` / `cmd`；后台进程池支持日志环形缓存与 `taskkill /T /F` 整树清理 |
| `git` | 4 | `git_status`、`git_diff`、`git_log`、`git_action` | 无 Shell 拼接（`execFile("git", ...)`）；拦截 `--force`/`-f`/`--hard` 与参数注入 |
| `net` | 4 | `net_http_request`、`net_dns_lookup`、`net_tcp_check`、`net_local_status` | HTTP/HTTPS 诊断、DNS 多记录查询、TCP 连通与 TLS 证书检查、本机网卡/代理/`LISTENING` 端口 |

## 从零搭建全流程

### 1. 前置环境

- Windows 10/11
- Node.js `>= 22`
- Git for Windows（用于 Git Bash 与 `git_*` / `git grep` 工具）
- 任一标准 `443` 端口穿透工具（推荐 `ngrok`）：
  - **ngrok**：`winget install --id Ngrok.Ngrok`，安装后务必执行 `ngrok update` 升级到 `>= 3.31.0`；在 [ngrok Dashboard](https://dashboard.ngrok.com/) 注册免费账号，到 **Domains** 领取 1 个免费静态域名（如 `your-name.ngrok-free.dev`），并复制 **Your Authtoken**。
  - **cloudflared**（备选）：`winget install --id Cloudflare.cloudflared`（若有 Cloudflare 域名推荐使用 `cloudflared-named`；匿名 `trycloudflare.com` 在部分共享代理 IP 下可能触发 `429`）。
  - **Tailscale Funnel**（备选）：仅当本机 Tailscale `443` 端口未被其他宿主应用占用时使用。

### 2. 克隆与构建

> 注意：本项目所有脚本都正确支持带空格的目录路径；若 PowerShell 执行策略为 `Restricted`，请使用 `npm.cmd`。

```cmd
git clone https://github.com/suli666-code/gemini-local-harness.git
cd gemini-local-harness
npm.cmd install
npm.cmd run build
```

### 3. 运行初始化向导

```cmd
scripts\setup.cmd
```

按提示完成：
1. 选择穿透方式（推荐 `1. ngrok`），填入免费静态域名与 Authtoken（保存至受保护的 `data\ngrok-token.txt`）；
2. 确认本地监听端口（默认 `3847`）；
3. 设置至少 8 位的**管理员口令**（使用 `scrypt` 加密存储在 `data\auth-secret.json`）。

配置完成后会生成 `config.json`（已加入 `.gitignore`，不会入库）。也可参考 [config.example.json](config.example.json) 手动调整。

### 4. 启动服务（二选一）

- **手动前台测试（推荐首次验证）**：运行 `scripts\start-manual.cmd`
  - 终端打印 `Gemini 连接器 URL: https://<你的域名>/mcp`，按 `Ctrl+C` 即可立即断连。
- **随 Gemini 桌面端自动启停（日常推荐）**：运行 `scripts\install-autostart.cmd`
  - 写入当前用户自启项 `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\GeminiLocalHarnessWatcher`（无需管理员权限），并通过 `wscript.exe //B` 隐藏窗口启动守护进程。
  - 切换前请先关闭手动前台窗口，避免两个进程竞争同一本地端口。

### 5. 在官方 Gemini 中配对连接器

1. 打开 Gemini 桌面端或网页端的自定义连接器设置（`Settings -> Connectors / Custom App`）。
2. 填入标准 `443` 端口的 `/mcp` 地址：
   ```text
   https://<你的域名>/mcp
   ```
3. Gemini 会自动完成 `.well-known` 发现、DCR 动态客户端注册并打开授权确认页：
   - 若使用 `ngrok` 免费版，首次浏览器访问若出现提示页，点一次 **Visit Site** 即可继续；
   - 输入**管理员口令**（或运行 `scripts\pair.cmd` 生成 6 位一次性 PIN）点击**批准授权**，完成 OAuth 回调绑定。

## 常用维护脚本

| 脚本 | 作用 |
| --- | --- |
| `scripts\setup.cmd` | 初始化/重新配置 `config.json`、穿透方式与管理员口令 |
| `scripts\start-manual.cmd` | 前台启动隧道 + MCP 服务（`Ctrl+C` 立刻断开） |
| `scripts\install-autostart.cmd` | 注册开机自启并立即启动 `Gemini.exe` 生命周期守护进程 |
| `scripts\uninstall-autostart.cmd` | 移除开机自启项并停止守护进程 |
| `scripts\status.cmd` | 查看 `Gemini.exe`、活跃 URL、本地 `/healthz`、OAuth 统计与最近 10 条审计日志 |
| `scripts\pair.cmd` | 生成 6 位一次性配对 PIN（5 分钟有效、用一次即失效） |
| `scripts\revoke-tokens.cmd` | 立即吊销所有已签发的 Access / Refresh Token |

## 目录结构

```text
src/
  auth/         # scrypt/SHA-256 加密、令牌持久化、OAuth 2.1 Provider 与授权确认页
  security/     # PolicyEngine 边界/敏感路径/高危命令拦截、脱敏 JSONL 审计日志
  tools/        # 19 个正交工具 (fs / shell / git / net) 与后台进程池
  tunnel/       # ngrok / cloudflared 隧道封装与环境变量清洗
  utils/        # 超大输出截断与溢出文件转储
  watcher/      # Gemini.exe 生命周期守护状态机与单实例锁
  cli.ts        # 全部用户管理子命令 (init / pair / status / run-manual / install-autostart ...)
  httpServer.ts # Express 5 + Streamable HTTP + CORS + OAuth 路由 + 访问日志
  mcpServer.ts  # McpServer 工厂
scripts/        # 纯 ASCII + CRLF 的 Windows 一键包装脚本
tests/          # 6 套 node:test 自动化测试（含 OAuth 端到端、19 工具、策略、脚本编码）
docs/           # 踩坑与排障实录
```

## 自定义 `config.json`

- **切换权限档位** `security.profile`：`"full-access"` / `"workspace"`（配合 `security.allowedRoots`）/ `"read-only"`。
- **按组或单个开关工具**：调整 `tools.enabledGroups`（`["fs", "shell", "git", "net"]`）与 `tools.disabledTools`。
- **扩展黑名单**：在 `security.deniedPaths` 与 `security.extraBlockedCommandPatterns` 中追加规则。
- **切换默认 Shell**：`shell.defaultShell` 支持 `"git-bash"` / `"powershell"` / `"cmd"`。
- **开发验证**：

```cmd
npm.cmd run typecheck
npm.cmd run build
npm.cmd test
```

## 安全提示

- 切勿将 `config.json`、`data/`、`logs/` 提交到 Git（已在 `.gitignore` 中排除）。
- 本机启用公网隧道期间，所有工具调用均受 OAuth 2.1 Bearer Token 保护；若怀疑令牌泄漏，立即运行 `scripts\revoke-tokens.cmd` 并修改管理员口令。

## 许可证

[MIT](LICENSE)
