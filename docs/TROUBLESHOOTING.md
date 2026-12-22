# 踩坑与排障实录

记录本项目在 Windows 环境下开发、穿透、接入官方 Gemini 桌面端/网页端自定义连接器全过程中实际遇到的 **12 个坑位**、精确现象、根因分析与最终根治方案。

---

## 1. PowerShell 默认禁止执行 `npm` / `npx` 与 `.ps1` 脚本

- **现象**：在 PowerShell 中直接执行 `npm install`、`npx` 或运行 `.ps1` 脚本报 `PSSecurityException` / `running scripts is disabled on this system`。
- **根因**：Windows 默认 PowerShell 执行策略为 `Restricted`。
- **解决方案**：
  - 所有命令改用 `npm.cmd` / `npx.cmd`；
  - 面向用户的全部一键脚本统一使用 `.cmd` + `node.exe` + `wscript.exe //B *.vbs`，不依赖 `.ps1`、不要求用户放宽系统执行策略。
- **代码落点**：`scripts/*.cmd`、`scripts/run-watcher-hidden.vbs`。

---

## 2. `.cmd` 文件在 LF 换行 + `chcp 65001` + 中文时字节偏移错位

- **现象**：双击 `scripts\setup.cmd` 直接报错：
  - `'01' is not recognized as an internal or external command`
  - `'in' is not recognized...`
  - `Cannot find module 'C:\dist\cli.js'`
- **根因**：Windows `cmd.exe` 解析包含 LF（`\n`）换行且在脚本开头执行 `chcp 65001` 切换 UTF-8 代码页的批处理文件时，如果含有多字节中文字符，内部文件指针偏移计算会出错，导致整行从中间被截断执行。
- **解决方案**：
  - 所有 `scripts/*.cmd` 与 `scripts/*.vbs` 保持**纯 ASCII + 严格 CRLF（`\r\n`）**，仅做调用 `node.exe "%ROOT%\dist\cli.js" <subcmd>` 的薄包装；
  - 所有中文提示与复杂逻辑全部收拢到 TypeScript（`src/cli.ts`）中；
  - 增加 `.gitattributes` 锁定 `*.cmd` / `*.vbs` 为 `eol=crlf`，并添加单元测试强校验字节编码与换行符。
- **代码落点**：`scripts/*.cmd`、`.gitattributes`、`src/cli.ts`、`tests/scripts.test.ts`。

---

## 3. 目录名含空格 + Node `spawn("cmd.exe", ...)` 双引号转义失败

- **现象**：
  - 安装在含空格路径（如 `...\gemini harness`）下时，批处理与注册表命令如果不加双引号会被拆成多段参数；
  - 通过 Node `spawn("cmd.exe", ["/d", "/s", "/c", ...])` 运行带双引号的命令（如 `node -e "setTimeout(()=>{}, 10000)"`）时报 `SyntaxError: Unterminated string constant`。
- **根因**：Node.js 在 Windows 上默认对参数进行 C 运行时双引号转义（`"` -> `\"`），但 `cmd.exe /c` 并不识别 `\"` 转义规则。
- **解决方案**：
  - 所有 `.cmd`、`.vbs` 与注册表 `HKCU\...\Run` 启动项均对路径完整加双引号；
  - 调用 `cmd.exe` 时显式开启 `windowsVerbatimArguments: true` 并用外层双引号包裹 `/c` 后的整段命令。
- **代码落点**：`src/tools/processManager.ts`、`src/tools/shell.ts`、`src/cli.ts`。

---

## 4. Gemini 自定义连接器直接拒绝非标准端口（如 `:8443`）

- **现象**：填写 `https://<node>.<tailnet>.ts.net:8443/mcp` 时，Gemini 页面直接报 **“请验证网址，然后重试”**；而同一地址通过外部公网代理用 `curl` 实测 `200 OK`、TLS 证书链完整、IPv4 可达，且服务端 `[http]` 访问日志里**没有任何来自 Google 的请求**。
- **根因**：
  - Gemini 自定义连接器校验器要求**标准 HTTPS `443` 端口**（不带 `:8443` 等非标端口）；
  - 当本机其他宿主程序（例如 T3 Code）已占用同一 Tailscale MagicDNS 域名的 `443` 端口并会自动回收时，也不能与之争抢同一个 `*.ts.net:443`。
- **解决方案**：
  - 不强行占用其他宿主应用的 Tailscale `443` 端口；
  - 改用独立主机名的标准 `443` 端口隧道（本项目支持 `ngrok`、`cloudflared-quick`、`cloudflared-named`）；
  - 在 `src/httpServer.ts` 中新增 `[http]` 访问日志（跳过本地回环 `/healthz` 心跳），便于第一时间区分“请求被拒”还是“客户端未发请求”。
- **代码落点**：`src/tunnel/`、`src/httpServer.ts`、`src/cli.ts`。

---

## 5. Cloudflare 匿名 Quick Tunnel（`trycloudflare.com`）触发 `HTTP 429`

- **现象**：运行 `cloudflared tunnel --no-autoupdate --protocol http2 --url http://127.0.0.1:3847` 时退出码 `1`，日志报错：
  `quick tunnel provisioning failed with status 429`
  无论直连还是走本地 HTTP 代理均触发同样报错。
- **根因**：共享代理出口 IP 或短时间频繁申请匿名 Quick Tunnel 触发了 Cloudflare `api.trycloudflare.com` 的速率限制。
- **解决方案**：
  - 代码同时保留 `cloudflared-quick` / `cloudflared-named` 支持，但将默认推荐切换为 **免费 `ngrok` 静态域名**（无 `trycloudflare.com` 限流且重启不换 URL）。
- **代码落点**：`src/tunnel/cloudflared.ts`、`src/tunnel/ngrok.ts`。

---

## 6. ngrok 免费版遇代理环境变量直接报错 `ERR_NGROK_9009`

- **现象**：`ngrok` 启动后 1 秒退出，日志报：
  `ERR_NGROK_9009: Running the agent with an http/s proxy is a Pay-as-you-go feature.`
- **根因**：系统/终端环境中存在 `HTTP_PROXY` / `HTTPS_PROXY`（或小写变体），`ngrok` 免费账号检测到任何代理环境变量都会直接拒绝建立会话。
- **解决方案**：
  - 新增 `buildNgrokEnv()` 在拉起 `ngrok.exe` 子进程前大小写不敏感地剥离全部 `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` / `NO_PROXY` 变量，并仅按需注入 `NGROK_AUTHTOKEN`。
- **代码落点**：`src/tunnel/ngrok.ts`、`tests/tunnel.test.ts`。

---

## 7. `winget` 默认安装旧版 `ngrok 3.3.1` 导致 `ERR_NGROK_121` 与参数变更

- **现象**：
  - 启动报 `ERR_NGROK_121: Your ngrok-agent version "3.3.1" is too old. The minimum supported agent version for your account is "3.31.0".`
  - 此外 `winget` 将二进制放在 `%LOCALAPPDATA%\Microsoft\WinGet\Packages\Ngrok.Ngrok_...\ngrok.exe`，未出现在 `WinGet\Links\` 中；
  - `3.3.1` 使用 `--domain=<host>`，而升级后的新版（如 `3.39.17`）改为 `--url https://<host>`。
- **解决方案**：
  - 执行 `ngrok update`（若直连慢可仅对该升级命令临时设置 `HTTPS_PROXY`）原地升级到 `>= 3.31.0`；
  - `startNgrokTunnel()` 使用新版 `--url https://<domain>`；
  - `detectNgrokBinary()` 自动扫描 `where.exe`、`WinGet\Links`、`WinGet\Packages` 等全部常见安装位置。
- **代码落点**：`src/tunnel/ngrok.ts`。

---

## 8. Google OAuth 动态注册回调域名、CORS 与 OpenID 发现兼容

- **现象**：Google 发起 OAuth 2.1 DCR（`POST /register`）时，传入多个 `redirect_uris`，域名包含 `oauth-redirect.googleusercontent.com`（含 `sandbox`/`test` 子域及 `/r/`、`/a/` 路径）；部分客户端还会探测根路径 `/.well-known/oauth-protected-resource` 与 `/.well-known/openid-configuration`，或在浏览器/Electron 中依赖 CORS 暴露的 `WWW-Authenticate` 与 `mcp-session-id` 头。
- **解决方案**：
  - 默认 `auth.allowedRedirectDomains` 同时允许 `.google.com` 与 `.googleusercontent.com`（仍拒绝任意外部域名和明文非回环 `http://`）；
  - 为 `/mcp`、`/.well-known/*`、`/healthz` 添加完整 CORS 头与 `OPTIONS -> 204` 预检，暴露 `WWW-Authenticate`、`mcp-session-id`、`mcp-protocol-version`；
  - 同时挂载路径级 `/.well-known/oauth-protected-resource/mcp`、根路径 `/.well-known/oauth-protected-resource` 与 `/.well-known/openid-configuration`。
- **代码落点**：`src/config.ts`、`src/httpServer.ts`、`tests/oauth-and-mcp.test.ts`。

---

## 9. Chromium CSP `form-action 'self'` 拦截跨站 OAuth `302` 回调

- **现象**：
  - 在 Gemini 桌面端打开授权页、输入口令并点击“批准授权”后，服务端日志显示 `POST /oauth/consent -> 302` 且 `oauth.authorize_approved`，但客户端页面未跳走；
  - 用户再次点击“批准授权”时，因请求已被第一次批准消费，页面报错：**“授权请求已过期或不存在，请从 Gemini 重新发起连接。”**
- **根因**：授权页响应头设置了 `Content-Security-Policy: ... form-action 'self'`。Chromium 内核（Gemini 桌面端内嵌浏览器）会把表单 `POST` 返回的跨站 `302` 重定向目标（`https://oauth-redirect.googleusercontent.com/...`）视为 `form-action` 违规并静默拦下。
- **解决方案**：
  - 将 CSP 放宽为：`form-action 'self' https: http://localhost:* http://127.0.0.1:*`（仍保留 `default-src 'none'`、`frame-ancestors 'none'`、`base-uri 'none'` 与 CSRF 校验）；
  - 增加自动化回归断言校验 `/authorize` 的 CSP 响应头。
- **代码落点**：`src/auth/oauthProvider.ts`、`tests/oauth-and-mcp.test.ts`。

---

## 10. Windows Git Bash 探测、路径转换与中文乱码

- **现象**：
  - Per-user 安装的 Git for Windows 位于 `%LOCALAPPDATA%\Programs\Git\bin\bash.exe`，而非 `C:\Program Files\Git\bin\bash.exe`；
  - Git Bash 默认会把 `/api/v1/health` 之类的参数改写为 Windows 路径；
  - PowerShell / cmd 输出中文容易按系统 ANSI 代码页出现乱码。
- **解决方案**：
  - `detectGitBash()` 按 `config.shell.gitBashPath` → `git --exec-path` 上溯目录 → `%LOCALAPPDATA%\Programs\Git\bin\bash.exe` → `C:\Program Files\Git\bin\bash.exe` → 回退 `powershell.exe` 的顺序自动探测；
  - Git Bash 注入 `CHERE_INVOKING=1`、`MSYS_NO_PATHCONV=1`、`LANG=C.UTF-8`、`LC_ALL=C.UTF-8`；
  - PowerShell 前置 UTF-8 `OutputEncoding`，`cmd` 前置 `chcp 65001>nul`；
  - 进程超时和清理统一调用 `taskkill /PID <pid> /T /F` 杀死整棵进程树，避免孤儿进程。
- **代码落点**：`src/tools/processManager.ts`、`src/tools/shell.ts`。

---

## 11. 防止提示词注入窃取本机凭据（含自身 `data/`）

- **风险**：即使公网入口有 OAuth 2.1 保护，若让 Gemini 读取含恶意指令的网页或仓库文件，仍可能被诱导读取 `.ssh`、浏览器 Cookie 或本服务自己的 `data/` 密钥/Token。
- **解决方案**：
  - `PolicyEngine` 永久禁止读写或删除本服务自身 `data/auth-secret.json`、`data/oauth-store.json`、`data/pairing-pin.json`、`data/ngrok-token.txt`（即使手动关闭 `enforceSensitivePathDenylist` 也不放行）；
  - 默认敏感路径屏蔽 `.ssh`、`.gnupg`、`.aws`、Chrome/Edge `User Data`、`%LOCALAPPDATA%\ngrok`、`C:\Windows\System32\config`；
  - `fs_manage_path` 禁止删除盘符根目录与用户主目录，并校验 realpath 防 symlink/junction 穿越；
  - `shell_run` 拦截极端破坏性命令与读取本服务密钥文件的命令；
  - `git_action` 使用 `execFile` 无 Shell 拼接，拦截 `--force`/`-f`/`--hard` 和 `-` 开头的参数注入。
- **代码落点**：`src/security/policy.ts`、`src/tools/git.ts`。

---

## 12. 手动测试进程切换为自启守护进程时的短暂 `404` 空窗期

- **现象**：停止手动测试进程、在运行 `scripts\install-autostart.cmd` 之前的几秒内，如果 Gemini 恰好发起工具调用，`ngrok` 会因隧道下线返回 `404 Not Found`。
- **解决方案**：
  - 因为 `data\oauth-store.json` 已持久化保存了客户端和令牌哈希，切换后**无需重新配对**，等 `scripts\install-autostart.cmd` 启动的守护进程拉起 `ngrok` + `dist\index.js`（约 1~2 秒）后在 Gemini 里重试即可恢复；
  - 排查状态可随时运行 `scripts\status.cmd` 或查看 `logs\watcher.log`、`logs\tunnel.log`、`logs\server.log`。
- **代码落点**：`src/watcher/geminiWatcher.ts`、`src/auth/store.ts`。
