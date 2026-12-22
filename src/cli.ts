import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import readline from "node:readline/promises";
import { stdin, stdout } from "node:process";
import { ChildProcess, execFileSync, spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { createDefaultConfig, loadConfig, resolveRuntimePaths, TunnelProvider } from "./config.js";
import { OAuthStore } from "./auth/store.js";
import { readRecentAuditEntries } from "./security/audit.js";
import { detectGitBash, killProcessTree } from "./tools/processManager.js";
import {
  detectCloudflaredBinary,
  startCloudflaredNamedTunnel,
  startCloudflaredQuickTunnel,
} from "./tunnel/cloudflared.js";
import {
  detectNgrokBinary,
  normalizeNgrokDomain,
  readNgrokAuthtoken,
  startNgrokTunnel,
} from "./tunnel/ngrok.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const projectRoot = path.resolve(__dirname, "..");
const AUTOSTART_RUN_KEY = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run";
const AUTOSTART_ENTRY_NAME = "GeminiLocalHarnessWatcher";
const ALLOWED_FUNNEL_PORTS = new Set([443, 8443, 10000]);

export function parseOccupiedTailscalePorts(jsonText: string, fallbackText = ""): Set<number> {
  const ports = new Set<number>();
  if (jsonText.trim()) {
    try {
      const parsed = JSON.parse(jsonText) as {
        TCP?: Record<string, unknown>;
        Web?: Record<string, unknown>;
      };
      if (parsed.TCP && typeof parsed.TCP === "object") {
        for (const key of Object.keys(parsed.TCP)) {
          const num = Number(key);
          if (Number.isInteger(num) && num >= 1 && num <= 65535) {
            ports.add(num);
          }
        }
      }
      if (parsed.Web && typeof parsed.Web === "object") {
        for (const key of Object.keys(parsed.Web)) {
          const colonIdx = key.lastIndexOf(":");
          if (colonIdx > 0) {
            const num = Number(key.slice(colonIdx + 1));
            if (Number.isInteger(num) && num >= 1 && num <= 65535) {
              ports.add(num);
            }
          }
        }
      }
      if (ports.size > 0) return ports;
    } catch {
      // Fall through to text fallback.
    }
  }

  for (const line of fallbackText.split(/\r?\n/)) {
    const m = line.match(/https:\/\/[^/\s:]+(?::(\d+))?/i);
    if (m) {
      const num = m[1] ? Number(m[1]) : 443;
      if (Number.isInteger(num) && num >= 1 && num <= 65535) {
        ports.add(num);
      }
    }
  }
  return ports;
}

export function chooseDefaultFunnelPort(configuredPort: number, occupied: Set<number>): number {
  if (!occupied.has(configuredPort)) {
    return configuredPort;
  }
  for (const candidate of [443, 8443, 10000]) {
    if (!occupied.has(candidate)) {
      return candidate;
    }
  }
  return configuredPort;
}

export function formatFunnelPublicUrl(dnsNameOrUrl: string, funnelPort: number): string {
  const trimmed = dnsNameOrUrl.trim().replace(/\/+$/, "");
  if (!trimmed) return "";
  let hostname: string;
  try {
    const parsed = new URL(/^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`);
    hostname = parsed.hostname;
  } catch {
    return trimmed;
  }
  return funnelPort === 443 ? `https://${hostname}` : `https://${hostname}:${funnelPort}`;
}

export function detectOccupiedTailscalePorts(): Set<number> {
  let jsonText = "";
  let fallbackText = "";
  try {
    jsonText = execFileSync("tailscale", ["serve", "status", "--json"], {
      encoding: "utf8",
      windowsHide: true,
      timeout: 5000,
    });
  } catch {
    // ignore
  }
  try {
    fallbackText = execFileSync("tailscale", ["funnel", "status"], {
      encoding: "utf8",
      windowsHide: true,
      timeout: 5000,
    });
  } catch {
    // ignore
  }
  return parseOccupiedTailscalePorts(jsonText, fallbackText);
}

function detectTailscaleDnsName(): string | null {
  try {
    const out = execFileSync("tailscale", ["status", "--json"], {
      encoding: "utf8",
      windowsHide: true,
      timeout: 5000,
    });
    const data = JSON.parse(out) as { Self?: { DNSName?: string } };
    const dnsName = data.Self?.DNSName?.replace(/\.+$/, "");
    if (dnsName) {
      return dnsName;
    }
  } catch {
    // Tailscale may not be logged in or accessible.
  }
  return null;
}

function isGeminiRunning(processName: string): boolean {
  try {
    const out = execFileSync("tasklist", ["/FI", `IMAGENAME eq ${processName}`, "/NH", "/FO", "CSV"], {
      encoding: "utf8",
      windowsHide: true,
      timeout: 5000,
    });
    return out.toLowerCase().includes(processName.toLowerCase());
  } catch {
    return false;
  }
}

async function waitForHealthz(port: number, timeoutMs = 15000): Promise<boolean> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(`http://127.0.0.1:${port}/healthz`, {
        signal: AbortSignal.timeout(1500),
      });
      if (res.ok) return true;
    } catch {
      // retry
    }
    await new Promise((r) => setTimeout(r, 400));
  }
  return false;
}

async function cmdInit(): Promise<void> {
  const paths = resolveRuntimePaths(projectRoot);
  const existingConfig = fs.existsSync(paths.configFile)
    ? loadConfig(projectRoot)
    : createDefaultConfig();

  const rl = readline.createInterface({ input: stdin, output: stdout });
  try {
    console.log("=== Gemini Local Harness 初始化向导 ===\n");

    const detectedCloudflared = detectCloudflaredBinary(existingConfig);
    const detectedNgrok = detectNgrokBinary(existingConfig);
    console.log("请选择公网 HTTPS (标准 443 端口) 穿透方式:");
    console.log("  1. ngrok (推荐：免费账号自带 1 个固定 *.ngrok-free.app 443 域名)");
    console.log("  2. cloudflared-quick (免域名免费 443 隧道，重启会换 URL，偶发 429 限流)");
    console.log("  3. cloudflared-named (需自有 Cloudflare 域名与 Tunnel Token，固定 URL)");
    console.log("  4. tailscale (需本机 Tailscale 443 端口未被占用)");
    const defaultChoice =
      existingConfig.watcher.tunnelProvider === "ngrok"
        ? "1"
        : existingConfig.watcher.tunnelProvider === "cloudflared-quick"
          ? "2"
          : existingConfig.watcher.tunnelProvider === "cloudflared-named"
            ? "3"
            : "4";
    const providerAnswer = (await rl.question(`选择 [1/2/3/4，默认 ${defaultChoice}]: `)).trim() || defaultChoice;
    let finalProvider: TunnelProvider = "ngrok";
    if (providerAnswer === "2" || providerAnswer === "cloudflared-quick") {
      finalProvider = "cloudflared-quick";
    } else if (providerAnswer === "3" || providerAnswer === "cloudflared-named") {
      finalProvider = "cloudflared-named";
    } else if (providerAnswer === "4" || providerAnswer === "tailscale") {
      finalProvider = "tailscale";
    }

    let finalFunnelPort = existingConfig.watcher.funnelPort;
    let finalUrl = "";
    let finalCloudflaredToken = existingConfig.watcher.cloudflaredTunnelToken;
    let finalNgrokDomain = existingConfig.watcher.ngrokDomain;
    let newNgrokToken = "";

    if (finalProvider === "ngrok") {
      console.log(`ngrok 可执行文件: ${detectedNgrok ?? "未检测到 ngrok.exe，请先安装"}`);
      const domAnswer = (
        await rl.question(
          `ngrok 免费静态域名 (例如 xxx.ngrok-free.app，留空则使用临时域名) [${finalNgrokDomain}]: `,
        )
      ).trim();
      finalNgrokDomain = normalizeNgrokDomain(domAnswer || finalNgrokDomain);
      if (finalNgrokDomain) {
        finalUrl = `https://${finalNgrokDomain}`;
      }
      const hasTokenFile = fs.existsSync(paths.ngrokTokenFile);
      const tokAnswer = (
        await rl.question(
          hasTokenFile
            ? "新的 ngrok Authtoken（直接回车保留现有 data\\ngrok-token.txt）: "
            : "ngrok Authtoken（若已通过 ngrok config add-authtoken 配置可留空）: ",
        )
      ).trim();
      if (tokAnswer) newNgrokToken = tokAnswer;
    } else if (finalProvider === "tailscale") {
      const occupiedPorts = detectOccupiedTailscalePorts();
      const configuredFunnelPort = existingConfig.watcher.funnelPort;
      const defaultFunnelPort = chooseDefaultFunnelPort(configuredFunnelPort, occupiedPorts);

      if (occupiedPorts.has(443) && configuredFunnelPort === 443) {
        console.log(`检测到 Tailscale 443 端口已被其他服务占用，默认切换 Funnel 端口为 ${defaultFunnelPort}。`);
        console.warn("提示: Gemini 自定义连接器可能会拒绝非标准端口 (:8443 / :10000)，建议改用 cloudflared。");
      }

      const funnelPortAnswer = (
        await rl.question(`Tailscale Funnel 端口 (支持 443 / 8443 / 10000) [${defaultFunnelPort}]: `)
      ).trim();
      finalFunnelPort = funnelPortAnswer ? Number(funnelPortAnswer) : defaultFunnelPort;
      if (!ALLOWED_FUNNEL_PORTS.has(finalFunnelPort)) {
        throw new Error(`无效 Funnel 端口: ${funnelPortAnswer}（Tailscale Funnel 仅支持 443、8443、10000）`);
      }

      const detectedDns = detectTailscaleDnsName();
      const baseDnsOrUrl =
        existingConfig.server.publicBaseUrl && !existingConfig.server.publicBaseUrl.includes("your-node.")
          ? existingConfig.server.publicBaseUrl
          : detectedDns ?? "";
      const defaultUrl = baseDnsOrUrl ? formatFunnelPublicUrl(baseDnsOrUrl, finalFunnelPort) : "";

      const urlPrompt = defaultUrl
        ? `公网 Tailscale Funnel 地址 [${defaultUrl}]: `
        : "公网 Tailscale Funnel 地址 (例如 https://your-pc.tailnet.ts.net): ";
      const urlAnswer = (await rl.question(urlPrompt)).trim();
      finalUrl = (urlAnswer || defaultUrl).replace(/\/+$/, "");
    } else if (finalProvider === "cloudflared-named") {
      const urlAnswer = (
        await rl.question(
          `自定义公网 HTTPS 域名 (例如 https://mcp.yourdomain.com) [${existingConfig.server.publicBaseUrl}]: `,
        )
      ).trim();
      finalUrl = (urlAnswer || existingConfig.server.publicBaseUrl).replace(/\/+$/, "");
      if (!/^https:\/\//i.test(finalUrl)) {
        throw new Error("cloudflared-named 需要填写有效的 https:// 域名。");
      }
      const tokenAnswer = (await rl.question("Cloudflare Tunnel Token (直接回车保留现有值): ")).trim();
      if (tokenAnswer) finalCloudflaredToken = tokenAnswer;
      if (!finalCloudflaredToken) {
        throw new Error("cloudflared-named 需要提供 Cloudflare Tunnel Token。");
      }
    } else {
      console.log(`已选 cloudflared-quick (${detectedCloudflared ?? "未检测到 cloudflared.exe，请先安装"})，启动时自动获取 https://xxx.trycloudflare.com。`);
    }

    const portAnswer = (await rl.question(`本地监听端口 [${existingConfig.server.port}]: `)).trim();
    const finalPort = portAnswer ? Number(portAnswer) : existingConfig.server.port;
    if (!Number.isInteger(finalPort) || finalPort < 1 || finalPort > 65535) {
      throw new Error(`无效端口: ${portAnswer}`);
    }

    const store = new OAuthStore(paths, existingConfig);
    const hasExisting = store.hasAdminPassphrase();
    const pwPrompt = hasExisting
      ? "新的管理员口令（至少 8 位，直接回车保持不变）: "
      : "设置管理员口令（至少 8 位，用于 OAuth 授权确认）: ";
    const pw = await rl.question(pwPrompt);
    if (pw.length > 0) {
      if (pw.length < 8) {
        throw new Error("管理员口令至少需要 8 个字符。");
      }
    } else if (!hasExisting) {
      throw new Error("首次初始化必须设置管理员口令。");
    }

    // Write config and passphrase only after all inputs pass validation.
    existingConfig.server.port = finalPort;
    existingConfig.server.publicBaseUrl = finalUrl;
    existingConfig.watcher.tunnelProvider = finalProvider;
    existingConfig.watcher.funnelPort = finalFunnelPort;
    existingConfig.watcher.cloudflaredTunnelToken = finalCloudflaredToken;
    existingConfig.watcher.ngrokDomain = finalNgrokDomain;
    if (detectedCloudflared) {
      existingConfig.watcher.cloudflaredPath = detectedCloudflared;
    }
    if (detectedNgrok) {
      existingConfig.watcher.ngrokPath = detectedNgrok;
    }

    fs.mkdirSync(paths.dataDir, { recursive: true });
    fs.mkdirSync(paths.logsDir, { recursive: true });
    fs.writeFileSync(paths.configFile, JSON.stringify(existingConfig, null, 2), "utf8");

    if (newNgrokToken) {
      fs.writeFileSync(paths.ngrokTokenFile, newNgrokToken, "utf8");
      console.log("已保存 ngrok Authtoken (data\\ngrok-token.txt)。");
    }

    if (pw.length > 0) {
      store.setAdminPassphrase(pw);
      console.log("已保存加密后的管理员口令 (data\\auth-secret.json)。");
    }

    const gitBash = detectGitBash(existingConfig);
    console.log("\n--- 配置摘要 ---");
    console.log(`配置文件: ${paths.configFile}`);
    console.log(`穿透方式: ${finalProvider}`);
    console.log(`权限档位: ${existingConfig.security.profile} (根目录: ${existingConfig.security.allowedRoots.join(", ")})`);
    console.log(`启用工具组: ${existingConfig.tools.enabledGroups.join(", ")}`);
    console.log(`默认 Shell: ${existingConfig.shell.defaultShell} (${gitBash ?? "未检测到 Git Bash，将回退 PowerShell"})`);
    if (finalUrl) {
      console.log(`Gemini 连接器 URL: ${finalUrl}/mcp`);
    } else {
      console.log("Gemini 连接器 URL: 启动后由 cloudflared 自动分配（查看 scripts\\status.cmd 或 data\\active-url.txt）");
    }
    console.log("\n下一步:");
    console.log("1. 运行 scripts\\start-manual.cmd 手动测试，或运行 scripts\\install-autostart.cmd 开启随 Gemini 桌面端自动启停。");
    console.log("2. 在 Gemini 自定义连接器中填入上述 /mcp 地址，授权时输入管理员口令或运行 scripts\\pair.cmd 生成一次性 PIN。");
  } finally {
    rl.close();
  }
}

async function cmdPair(): Promise<void> {
  const paths = resolveRuntimePaths(projectRoot);
  const config = loadConfig(projectRoot);
  const store = new OAuthStore(paths, config);
  const { pin, expiresAt } = store.createPairingPin(5 * 60 * 1000);
  console.log("=== 一次性配对码 (6 位 PIN) ===");
  console.log(`PIN: ${pin}`);
  console.log(`有效期至: ${expiresAt} (使用一次即失效)`);
}

async function cmdStatus(): Promise<void> {
  const paths = resolveRuntimePaths(projectRoot);
  const config = loadConfig(projectRoot);
  const store = new OAuthStore(paths, config);
  const stats = store.getStats();

  const activeUrl = fs.existsSync(paths.activeUrlFile)
    ? fs.readFileSync(paths.activeUrlFile, "utf8").trim()
    : "";
  console.log("=== Gemini Local Harness 状态 ===");
  console.log(`config.json: ${fs.existsSync(paths.configFile) ? "已配置" : "未创建（请运行 scripts\\setup.cmd）"}`);
  console.log(`管理员口令: ${store.hasAdminPassphrase() ? "已设置" : "未设置"}`);
  console.log(`Gemini.exe 进程: ${isGeminiRunning(config.watcher.processName) ? "运行中" : "未运行"}`);
  console.log(`权限档位: ${config.security.profile} | 工具组: ${config.tools.enabledGroups.join(", ")}`);
  console.log(`穿透方式: ${config.watcher.tunnelProvider} | ngrok: ${detectNgrokBinary(config) ?? "(未安装)"} | cloudflared: ${detectCloudflaredBinary(config) ?? "(未安装)"}`);
  if (config.watcher.ngrokDomain) {
    console.log(`ngrok 静态域名: ${config.watcher.ngrokDomain}`);
  }
  console.log(`当前活跃 MCP URL: ${activeUrl || (config.server.publicBaseUrl ? `${config.server.publicBaseUrl}/mcp` : "(未运行)")}`);
  console.log(`Git Bash: ${detectGitBash(config) ?? "(未检测到)"}`);
  console.log(`OAuth 存储: ${stats.clients} 客户端 | ${stats.activeAccessTokens} 活跃 Access Token | ${stats.activeRefreshTokens} 活跃 Refresh Token`);

  try {
    const res = await fetch(`http://127.0.0.1:${config.server.port}/healthz`, {
      signal: AbortSignal.timeout(2000),
    });
    console.log(`本地 MCP 服务: 运行中 (${res.status}) -> ${await res.text()}`);
  } catch {
    console.log(`本地 MCP 服务: 未运行 (127.0.0.1:${config.server.port})`);
  }

  try {
    const funnel = execFileSync("tailscale", ["funnel", "status"], {
      encoding: "utf8",
      windowsHide: true,
      timeout: 5000,
    }).trim();
    console.log(`\nTailscale Funnel 状态:\n${funnel}`);
  } catch (err) {
    console.log(`\nTailscale Funnel 状态: 无法查询 (${err instanceof Error ? err.message : String(err)})`);
  }

  const recent = readRecentAuditEntries(paths.auditLogFile, 10);
  console.log(`\n最近审计日志 (${recent.length} 条):`);
  for (const entry of recent) {
    console.log(
      `  ${entry.ts} | ${entry.ok ? "OK " : "ERR"} | ${entry.tool ?? entry.event}${entry.durationMs !== undefined ? ` (${entry.durationMs}ms)` : ""}${entry.error ? ` | ${entry.error}` : ""}`,
    );
  }
}

async function cmdRevokeAll(): Promise<void> {
  const paths = resolveRuntimePaths(projectRoot);
  const config = loadConfig(projectRoot);
  const store = new OAuthStore(paths, config);
  const removed = store.revokeAllTokens();
  console.log(
    `已吊销所有令牌: 移除 ${removed.accessTokensRemoved} 个 Access Token, ${removed.refreshTokensRemoved} 个 Refresh Token。`,
  );
}

async function cmdRunManual(): Promise<void> {
  const paths = resolveRuntimePaths(projectRoot);
  const config = loadConfig(projectRoot);
  const serverEntry = path.join(projectRoot, "dist", "index.js");
  if (!fs.existsSync(serverEntry)) {
    throw new Error(`未找到 ${serverEntry}，请先运行 npm.cmd run build。`);
  }

  fs.mkdirSync(paths.dataDir, { recursive: true });
  fs.mkdirSync(paths.logsDir, { recursive: true });

  const shutdownToken = crypto.randomBytes(24).toString("hex");
  const serverPort = config.server.port;
  const provider = config.watcher.tunnelProvider;

  let serverChild: ChildProcess | null = null;
  let tunnelChild: ChildProcess | null = null;
  let cleaning = false;

  const cleanup = async (exitCode = 0) => {
    if (cleaning) return;
    cleaning = true;
    console.log("\n[manual] 正在关闭公网隧道与本地 MCP 服务...");

    if (tunnelChild) {
      const pid = tunnelChild.pid;
      tunnelChild = null;
      killProcessTree(pid);
    }

    if (serverChild && serverChild.exitCode === null) {
      const child = serverChild;
      try {
        await fetch(`http://127.0.0.1:${serverPort}/internal/shutdown`, {
          method: "POST",
          headers: { "x-shutdown-token": shutdownToken },
          signal: AbortSignal.timeout(3000),
        });
      } catch {
        // fallback below
      }
      const exited = await new Promise<boolean>((resolve) => {
        if (child.exitCode !== null) {
          resolve(true);
          return;
        }
        const timer = setTimeout(() => resolve(false), 3000);
        child.once("exit", () => {
          clearTimeout(timer);
          resolve(true);
        });
      });
      if (!exited) {
        killProcessTree(child.pid);
      }
    }
    fs.rmSync(paths.activeUrlFile, { force: true });
    process.exit(exitCode);
  };

  process.on("SIGINT", () => void cleanup(0));
  process.on("SIGTERM", () => void cleanup(0));

  const startLocalServer = async (publicBaseUrlOverride?: string): Promise<boolean> => {
    console.log(`[manual] 启动本地 MCP 服务 (127.0.0.1:${serverPort})...`);
    const env: NodeJS.ProcessEnv = {
      ...process.env,
      INTERNAL_SHUTDOWN_TOKEN: shutdownToken,
    };
    if (publicBaseUrlOverride) {
      env.PUBLIC_BASE_URL = publicBaseUrlOverride;
    }

    serverChild = spawn(process.execPath, [serverEntry], {
      cwd: projectRoot,
      env,
      stdio: "inherit",
      windowsHide: true,
    });
    serverChild.once("exit", (code) => {
      if (!cleaning) {
        console.log(`[manual] MCP 服务已退出 (code=${String(code)})`);
        void cleanup(code ?? 1);
      }
    });

    const healthy = await waitForHealthz(serverPort, 15000);
    if (!healthy) {
      console.error(`[manual] MCP 服务未在 15s 内通过 /healthz (127.0.0.1:${serverPort})`);
      return false;
    }
    return true;
  };

  if (provider === "ngrok") {
    const bin = detectNgrokBinary(config);
    if (!bin) {
      throw new Error("未检测到 ngrok.exe，请先安装或配置 watcher.ngrokPath。");
    }
    const authtoken = readNgrokAuthtoken(paths);
    console.log(
      `[manual] 正在启动 ngrok 隧道 (${config.watcher.ngrokDomain ? `domain=${config.watcher.ngrokDomain}` : "ephemeral"})...`,
    );
    const handle = await startNgrokTunnel({
      targetPort: serverPort,
      binaryPath: bin,
      domain: config.watcher.ngrokDomain || undefined,
      authtoken,
      logFilePath: paths.tunnelLogFile,
    });
    tunnelChild = handle.child;
    tunnelChild.once("exit", (code) => {
      if (!cleaning) {
        console.log(`[manual] ngrok 已退出 (code=${String(code)})`);
        void cleanup(code ?? 0);
      }
    });

    const ok = await startLocalServer(handle.publicUrl);
    if (!ok) {
      await cleanup(1);
      return;
    }
    const mcpEndpoint = `${handle.publicUrl}/mcp`;
    fs.writeFileSync(paths.activeUrlFile, `${mcpEndpoint}\n`, "utf8");
    console.log("\n========================================================");
    console.log(`Gemini 连接器 URL: ${mcpEndpoint}`);
    console.log("按 Ctrl+C 即可立即断开公网隧道并停止服务。");
    console.log("========================================================\n");
  } else if (provider === "cloudflared-quick") {
    const bin = detectCloudflaredBinary(config);
    if (!bin) {
      throw new Error("未检测到 cloudflared.exe，请先安装或配置 watcher.cloudflaredPath。");
    }
    console.log(`[manual] 正在启动 Cloudflare Quick Tunnel (protocol=${config.watcher.cloudflaredProtocol})...`);
    const handle = await startCloudflaredQuickTunnel({
      targetUrl: `http://127.0.0.1:${serverPort}`,
      binaryPath: bin,
      protocol: config.watcher.cloudflaredProtocol,
      logFilePath: paths.tunnelLogFile,
    });
    tunnelChild = handle.child;
    tunnelChild.once("exit", (code) => {
      if (!cleaning) {
        console.log(`[manual] Cloudflare Tunnel 已退出 (code=${String(code)})`);
        void cleanup(code ?? 0);
      }
    });

    const ok = await startLocalServer(handle.publicUrl);
    if (!ok) {
      await cleanup(1);
      return;
    }
    const mcpEndpoint = `${handle.publicUrl}/mcp`;
    fs.writeFileSync(paths.activeUrlFile, `${mcpEndpoint}\n`, "utf8");
    console.log("\n========================================================");
    console.log(`Gemini 连接器 URL: ${mcpEndpoint}`);
    console.log("按 Ctrl+C 即可立即断开公网隧道并停止服务。");
    console.log("========================================================\n");
  } else if (provider === "cloudflared-named") {
    const bin = detectCloudflaredBinary(config);
    if (!bin || !config.watcher.cloudflaredTunnelToken) {
      throw new Error("cloudflared-named 需要安装 cloudflared 且配置 watcher.cloudflaredTunnelToken。");
    }
    const ok = await startLocalServer();
    if (!ok) {
      await cleanup(1);
      return;
    }
    tunnelChild = startCloudflaredNamedTunnel({
      token: config.watcher.cloudflaredTunnelToken,
      binaryPath: bin,
      protocol: config.watcher.cloudflaredProtocol,
      logFilePath: paths.tunnelLogFile,
      inheritStdio: true,
    });
    tunnelChild.once("exit", (code) => {
      if (!cleaning) {
        console.log(`[manual] Cloudflare Tunnel 已退出 (code=${String(code)})`);
        void cleanup(code ?? 0);
      }
    });
    if (config.server.publicBaseUrl) {
      const mcpEndpoint = `${config.server.publicBaseUrl.replace(/\/+$/, "")}/mcp`;
      fs.writeFileSync(paths.activeUrlFile, `${mcpEndpoint}\n`, "utf8");
      console.log(`\nGemini 连接器 URL: ${mcpEndpoint}\n`);
    }
  } else if (provider === "tailscale") {
    const ok = await startLocalServer();
    if (!ok) {
      await cleanup(1);
      return;
    }
    const funnelPort = config.watcher.funnelPort;
    const funnelArgs = ["funnel", "--yes"];
    if (funnelPort && funnelPort !== 443) {
      funnelArgs.push(`--https=${funnelPort}`);
    }
    funnelArgs.push(String(serverPort));

    console.log(`[manual] 启动前台 Tailscale Funnel: tailscale ${funnelArgs.join(" ")}`);
    console.log("[manual] 按 Ctrl+C 即可立即断开公网 Funnel 并停止服务。\n");
    if (config.server.publicBaseUrl) {
      fs.writeFileSync(paths.activeUrlFile, `${config.server.publicBaseUrl.replace(/\/+$/, "")}/mcp\n`, "utf8");
    }

    tunnelChild = spawn("tailscale", funnelArgs, {
      cwd: projectRoot,
      stdio: "inherit",
      windowsHide: true,
    });
    tunnelChild.once("error", (err) => {
      console.error(`[manual] Tailscale Funnel 启动失败: ${err.message}`);
      void cleanup(1);
    });
    tunnelChild.once("exit", (code) => {
      if (!cleaning) {
        console.log(`[manual] Tailscale Funnel 已退出 (code=${String(code)})`);
        void cleanup(code ?? 0);
      }
    });
  } else {
    const ok = await startLocalServer();
    if (!ok) {
      await cleanup(1);
      return;
    }
    console.log(`[manual] 仅本地运行模式: http://127.0.0.1:${serverPort}/mcp`);
  }

  // Keep process alive until child exits or signal arrives.
  await new Promise<void>(() => {});
}

async function cmdInstallAutostart(): Promise<void> {
  const watcherEntry = path.join(projectRoot, "dist", "watcher", "geminiWatcher.js");
  const vbsPath = path.join(projectRoot, "scripts", "run-watcher-hidden.vbs");
  if (!fs.existsSync(watcherEntry)) {
    throw new Error(`未找到 ${watcherEntry}，请先运行 npm.cmd run build。`);
  }
  if (!fs.existsSync(vbsPath)) {
    throw new Error(`未找到 ${vbsPath}。`);
  }

  const runValue = `wscript.exe //B "${vbsPath}"`;
  execFileSync(
    "reg",
    ["add", AUTOSTART_RUN_KEY, "/v", AUTOSTART_ENTRY_NAME, "/t", "REG_SZ", "/d", runValue, "/f"],
    { windowsHide: true, stdio: "inherit" },
  );

  console.log("[install] 已开启开机自启 (仅当前用户，无需管理员权限)。");
  console.log("[install] 正在立即启动一次生命周期守护进程...");
  const child = spawn("wscript.exe", ["//B", vbsPath], {
    cwd: projectRoot,
    detached: true,
    stdio: "ignore",
    windowsHide: true,
  });
  child.unref();
  console.log("[install] 完成！打开或关闭 Gemini.exe 时会自动启停 MCP 服务与 Tailscale Funnel。");
}

async function cmdUninstallAutostart(): Promise<void> {
  const paths = resolveRuntimePaths(projectRoot);
  try {
    execFileSync("reg", ["delete", AUTOSTART_RUN_KEY, "/v", AUTOSTART_ENTRY_NAME, "/f"], {
      windowsHide: true,
      stdio: "ignore",
    });
  } catch {
    // Entry may not exist.
  }
  console.log("[uninstall] 已移除开机自启项。");

  if (fs.existsSync(paths.watcherLockFile)) {
    const raw = fs.readFileSync(paths.watcherLockFile, "utf8").trim();
    const pid = Number(raw);
    if (Number.isInteger(pid) && pid > 0) {
      console.log(`[uninstall] 正在停止守护进程 PID ${pid} ...`);
      killProcessTree(pid);
    }
    fs.rmSync(paths.watcherLockFile, { force: true });
  }
  console.log("[uninstall] 卸载并停止完成。");
}

async function cmdSetNgrok(): Promise<void> {
  const paths = resolveRuntimePaths(projectRoot);
  const config = loadConfig(projectRoot);
  const domainArg = process.argv[3] ?? "";
  const tokenFileArg = process.argv[4];
  const normalized = normalizeNgrokDomain(domainArg);
  if (!normalized) {
    throw new Error("用法: node dist/cli.js set-ngrok <domain> [tokenFile]");
  }
  config.watcher.tunnelProvider = "ngrok";
  config.watcher.ngrokDomain = normalized;
  config.server.publicBaseUrl = `https://${normalized}`;
  const bin = detectNgrokBinary(config);
  if (bin) {
    config.watcher.ngrokPath = bin;
  }

  fs.mkdirSync(paths.dataDir, { recursive: true });
  fs.writeFileSync(paths.configFile, JSON.stringify(config, null, 2), "utf8");

  if (tokenFileArg) {
    const token = fs.readFileSync(tokenFileArg, "utf8").trim();
    if (!token) throw new Error(`Token 文件为空: ${tokenFileArg}`);
    fs.writeFileSync(paths.ngrokTokenFile, token, "utf8");
    console.log("已从文件读取并保存 ngrok Authtoken (data\\ngrok-token.txt)。");
  }
  console.log(`已配置 ngrok 静态域名: https://${normalized}/mcp`);
}

async function main(): Promise<void> {
  const sub = process.argv[2] ?? "status";
  switch (sub) {
    case "init":
      await cmdInit();
      break;
    case "pair":
      await cmdPair();
      break;
    case "status":
      await cmdStatus();
      break;
    case "revoke-all":
      await cmdRevokeAll();
      break;
    case "run-manual":
      await cmdRunManual();
      break;
    case "install-autostart":
      await cmdInstallAutostart();
      break;
    case "uninstall-autostart":
      await cmdUninstallAutostart();
      break;
    case "set-ngrok":
      await cmdSetNgrok();
      break;
    default:
      console.error(
        `未知命令: ${sub} (可用: init | pair | status | revoke-all | run-manual | install-autostart | uninstall-autostart | set-ngrok)`,
      );
      process.exit(1);
  }
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  main().catch((err) => {
    console.error("[cli] Error:", err instanceof Error ? err.message : err);
    process.exit(1);
  });
}
