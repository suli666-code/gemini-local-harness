import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { ChildProcess, execFileSync, spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { AppConfig, loadConfig, resolveRuntimePaths } from "../config.js";
import { killProcessTree } from "../tools/processManager.js";
import {
  detectCloudflaredBinary,
  startCloudflaredNamedTunnel,
  startCloudflaredQuickTunnel,
} from "../tunnel/cloudflared.js";
import {
  detectNgrokBinary,
  readNgrokAuthtoken,
  startNgrokTunnel,
} from "../tunnel/ngrok.js";

export interface WatcherAdapter {
  isGeminiRunning: () => boolean;
  startStack: () => Promise<void>;
  stopStack: () => Promise<void>;
  isStackAlive: () => boolean;
  now: () => number;
  log: (msg: string) => void;
}

export interface WatcherOptions {
  stopGraceMs: number;
  restartBackoffMs?: number;
}

export class WatcherController {
  private running = false;
  private geminiMissingSince: number | null = null;
  private lastRestartAttempt = 0;
  private readonly restartBackoffMs: number;

  constructor(
    private readonly adapter: WatcherAdapter,
    private readonly opts: WatcherOptions,
  ) {
    this.restartBackoffMs = opts.restartBackoffMs ?? 5000;
  }

  get isRunning(): boolean {
    return this.running;
  }

  async tick(): Promise<void> {
    const now = this.adapter.now();
    const geminiUp = this.adapter.isGeminiRunning();

    if (geminiUp) {
      this.geminiMissingSince = null;
      if (!this.running) {
        this.adapter.log("Gemini.exe detected -> starting MCP server & tunnel.");
        this.lastRestartAttempt = now;
        await this.adapter.startStack();
        this.running = true;
        return;
      }
      if (!this.adapter.isStackAlive() && now - this.lastRestartAttempt >= this.restartBackoffMs) {
        this.adapter.log("Managed stack exited unexpectedly while Gemini is running -> restarting.");
        this.lastRestartAttempt = now;
        await this.adapter.stopStack();
        await this.adapter.startStack();
      }
      return;
    }

    // Gemini is not running.
    if (!this.running) {
      this.geminiMissingSince = null;
      return;
    }

    if (this.geminiMissingSince === null) {
      this.geminiMissingSince = now;
      this.adapter.log(`Gemini.exe exited -> waiting ${this.opts.stopGraceMs}ms grace period before stopping.`);
      if (this.opts.stopGraceMs > 0) {
        return;
      }
    }

    if (now - this.geminiMissingSince >= this.opts.stopGraceMs) {
      this.adapter.log("Grace period elapsed -> stopping tunnel & MCP server.");
      await this.adapter.stopStack();
      this.running = false;
      this.geminiMissingSince = null;
    }
  }
}

function isPidAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

function acquireLock(lockFile: string): boolean {
  fs.mkdirSync(path.dirname(lockFile), { recursive: true });
  if (fs.existsSync(lockFile)) {
    try {
      const existingPid = Number(fs.readFileSync(lockFile, "utf8").trim());
      if (existingPid !== process.pid && isPidAlive(existingPid)) {
        return false;
      }
    } catch {
      // Stale lock file; overwrite.
    }
  }
  fs.writeFileSync(lockFile, String(process.pid), "utf8");
  return true;
}

function releaseLock(lockFile: string): void {
  try {
    if (fs.existsSync(lockFile)) {
      const existingPid = Number(fs.readFileSync(lockFile, "utf8").trim());
      if (existingPid === process.pid) {
        fs.rmSync(lockFile, { force: true });
      }
    }
  } catch {
    // ignore
  }
}

function detectProcessByName(processName: string): boolean {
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

async function runWatcherDaemon(): Promise<void> {
  const __dirname = path.dirname(fileURLToPath(import.meta.url));
  const projectRoot = path.resolve(__dirname, "..", "..");
  const paths = resolveRuntimePaths(projectRoot);
  const config: AppConfig = loadConfig(projectRoot);

  fs.mkdirSync(paths.logsDir, { recursive: true });
  fs.mkdirSync(paths.dataDir, { recursive: true });
  const log = (msg: string) => {
    const line = `[watcher] ${new Date().toISOString()} ${msg}\n`;
    try {
      fs.appendFileSync(path.join(paths.logsDir, "watcher.log"), line, "utf8");
    } catch {
      // ignore
    }
    console.log(line.trimEnd());
  };

  if (!acquireLock(paths.watcherLockFile)) {
    log("Another watcher instance is already running. Exiting.");
    return;
  }

  let serverChild: ChildProcess | null = null;
  let tunnelChild: ChildProcess | null = null;
  let shutdownToken = "";
  let activePort = config.server.port;
  let activeProvider = config.watcher.tunnelProvider;

  const spawnServer = async (freshConfig: AppConfig, publicBaseUrlOverride?: string) => {
    activePort = freshConfig.server.port;
    shutdownToken = crypto.randomBytes(24).toString("hex");
    const serverOut = fs.openSync(paths.serverLogFile, "a");
    const serverEntry = path.join(projectRoot, "dist", "index.js");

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
      windowsHide: true,
      stdio: ["ignore", serverOut, serverOut],
    });
    fs.closeSync(serverOut);

    const alive = serverChild;
    alive.on("exit", (code) => {
      log(`MCP server exited (code=${String(code)})`);
      if (serverChild === alive) serverChild = null;
    });

    const healthy = await waitForHealthz(freshConfig.server.port, 15000);
    if (!healthy) {
      log(`WARNING: MCP server did not pass /healthz on port ${freshConfig.server.port} within 15s.`);
    }
    return healthy;
  };

  const startStack = async () => {
    const freshConfig = loadConfig(projectRoot);
    activeProvider = freshConfig.watcher.tunnelProvider;

    if (activeProvider === "ngrok") {
      const bin = detectNgrokBinary(freshConfig);
      if (!bin) {
        log("ERROR: ngrok binary not found. Cannot start ngrok tunnel.");
        return;
      }
      const authtoken = readNgrokAuthtoken(paths);
      const handle = await startNgrokTunnel({
        targetPort: freshConfig.server.port,
        binaryPath: bin,
        domain: freshConfig.watcher.ngrokDomain || undefined,
        authtoken,
        logFilePath: paths.tunnelLogFile,
      });
      tunnelChild = handle.child;
      const tc = tunnelChild;
      tc.on("exit", (code) => {
        log(`ngrok tunnel exited (code=${String(code)})`);
        if (tunnelChild === tc) tunnelChild = null;
      });
      fs.writeFileSync(paths.activeUrlFile, `${handle.publicUrl}/mcp\n`, "utf8");
      log(`ngrok tunnel ready: ${handle.publicUrl}/mcp`);
      await spawnServer(freshConfig, handle.publicUrl);
      return;
    }

    if (activeProvider === "cloudflared-quick") {
      const bin = detectCloudflaredBinary(freshConfig);
      if (!bin) {
        log("ERROR: cloudflared binary not found. Cannot start Quick Tunnel.");
        return;
      }
      const handle = await startCloudflaredQuickTunnel({
        targetUrl: `http://127.0.0.1:${freshConfig.server.port}`,
        binaryPath: bin,
        protocol: freshConfig.watcher.cloudflaredProtocol,
        logFilePath: paths.tunnelLogFile,
      });
      tunnelChild = handle.child;
      const tc = tunnelChild;
      tc.on("exit", (code) => {
        log(`cloudflared quick tunnel exited (code=${String(code)})`);
        if (tunnelChild === tc) tunnelChild = null;
      });
      fs.writeFileSync(paths.activeUrlFile, `${handle.publicUrl}/mcp\n`, "utf8");
      log(`Quick Tunnel ready: ${handle.publicUrl}/mcp`);
      await spawnServer(freshConfig, handle.publicUrl);
      return;
    }

    const healthy = await spawnServer(freshConfig);
    if (!healthy) return;

    if (activeProvider === "cloudflared-named") {
      const bin = detectCloudflaredBinary(freshConfig);
      if (!bin || !freshConfig.watcher.cloudflaredTunnelToken) {
        log("ERROR: cloudflared binary or cloudflaredTunnelToken missing for named tunnel.");
        return;
      }
      tunnelChild = startCloudflaredNamedTunnel({
        token: freshConfig.watcher.cloudflaredTunnelToken,
        binaryPath: bin,
        protocol: freshConfig.watcher.cloudflaredProtocol,
        logFilePath: paths.tunnelLogFile,
      });
      if (freshConfig.server.publicBaseUrl) {
        fs.writeFileSync(
          paths.activeUrlFile,
          `${freshConfig.server.publicBaseUrl.replace(/\/+$/, "")}/mcp\n`,
          "utf8",
        );
      }
      const tc = tunnelChild;
      tc.on("exit", (code) => {
        log(`cloudflared named tunnel exited (code=${String(code)})`);
        if (tunnelChild === tc) tunnelChild = null;
      });
      return;
    }

    if (activeProvider === "tailscale" && freshConfig.watcher.enableFunnel) {
      const funnelOut = fs.openSync(paths.funnelLogFile, "a");
      const funnelArgs = ["funnel", "--yes"];
      if (freshConfig.watcher.funnelPort && freshConfig.watcher.funnelPort !== 443) {
        funnelArgs.push(`--https=${freshConfig.watcher.funnelPort}`);
      }
      funnelArgs.push(String(freshConfig.server.port));

      tunnelChild = spawn("tailscale", funnelArgs, {
        cwd: projectRoot,
        windowsHide: true,
        stdio: ["ignore", funnelOut, funnelOut],
      });
      fs.closeSync(funnelOut);

      if (freshConfig.server.publicBaseUrl) {
        fs.writeFileSync(
          paths.activeUrlFile,
          `${freshConfig.server.publicBaseUrl.replace(/\/+$/, "")}/mcp\n`,
          "utf8",
        );
      }

      const fc = tunnelChild;
      fc.on("error", (err) => {
        log(`Funnel spawn error: ${err.message}`);
        if (tunnelChild === fc) tunnelChild = null;
      });
      fc.on("exit", (code) => {
        log(`Tailscale Funnel exited (code=${String(code)})`);
        if (tunnelChild === fc) tunnelChild = null;
      });
    }
  };

  const stopStack = async () => {
    if (tunnelChild) {
      const pid = tunnelChild.pid;
      tunnelChild = null;
      killProcessTree(pid);
    }

    if (serverChild) {
      const child = serverChild;
      const pid = child.pid;
      serverChild = null;
      if (shutdownToken) {
        try {
          await fetch(`http://127.0.0.1:${activePort}/internal/shutdown`, {
            method: "POST",
            headers: { "x-shutdown-token": shutdownToken },
            signal: AbortSignal.timeout(3000),
          });
        } catch {
          // fallback to taskkill below
        }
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
        killProcessTree(pid);
      }
    }

    fs.rmSync(paths.activeUrlFile, { force: true });
  };

  const needsTunnel = () => {
    if (
      activeProvider === "ngrok" ||
      activeProvider === "cloudflared-quick" ||
      activeProvider === "cloudflared-named"
    ) {
      return true;
    }
    if (activeProvider === "tailscale" && config.watcher.enableFunnel) return true;
    return false;
  };

  const controller = new WatcherController(
    {
      isGeminiRunning: () => detectProcessByName(config.watcher.processName),
      startStack,
      stopStack,
      isStackAlive: () => {
        if (!serverChild || serverChild.exitCode !== null) return false;
        if (needsTunnel() && (!tunnelChild || tunnelChild.exitCode !== null)) {
          return false;
        }
        return true;
      },
      now: () => Date.now(),
      log,
    },
    { stopGraceMs: config.watcher.stopGraceMs },
  );

  let exiting = false;
  const cleanExit = async () => {
    if (exiting) return;
    exiting = true;
    log("Watcher shutting down...");
    await stopStack();
    releaseLock(paths.watcherLockFile);
    process.exit(0);
  };

  process.on("SIGINT", () => void cleanExit());
  process.on("SIGTERM", () => void cleanExit());

  log(`Started watching "${config.watcher.processName}" (provider=${config.watcher.tunnelProvider}, poll=${config.watcher.pollIntervalMs}ms, grace=${config.watcher.stopGraceMs}ms)`);

  while (!exiting) {
    try {
      await controller.tick();
    } catch (err) {
      log(`Tick error: ${err instanceof Error ? err.message : String(err)}`);
    }
    await new Promise((r) => setTimeout(r, config.watcher.pollIntervalMs));
  }
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  runWatcherDaemon().catch((err) => {
    console.error("[watcher] Fatal:", err);
    process.exit(1);
  });
}
