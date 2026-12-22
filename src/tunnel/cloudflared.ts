import fs from "node:fs";
import path from "node:path";
import { ChildProcess, execFileSync, spawn } from "node:child_process";
import type { AppConfig } from "../config.js";
import { killProcessTree } from "../tools/processManager.js";

const TRY_CLOUDFLARE_RE = /https:\/\/[a-z0-9-]+\.trycloudflare\.com/i;

export function parseTryCloudflareUrl(text: string): string | null {
  const match = text.match(TRY_CLOUDFLARE_RE);
  return match ? match[0].replace(/\/+$/, "") : null;
}

export function detectCloudflaredBinary(config?: AppConfig): string | null {
  if (config?.watcher.cloudflaredPath && fs.existsSync(config.watcher.cloudflaredPath)) {
    return config.watcher.cloudflaredPath;
  }

  try {
    const out = execFileSync("where.exe", ["cloudflared"], {
      encoding: "utf8",
      windowsHide: true,
      timeout: 5000,
    });
    const first = out
      .split(/\r?\n/)
      .map((l) => l.trim())
      .find((l) => l && fs.existsSync(l));
    if (first) return first;
  } catch {
    // Fallback to standard install paths.
  }

  const candidates: string[] = [];
  if (process.env.LOCALAPPDATA) {
    candidates.push(path.join(process.env.LOCALAPPDATA, "Microsoft", "WinGet", "Links", "cloudflared.exe"));
  }
  candidates.push("C:\\Program Files (x86)\\cloudflared\\cloudflared.exe");
  candidates.push("C:\\Program Files\\cloudflared\\cloudflared.exe");

  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) {
      return candidate;
    }
  }
  return null;
}

export interface QuickTunnelOptions {
  targetUrl: string;
  binaryPath: string;
  protocol: "auto" | "http2" | "quic";
  logFilePath: string;
  timeoutMs?: number;
  onLog?: (line: string) => void;
}

export interface QuickTunnelHandle {
  child: ChildProcess;
  publicUrl: string;
}

export async function startCloudflaredQuickTunnel(
  opts: QuickTunnelOptions,
): Promise<QuickTunnelHandle> {
  fs.mkdirSync(path.dirname(opts.logFilePath), { recursive: true });
  const args = ["tunnel", "--no-autoupdate"];
  if (opts.protocol !== "auto") {
    args.push("--protocol", opts.protocol);
  }
  args.push("--url", opts.targetUrl);

  const child = spawn(opts.binaryPath, args, {
    windowsHide: true,
    stdio: ["ignore", "pipe", "pipe"],
  });

  const timeoutMs = opts.timeoutMs ?? 25000;
  let settled = false;
  let buffer = "";

  const appendLog = (chunk: string) => {
    try {
      fs.appendFileSync(opts.logFilePath, chunk, "utf8");
    } catch {
      // ignore log error
    }
    if (opts.onLog) {
      for (const line of chunk.split(/\r?\n/)) {
        if (line.trim()) opts.onLog(line);
      }
    }
  };

  return await new Promise<QuickTunnelHandle>((resolve, reject) => {
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      killProcessTree(child.pid);
      reject(new Error(`Timed out after ${timeoutMs}ms waiting for trycloudflare.com URL.`));
    }, timeoutMs);

    const onChunk = (raw: Buffer) => {
      const text = raw.toString("utf8");
      appendLog(text);
      if (settled) return;
      buffer = (buffer + text).slice(-16384);
      const url = parseTryCloudflareUrl(buffer);
      if (url) {
        settled = true;
        clearTimeout(timer);
        resolve({ child, publicUrl: url });
      }
    };

    child.stdout?.on("data", onChunk);
    child.stderr?.on("data", onChunk);

    child.once("error", (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(err);
    });

    child.once("exit", (code) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(new Error(`cloudflared exited early with code ${String(code)} before printing a URL.`));
    });
  });
}

export interface NamedTunnelOptions {
  token: string;
  binaryPath: string;
  protocol: "auto" | "http2" | "quic";
  logFilePath: string;
  inheritStdio?: boolean;
}

export function startCloudflaredNamedTunnel(opts: NamedTunnelOptions): ChildProcess {
  const args = ["tunnel", "--no-autoupdate"];
  if (opts.protocol !== "auto") {
    args.push("--protocol", opts.protocol);
  }
  args.push("run", "--token", opts.token);

  if (opts.inheritStdio) {
    return spawn(opts.binaryPath, args, {
      windowsHide: true,
      stdio: "inherit",
    });
  }

  fs.mkdirSync(path.dirname(opts.logFilePath), { recursive: true });
  const fd = fs.openSync(opts.logFilePath, "a");
  const child = spawn(opts.binaryPath, args, {
    windowsHide: true,
    stdio: ["ignore", fd, fd],
  });
  fs.closeSync(fd);
  return child;
}
