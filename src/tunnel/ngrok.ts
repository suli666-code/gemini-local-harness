import fs from "node:fs";
import path from "node:path";
import { ChildProcess, execFileSync, spawn } from "node:child_process";
import type { AppConfig, RuntimePaths } from "../config.js";
import { killProcessTree } from "../tools/processManager.js";

export function normalizeNgrokDomain(input: string): string {
  const trimmed = input.trim();
  if (!trimmed) return "";
  try {
    const parsed = new URL(/^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`);
    return parsed.hostname.toLowerCase();
  } catch {
    return trimmed
      .replace(/^https?:\/\//i, "")
      .replace(/\/.*$/, "")
      .trim()
      .toLowerCase();
  }
}

export function parseNgrokPublicUrlFromApi(jsonText: string): string | null {
  try {
    const parsed = JSON.parse(jsonText) as {
      tunnels?: Array<{ public_url?: string; proto?: string }>;
    };
    const tunnels = parsed.tunnels ?? [];
    for (const tunnel of tunnels) {
      if (typeof tunnel.public_url === "string" && tunnel.public_url.startsWith("https://")) {
        return tunnel.public_url.replace(/\/+$/, "");
      }
    }
    return null;
  } catch {
    return null;
  }
}

export function parseNgrokUrlFromLog(text: string): string | null {
  const match = text.match(/\burl=(https:\/\/[^\s"]+)/i);
  return match ? match[1]!.replace(/\/+$/, "") : null;
}

export function detectNgrokBinary(config?: AppConfig): string | null {
  if (config?.watcher.ngrokPath && fs.existsSync(config.watcher.ngrokPath)) {
    return config.watcher.ngrokPath;
  }

  try {
    const out = execFileSync("where.exe", ["ngrok"], {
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
    // Fallback to standard install locations.
  }

  const candidates: string[] = [];
  if (process.env.LOCALAPPDATA) {
    candidates.push(path.join(process.env.LOCALAPPDATA, "Microsoft", "WinGet", "Links", "ngrok.exe"));
    candidates.push(path.join(process.env.LOCALAPPDATA, "ngrok", "ngrok.exe"));
    const pkgDir = path.join(process.env.LOCALAPPDATA, "Microsoft", "WinGet", "Packages");
    if (fs.existsSync(pkgDir)) {
      try {
        for (const entry of fs.readdirSync(pkgDir, { withFileTypes: true })) {
          if (entry.isDirectory() && entry.name.toLowerCase().includes("ngrok")) {
            candidates.push(path.join(pkgDir, entry.name, "ngrok.exe"));
          }
        }
      } catch {
        // ignore scan error
      }
    }
  }
  candidates.push("C:\\Program Files\\ngrok\\ngrok.exe");
  candidates.push("C:\\Program Files (x86)\\ngrok\\ngrok.exe");

  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) {
      return candidate;
    }
  }
  return null;
}

export function readNgrokAuthtoken(paths: RuntimePaths): string | undefined {
  if (!fs.existsSync(paths.ngrokTokenFile)) return undefined;
  try {
    const token = fs.readFileSync(paths.ngrokTokenFile, "utf8").trim();
    return token.length > 0 ? token : undefined;
  } catch {
    return undefined;
  }
}

export interface NgrokTunnelOptions {
  targetPort: number;
  binaryPath: string;
  domain?: string;
  authtoken?: string;
  logFilePath: string;
  timeoutMs?: number;
  onLog?: (line: string) => void;
}

export interface NgrokTunnelHandle {
  child: ChildProcess;
  publicUrl: string;
}

function redactToken(text: string, token?: string): string {
  if (!token) return text;
  return text.split(token).join("[REDACTED]");
}

const PROXY_ENV_KEY_RE = /^(?:http|https|all|no)_proxy$/i;

export function buildNgrokEnv(
  baseEnv: NodeJS.ProcessEnv,
  authtoken?: string,
): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {};
  for (const [key, value] of Object.entries(baseEnv)) {
    if (PROXY_ENV_KEY_RE.test(key)) continue;
    env[key] = value;
  }
  if (authtoken) {
    env.NGROK_AUTHTOKEN = authtoken;
  }
  return env;
}

export async function startNgrokTunnel(opts: NgrokTunnelOptions): Promise<NgrokTunnelHandle> {
  fs.mkdirSync(path.dirname(opts.logFilePath), { recursive: true });
  const args = ["http"];
  const normalizedDomain = opts.domain ? normalizeNgrokDomain(opts.domain) : "";
  if (normalizedDomain) {
    args.push("--url", `https://${normalizedDomain}`);
  }
  args.push(String(opts.targetPort), "--log=stdout", "--log-format=logfmt");

  const env = buildNgrokEnv(process.env, opts.authtoken);

  const child = spawn(opts.binaryPath, args, {
    env,
    windowsHide: true,
    stdio: ["ignore", "pipe", "pipe"],
  });

  const timeoutMs = opts.timeoutMs ?? 25000;
  let settled = false;
  let buffer = "";
  const recentLines: string[] = [];

  const appendLog = (chunk: string) => {
    const safe = redactToken(chunk, opts.authtoken);
    try {
      fs.appendFileSync(opts.logFilePath, safe, "utf8");
    } catch {
      // ignore log errors
    }
    for (const line of safe.split(/\r?\n/)) {
      if (line.trim()) {
        recentLines.push(line.trim());
        if (recentLines.length > 10) recentLines.shift();
        opts.onLog?.(line);
      }
    }
  };

  return await new Promise<NgrokTunnelHandle>((resolve, reject) => {
    const finishSuccess = (url: string) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      clearInterval(apiPoller);
      resolve({ child, publicUrl: url });
    };

    const finishError = (err: Error) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      clearInterval(apiPoller);
      reject(err);
    };

    const timer = setTimeout(() => {
      killProcessTree(child.pid);
      const tail = recentLines.slice(-4).join(" | ");
      finishError(
        new Error(
          `Timed out after ${timeoutMs}ms waiting for ngrok HTTPS URL.${tail ? ` Last logs: ${tail}` : ""}`,
        ),
      );
    }, timeoutMs);

    const apiPoller = setInterval(() => {
      if (settled) return;
      void fetch("http://127.0.0.1:4040/api/tunnels", {
        signal: AbortSignal.timeout(1000),
      })
        .then((res) => (res.ok ? res.text() : ""))
        .then((body) => {
          if (!body || settled) return;
          const url = parseNgrokPublicUrlFromApi(body);
          if (url) finishSuccess(url);
        })
        .catch(() => {
          // ngrok API not ready yet
        });
    }, 500);
    apiPoller.unref();

    const onChunk = (raw: Buffer) => {
      const text = raw.toString("utf8");
      appendLog(text);
      if (settled) return;
      buffer = (buffer + redactToken(text, opts.authtoken)).slice(-16384);
      const url = parseNgrokUrlFromLog(buffer);
      if (url) finishSuccess(url);
    };

    child.stdout?.on("data", onChunk);
    child.stderr?.on("data", onChunk);

    child.once("error", (err) => {
      finishError(err);
    });

    child.once("exit", (code) => {
      const tail = recentLines.slice(-4).join(" | ");
      finishError(
        new Error(
          `ngrok exited early with code ${String(code)}.${tail ? ` Last logs: ${tail}` : ""}`,
        ),
      );
    });
  });
}
