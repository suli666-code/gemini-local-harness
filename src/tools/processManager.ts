import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { ChildProcess, execFileSync, spawn } from "node:child_process";
import type { AppConfig, ShellKind } from "../config.js";

export interface ShellInvocation {
  shellUsed: ShellKind;
  command: string;
  args: string[];
  env: NodeJS.ProcessEnv;
  windowsVerbatimArguments?: boolean;
}

export interface ManagedProcessInfo {
  id: string;
  pid: number | undefined;
  shell: ShellKind;
  command: string;
  cwd: string;
  status: "running" | "exited" | "killed";
  exitCode: number | null;
  startedAt: string;
  endedAt?: string;
  logBytes: number;
  truncatedBytes: number;
}

interface ManagedProcessEntry {
  info: ManagedProcessInfo;
  child: ChildProcess;
  output: string;
  outputBytes: number;
}

let cachedGitBashPath: string | null | undefined;

export function detectGitBash(config: AppConfig): string | null {
  if (config.shell.gitBashPath && fs.existsSync(config.shell.gitBashPath)) {
    return config.shell.gitBashPath;
  }
  if (cachedGitBashPath !== undefined) {
    return cachedGitBashPath;
  }

  const candidates: string[] = [];
  try {
    const execPath = execFileSync("git", ["--exec-path"], {
      encoding: "utf8",
      windowsHide: true,
      timeout: 5000,
    }).trim();
    if (execPath) {
      // Typically .../Git/ucrt64/libexec/git-core -> traverse up 3 levels to .../Git
      const gitRoot = path.resolve(execPath, "..", "..", "..");
      candidates.push(path.join(gitRoot, "bin", "bash.exe"));
      candidates.push(path.join(gitRoot, "usr", "bin", "bash.exe"));
      const gitRootAlt = path.resolve(execPath, "..", "..");
      candidates.push(path.join(gitRootAlt, "bin", "bash.exe"));
    }
  } catch {
    // ignore git lookup error
  }

  if (process.env.LOCALAPPDATA) {
    candidates.push(path.join(process.env.LOCALAPPDATA, "Programs", "Git", "bin", "bash.exe"));
  }
  candidates.push("C:\\Program Files\\Git\\bin\\bash.exe");
  candidates.push("C:\\Program Files (x86)\\Git\\bin\\bash.exe");

  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) {
      cachedGitBashPath = candidate;
      return candidate;
    }
  }

  cachedGitBashPath = null;
  return null;
}

export function resolveShellInvocation(
  requestedShell: ShellKind,
  commandText: string,
  config: AppConfig,
): ShellInvocation {
  const baseEnv: NodeJS.ProcessEnv = { ...process.env };

  if (requestedShell === "git-bash") {
    const bashExe = detectGitBash(config);
    if (bashExe) {
      return {
        shellUsed: "git-bash",
        command: bashExe,
        args: ["-c", commandText],
        env: {
          ...baseEnv,
          CHERE_INVOKING: "1",
          MSYS_NO_PATHCONV: "1",
          LANG: "C.UTF-8",
          LC_ALL: "C.UTF-8",
        },
      };
    }
    // Fallback cleanly to PowerShell if Git Bash is unavailable.
    return resolveShellInvocation("powershell", commandText, config);
  }

  if (requestedShell === "powershell") {
    const utf8Prefix =
      "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false); $OutputEncoding = [Console]::OutputEncoding; ";
    return {
      shellUsed: "powershell",
      command: "powershell.exe",
      args: ["-NoProfile", "-NonInteractive", "-Command", `${utf8Prefix}${commandText}`],
      env: baseEnv,
    };
  }

  return {
    shellUsed: "cmd",
    command: "cmd.exe",
    args: ["/d", "/s", "/c", `"chcp 65001>nul & ${commandText}"`],
    env: baseEnv,
    windowsVerbatimArguments: true,
  };
}

export function killProcessTree(pid: number | undefined): void {
  if (!pid || pid <= 0) return;
  if (process.platform === "win32") {
    try {
      execFileSync("taskkill", ["/PID", String(pid), "/T", "/F"], {
        windowsHide: true,
        stdio: "ignore",
        timeout: 10000,
      });
      return;
    } catch {
      // Process may already have exited; try fallback kill.
    }
  }
  try {
    process.kill(pid, "SIGTERM");
  } catch {
    // Already exited.
  }
}

export class ProcessManager {
  private readonly processes = new Map<string, ManagedProcessEntry>();

  constructor(private readonly config: AppConfig) {}

  private runningCount(): number {
    let count = 0;
    for (const entry of this.processes.values()) {
      if (entry.info.status === "running") count += 1;
    }
    return count;
  }

  getActiveCount(): number {
    return this.runningCount();
  }

  start(commandText: string, cwd: string, requestedShell?: ShellKind): ManagedProcessInfo {
    if (this.runningCount() >= this.config.shell.maxBackgroundProcesses) {
      throw new Error(
        `Maximum background processes reached (${this.config.shell.maxBackgroundProcesses}). Stop one first.`,
      );
    }

    const shellKind = requestedShell ?? this.config.shell.defaultShell;
    const inv = resolveShellInvocation(shellKind, commandText, this.config);
    const id = `proc_${crypto.randomBytes(4).toString("hex")}`;

    const child = spawn(inv.command, inv.args, {
      cwd,
      env: inv.env,
      windowsHide: true,
      windowsVerbatimArguments: inv.windowsVerbatimArguments,
      stdio: ["ignore", "pipe", "pipe"],
    });

    const entry: ManagedProcessEntry = {
      info: {
        id,
        pid: child.pid,
        shell: inv.shellUsed,
        command: commandText,
        cwd,
        status: "running",
        exitCode: null,
        startedAt: new Date().toISOString(),
        logBytes: 0,
        truncatedBytes: 0,
      },
      child,
      output: "",
      outputBytes: 0,
    };

    const append = (chunk: Buffer, label: "stdout" | "stderr") => {
      const text = chunk.toString("utf8");
      const prefixed = label === "stderr" ? `[stderr] ${text}` : text;
      entry.output += prefixed;
      entry.outputBytes = Buffer.byteLength(entry.output, "utf8");
      const cap = this.config.shell.maxProcessLogBytes;
      if (entry.outputBytes > cap) {
        const buf = Buffer.from(entry.output, "utf8");
        const drop = buf.length - cap;
        let start = drop;
        while (start < buf.length && (buf[start]! & 0b1100_0000) === 0b1000_0000) {
          start += 1;
        }
        entry.output = buf.subarray(start).toString("utf8");
        entry.outputBytes = Buffer.byteLength(entry.output, "utf8");
        entry.info.truncatedBytes += start;
      }
      entry.info.logBytes = entry.outputBytes;
    };

    child.stdout?.on("data", (chunk: Buffer) => append(chunk, "stdout"));
    child.stderr?.on("data", (chunk: Buffer) => append(chunk, "stderr"));

    child.on("error", (err) => {
      append(Buffer.from(`${err.message}\n`, "utf8"), "stderr");
      if (entry.info.status === "running") {
        entry.info.status = "exited";
        entry.info.endedAt = new Date().toISOString();
      }
    });

    child.on("close", (code) => {
      if (entry.info.status === "running") {
        entry.info.status = "exited";
      }
      entry.info.exitCode = code;
      entry.info.endedAt = new Date().toISOString();
    });

    this.processes.set(id, entry);
    return { ...entry.info };
  }

  readOutput(id: string, tailLines = 200): { info: ManagedProcessInfo; output: string } {
    const entry = this.processes.get(id);
    if (!entry) {
      throw new Error(`Unknown process ID: ${id}`);
    }
    const lines = entry.output.split(/\r?\n/);
    const slice = lines.slice(-Math.max(1, tailLines)).join("\n");
    return { info: { ...entry.info }, output: slice };
  }

  list(): ManagedProcessInfo[] {
    return Array.from(this.processes.values()).map((e) => ({ ...e.info }));
  }

  kill(id: string): ManagedProcessInfo {
    const entry = this.processes.get(id);
    if (!entry) {
      throw new Error(`Unknown process ID: ${id}`);
    }
    if (entry.info.status === "running") {
      entry.info.status = "killed";
      entry.info.endedAt = new Date().toISOString();
      killProcessTree(entry.info.pid);
    }
    return { ...entry.info };
  }

  killAll(): void {
    for (const entry of this.processes.values()) {
      if (entry.info.status === "running") {
        entry.info.status = "killed";
        entry.info.endedAt = new Date().toISOString();
        killProcessTree(entry.info.pid);
      }
    }
  }
}
