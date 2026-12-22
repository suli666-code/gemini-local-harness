import { spawn } from "node:child_process";
import { z } from "zod";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { ShellKindSchema } from "../config.js";
import { truncateOutput } from "../utils/output.js";
import { ToolContext, registerGuardedTool } from "./context.js";
import { killProcessTree, resolveShellInvocation } from "./processManager.js";

export function registerShellTools(server: McpServer, ctx: ToolContext): void {
  // 7. shell_run
  registerGuardedTool(server, ctx, {
    name: "shell_run",
    group: "shell",
    title: "Run Shell Command",
    description:
      "Run a synchronous shell command with timeout protection and UTF-8 output. Default shell is Git Bash; supports switching per call to powershell or cmd.",
    isMutating: true,
    inputSchema: {
      command: z.string().min(1).describe("Command string to execute."),
      cwd: z.string().optional().describe("Working directory (defaults to server project root or home)."),
      shell: ShellKindSchema.optional().describe("Shell runtime: git-bash (default), powershell, or cmd."),
      timeout_ms: z.number().int().min(1000).max(300000).optional().describe("Timeout in milliseconds."),
    },
    handler: async (args) => {
      ctx.policy.assertCommandAllowed(args.command);
      const cwd = ctx.policy.assertPathAllowed(args.cwd ?? ctx.paths.projectRoot, "read");
      const timeoutMs = Math.min(
        args.timeout_ms ?? ctx.config.shell.defaultTimeoutMs,
        ctx.config.shell.maxTimeoutMs,
      );
      const inv = resolveShellInvocation(
        args.shell ?? ctx.config.shell.defaultShell,
        args.command,
        ctx.config,
      );

      const started = Date.now();
      const result = await new Promise<{
        exitCode: number | null;
        stdout: string;
        stderr: string;
        timedOut: boolean;
      }>((resolve, reject) => {
        const child = spawn(inv.command, inv.args, {
          cwd,
          env: inv.env,
          windowsHide: true,
          windowsVerbatimArguments: inv.windowsVerbatimArguments,
          stdio: ["ignore", "pipe", "pipe"],
        });

        const stdoutChunks: Buffer[] = [];
        const stderrChunks: Buffer[] = [];
        let timedOut = false;

        const timer = setTimeout(() => {
          timedOut = true;
          killProcessTree(child.pid);
        }, timeoutMs);

        child.stdout?.on("data", (chunk: Buffer) => stdoutChunks.push(chunk));
        child.stderr?.on("data", (chunk: Buffer) => stderrChunks.push(chunk));
        child.on("error", (err) => {
          clearTimeout(timer);
          reject(err);
        });
        child.on("close", (code) => {
          clearTimeout(timer);
          resolve({
            exitCode: code,
            stdout: Buffer.concat(stdoutChunks).toString("utf8"),
            stderr: Buffer.concat(stderrChunks).toString("utf8"),
            timedOut,
          });
        });
      });

      const durationMs = Date.now() - started;
      const sections = [
        `Shell: ${inv.shellUsed} | CWD: ${cwd} | Exit: ${result.timedOut ? "TIMEOUT" : String(result.exitCode)} | Duration: ${durationMs}ms`,
      ];
      if (result.stdout) {
        sections.push(`--- stdout ---\n${result.stdout}`);
      }
      if (result.stderr) {
        sections.push(`--- stderr ---\n${result.stderr}`);
      }
      if (!result.stdout && !result.stderr) {
        sections.push("(no output)");
      }
      const combined = sections.join("\n");
      return truncateOutput(combined, ctx.config.tools.maxOutputBytes, ctx.paths.overflowDir, "shell_run").text;
    },
  });

  // 8. shell_start_background
  registerGuardedTool(server, ctx, {
    name: "shell_start_background",
    group: "shell",
    title: "Start Background Process",
    description:
      "Start a long-running command in the background (e.g. dev server, watcher) and return a managed process ID.",
    isMutating: true,
    inputSchema: {
      command: z.string().min(1).describe("Command to run in background."),
      cwd: z.string().optional().describe("Working directory."),
      shell: ShellKindSchema.optional().describe("Shell runtime: git-bash, powershell, or cmd."),
    },
    handler: async (args) => {
      ctx.policy.assertCommandAllowed(args.command);
      const cwd = ctx.policy.assertPathAllowed(args.cwd ?? ctx.paths.projectRoot, "read");
      const info = ctx.processManager.start(args.command, cwd, args.shell);
      return JSON.stringify(info, null, 2);
    },
  });

  // 9. shell_read_output
  registerGuardedTool(server, ctx, {
    name: "shell_read_output",
    group: "shell",
    title: "Read Background Process Output",
    description: "Inspect status and tail logs of a managed background process.",
    isMutating: false,
    inputSchema: {
      process_id: z.string().min(1).describe("Process ID returned by shell_start_background."),
      tail_lines: z.number().int().min(1).max(2000).default(200).describe("Trailing log lines to return."),
    },
    handler: async (args) => {
      const { info, output } = ctx.processManager.readOutput(args.process_id, args.tail_lines);
      const header = `ID: ${info.id} | PID: ${info.pid ?? "?"} | Status: ${info.status} | Exit: ${info.exitCode ?? "-"}\nShell: ${info.shell} | CWD: ${info.cwd}\n---\n`;
      return truncateOutput(
        `${header}${output || "(no output yet)"}`,
        ctx.config.tools.maxOutputBytes,
        ctx.paths.overflowDir,
        "shell_bg",
      ).text;
    },
  });

  // 10. shell_list_processes
  registerGuardedTool(server, ctx, {
    name: "shell_list_processes",
    group: "shell",
    title: "List Managed Processes",
    description: "List all background processes started during this server session.",
    isMutating: false,
    inputSchema: {},
    handler: async () => {
      const list = ctx.processManager.list();
      return list.length === 0 ? "No managed background processes." : JSON.stringify(list, null, 2);
    },
  });

  // 11. shell_kill_process
  registerGuardedTool(server, ctx, {
    name: "shell_kill_process",
    group: "shell",
    title: "Kill Managed Process",
    description: "Terminate a managed background process and its child process tree.",
    isMutating: true,
    inputSchema: {
      process_id: z.string().min(1).describe("Process ID to terminate."),
    },
    handler: async (args) => {
      const info = ctx.processManager.kill(args.process_id);
      return JSON.stringify(info, null, 2);
    },
  });
}
