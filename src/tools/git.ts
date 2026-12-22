import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { z } from "zod";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { truncateOutput } from "../utils/output.js";
import { ToolContext, registerGuardedTool } from "./context.js";

const execFileAsync = promisify(execFile);

const FORBIDDEN_FLAGS_RE = /^(?:--force|-f|--force-with-lease|--hard|--mirror|--prune)$/i;

function assertSafeArg(value: string, label: string): string {
  const trimmed = value.trim();
  if (!trimmed) {
    throw new Error(`${label} must not be empty.`);
  }
  if (trimmed.startsWith("-")) {
    throw new Error(`Invalid ${label}: "${trimmed}" must not start with "-".`);
  }
  if (FORBIDDEN_FLAGS_RE.test(trimmed)) {
    throw new Error(`Dangerous flag rejected in ${label}: "${trimmed}".`);
  }
  return trimmed;
}

async function runGit(cwd: string, args: string[], maxBuffer = 4 * 1024 * 1024): Promise<string> {
  const { stdout, stderr } = await execFileAsync("git", args, {
    cwd,
    windowsHide: true,
    maxBuffer,
    timeout: 60000,
    env: {
      ...process.env,
      GIT_TERMINAL_PROMPT: "0",
      LC_ALL: "C.UTF-8",
    },
  });
  const parts: string[] = [];
  if (stdout.trim()) parts.push(stdout.trimEnd());
  if (stderr.trim()) parts.push(`--- stderr ---\n${stderr.trimEnd()}`);
  return parts.join("\n") || "(no output)";
}

export function registerGitTools(server: McpServer, ctx: ToolContext): void {
  // 12. git_status
  registerGuardedTool(server, ctx, {
    name: "git_status",
    group: "git",
    title: "Git Status",
    description: "Inspect repository branch, ahead/behind counts, and working tree status.",
    isMutating: false,
    inputSchema: {
      cwd: z.string().describe("Repository directory path."),
    },
    handler: async (args) => {
      const cwd = ctx.policy.assertPathAllowed(args.cwd, "read");
      return runGit(cwd, ["status", "--short", "--branch"]);
    },
  });

  // 13. git_diff
  registerGuardedTool(server, ctx, {
    name: "git_diff",
    group: "git",
    title: "Git Diff",
    description: "Show git diff (unstaged by default, staged when staged=true, optionally scoped to paths).",
    isMutating: false,
    inputSchema: {
      cwd: z.string().describe("Repository directory path."),
      staged: z.boolean().default(false).describe("Show staged diff (--cached)."),
      target_ref: z.string().optional().describe("Optional commit/branch/range to diff against."),
      paths: z.array(z.string()).optional().describe("Optional relative file paths."),
      stat_only: z.boolean().default(false).describe("Return --stat summary only."),
    },
    handler: async (args) => {
      const cwd = ctx.policy.assertPathAllowed(args.cwd, "read");
      const gitArgs = ["diff", "--no-color"];
      if (args.staged) gitArgs.push("--cached");
      if (args.stat_only) gitArgs.push("--stat");
      if (args.target_ref) {
        gitArgs.push(assertSafeArg(args.target_ref, "target_ref"));
      }
      if (args.paths && args.paths.length > 0) {
        gitArgs.push("--", ...args.paths.map((p) => assertSafeArg(p, "path")));
      }
      const output = await runGit(cwd, gitArgs);
      return truncateOutput(output, ctx.config.tools.maxOutputBytes, ctx.paths.overflowDir, "git_diff").text;
    },
  });

  // 14. git_log
  registerGuardedTool(server, ctx, {
    name: "git_log",
    group: "git",
    title: "Git Log",
    description: "Show recent commits in compact structured format.",
    isMutating: false,
    inputSchema: {
      cwd: z.string().describe("Repository directory path."),
      limit: z.number().int().min(1).max(100).default(20).describe("Maximum number of commits."),
      oneline: z.boolean().default(true).describe("Compact one-line commit format."),
      path: z.string().optional().describe("Optional file path filter."),
    },
    handler: async (args) => {
      const cwd = ctx.policy.assertPathAllowed(args.cwd, "read");
      const gitArgs = ["log", `-n`, String(args.limit)];
      if (args.oneline) {
        gitArgs.push("--pretty=format:%h %ad %an | %s", "--date=short");
      } else {
        gitArgs.push("--stat");
      }
      if (args.path) {
        gitArgs.push("--", assertSafeArg(args.path, "path"));
      }
      const output = await runGit(cwd, gitArgs);
      return truncateOutput(output, ctx.config.tools.maxOutputBytes, ctx.paths.overflowDir, "git_log").text;
    },
  });

  // 15. git_action
  registerGuardedTool(server, ctx, {
    name: "git_action",
    group: "git",
    title: "Git Action",
    description:
      "Execute structured safe git operations (stage, unstage, commit, checkout, create_branch, stash_save, stash_pop, fetch, pull, push). Blocks force pushes and destructive resets.",
    isMutating: true,
    inputSchema: {
      cwd: z.string().describe("Repository directory path."),
      action: z.enum([
        "stage",
        "unstage",
        "commit",
        "checkout",
        "create_branch",
        "stash_save",
        "stash_pop",
        "fetch",
        "pull",
        "push",
      ]),
      paths: z.array(z.string()).optional().describe("Paths for stage/unstage."),
      message: z.string().optional().describe("Message for commit or stash_save."),
      branch: z.string().optional().describe("Branch name for checkout/create_branch/pull/push."),
      remote: z.string().optional().describe("Remote name for fetch/pull/push (defaults to origin)."),
    },
    handler: async (args) => {
      const cwd = ctx.policy.assertPathAllowed(args.cwd, "write");

      switch (args.action) {
        case "stage": {
          if (!args.paths || args.paths.length === 0) {
            throw new Error("paths must contain at least one entry (use ['.'] to stage all).");
          }
          const safePaths = args.paths.map((p) => assertSafeArg(p, "path"));
          return runGit(cwd, ["add", "--", ...safePaths]);
        }
        case "unstage": {
          const safePaths = (args.paths ?? []).map((p) => assertSafeArg(p, "path"));
          return safePaths.length > 0
            ? runGit(cwd, ["restore", "--staged", "--", ...safePaths])
            : runGit(cwd, ["restore", "--staged", "--", "."]);
        }
        case "commit": {
          if (!args.message || !args.message.trim()) {
            throw new Error("message is required for commit.");
          }
          return runGit(cwd, ["commit", "-m", args.message]);
        }
        case "checkout": {
          if (!args.branch) throw new Error("branch is required for checkout.");
          return runGit(cwd, ["checkout", assertSafeArg(args.branch, "branch")]);
        }
        case "create_branch": {
          if (!args.branch) throw new Error("branch is required for create_branch.");
          return runGit(cwd, ["checkout", "-b", assertSafeArg(args.branch, "branch")]);
        }
        case "stash_save": {
          const gitArgs = ["stash", "push"];
          if (args.message && args.message.trim()) {
            gitArgs.push("-m", args.message.trim());
          }
          return runGit(cwd, gitArgs);
        }
        case "stash_pop": {
          return runGit(cwd, ["stash", "pop"]);
        }
        case "fetch": {
          const remote = args.remote ? assertSafeArg(args.remote, "remote") : "origin";
          return runGit(cwd, ["fetch", remote]);
        }
        case "pull": {
          const gitArgs = ["pull", "--ff-only"];
          if (args.remote) gitArgs.push(assertSafeArg(args.remote, "remote"));
          if (args.branch) gitArgs.push(assertSafeArg(args.branch, "branch"));
          return runGit(cwd, gitArgs);
        }
        case "push": {
          const remote = args.remote ? assertSafeArg(args.remote, "remote") : "origin";
          const gitArgs = ["push", remote];
          if (args.branch) gitArgs.push(assertSafeArg(args.branch, "branch"));
          return runGit(cwd, gitArgs);
        }
      }
    },
  });
}
