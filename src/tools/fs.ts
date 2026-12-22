import fs from "node:fs";
import fsp from "node:fs/promises";
import path from "node:path";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { z } from "zod";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { truncateOutput } from "../utils/output.js";
import { ToolContext, registerGuardedTool } from "./context.js";

const execFileAsync = promisify(execFile);

const SKIP_DIRS = new Set([".git", "node_modules", ".next", "dist", "dist-test", "__pycache__", ".venv"]);

function globToRegExp(glob: string): RegExp {
  const escaped = glob
    .replace(/[.+^${}()|[\]\\]/g, "\\$&")
    .replace(/\*\*/g, "__DOUBLE_STAR__")
    .replace(/\*/g, "[^/\\\\]*")
    .replace(/\?/g, ".")
    .replace(/__DOUBLE_STAR__/g, ".*");
  return new RegExp(`^${escaped}$`, process.platform === "win32" ? "i" : "");
}

function isBinaryBuffer(buf: Buffer): boolean {
  const len = Math.min(buf.length, 8192);
  for (let i = 0; i < len; i += 1) {
    if (buf[i] === 0) return true;
  }
  return false;
}

function countOccurrences(haystack: string, needle: string): number {
  if (!needle) return 0;
  let count = 0;
  let offset = 0;
  while (true) {
    const idx = haystack.indexOf(needle, offset);
    if (idx === -1) break;
    count += 1;
    offset = idx + needle.length;
  }
  return count;
}

export function registerFsTools(server: McpServer, ctx: ToolContext): void {
  // 1. fs_read_file
  registerGuardedTool(server, ctx, {
    name: "fs_read_file",
    group: "fs",
    title: "Read File",
    description:
      "Read a UTF-8 text file with 1-based line numbers and optional line-range slicing. Rejects binary files.",
    isMutating: false,
    inputSchema: {
      path: z.string().describe("Absolute or relative file path to read."),
      start_line: z.number().int().min(1).optional().describe("1-based starting line (inclusive)."),
      end_line: z.number().int().min(1).optional().describe("1-based ending line (inclusive)."),
      max_bytes: z.number().int().min(256).max(2_000_000).optional().describe("Max UTF-8 bytes to return."),
    },
    handler: async (args) => {
      const resolved = ctx.policy.assertPathAllowed(args.path, "read");
      const stat = await fsp.stat(resolved);
      if (!stat.isFile()) {
        throw new Error(`Not a regular file: ${resolved}`);
      }

      const fd = await fsp.open(resolved, "r");
      try {
        const probeLen = Math.min(8192, stat.size);
        const probe = Buffer.alloc(probeLen);
        if (probeLen > 0) {
          await fd.read(probe, 0, probeLen, 0);
          if (isBinaryBuffer(probe)) {
            throw new Error(`File appears to be binary (${stat.size} bytes): ${resolved}`);
          }
        }
      } finally {
        await fd.close();
      }

      // Guard against huge files accidentally loaded completely.
      const maxReadBytes = 20 * 1024 * 1024;
      if (stat.size > maxReadBytes) {
        throw new Error(`File exceeds 20MB safety cap (${stat.size} bytes). Use shell_run to inspect slices.`);
      }

      const raw = await fsp.readFile(resolved, "utf8");
      const lines = raw.split(/\r?\n/);
      const totalLines = lines.length;
      const start = Math.max(1, args.start_line ?? 1);
      const end = Math.min(totalLines, args.end_line ?? totalLines);
      if (start > totalLines) {
        return `File: ${resolved}\nTotal lines: ${totalLines}\n(Requested start_line ${start} is past end of file.)`;
      }
      if (end < start) {
        throw new Error(`end_line (${end}) must be >= start_line (${start}).`);
      }

      const numbered: string[] = [];
      for (let i = start; i <= end; i += 1) {
        numbered.push(`${i}: ${lines[i - 1]}`);
      }

      const header = `File: ${resolved}\nLines: ${start}-${end} of ${totalLines} (${stat.size} bytes)\n---\n`;
      const budget = Math.min(args.max_bytes ?? ctx.config.tools.maxOutputBytes, ctx.config.tools.maxOutputBytes * 4);
      const truncated = truncateOutput(numbered.join("\n"), budget, ctx.paths.overflowDir, "fs_read");
      return `${header}${truncated.text}`;
    },
  });

  // 2. fs_write_file
  registerGuardedTool(server, ctx, {
    name: "fs_write_file",
    group: "fs",
    title: "Write File",
    description:
      "Create, overwrite, or append UTF-8 text to a file. Automatically creates missing parent directories.",
    isMutating: true,
    inputSchema: {
      path: z.string().describe("Target file path."),
      content: z.string().describe("UTF-8 content to write."),
      mode: z.enum(["create", "overwrite", "append"]).default("overwrite").describe("Write mode."),
    },
    handler: async (args) => {
      const resolved = ctx.policy.assertPathAllowed(args.path, "write");
      await fsp.mkdir(path.dirname(resolved), { recursive: true });

      if (args.mode === "create") {
        await fsp.writeFile(resolved, args.content, { encoding: "utf8", flag: "wx" });
      } else if (args.mode === "append") {
        await fsp.appendFile(resolved, args.content, "utf8");
      } else {
        await fsp.writeFile(resolved, args.content, "utf8");
      }

      const bytes = Buffer.byteLength(args.content, "utf8");
      return `Wrote ${bytes} bytes to ${resolved} (mode: ${args.mode}).`;
    },
  });

  // 3. fs_edit_file
  registerGuardedTool(server, ctx, {
    name: "fs_edit_file",
    group: "fs",
    title: "Edit File (Atomic Patch)",
    description:
      "Apply one or more exact search-and-replace edits atomically. Rejects missing or ambiguous targets unless replace_all is true. Preserves CRLF/LF line endings.",
    isMutating: true,
    inputSchema: {
      path: z.string().describe("Target file path."),
      edits: z
        .array(
          z.object({
            target: z.string().min(1).describe("Exact text to find."),
            replacement: z.string().describe("Replacement text."),
            replace_all: z.boolean().optional().describe("Replace all occurrences instead of requiring a unique match."),
          }),
        )
        .min(1)
        .describe("Ordered list of edits applied atomically."),
    },
    handler: async (args) => {
      const resolved = ctx.policy.assertPathAllowed(args.path, "write");
      const original = await fsp.readFile(resolved, "utf8");
      const hasCrlf = original.includes("\r\n");

      // Match against normalized LF copy if file uses CRLF, then restore original EOL style.
      let working = hasCrlf ? original.replace(/\r\n/g, "\n") : original;
      const summary: string[] = [];

      for (let idx = 0; idx < args.edits.length; idx += 1) {
        const edit = args.edits[idx]!;
        const target = hasCrlf ? edit.target.replace(/\r\n/g, "\n") : edit.target;
        const replacement = hasCrlf ? edit.replacement.replace(/\r\n/g, "\n") : edit.replacement;

        const matches = countOccurrences(working, target);
        if (matches === 0) {
          throw new Error(`Edit #${idx + 1} failed: target text not found in ${resolved}. No changes written.`);
        }
        if (matches > 1 && !edit.replace_all) {
          throw new Error(
            `Edit #${idx + 1} failed: target text matched ${matches} times in ${resolved}. Include more context or set replace_all: true. No changes written.`,
          );
        }

        working = edit.replace_all
          ? working.split(target).join(replacement)
          : working.replace(target, () => replacement);
        summary.push(`#${idx + 1}: replaced ${edit.replace_all ? matches : 1} occurrence(s)`);
      }

      const finalContent = hasCrlf ? working.replace(/\n/g, "\r\n") : working;
      await fsp.writeFile(resolved, finalContent, "utf8");
      return `Edited ${resolved} (${hasCrlf ? "CRLF preserved" : "LF"}):\n- ${summary.join("\n- ")}`;
    },
  });

  // 4. fs_list_dir
  registerGuardedTool(server, ctx, {
    name: "fs_list_dir",
    group: "fs",
    title: "List Directory",
    description: "List directory entries up to depth 3 with optional glob filter, size, and modified time.",
    isMutating: false,
    inputSchema: {
      path: z.string().describe("Directory path to list."),
      depth: z.number().int().min(1).max(3).default(1).describe("Traversal depth (1-3)."),
      glob: z.string().optional().describe("Optional filename glob filter (e.g. *.ts)."),
      include_hidden: z.boolean().default(false).describe("Include dotfiles and dot-directories."),
      max_entries: z.number().int().min(1).max(1000).default(200).describe("Maximum entries to return."),
    },
    handler: async (args) => {
      const root = ctx.policy.assertPathAllowed(args.path, "read");
      const rootStat = await fsp.stat(root);
      if (!rootStat.isDirectory()) {
        throw new Error(`Not a directory: ${root}`);
      }

      const filterRegex = args.glob ? globToRegExp(args.glob) : null;
      const lines: string[] = [];
      let truncated = false;

      async function walk(dir: string, currentDepth: number): Promise<void> {
        if (lines.length >= args.max_entries) {
          truncated = true;
          return;
        }
        let entries: fs.Dirent[];
        try {
          entries = await fsp.readdir(dir, { withFileTypes: true });
        } catch {
          return;
        }

        entries.sort((a, b) => {
          if (a.isDirectory() !== b.isDirectory()) return a.isDirectory() ? -1 : 1;
          return a.name.localeCompare(b.name);
        });

        for (const entry of entries) {
          if (lines.length >= args.max_entries) {
            truncated = true;
            return;
          }
          if (!args.include_hidden && entry.name.startsWith(".")) continue;
          const full = path.join(dir, entry.name);
          if (ctx.policy.isPathDenied(full)) continue;

          const rel = path.relative(root, full).replace(/\\/g, "/");
          const isDir = entry.isDirectory();
          const matchesGlob = !filterRegex || filterRegex.test(entry.name) || filterRegex.test(rel);

          if (matchesGlob) {
            let meta = "";
            try {
              const st = await fsp.lstat(full);
              const kind = entry.isSymbolicLink() ? "link" : isDir ? "dir" : "file";
              const mtime = st.mtime.toISOString().slice(0, 19).replace("T", " ");
              meta = isDir ? `[${kind}] ${mtime}` : `[${kind}] ${st.size}B ${mtime}`;
            } catch {
              meta = isDir ? "[dir]" : "[file]";
            }
            lines.push(`${rel}${isDir ? "/" : ""}  ${meta}`);
          }

          if (isDir && currentDepth < args.depth && !entry.isSymbolicLink()) {
            await walk(full, currentDepth + 1);
          }
        }
      }

      await walk(root, 1);
      const header = `Directory: ${root} (${lines.length} entries${truncated ? ", truncated" : ""})\n---\n`;
      return lines.length > 0 ? `${header}${lines.join("\n")}` : `${header}(empty)`;
    },
  });

  // 5. fs_grep_search
  registerGuardedTool(server, ctx, {
    name: "fs_grep_search",
    group: "fs",
    title: "Search File Contents",
    description:
      "Fast recursive text/regex search. Uses `git grep` inside git repositories and falls back to a safe Node.js walker.",
    isMutating: false,
    inputSchema: {
      path: z.string().describe("Directory or file path to search."),
      query: z.string().min(1).describe("Search string or regular expression."),
      is_regex: z.boolean().default(false).describe("Treat query as a regex pattern."),
      case_sensitive: z.boolean().default(false).describe("Case-sensitive match."),
      file_glob: z.string().optional().describe("Optional filename glob filter (e.g. *.ts)."),
      max_results: z.number().int().min(1).max(500).default(100).describe("Max matching lines."),
    },
    handler: async (args) => {
      const target = ctx.policy.assertPathAllowed(args.path, "read");
      const targetStat = await fsp.stat(target);

      const results: string[] = [];

      // Try `git grep` fast path for directories inside a git repo.
      let usedGitGrep = false;
      if (targetStat.isDirectory()) {
        try {
          const gitArgs = ["grep", "-n", "-I", "--no-color"];
          if (!args.case_sensitive) gitArgs.push("-i");
          gitArgs.push(args.is_regex ? "-E" : "-F");
          gitArgs.push("--", args.query);
          if (args.file_glob) gitArgs.push(args.file_glob);

          const { stdout } = await execFileAsync("git", gitArgs, {
            cwd: target,
            windowsHide: true,
            maxBuffer: 4 * 1024 * 1024,
          });
          usedGitGrep = true;
          for (const line of stdout.split(/\r?\n/)) {
            if (!line) continue;
            const sepIdx = line.indexOf(":");
            if (sepIdx > 0) {
              const relFile = line.slice(0, sepIdx);
              if (ctx.policy.isPathDenied(path.join(target, relFile))) continue;
            }
            results.push(line);
            if (results.length >= args.max_results) break;
          }
        } catch (err) {
          const code = (err as { code?: number }).code;
          // git grep exits with code 1 when there are zero matches.
          if (code === 1) {
            usedGitGrep = true;
          }
        }
      }

      if (!usedGitGrep) {
        const flags = args.case_sensitive ? "" : "i";
        const matcher = args.is_regex
          ? new RegExp(args.query, flags)
          : new RegExp(args.query.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), flags);
        const globRe = args.file_glob ? globToRegExp(args.file_glob) : null;

        async function searchFile(filePath: string): Promise<void> {
          if (results.length >= args.max_results) return;
          if (ctx.policy.isPathDenied(filePath)) return;
          const baseName = path.basename(filePath);
          if (globRe && !globRe.test(baseName)) return;

          let st: fs.Stats;
          try {
            st = await fsp.stat(filePath);
          } catch {
            return;
          }
          if (!st.isFile() || st.size > 2 * 1024 * 1024) return;

          let buf: Buffer;
          try {
            buf = await fsp.readFile(filePath);
          } catch {
            return;
          }
          if (isBinaryBuffer(buf)) return;

          const rel = targetStat.isDirectory()
            ? path.relative(target, filePath).replace(/\\/g, "/")
            : filePath;
          const lines = buf.toString("utf8").split(/\r?\n/);
          for (let i = 0; i < lines.length; i += 1) {
            const line = lines[i]!;
            if (matcher.test(line)) {
              const snippet = line.length > 300 ? `${line.slice(0, 300)}...` : line;
              results.push(`${rel}:${i + 1}:${snippet}`);
              if (results.length >= args.max_results) return;
            }
          }
        }

        async function walk(dir: string): Promise<void> {
          if (results.length >= args.max_results) return;
          let entries: fs.Dirent[];
          try {
            entries = await fsp.readdir(dir, { withFileTypes: true });
          } catch {
            return;
          }
          for (const entry of entries) {
            if (results.length >= args.max_results) return;
            if (entry.isDirectory()) {
              if (SKIP_DIRS.has(entry.name) || entry.isSymbolicLink()) continue;
              const child = path.join(dir, entry.name);
              if (ctx.policy.isPathDenied(child)) continue;
              await walk(child);
            } else if (entry.isFile()) {
              await searchFile(path.join(dir, entry.name));
            }
          }
        }

        if (targetStat.isDirectory()) {
          await walk(target);
        } else {
          await searchFile(target);
        }
      }

      if (results.length === 0) {
        return `No matches found for "${args.query}" under ${target}.`;
      }
      const raw = `Matches (${results.length}${results.length >= args.max_results ? ", capped" : ""}, via ${usedGitGrep ? "git grep" : "walker"}):\n---\n${results.join("\n")}`;
      return truncateOutput(raw, ctx.config.tools.maxOutputBytes, ctx.paths.overflowDir, "fs_grep").text;
    },
  });

  // 6. fs_manage_path
  registerGuardedTool(server, ctx, {
    name: "fs_manage_path",
    group: "fs",
    title: "Manage File/Directory",
    description:
      "Perform filesystem operations: stat, mkdir, copy, move, or delete. Protects drive roots and home directory from deletion.",
    isMutating: false, // Write/delete actions explicitly enforce PolicyEngine read/write/delete rules below.
    inputSchema: {
      action: z.enum(["stat", "mkdir", "copy", "move", "delete"]),
      path: z.string().describe("Source/target path."),
      destination: z.string().optional().describe("Destination path (required for copy/move)."),
      recursive: z.boolean().default(false).describe("Allow recursive copy/delete for directories."),
    },
    annotations: { readOnlyHint: false, destructiveHint: true },
    handler: async (args) => {
      if (args.action === "stat") {
        const resolved = ctx.policy.assertPathAllowed(args.path, "read");
        const st = await fsp.lstat(resolved);
        return JSON.stringify(
          {
            path: resolved,
            type: st.isSymbolicLink() ? "symlink" : st.isDirectory() ? "directory" : "file",
            size: st.size,
            createdAt: st.birthtime.toISOString(),
            modifiedAt: st.mtime.toISOString(),
          },
          null,
          2,
        );
      }

      if (args.action === "mkdir") {
        const resolved = ctx.policy.assertPathAllowed(args.path, "write");
        await fsp.mkdir(resolved, { recursive: true });
        return `Created directory: ${resolved}`;
      }

      if (args.action === "copy") {
        if (!args.destination) throw new Error("destination is required for copy.");
        const src = ctx.policy.assertPathAllowed(args.path, "read");
        const dest = ctx.policy.assertPathAllowed(args.destination, "write");
        await fsp.mkdir(path.dirname(dest), { recursive: true });
        await fsp.cp(src, dest, { recursive: args.recursive, force: true });
        return `Copied ${src} -> ${dest}`;
      }

      if (args.action === "move") {
        if (!args.destination) throw new Error("destination is required for move.");
        const src = ctx.policy.assertPathAllowed(args.path, "delete");
        const dest = ctx.policy.assertPathAllowed(args.destination, "write");
        await fsp.mkdir(path.dirname(dest), { recursive: true });
        try {
          await fsp.rename(src, dest);
        } catch (err) {
          if ((err as NodeJS.ErrnoException).code === "EXDEV") {
            await fsp.cp(src, dest, { recursive: true, force: true });
            await fsp.rm(src, { recursive: true, force: true });
          } else {
            throw err;
          }
        }
        return `Moved ${src} -> ${dest}`;
      }

      // delete
      const target = ctx.policy.assertPathAllowed(args.path, "delete");
      const st = await fsp.lstat(target);
      if (st.isDirectory() && !args.recursive) {
        throw new Error(`Refusing to delete directory "${target}" without recursive: true.`);
      }
      await fsp.rm(target, { recursive: args.recursive, force: false });
      return `Deleted: ${target}`;
    },
  });
}
