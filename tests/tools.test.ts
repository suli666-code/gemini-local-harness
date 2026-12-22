import { describe, it, after } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { createDefaultConfig, resolveRuntimePaths } from "../src/config.js";
import { PolicyEngine } from "../src/security/policy.js";
import { AuditLogger } from "../src/security/audit.js";
import { ProcessManager, detectGitBash } from "../src/tools/processManager.js";
import { createHarnessMcpServer } from "../src/mcpServer.js";

const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "gemini-harness-tools-"));
const appRoot = path.join(tmpRoot, "app");
const workDir = path.join(tmpRoot, "work");
fs.mkdirSync(workDir, { recursive: true });

function textOf(result: Awaited<ReturnType<Client["callTool"]>>): string {
  const content = (result as { content?: Array<{ type: string; text?: string }> }).content ?? [];
  return content.map((c) => c.text ?? "").join("\n");
}

function isErrorOf(result: Awaited<ReturnType<Client["callTool"]>>): boolean {
  return Boolean((result as { isError?: boolean }).isError);
}

describe("Harness Tools Suite (all 19 tools)", () => {
  const cfg = createDefaultConfig();
  const paths = resolveRuntimePaths(appRoot);
  const policy = new PolicyEngine(cfg, paths);
  const audit = new AuditLogger(paths.auditLogFile, false);
  const processManager = new ProcessManager(cfg);
  const mcpServer = createHarnessMcpServer({ config: cfg, paths, policy, audit, processManager });
  const client = new Client({ name: "test-client", version: "1.0.0" });

  after(async () => {
    processManager.killAll();
    await client.close().catch(() => {});
    await mcpServer.close().catch(() => {});
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  });

  it("connects via InMemoryTransport and exposes all 19 tools", async () => {
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    await Promise.all([mcpServer.connect(serverTransport), client.connect(clientTransport)]);

    const list = await client.listTools();
    assert.equal(list.tools.length, 19, `Expected 19 tools, got: ${list.tools.map((t) => t.name).join(", ")}`);
  });

  it("fs tools handle write, read slice, binary rejection, atomic CRLF edit, list, grep, and manage_path", async () => {
    const fileA = path.join(workDir, "sample.txt");
    const wr = await client.callTool({
      name: "fs_write_file",
      arguments: { path: fileA, content: "line1\r\nalpha\r\nbeta\r\nalpha\r\n", mode: "create" },
    });
    assert.equal(isErrorOf(wr), false);

    // create mode should fail if exists
    const dup = await client.callTool({
      name: "fs_write_file",
      arguments: { path: fileA, content: "x", mode: "create" },
    });
    assert.equal(isErrorOf(dup), true);

    // read slice
    const rd = await client.callTool({
      name: "fs_read_file",
      arguments: { path: fileA, start_line: 2, end_line: 3 },
    });
    assert.equal(isErrorOf(rd), false);
    assert.match(textOf(rd), /2: alpha/);
    assert.match(textOf(rd), /3: beta/);

    // binary rejection
    const binFile = path.join(workDir, "bin.dat");
    fs.writeFileSync(binFile, Buffer.from([0x61, 0x00, 0x62, 0x63]));
    const binRd = await client.callTool({ name: "fs_read_file", arguments: { path: binFile } });
    assert.equal(isErrorOf(binRd), true);
    assert.match(textOf(binRd), /binary/i);

    // atomic edit failure leaves file untouched
    const badEdit = await client.callTool({
      name: "fs_edit_file",
      arguments: {
        path: fileA,
        edits: [
          { target: "beta", replacement: "BETA" },
          { target: "alpha", replacement: "ALPHA" }, // ambiguous (2 matches)
        ],
      },
    });
    assert.equal(isErrorOf(badEdit), true);
    assert.equal(fs.readFileSync(fileA, "utf8"), "line1\r\nalpha\r\nbeta\r\nalpha\r\n");

    // atomic edit success preserves CRLF
    const goodEdit = await client.callTool({
      name: "fs_edit_file",
      arguments: {
        path: fileA,
        edits: [
          { target: "beta", replacement: "BETA" },
          { target: "alpha", replacement: "OMEGA", replace_all: true },
        ],
      },
    });
    assert.equal(isErrorOf(goodEdit), false);
    assert.equal(fs.readFileSync(fileA, "utf8"), "line1\r\nOMEGA\r\nBETA\r\nOMEGA\r\n");

    // list dir & grep
    const ls = await client.callTool({ name: "fs_list_dir", arguments: { path: workDir, depth: 2 } });
    assert.match(textOf(ls), /sample\.txt/);

    const grep = await client.callTool({
      name: "fs_grep_search",
      arguments: { path: workDir, query: "OMEGA" },
    });
    assert.match(textOf(grep), /sample\.txt:2:OMEGA/);

    // manage_path: mkdir, copy, move, delete, and root refusal
    const subDir = path.join(workDir, "sub");
    const copyFile = path.join(subDir, "copied.txt");
    const movedFile = path.join(subDir, "moved.txt");
    assert.equal(isErrorOf(await client.callTool({ name: "fs_manage_path", arguments: { action: "mkdir", path: subDir } })), false);
    assert.equal(isErrorOf(await client.callTool({ name: "fs_manage_path", arguments: { action: "copy", path: fileA, destination: copyFile } })), false);
    assert.equal(isErrorOf(await client.callTool({ name: "fs_manage_path", arguments: { action: "move", path: copyFile, destination: movedFile } })), false);
    assert.equal(fs.existsSync(movedFile), true);
    assert.equal(isErrorOf(await client.callTool({ name: "fs_manage_path", arguments: { action: "delete", path: movedFile } })), false);
    assert.equal(fs.existsSync(movedFile), false);
    assert.equal(isErrorOf(await client.callTool({ name: "fs_manage_path", arguments: { action: "delete", path: path.parse(workDir).root, recursive: true } })), true);
  });

  it("shell tools run git-bash with cwd/UTF-8, powershell UTF-8, timeout, and background lifecycle", async () => {
    const bashPath = detectGitBash(cfg);
    if (bashPath) {
      const bashRes = await client.callTool({
        name: "shell_run",
        arguments: {
          command: 'pwd; echo "/api/v1/health"; echo "中文输出"',
          cwd: workDir,
          shell: "git-bash",
        },
      });
      assert.equal(isErrorOf(bashRes), false);
      const out = textOf(bashRes);
      assert.match(out, /Shell: git-bash/);
      assert.match(out, /\/api\/v1\/health/);
      assert.match(out, /中文输出/);
    }

    const psRes = await client.callTool({
      name: "shell_run",
      arguments: {
        command: 'Write-Output "你好世界-UTF8"',
        cwd: workDir,
        shell: "powershell",
      },
    });
    assert.equal(isErrorOf(psRes), false);
    assert.match(textOf(psRes), /你好世界-UTF8/);

    // timeout kill
    const toRes = await client.callTool({
      name: "shell_run",
      arguments: {
        command: 'node -e "setTimeout(()=>{}, 10000)"',
        cwd: workDir,
        shell: "cmd",
        timeout_ms: 1000,
      },
    });
    assert.match(textOf(toRes), /Exit: TIMEOUT/);

    // background lifecycle
    const startRes = await client.callTool({
      name: "shell_start_background",
      arguments: {
        command: 'node -e "console.log(\'BG_READY\'); setInterval(()=>{console.log(\'TICK\')}, 200)"',
        cwd: workDir,
        shell: "cmd",
      },
    });
    assert.equal(isErrorOf(startRes), false);
    const procInfo = JSON.parse(textOf(startRes)) as { id: string };

    await new Promise((r) => setTimeout(r, 600));
    const readRes = await client.callTool({
      name: "shell_read_output",
      arguments: { process_id: procInfo.id, tail_lines: 20 },
    });
    assert.match(textOf(readRes), /BG_READY/);

    const listRes = await client.callTool({ name: "shell_list_processes", arguments: {} });
    assert.match(textOf(listRes), new RegExp(procInfo.id));

    const killRes = await client.callTool({
      name: "shell_kill_process",
      arguments: { process_id: procInfo.id },
    });
    assert.match(textOf(killRes), /killed/);
  });

  it("git tools inspect and mutate a temp repo and block unsafe flags", async () => {
    const repo = path.join(tmpRoot, "repo");
    fs.mkdirSync(repo, { recursive: true });
    execFileSync("git", ["init"], { cwd: repo, windowsHide: true });
    execFileSync("git", ["config", "user.email", "test@example.com"], { cwd: repo, windowsHide: true });
    execFileSync("git", ["config", "user.name", "Test User"], { cwd: repo, windowsHide: true });
    fs.writeFileSync(path.join(repo, "hello.txt"), "v1\n", "utf8");

    assert.equal(isErrorOf(await client.callTool({ name: "git_action", arguments: { cwd: repo, action: "stage", paths: ["hello.txt"] } })), false);
    assert.equal(isErrorOf(await client.callTool({ name: "git_action", arguments: { cwd: repo, action: "commit", message: "init commit" } })), false);

    fs.writeFileSync(path.join(repo, "hello.txt"), "v2\n", "utf8");
    const statusRes = await client.callTool({ name: "git_status", arguments: { cwd: repo } });
    assert.match(textOf(statusRes), /M hello\.txt/);

    const diffRes = await client.callTool({ name: "git_diff", arguments: { cwd: repo } });
    assert.match(textOf(diffRes), /\+v2/);

    const logRes = await client.callTool({ name: "git_log", arguments: { cwd: repo, limit: 5 } });
    assert.match(textOf(logRes), /init commit/);

    const brRes = await client.callTool({ name: "git_action", arguments: { cwd: repo, action: "create_branch", branch: "feat/test" } });
    assert.equal(isErrorOf(brRes), false);

    // Flag injection rejected
    const badFlag = await client.callTool({ name: "git_action", arguments: { cwd: repo, action: "push", remote: "--force" } });
    assert.equal(isErrorOf(badFlag), true);
  });

  it("net tools work against an ephemeral local HTTP server", async () => {
    const srv = http.createServer((_req, res) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ hello: "harness" }));
    });
    await new Promise<void>((resolve) => srv.listen(0, "127.0.0.1", resolve));
    const port = (srv.address() as { port: number }).port;
    try {
      const httpRes = await client.callTool({
        name: "net_http_request",
        arguments: { url: `http://127.0.0.1:${port}/ping` },
      });
      assert.equal(isErrorOf(httpRes), false);
      assert.match(textOf(httpRes), /HTTP 200/);
      assert.match(textOf(httpRes), /"hello":"harness"/);

      const tcpRes = await client.callTool({
        name: "net_tcp_check",
        arguments: { host: "127.0.0.1", port },
      });
      assert.match(textOf(tcpRes), /"connected": true/);

      const dnsRes = await client.callTool({
        name: "net_dns_lookup",
        arguments: { hostname: "localhost", record_type: "A" },
      });
      assert.equal(isErrorOf(dnsRes), false);

      const localRes = await client.callTool({
        name: "net_local_status",
        arguments: { port },
      });
      assert.equal(isErrorOf(localRes), false);
      assert.match(textOf(localRes), new RegExp(`:${port}`));
    } finally {
      await new Promise<void>((resolve) => srv.close(() => resolve()));
    }
  });
});
