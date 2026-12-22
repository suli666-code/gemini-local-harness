import dns from "node:dns/promises";
import net from "node:net";
import tls from "node:tls";
import os from "node:os";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { z } from "zod";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { truncateOutput } from "../utils/output.js";
import { ToolContext, registerGuardedTool } from "./context.js";

const execFileAsync = promisify(execFile);

export function registerNetTools(server: McpServer, ctx: ToolContext): void {
  // 16. net_http_request
  registerGuardedTool(server, ctx, {
    name: "net_http_request",
    group: "net",
    title: "HTTP Request",
    description:
      "Perform an HTTP/HTTPS request for diagnostics and API checks, returning status, headers, timing, and truncated body.",
    isMutating: false,
    inputSchema: {
      url: z.string().url().describe("Target HTTP or HTTPS URL."),
      method: z.enum(["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"]).default("GET"),
      headers: z.record(z.string()).optional().describe("Optional request headers."),
      body: z.string().optional().describe("Optional request body string."),
      timeout_ms: z.number().int().min(500).max(60000).default(15000),
      follow_redirects: z.boolean().default(true),
    },
    handler: async (args) => {
      const parsed = new URL(args.url);
      if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
        throw new Error(`Unsupported protocol: ${parsed.protocol}`);
      }

      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), args.timeout_ms);
      const started = Date.now();
      try {
        const res = await fetch(args.url, {
          method: args.method,
          headers: args.headers,
          body: args.method === "GET" || args.method === "HEAD" ? undefined : args.body,
          redirect: args.follow_redirects ? "follow" : "manual",
          signal: controller.signal,
        });
        const elapsedMs = Date.now() - started;
        const bodyText = args.method === "HEAD" ? "" : await res.text();
        const headerObj: Record<string, string> = {};
        res.headers.forEach((v, k) => {
          headerObj[k] = v;
        });

        const output = [
          `HTTP ${res.status} ${res.statusText} (${elapsedMs}ms) -> ${res.url}`,
          `--- headers ---`,
          JSON.stringify(headerObj, null, 2),
          ...(args.method === "HEAD" ? [] : ["--- body ---", bodyText]),
        ].join("\n");

        return truncateOutput(output, ctx.config.tools.maxOutputBytes, ctx.paths.overflowDir, "net_http").text;
      } finally {
        clearTimeout(timer);
      }
    },
  });

  // 17. net_dns_lookup
  registerGuardedTool(server, ctx, {
    name: "net_dns_lookup",
    group: "net",
    title: "DNS Lookup",
    description: "Resolve DNS records (A, AAAA, CNAME, MX, TXT, NS) with timing.",
    isMutating: false,
    inputSchema: {
      hostname: z.string().min(1).describe("Hostname to resolve."),
      record_type: z.enum(["A", "AAAA", "CNAME", "MX", "TXT", "NS"]).default("A"),
    },
    handler: async (args) => {
      const started = Date.now();
      let records: unknown;
      switch (args.record_type) {
        case "A":
          records = await dns.resolve4(args.hostname).catch(() =>
            dns.lookup(args.hostname, { family: 4, all: true }).then((r) => r.map((x) => x.address)),
          );
          break;
        case "AAAA":
          records = await dns.resolve6(args.hostname).catch(() =>
            dns.lookup(args.hostname, { family: 6, all: true }).then((r) => r.map((x) => x.address)),
          );
          break;
        case "CNAME":
          records = await dns.resolveCname(args.hostname);
          break;
        case "MX":
          records = await dns.resolveMx(args.hostname);
          break;
        case "TXT":
          records = await dns.resolveTxt(args.hostname);
          break;
        case "NS":
          records = await dns.resolveNs(args.hostname);
          break;
      }
      return JSON.stringify(
        {
          hostname: args.hostname,
          record_type: args.record_type,
          durationMs: Date.now() - started,
          records,
        },
        null,
        2,
      );
    },
  });

  // 18. net_tcp_check
  registerGuardedTool(server, ctx, {
    name: "net_tcp_check",
    group: "net",
    title: "TCP / TLS Port Check",
    description: "Test TCP port reachability and latency, optionally inspecting the server TLS certificate.",
    isMutating: false,
    inputSchema: {
      host: z.string().min(1).describe("Target hostname or IP."),
      port: z.number().int().min(1).max(65535).describe("Target TCP port."),
      timeout_ms: z.number().int().min(500).max(30000).default(5000),
      inspect_tls: z.boolean().default(false).describe("Perform TLS handshake and report certificate summary."),
    },
    handler: async (args) => {
      const started = Date.now();
      if (!args.inspect_tls) {
        const result = await new Promise<{ connected: boolean; durationMs: number; error?: string }>((resolve) => {
          const socket = net.createConnection({ host: args.host, port: args.port });
          socket.setTimeout(args.timeout_ms);
          socket.once("connect", () => {
            const durationMs = Date.now() - started;
            socket.destroy();
            resolve({ connected: true, durationMs });
          });
          socket.once("timeout", () => {
            socket.destroy();
            resolve({ connected: false, durationMs: Date.now() - started, error: "Connection timed out" });
          });
          socket.once("error", (err) => {
            socket.destroy();
            resolve({ connected: false, durationMs: Date.now() - started, error: err.message });
          });
        });
        return JSON.stringify({ host: args.host, port: args.port, ...result }, null, 2);
      }

      const tlsResult = await new Promise<Record<string, unknown>>((resolve) => {
        const socket = tls.connect({
          host: args.host,
          port: args.port,
          servername: net.isIP(args.host) ? undefined : args.host,
          rejectUnauthorized: false,
        });
        socket.setTimeout(args.timeout_ms);
        socket.once("secureConnect", () => {
          const cert = socket.getPeerCertificate();
          const result = {
            host: args.host,
            port: args.port,
            connected: true,
            durationMs: Date.now() - started,
            authorized: socket.authorized,
            authorizationError: socket.authorizationError ?? null,
            protocol: socket.getProtocol(),
            certificate: cert && Object.keys(cert).length > 0
              ? {
                  subject: cert.subject,
                  issuer: cert.issuer,
                  valid_from: cert.valid_from,
                  valid_to: cert.valid_to,
                  subjectaltname: cert.subjectaltname,
                }
              : null,
          };
          socket.destroy();
          resolve(result);
        });
        socket.once("timeout", () => {
          socket.destroy();
          resolve({
            host: args.host,
            port: args.port,
            connected: false,
            durationMs: Date.now() - started,
            error: "TLS handshake timed out",
          });
        });
        socket.once("error", (err) => {
          socket.destroy();
          resolve({
            host: args.host,
            port: args.port,
            connected: false,
            durationMs: Date.now() - started,
            error: err.message,
          });
        });
      });

      return JSON.stringify(tlsResult, null, 2);
    },
  });

  // 19. net_local_status
  registerGuardedTool(server, ctx, {
    name: "net_local_status",
    group: "net",
    title: "Local Network & Proxy Status",
    description:
      "Inspect local network interfaces, proxy environment variables, Windows WinINET proxy settings, and listening TCP ports.",
    isMutating: false,
    inputSchema: {
      port: z.number().int().min(1).max(65535).optional().describe("Optional port filter for LISTENING sockets."),
    },
    handler: async (args) => {
      const interfaces: Record<string, string[]> = {};
      for (const [name, addrs] of Object.entries(os.networkInterfaces())) {
        if (!addrs) continue;
        interfaces[name] = addrs.map((a) => `${a.family}:${a.address}${a.internal ? " (internal)" : ""}`);
      }

      const proxyEnv: Record<string, string | undefined> = {
        HTTP_PROXY: process.env.HTTP_PROXY ?? process.env.http_proxy,
        HTTPS_PROXY: process.env.HTTPS_PROXY ?? process.env.https_proxy,
        ALL_PROXY: process.env.ALL_PROXY ?? process.env.all_proxy,
        NO_PROXY: process.env.NO_PROXY ?? process.env.no_proxy,
      };

      let winInetProxy: string | null = null;
      if (process.platform === "win32") {
        try {
          const { stdout } = await execFileAsync(
            "reg",
            [
              "query",
              "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings",
            ],
            { windowsHide: true, timeout: 5000 },
          );
          const relevant = stdout
            .split(/\r?\n/)
            .filter((line) => /ProxyEnable|ProxyServer|ProxyOverride|AutoConfigURL/i.test(line))
            .map((line) => line.trim());
          winInetProxy = relevant.join("\n") || null;
        } catch {
          winInetProxy = null;
        }
      }

      let listeningPorts: string[] = [];
      try {
        const { stdout } = await execFileAsync("netstat", ["-ano"], {
          windowsHide: true,
          timeout: 8000,
          maxBuffer: 2 * 1024 * 1024,
        });
        listeningPorts = stdout
          .split(/\r?\n/)
          .filter((line) => /LISTENING/i.test(line))
          .map((line) => line.trim())
          .filter((line) => {
            if (!args.port) return true;
            return new RegExp(`:${args.port}\\s+`).test(line);
          })
          .slice(0, 120);
      } catch {
        listeningPorts = [];
      }

      const result = {
        interfaces,
        proxyEnv,
        winInetProxy,
        listeningPorts,
      };
      return truncateOutput(
        JSON.stringify(result, null, 2),
        ctx.config.tools.maxOutputBytes,
        ctx.paths.overflowDir,
        "net_local",
      ).text;
    },
  });
}
