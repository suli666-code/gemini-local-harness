import http from "node:http";
import { randomUUID } from "node:crypto";
import express, { Request, Response } from "express";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import {
  createOAuthMetadata,
  getOAuthProtectedResourceMetadataUrl,
  mcpAuthRouter,
} from "@modelcontextprotocol/sdk/server/auth/router.js";
import { requireBearerAuth } from "@modelcontextprotocol/sdk/server/auth/middleware/bearerAuth.js";
import { isInitializeRequest } from "@modelcontextprotocol/sdk/types.js";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { AppConfig, RuntimePaths } from "./config.js";
import { PolicyEngine } from "./security/policy.js";
import { AuditLogger } from "./security/audit.js";
import { OAuthStore } from "./auth/store.js";
import { LocalOAuthProvider } from "./auth/oauthProvider.js";
import { constantTimeEqualString } from "./auth/crypto.js";
import { ProcessManager } from "./tools/processManager.js";
import { createHarnessMcpServer } from "./mcpServer.js";

interface SessionEntry {
  transport: StreamableHTTPServerTransport;
  server: McpServer;
  lastActivityAt: number;
}

export interface RunningHarnessServer {
  httpServer: http.Server;
  port: number;
  baseUrl: string;
  issuerUrl: URL;
  resourceServerUrl: URL;
  store: OAuthStore;
  provider: LocalOAuthProvider;
  audit: AuditLogger;
  processManager: ProcessManager;
  close: () => Promise<void>;
}

export interface CreateServerOptions {
  config: AppConfig;
  paths: RuntimePaths;
  echoAuditToConsole?: boolean;
  shutdownToken?: string;
  onShutdownRequested?: () => void;
}

const SESSION_IDLE_TTL_MS = 2 * 60 * 60 * 1000;

function isDirectLoopback(req: Request): boolean {
  if (req.headers["x-forwarded-for"] || req.headers["forwarded"]) {
    return false;
  }
  const addr = req.socket.remoteAddress ?? "";
  return addr === "127.0.0.1" || addr === "::1" || addr === "::ffff:127.0.0.1";
}

export async function startHarnessHttpServer(
  opts: CreateServerOptions,
): Promise<RunningHarnessServer> {
  const { config, paths } = opts;
  const audit = new AuditLogger(paths.auditLogFile, opts.echoAuditToConsole ?? false);
  const policy = new PolicyEngine(config, paths);
  const store = new OAuthStore(paths, config);
  const provider = new LocalOAuthProvider(store, config, audit);
  const processManager = new ProcessManager(config);

  const app = express();
  app.set("trust proxy", 1);
  app.disable("x-powered-by");

  const effectiveHost = config.server.host;
  const initialPort = config.server.port;

  // Bind HTTP server first if port is 0 so we know the real ephemeral port.
  const httpServer = http.createServer(app);
  await new Promise<void>((resolve, reject) => {
    httpServer.once("error", reject);
    httpServer.listen(initialPort, effectiveHost, () => {
      httpServer.off("error", reject);
      resolve();
    });
  });

  const address = httpServer.address();
  const actualPort = typeof address === "object" && address ? address.port : initialPort;
  const localUrl = `http://127.0.0.1:${actualPort}`;
  const publicBase = config.server.publicBaseUrl ? config.server.publicBaseUrl.replace(/\/+$/, "") : "";
  const issuerUrl = new URL(publicBase || localUrl);
  const resourceServerUrl = new URL("/mcp", issuerUrl);
  const resourceMetadataUrl = getOAuthProtectedResourceMetadataUrl(resourceServerUrl);
  const scopesSupported = ["mcp:tools"];
  const oauthMetadata = createOAuthMetadata({
    provider,
    issuerUrl,
    baseUrl: issuerUrl,
    scopesSupported,
  });

  // Concise HTTP access logging (skips noisy direct loopback /healthz watcher polls).
  if (opts.echoAuditToConsole) {
    app.use((req, res, next) => {
      const started = Date.now();
      res.on("finish", () => {
        if (req.path === "/healthz" && isDirectLoopback(req)) {
          return;
        }
        const ip = req.ip || req.socket.remoteAddress || "-";
        const ua = (req.headers["user-agent"] ?? "-").toString().slice(0, 120);
        console.log(
          `[http] ${new Date().toISOString()} ${req.method} ${req.originalUrl} -> ${res.statusCode} (${Date.now() - started}ms) ip=${ip} ua=${ua}`,
        );
      });
      next();
    });
  }

  // CORS headers for /mcp, /.well-known/*, and /healthz (expose WWW-Authenticate & mcp-session-id).
  app.use((req, res, next) => {
    const isCorsPath =
      req.path === "/mcp" ||
      req.path === "/healthz" ||
      req.path.startsWith("/.well-known/");
    if (isCorsPath) {
      res.setHeader("Access-Control-Allow-Origin", "*");
      res.setHeader("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS, HEAD");
      res.setHeader(
        "Access-Control-Allow-Headers",
        "Content-Type, Authorization, Accept, mcp-session-id, mcp-protocol-version, last-event-id",
      );
      res.setHeader(
        "Access-Control-Expose-Headers",
        "WWW-Authenticate, mcp-session-id, mcp-protocol-version",
      );
      if (req.method === "OPTIONS") {
        res.status(204).end();
        return;
      }
    }
    next();
  });

  // OAuth 2.1 endpoints (.well-known, /authorize, /token, /register, /revoke).
  app.use(
    mcpAuthRouter({
      provider,
      issuerUrl,
      baseUrl: issuerUrl,
      resourceServerUrl,
      scopesSupported,
      resourceName: "Gemini Local Harness MCP",
    }),
  );

  // Compatibility fallback for clients probing root /.well-known/oauth-protected-resource
  app.get("/.well-known/oauth-protected-resource", (_req, res) => {
    res.json({
      resource: resourceServerUrl.href,
      authorization_servers: [issuerUrl.href],
      scopes_supported: scopesSupported,
      resource_name: "Gemini Local Harness MCP",
    });
  });

  // Compatibility fallback for clients probing OpenID Connect discovery metadata
  app.get("/.well-known/openid-configuration", (_req, res) => {
    res.json(oauthMetadata);
  });

  // Self-hosted consent page form target.
  app.post("/oauth/consent", express.urlencoded({ extended: false }), (req, res) => {
    provider.handleConsentSubmit(req, res);
  });

  const sessions = new Map<string, SessionEntry>();

  app.get("/healthz", (_req, res) => {
    res.json({
      status: "ok",
      profile: config.security.profile,
      enabledGroups: config.tools.enabledGroups,
      activeSessions: sessions.size,
      managedProcesses: processManager.getActiveCount(),
      publicBaseUrl: publicBase || null,
      port: actualPort,
    });
  });

  // Loopback-only graceful shutdown control endpoint for watcher orchestration.
  app.post("/internal/shutdown", (req, res) => {
    if (!opts.shutdownToken || !isDirectLoopback(req)) {
      res.status(403).json({ error: "Forbidden" });
      return;
    }
    const provided = typeof req.headers["x-shutdown-token"] === "string"
      ? req.headers["x-shutdown-token"]
      : "";
    if (!provided || !constantTimeEqualString(provided, opts.shutdownToken)) {
      res.status(403).json({ error: "Invalid shutdown token" });
      return;
    }
    res.json({ status: "shutting_down" });
    setImmediate(() => {
      if (opts.onShutdownRequested) {
        opts.onShutdownRequested();
      } else {
        void close();
      }
    });
  });

  const bearerAuth = requireBearerAuth({
    verifier: provider,
    requiredScopes: [],
    resourceMetadataUrl,
  });

  const cleanupTimer = setInterval(() => {
    const now = Date.now();
    for (const [id, entry] of sessions.entries()) {
      if (now - entry.lastActivityAt > SESSION_IDLE_TTL_MS) {
        sessions.delete(id);
        void entry.transport.close().catch(() => {});
        void entry.server.close().catch(() => {});
      }
    }
  }, 5 * 60 * 1000);
  cleanupTimer.unref();

  app.post("/mcp", bearerAuth, express.json({ limit: "4mb" }), async (req: Request, res: Response) => {
    const sessionIdHeader = req.headers["mcp-session-id"];
    const sessionId = typeof sessionIdHeader === "string" ? sessionIdHeader : undefined;

    try {
      if (sessionId) {
        const existing = sessions.get(sessionId);
        if (!existing) {
          res.status(404).json({
            jsonrpc: "2.0",
            error: { code: -32001, message: "Session not found" },
            id: null,
          });
          return;
        }
        existing.lastActivityAt = Date.now();
        await existing.transport.handleRequest(req, res, req.body);
        return;
      }

      if (!isInitializeRequest(req.body)) {
        res.status(400).json({
          jsonrpc: "2.0",
          error: { code: -32000, message: "Bad Request: No valid session ID provided" },
          id: null,
        });
        return;
      }

      const mcpServer = createHarnessMcpServer({
        config,
        paths,
        policy,
        audit,
        processManager,
      });

      let assignedSessionId: string | undefined;
      const transport = new StreamableHTTPServerTransport({
        sessionIdGenerator: () => randomUUID(),
        onsessioninitialized: (sid) => {
          assignedSessionId = sid;
          sessions.set(sid, {
            transport,
            server: mcpServer,
            lastActivityAt: Date.now(),
          });
        },
      });

      transport.onclose = () => {
        if (assignedSessionId) {
          sessions.delete(assignedSessionId);
        }
      };

      await mcpServer.connect(transport);
      await transport.handleRequest(req, res, req.body);
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      audit.log({ event: "mcp.post_error", ok: false, error: message });
      if (!res.headersSent) {
        res.status(500).json({
          jsonrpc: "2.0",
          error: { code: -32603, message: "Internal server error" },
          id: null,
        });
      }
    }
  });

  app.get("/mcp", bearerAuth, async (req: Request, res: Response) => {
    const sessionId = req.headers["mcp-session-id"];
    if (typeof sessionId !== "string" || !sessions.has(sessionId)) {
      res.status(404).json({
        jsonrpc: "2.0",
        error: { code: -32001, message: "Session not found" },
        id: null,
      });
      return;
    }
    const entry = sessions.get(sessionId)!;
    entry.lastActivityAt = Date.now();
    await entry.transport.handleRequest(req, res);
  });

  app.delete("/mcp", bearerAuth, async (req: Request, res: Response) => {
    const sessionId = req.headers["mcp-session-id"];
    if (typeof sessionId !== "string" || !sessions.has(sessionId)) {
      res.status(404).json({
        jsonrpc: "2.0",
        error: { code: -32001, message: "Session not found" },
        id: null,
      });
      return;
    }
    const entry = sessions.get(sessionId)!;
    await entry.transport.handleRequest(req, res);
    sessions.delete(sessionId);
  });

  let closed = false;
  async function close(): Promise<void> {
    if (closed) return;
    closed = true;
    clearInterval(cleanupTimer);
    for (const [id, entry] of sessions.entries()) {
      sessions.delete(id);
      await entry.transport.close().catch(() => {});
      await entry.server.close().catch(() => {});
    }
    processManager.killAll();
    await new Promise<void>((resolve) => {
      httpServer.close(() => resolve());
    });
    audit.log({ event: "server.stopped", ok: true });
  }

  audit.log({
    event: "server.started",
    ok: true,
    meta: {
      port: actualPort,
      issuerUrl: issuerUrl.href,
      profile: config.security.profile,
      enabledGroups: config.tools.enabledGroups,
    },
  });

  return {
    httpServer,
    port: actualPort,
    baseUrl: publicBase || localUrl,
    issuerUrl,
    resourceServerUrl,
    store,
    provider,
    audit,
    processManager,
    close,
  };
}
