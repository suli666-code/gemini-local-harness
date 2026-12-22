import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import { z } from "zod";

export const ToolGroupSchema = z.enum(["fs", "shell", "git", "net"]);
export type ToolGroup = z.infer<typeof ToolGroupSchema>;

export const SecurityProfileSchema = z.enum(["full-access", "workspace", "read-only"]);
export type SecurityProfile = z.infer<typeof SecurityProfileSchema>;

export const ShellKindSchema = z.enum(["git-bash", "powershell", "cmd"]);
export type ShellKind = z.infer<typeof ShellKindSchema>;

export const TunnelProviderSchema = z.enum(["tailscale", "cloudflared-quick", "cloudflared-named", "ngrok", "none"]);
export type TunnelProvider = z.infer<typeof TunnelProviderSchema>;

export const StaticClientSchema = z.object({
  client_id: z.string().min(1),
  client_secret: z.string().optional(),
  client_name: z.string().optional(),
  redirect_uris: z.array(z.string().url()).min(1),
  token_endpoint_auth_method: z.enum(["client_secret_post", "none"]).optional(),
});

export const ConfigSchema = z.object({
  server: z
    .object({
      host: z.string().default("127.0.0.1"),
      port: z.number().int().min(0).max(65535).default(3847),
      publicBaseUrl: z.string().default(""),
    })
    .default({}),
  auth: z
    .object({
      accessTokenTtlSeconds: z.number().int().min(60).max(86400).default(3600),
      refreshTokenTtlSeconds: z.number().int().min(300).max(365 * 86400).default(2592000),
      allowedRedirectUriPrefixes: z
        .array(z.string().min(1))
        .default([
          "https://vertexaisearch.cloud.google.com/",
          "https://gemini.google.com/",
          "http://localhost:",
          "http://127.0.0.1:",
        ]),
      allowedRedirectDomains: z.array(z.string().min(1)).default([".google.com", ".googleusercontent.com"]),
      staticClients: z.array(StaticClientSchema).default([]),
    })
    .default({}),
  security: z
    .object({
      profile: SecurityProfileSchema.default("full-access"),
      allowedRoots: z.array(z.string().min(1)).default(["*"]),
      enforceSensitivePathDenylist: z.boolean().default(true),
      deniedPaths: z.array(z.string().min(1)).default([]),
      blockDangerousCommands: z.boolean().default(true),
      extraBlockedCommandPatterns: z.array(z.string().min(1)).default([]),
    })
    .default({}),
  tools: z
    .object({
      enabledGroups: z.array(ToolGroupSchema).default(["fs", "shell", "git", "net"]),
      disabledTools: z.array(z.string()).default([]),
      maxOutputBytes: z.number().int().min(1024).max(2_000_000).default(49152),
    })
    .default({}),
  shell: z
    .object({
      defaultShell: ShellKindSchema.default("git-bash"),
      gitBashPath: z.string().default(""),
      defaultTimeoutMs: z.number().int().min(1000).max(600000).default(30000),
      maxTimeoutMs: z.number().int().min(5000).max(1800000).default(300000),
      maxBackgroundProcesses: z.number().int().min(1).max(50).default(10),
      maxProcessLogBytes: z.number().int().min(4096).max(10_000_000).default(524288),
    })
    .default({}),
  watcher: z
    .object({
      processName: z.string().min(1).default("Gemini.exe"),
      pollIntervalMs: z.number().int().min(500).max(60000).default(3000),
      stopGraceMs: z.number().int().min(0).max(300000).default(15000),
      tunnelProvider: TunnelProviderSchema.default("tailscale"),
      enableFunnel: z.boolean().default(true),
      funnelPort: z.number().int().min(1).max(65535).default(443),
      cloudflaredPath: z.string().default(""),
      cloudflaredProtocol: z.enum(["auto", "http2", "quic"]).default("http2"),
      cloudflaredTunnelToken: z.string().default(""),
      ngrokPath: z.string().default(""),
      ngrokDomain: z.string().default(""),
    })
    .default({}),
});

export type AppConfig = z.infer<typeof ConfigSchema>;

export interface RuntimePaths {
  projectRoot: string;
  configFile: string;
  dataDir: string;
  logsDir: string;
  overflowDir: string;
  authSecretFile: string;
  oauthStoreFile: string;
  pairingPinFile: string;
  auditLogFile: string;
  watcherLockFile: string;
  funnelLogFile: string;
  tunnelLogFile: string;
  activeUrlFile: string;
  serverLogFile: string;
  ngrokTokenFile: string;
}

export function resolveRuntimePaths(projectRoot: string): RuntimePaths {
  const root = path.resolve(projectRoot);
  const dataDir = path.join(root, "data");
  const logsDir = path.join(root, "logs");
  return {
    projectRoot: root,
    configFile: path.join(root, "config.json"),
    dataDir,
    logsDir,
    overflowDir: path.join(dataDir, "overflow"),
    authSecretFile: path.join(dataDir, "auth-secret.json"),
    oauthStoreFile: path.join(dataDir, "oauth-store.json"),
    pairingPinFile: path.join(dataDir, "pairing-pin.json"),
    auditLogFile: path.join(logsDir, "audit.jsonl"),
    watcherLockFile: path.join(dataDir, "watcher.lock"),
    funnelLogFile: path.join(logsDir, "funnel.log"),
    tunnelLogFile: path.join(logsDir, "tunnel.log"),
    activeUrlFile: path.join(dataDir, "active-url.txt"),
    serverLogFile: path.join(logsDir, "server.log"),
    ngrokTokenFile: path.join(dataDir, "ngrok-token.txt"),
  };
}

export function createDefaultConfig(): AppConfig {
  return ConfigSchema.parse({});
}

export function loadConfig(projectRoot: string, env: NodeJS.ProcessEnv = process.env): AppConfig {
  const paths = resolveRuntimePaths(projectRoot);
  let raw: unknown = {};
  if (fs.existsSync(paths.configFile)) {
    const content = fs.readFileSync(paths.configFile, "utf8");
    const trimmed = content.trim();
    if (trimmed.length > 0) {
      raw = JSON.parse(trimmed);
    }
  }
  const parsed = ConfigSchema.parse(raw);

  // Environment overrides for flexible launching and testing.
  const portEnv = env.PORT;
  if (portEnv !== undefined && portEnv !== "") {
    const num = Number(portEnv);
    if (Number.isInteger(num) && num >= 0 && num <= 65535) {
      parsed.server.port = num;
    }
  }
  if (env.PUBLIC_BASE_URL !== undefined && env.PUBLIC_BASE_URL.trim() !== "") {
    parsed.server.publicBaseUrl = env.PUBLIC_BASE_URL.trim().replace(/\/+$/, "");
  } else if (parsed.server.publicBaseUrl) {
    parsed.server.publicBaseUrl = parsed.server.publicBaseUrl.trim().replace(/\/+$/, "");
  }

  return parsed;
}

export function getDefaultSensitivePaths(): string[] {
  const home = os.homedir();
  const localAppData = process.env.LOCALAPPDATA || path.join(home, "AppData", "Local");
  const systemRoot = process.env.SystemRoot || "C:\\Windows";
  return [
    path.join(home, ".ssh"),
    path.join(home, ".gnupg"),
    path.join(home, ".aws"),
    path.join(localAppData, "Google", "Chrome", "User Data"),
    path.join(localAppData, "Microsoft", "Edge", "User Data"),
    path.join(localAppData, "ngrok"),
    path.join(systemRoot, "System32", "config"),
  ];
}
