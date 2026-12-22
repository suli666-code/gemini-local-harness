import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { AppConfig, RuntimePaths, getDefaultSensitivePaths } from "../config.js";

export type PathAccessMode = "read" | "write" | "delete";

export class PolicyError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "PolicyError";
  }
}

const DEFAULT_DANGEROUS_COMMAND_PATTERNS: ReadonlyArray<{ label: string; regex: RegExp }> = [
  {
    label: "recursive rm targeting root/home/drive",
    regex: /\brm\s+(?:-[a-zA-Z]*[rR][a-zA-Z]*\s+|--recursive\s+)*(?:-[a-zA-Z]*[fF][a-zA-Z]*\s+|--force\s+)*(?:\/|~|\/\*|[a-zA-Z]:[\\/]?|["']?(?:\/|~|[a-zA-Z]:[\\/])["']?)(?=\s|$|;|&&|\|\|)/i,
  },
  {
    label: "PowerShell Remove-Item recursive targeting root/Windows",
    regex: /\b(?:remove-item|ri|rd|rmdir|del|erase)\b[^\n;|]*(?:-recurse|-r\b|\/s\b)[^\n;|]*(?:["']?[a-zA-Z]:\\(?:windows)?["']?(?=\s|$|;|&&|\|\|)|["']?\\["']?(?=\s|$))/i,
  },
  {
    label: "disk format / partition / boot modification",
    regex: /\b(?:format(?:\.com)?\s+[a-zA-Z]:|diskpart\b|bcdedit\b|cipher\s+\/w)/i,
  },
  {
    label: "HKLM registry deletion",
    regex: /\breg(?:\.exe)?\s+delete\s+(?:hklm|hkey_local_machine)\b/i,
  },
  {
    label: "system shutdown or restart",
    regex: /\b(?:shutdown(?:\.exe)?\s+(?:\/|-)[sr]|restart-computer\b|stop-computer\b)/i,
  },
  {
    label: "fork bomb",
    regex: /:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:/,
  },
  {
    label: "accessing harness auth secrets",
    regex: /(?:auth-secret\.json|oauth-store\.json|pairing-pin\.json|ngrok-token\.txt)/i,
  },
];

function normalizeForCompare(p: string): string {
  const resolved = path.resolve(p);
  const stripped = resolved.length > 3 ? resolved.replace(/[\\/]+$/, "") : resolved;
  return process.platform === "win32" ? stripped.toLowerCase() : stripped;
}

function isPathInsideOrEqual(candidate: string, base: string): boolean {
  const c = normalizeForCompare(candidate);
  const b = normalizeForCompare(base);
  if (c === b) return true;
  const sep = path.sep;
  const bWithSep = b.endsWith(sep) ? b : b + sep;
  return c.startsWith(bWithSep);
}

function resolveRealOrAncestor(targetPath: string): string {
  const abs = path.resolve(targetPath);
  const suffixParts: string[] = [];
  let cursor = abs;

  while (true) {
    try {
      const real = fs.realpathSync.native(cursor);
      return suffixParts.length > 0 ? path.join(real, ...suffixParts.reverse()) : real;
    } catch {
      const parent = path.dirname(cursor);
      if (parent === cursor) {
        return abs;
      }
      suffixParts.push(path.basename(cursor));
      cursor = parent;
    }
  }
}

export class PolicyEngine {
  private readonly immutableDeniedFiles: string[];
  private readonly sensitivePaths: string[];
  private readonly allowedRoots: string[];
  private readonly allowAllRoots: boolean;
  private readonly extraCommandRegexes: RegExp[];

  constructor(
    private readonly config: AppConfig,
    paths: RuntimePaths,
  ) {
    this.immutableDeniedFiles = [
      paths.authSecretFile,
      paths.oauthStoreFile,
      paths.pairingPinFile,
      paths.ngrokTokenFile,
    ].map((p) => resolveRealOrAncestor(p));

    const combinedDenied = [
      ...getDefaultSensitivePaths(),
      ...config.security.deniedPaths,
    ];
    this.sensitivePaths = combinedDenied.map((p) => resolveRealOrAncestor(p));

    this.allowAllRoots =
      config.security.profile === "full-access" && config.security.allowedRoots.includes("*");
    this.allowedRoots = config.security.allowedRoots
      .filter((r) => r !== "*")
      .map((r) => resolveRealOrAncestor(r));

    this.extraCommandRegexes = [];
    for (const pattern of config.security.extraBlockedCommandPatterns) {
      try {
        this.extraCommandRegexes.push(new RegExp(pattern, "i"));
      } catch {
        // Ignore malformed custom regex rather than breaking startup.
      }
    }
  }

  getProfile(): AppConfig["security"]["profile"] {
    return this.config.security.profile;
  }

  isToolGroupEnabled(group: AppConfig["tools"]["enabledGroups"][number]): boolean {
    return this.config.tools.enabledGroups.includes(group);
  }

  isToolEnabled(toolName: string, group: AppConfig["tools"]["enabledGroups"][number]): boolean {
    if (!this.isToolGroupEnabled(group)) return false;
    return !this.config.tools.disabledTools.includes(toolName);
  }

  assertToolAllowed(toolName: string, isMutating: boolean): void {
    if (this.config.tools.disabledTools.includes(toolName)) {
      throw new PolicyError(`Tool "${toolName}" is disabled by configuration.`);
    }
    if (isMutating && this.config.security.profile === "read-only") {
      throw new PolicyError(
        `Tool "${toolName}" is blocked because security.profile is "read-only".`,
      );
    }
  }

  isPathDenied(targetPath: string): boolean {
    const resolved = resolveRealOrAncestor(targetPath);
    for (const file of this.immutableDeniedFiles) {
      if (isPathInsideOrEqual(resolved, file)) {
        return true;
      }
    }
    if (this.config.security.enforceSensitivePathDenylist) {
      for (const denied of this.sensitivePaths) {
        if (isPathInsideOrEqual(resolved, denied)) {
          return true;
        }
      }
    }
    return false;
  }

  assertPathAllowed(targetPath: string, mode: PathAccessMode): string {
    if (!targetPath || !targetPath.trim()) {
      throw new PolicyError("Path must not be empty.");
    }
    if (mode !== "read" && this.config.security.profile === "read-only") {
      throw new PolicyError(`Path ${mode} denied because security.profile is "read-only".`);
    }

    const abs = path.resolve(targetPath);
    const resolved = resolveRealOrAncestor(abs);

    for (const file of this.immutableDeniedFiles) {
      if (isPathInsideOrEqual(abs, file) || isPathInsideOrEqual(resolved, file)) {
        throw new PolicyError(`Access denied: "${abs}" is a protected server credential file.`);
      }
    }

    if (this.config.security.enforceSensitivePathDenylist) {
      for (const denied of this.sensitivePaths) {
        if (isPathInsideOrEqual(abs, denied) || isPathInsideOrEqual(resolved, denied)) {
          throw new PolicyError(`Access denied: "${abs}" falls under protected sensitive path.`);
        }
      }
    }

    const enforceRoots =
      this.config.security.profile === "workspace" || !this.allowAllRoots;
    if (enforceRoots) {
      if (this.allowedRoots.length === 0) {
        throw new PolicyError(
          `Access denied: security.allowedRoots has no allowed directories for profile "${this.config.security.profile}".`,
        );
      }
      const insideAllowed = this.allowedRoots.some((root) =>
        isPathInsideOrEqual(resolved, root),
      );
      if (!insideAllowed) {
        throw new PolicyError(
          `Access denied: "${abs}" (resolved: "${resolved}") is outside configured security.allowedRoots.`,
        );
      }
    }

    if (mode === "delete") {
      const parsed = path.parse(resolved);
      if (normalizeForCompare(resolved) === normalizeForCompare(parsed.root)) {
        throw new PolicyError(`Refusing to delete filesystem root "${resolved}".`);
      }
      if (normalizeForCompare(resolved) === normalizeForCompare(os.homedir())) {
        throw new PolicyError(`Refusing to delete user home directory "${resolved}".`);
      }
    }

    return resolved;
  }

  assertCommandAllowed(command: string): void {
    if (this.config.security.profile === "read-only") {
      throw new PolicyError(`Shell execution is blocked because security.profile is "read-only".`);
    }
    if (!this.config.security.blockDangerousCommands) {
      return;
    }
    for (const rule of DEFAULT_DANGEROUS_COMMAND_PATTERNS) {
      if (rule.regex.test(command)) {
        throw new PolicyError(`Blocked dangerous command (${rule.label}).`);
      }
    }
    for (const re of this.extraCommandRegexes) {
      if (re.test(command)) {
        throw new PolicyError(`Blocked command matching custom pattern: ${re.source}`);
      }
    }
  }
}
