import fs from "node:fs";
import path from "node:path";

export interface AuditEntry {
  ts: string;
  event: string;
  tool?: string;
  clientId?: string;
  ok: boolean;
  durationMs?: number;
  args?: Record<string, unknown>;
  error?: string;
  meta?: Record<string, unknown>;
}

const SENSITIVE_KEY_REGEX = /(password|passphrase|secret|token|authorization|cookie|pin|api[_-]?key|header)/i;

function sanitizeValue(value: unknown, depth = 0): unknown {
  if (depth > 3) return "[truncated-depth]";
  if (value === null || value === undefined) return value;
  if (typeof value === "string") {
    return value.length > 240 ? `${value.slice(0, 240)}...(${value.length} chars)` : value;
  }
  if (typeof value === "number" || typeof value === "boolean") return value;
  if (Array.isArray(value)) {
    const slice = value.slice(0, 12).map((item) => sanitizeValue(item, depth + 1));
    if (value.length > 12) slice.push(`...(${value.length - 12} more)`);
    return slice;
  }
  if (typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (SENSITIVE_KEY_REGEX.test(k)) {
        out[k] = "[REDACTED]";
      } else {
        out[k] = sanitizeValue(v, depth + 1);
      }
    }
    return out;
  }
  return String(value);
}

export class AuditLogger {
  constructor(
    private readonly logFilePath: string,
    private readonly echoToConsole = false,
  ) {}

  log(entry: Omit<AuditEntry, "ts">): void {
    const full: AuditEntry = {
      ts: new Date().toISOString(),
      ...entry,
      args: entry.args ? (sanitizeValue(entry.args) as Record<string, unknown>) : undefined,
      meta: entry.meta ? (sanitizeValue(entry.meta) as Record<string, unknown>) : undefined,
      error: entry.error ? String(entry.error).slice(0, 500) : undefined,
    };

    try {
      fs.mkdirSync(path.dirname(this.logFilePath), { recursive: true });
      fs.appendFileSync(this.logFilePath, `${JSON.stringify(full)}\n`, "utf8");
    } catch {
      // Never fail tool execution due to audit log write errors.
    }

    if (this.echoToConsole) {
      const status = full.ok ? "OK" : "ERR";
      const dur = full.durationMs !== undefined ? ` ${full.durationMs}ms` : "";
      const label = full.tool ? `tool:${full.tool}` : full.event;
      const errSuffix = full.error ? ` | ${full.error}` : "";
      console.log(`[audit] ${full.ts} ${status} ${label}${dur}${errSuffix}`);
    }
  }
}

export function readRecentAuditEntries(logFilePath: string, limit = 10): AuditEntry[] {
  if (!fs.existsSync(logFilePath)) return [];
  const raw = fs.readFileSync(logFilePath, "utf8");
  const lines = raw.split(/\r?\n/).filter((l) => l.trim().length > 0);
  return lines
    .slice(-limit)
    .map((line) => {
      try {
        return JSON.parse(line) as AuditEntry;
      } catch {
        return null;
      }
    })
    .filter((item): item is AuditEntry => item !== null);
}
