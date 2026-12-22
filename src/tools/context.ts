import type { McpServer, ToolCallback } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import { z, type ZodRawShape } from "zod";
import type { AppConfig, RuntimePaths, ToolGroup } from "../config.js";
import type { AuditLogger } from "../security/audit.js";
import type { PolicyEngine } from "../security/policy.js";
import type { ProcessManager } from "./processManager.js";

export interface ToolContext {
  config: AppConfig;
  paths: RuntimePaths;
  policy: PolicyEngine;
  audit: AuditLogger;
  processManager: ProcessManager;
}

export interface GuardedToolSpec<TShape extends ZodRawShape> {
  name: string;
  group: ToolGroup;
  title?: string;
  description: string;
  isMutating: boolean;
  inputSchema: TShape;
  annotations?: {
    readOnlyHint?: boolean;
    destructiveHint?: boolean;
    idempotentHint?: boolean;
    openWorldHint?: boolean;
  };
  handler: (args: z.output<z.ZodObject<TShape>>) => Promise<string | CallToolResult>;
}

export function textResult(text: string): CallToolResult {
  return { content: [{ type: "text", text }] };
}

export function errorResult(message: string): CallToolResult {
  return { isError: true, content: [{ type: "text", text: message }] };
}

export function registerGuardedTool<TShape extends ZodRawShape>(
  server: McpServer,
  ctx: ToolContext,
  spec: GuardedToolSpec<TShape>,
): boolean {
  if (!ctx.policy.isToolEnabled(spec.name, spec.group)) {
    return false;
  }

  const callback: ToolCallback<TShape> = (async (
    args: z.output<z.ZodObject<TShape>>,
    extra: { authInfo?: { clientId?: string } },
  ) => {
    const start = Date.now();
    const clientId = extra?.authInfo?.clientId;
    try {
      ctx.policy.assertToolAllowed(spec.name, spec.isMutating);
      const result = await spec.handler(args);
      ctx.audit.log({
        event: "tool.call",
        tool: spec.name,
        clientId,
        ok: true,
        durationMs: Date.now() - start,
        args: args as Record<string, unknown>,
      });
      return typeof result === "string" ? textResult(result) : result;
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      ctx.audit.log({
        event: "tool.call",
        tool: spec.name,
        clientId,
        ok: false,
        durationMs: Date.now() - start,
        args: args as Record<string, unknown>,
        error: message,
      });
      return errorResult(`Error in ${spec.name}: ${message}`);
    }
  }) as unknown as ToolCallback<TShape>;

  server.registerTool(
    spec.name,
    {
      title: spec.title,
      description: spec.description,
      inputSchema: spec.inputSchema,
      annotations: spec.annotations ?? {
        readOnlyHint: !spec.isMutating,
        destructiveHint: spec.isMutating,
      },
    },
    callback,
  );

  return true;
}
