import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { ToolContext } from "./tools/context.js";
import { registerFsTools } from "./tools/fs.js";
import { registerShellTools } from "./tools/shell.js";
import { registerGitTools } from "./tools/git.js";
import { registerNetTools } from "./tools/net.js";

export function createHarnessMcpServer(ctx: ToolContext): McpServer {
  const server = new McpServer(
    {
      name: "gemini-local-harness",
      version: "1.0.0",
    },
    {
      capabilities: {
        tools: {},
      },
    },
  );

  registerFsTools(server, ctx);
  registerShellTools(server, ctx);
  registerGitTools(server, ctx);
  registerNetTools(server, ctx);

  return server;
}
