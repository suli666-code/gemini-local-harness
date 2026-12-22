import path from "node:path";
import { fileURLToPath } from "node:url";
import { loadConfig, resolveRuntimePaths } from "./config.js";
import { startHarnessHttpServer } from "./httpServer.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const projectRoot = path.resolve(__dirname, "..");

async function main(): Promise<void> {
  const config = loadConfig(projectRoot);
  const paths = resolveRuntimePaths(projectRoot);
  const echoAudit = process.env.QUIET_AUDIT !== "1";
  const shutdownToken = process.env.INTERNAL_SHUTDOWN_TOKEN || undefined;

  let shuttingDown = false;
  let running: Awaited<ReturnType<typeof startHarnessHttpServer>> | undefined;

  const triggerShutdown = () => {
    if (shuttingDown) return;
    shuttingDown = true;
    console.log("[gemini-harness] Shutting down...");
    if (running) {
      void running.close().finally(() => process.exit(0));
    } else {
      process.exit(0);
    }
  };

  process.on("SIGINT", triggerShutdown);
  process.on("SIGTERM", triggerShutdown);

  running = await startHarnessHttpServer({
    config,
    paths,
    echoAuditToConsole: echoAudit,
    shutdownToken,
    onShutdownRequested: triggerShutdown,
  });

  console.log(`[gemini-harness] Listening on http://${config.server.host}:${running.port}`);
  console.log(`[gemini-harness] MCP endpoint: ${running.resourceServerUrl.href}`);
  console.log(`[gemini-harness] Profile: ${config.security.profile} | Groups: ${config.tools.enabledGroups.join(", ")}`);
  if (!running.store.hasAdminPassphrase()) {
    console.warn("[gemini-harness] WARNING: Admin passphrase not set yet. Run scripts\\setup.cmd first.");
  }
}

main().catch((err) => {
  console.error("[gemini-harness] Fatal error:", err);
  process.exit(1);
});
