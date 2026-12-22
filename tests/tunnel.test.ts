import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { ConfigSchema } from "../src/config.js";
import { parseTryCloudflareUrl } from "../src/tunnel/cloudflared.js";
import {
  buildNgrokEnv,
  normalizeNgrokDomain,
  parseNgrokPublicUrlFromApi,
  parseNgrokUrlFromLog,
} from "../src/tunnel/ngrok.js";

describe("Tunnel helpers and config", () => {
  it("extracts trycloudflare.com URLs from cloudflared log lines", () => {
    const sample = `
2026-12-22T10:50:00Z INF +--------------------------------------------------------------------------------------------+
2026-12-22T10:50:00Z INF |  Your quick Tunnel has been created! Visit it at (it may take some time to be reachable):  |
2026-12-22T10:50:00Z INF |  https://gentle-river-cloud-42.trycloudflare.com                                           |
2026-12-22T10:50:00Z INF +--------------------------------------------------------------------------------------------+
`;
    assert.equal(parseTryCloudflareUrl(sample), "https://gentle-river-cloud-42.trycloudflare.com");
    assert.equal(parseTryCloudflareUrl("no url here"), null);
  });

  it("normalizes ngrok domains and parses ngrok API/log output", () => {
    assert.equal(normalizeNgrokDomain("https://My-App.ngrok-free.app/mcp"), "my-app.ngrok-free.app");
    assert.equal(normalizeNgrokDomain("  demo.ngrok-free.dev/  "), "demo.ngrok-free.dev");

    const apiSample = JSON.stringify({
      tunnels: [
        { public_url: "http://demo.ngrok-free.app", proto: "http" },
        { public_url: "https://demo.ngrok-free.app/", proto: "https" },
      ],
    });
    assert.equal(parseNgrokPublicUrlFromApi(apiSample), "https://demo.ngrok-free.app");
    assert.equal(parseNgrokPublicUrlFromApi("not-json"), null);

    const logSample = `t=2026-12-22T10:55:00+0000 lvl=info msg="started tunnel" obj=tunnels name=command_line addr=http://localhost:3847 url=https://demo.ngrok-free.app`;
    assert.equal(parseNgrokUrlFromLog(logSample), "https://demo.ngrok-free.app");
    assert.equal(parseNgrokUrlFromLog("no url"), null);

    const cleaned = buildNgrokEnv(
      {
        PATH: "C:\\Windows",
        HTTP_PROXY: "http://127.0.0.1:10090",
        HTTPS_PROXY: "http://127.0.0.1:10090",
        http_proxy: "http://127.0.0.1:10090",
        https_proxy: "http://127.0.0.1:10090",
        ALL_PROXY: "socks5://127.0.0.1:10090",
        NO_PROXY: "localhost",
      },
      "tok_abc",
    );
    assert.equal(cleaned.PATH, "C:\\Windows");
    assert.equal(cleaned.NGROK_AUTHTOKEN, "tok_abc");
    assert.equal(cleaned.HTTP_PROXY, undefined);
    assert.equal(cleaned.HTTPS_PROXY, undefined);
    assert.equal(cleaned.http_proxy, undefined);
    assert.equal(cleaned.https_proxy, undefined);
    assert.equal(cleaned.ALL_PROXY, undefined);
    assert.equal(cleaned.NO_PROXY, undefined);
  });

  it("parses tunnelProvider options with backwards-compatible defaults", () => {
    const def = ConfigSchema.parse({});
    assert.equal(def.watcher.tunnelProvider, "tailscale");
    assert.equal(def.watcher.cloudflaredProtocol, "http2");
    assert.equal(def.watcher.cloudflaredTunnelToken, "");
    assert.equal(def.watcher.ngrokDomain, "");

    const ngrok = ConfigSchema.parse({
      watcher: { tunnelProvider: "ngrok", ngrokDomain: "demo.ngrok-free.app" },
    });
    assert.equal(ngrok.watcher.tunnelProvider, "ngrok");
    assert.equal(ngrok.watcher.ngrokDomain, "demo.ngrok-free.app");

    const quick = ConfigSchema.parse({
      watcher: { tunnelProvider: "cloudflared-quick", cloudflaredProtocol: "http2" },
    });
    assert.equal(quick.watcher.tunnelProvider, "cloudflared-quick");

    const named = ConfigSchema.parse({
      watcher: { tunnelProvider: "cloudflared-named", cloudflaredTunnelToken: "tok_123" },
    });
    assert.equal(named.watcher.tunnelProvider, "cloudflared-named");
    assert.equal(named.watcher.cloudflaredTunnelToken, "tok_123");
  });
});
