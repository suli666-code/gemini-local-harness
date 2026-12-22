import { describe, it, after } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { createDefaultConfig, resolveRuntimePaths } from "../src/config.js";
import { startHarnessHttpServer, RunningHarnessServer } from "../src/httpServer.js";
import { readRecentAuditEntries } from "../src/security/audit.js";

const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "gemini-harness-oauth-"));

function pkcePair(): { verifier: string; challenge: string } {
  const verifier = crypto.randomBytes(32).toString("base64url");
  const challenge = crypto.createHash("sha256").update(verifier).digest("base64url");
  return { verifier, challenge };
}

function extractHidden(html: string, name: string): string {
  const re = new RegExp(`name="${name}" value="([^"]*)"`);
  const match = html.match(re);
  assert.ok(match, `Missing hidden field ${name}`);
  return match[1]!;
}

describe("OAuth 2.1 + Streamable HTTP MCP end-to-end", () => {
  let running: RunningHarnessServer | undefined;
  const testPassphrase = "SuperSecretTestPassword!2026";
  const paths = resolveRuntimePaths(tmpRoot);

  after(async () => {
    if (running) await running.close();
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  });

  it("enforces auth, DCR allowlist, PKCE consent, MCP tool calls, refresh rotation, revocation, and pairing PIN", async () => {
    const cfg = createDefaultConfig();
    cfg.server.port = 0;
    cfg.server.publicBaseUrl = "";
    running = await startHarnessHttpServer({ config: cfg, paths, echoAuditToConsole: false });
    running.store.setAdminPassphrase(testPassphrase);

    const base = running.baseUrl;
    const mcpUrl = `${base}/mcp`;

    // 1. Unauthenticated /mcp returns 401 with WWW-Authenticate + CORS expose headers
    const preflight = await fetch(mcpUrl, { method: "OPTIONS" });
    assert.equal(preflight.status, 204);
    assert.equal(preflight.headers.get("access-control-allow-origin"), "*");
    const exposeHeaders = (preflight.headers.get("access-control-expose-headers") ?? "").toLowerCase();
    assert.match(exposeHeaders, /www-authenticate/);
    assert.match(exposeHeaders, /mcp-session-id/);

    const unauth = await fetch(mcpUrl, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }),
    });
    assert.equal(unauth.status, 401);
    const wwwAuth = unauth.headers.get("www-authenticate") ?? "";
    assert.match(wwwAuth, /resource_metadata=/i);

    // 2. .well-known metadata discovery (path-specific, root fallback, AS metadata, and OIDC discovery)
    const prmPath = await fetch(`${base}/.well-known/oauth-protected-resource/mcp`);
    assert.equal(prmPath.status, 200);
    const prmRoot = await fetch(`${base}/.well-known/oauth-protected-resource`);
    assert.equal(prmRoot.status, 200);
    assert.equal(prmRoot.headers.get("access-control-allow-origin"), "*");
    const asMeta = await fetch(`${base}/.well-known/oauth-authorization-server`);
    assert.equal(asMeta.status, 200);
    const asJson = (await asMeta.json()) as { registration_endpoint?: string; token_endpoint?: string };
    assert.ok(asJson.registration_endpoint);
    assert.ok(asJson.token_endpoint);
    const oidcMeta = await fetch(`${base}/.well-known/openid-configuration`);
    assert.equal(oidcMeta.status, 200);
    const oidcJson = (await oidcMeta.json()) as { registration_endpoint?: string; token_endpoint?: string };
    assert.ok(oidcJson.registration_endpoint);
    assert.ok(oidcJson.token_endpoint);

    // 3. DCR rejects untrusted redirect_uri
    const badDcr = await fetch(`${base}/register`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        client_name: "Evil Client",
        redirect_uris: ["https://evil.example/cb"],
        token_endpoint_auth_method: "none",
      }),
    });
    assert.equal(badDcr.status, 400);

    // 3b. DCR accepts googleusercontent.com redirect URI
    const gucDcr = await fetch(`${base}/register`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        client_name: "Google Redirect Client",
        redirect_uris: ["https://oauth-redirect.googleusercontent.com/r/test"],
        token_endpoint_auth_method: "client_secret_post",
      }),
    });
    assert.equal(gucDcr.status, 201);

    // 4. DCR accepts Google redirect URI and loopback URI
    const googleDcr = await fetch(`${base}/register`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        client_name: "Gemini Connector",
        redirect_uris: [
          "https://vertexaisearch.cloud.google.com/oauth-redirect",
          "http://localhost:9999/callback",
        ],
        token_endpoint_auth_method: "client_secret_post",
      }),
    });
    assert.equal(googleDcr.status, 201);
    const clientInfo = (await googleDcr.json()) as { client_id: string; client_secret: string };
    assert.ok(clientInfo.client_id);
    assert.ok(clientInfo.client_secret);

    // 5. PKCE authorize -> wrong password fails (and lockout after 5 fails on spoofed XFF IP)
    const { verifier, challenge } = pkcePair();
    const authUrl = new URL(`${base}/authorize`);
    authUrl.searchParams.set("response_type", "code");
    authUrl.searchParams.set("client_id", clientInfo.client_id);
    authUrl.searchParams.set("redirect_uri", "http://localhost:9999/callback");
    authUrl.searchParams.set("code_challenge", challenge);
    authUrl.searchParams.set("code_challenge_method", "S256");
    authUrl.searchParams.set("state", "xyz-state");

    const consentPageRes = await fetch(authUrl);
    assert.equal(consentPageRes.status, 200);
    const csp = consentPageRes.headers.get("content-security-policy") ?? "";
    assert.match(csp, /form-action 'self' https:/);
    const html = await consentPageRes.text();
    const requestId = extractHidden(html, "request_id");
    const csrfToken = extractHidden(html, "csrf_token");

    for (let i = 1; i <= 5; i += 1) {
      const failRes = await fetch(`${base}/oauth/consent`, {
        method: "POST",
        headers: {
          "content-type": "application/x-www-form-urlencoded",
          "x-forwarded-for": "203.0.113.10",
        },
        body: new URLSearchParams({
          request_id: requestId,
          csrf_token: csrfToken,
          secret: "wrong-pass",
          decision: "approve",
        }),
        redirect: "manual",
      });
      assert.equal(failRes.status, i === 5 ? 429 : 401);
    }

    // 6. Approve with valid passphrase (different IP bucket)
    const okRes = await fetch(`${base}/oauth/consent`, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        "x-forwarded-for": "203.0.113.11",
      },
      body: new URLSearchParams({
        request_id: requestId,
        csrf_token: csrfToken,
        secret: testPassphrase,
        decision: "approve",
      }),
      redirect: "manual",
    });
    assert.equal(okRes.status, 302);
    const loc = new URL(okRes.headers.get("location")!);
    assert.equal(loc.searchParams.get("state"), "xyz-state");
    const code = loc.searchParams.get("code")!;
    assert.ok(code);

    // 7. Exchange code for access + refresh tokens
    const tokenRes = await fetch(`${base}/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code,
        code_verifier: verifier,
        client_id: clientInfo.client_id,
        client_secret: clientInfo.client_secret,
        redirect_uri: "http://localhost:9999/callback",
      }),
    });
    assert.equal(tokenRes.status, 200);
    const tokens = (await tokenRes.json()) as { access_token: string; refresh_token: string };
    assert.ok(tokens.access_token);
    assert.ok(tokens.refresh_token);

    // 8. Connect real MCP Client over Streamable HTTP with Bearer token
    const sampleFile = path.join(tmpRoot, "hello.txt");
    fs.writeFileSync(sampleFile, "streamable-ok\n", "utf8");

    const mcpClient = new Client({ name: "gemini-e2e-test", version: "1.0.0" });
    const transport = new StreamableHTTPClientTransport(new URL(mcpUrl), {
      requestInit: {
        headers: { Authorization: `Bearer ${tokens.access_token}` },
      },
    });
    await mcpClient.connect(transport);
    try {
      const toolsList = await mcpClient.listTools();
      assert.equal(toolsList.tools.length, 19);

      const readRes = await mcpClient.callTool({ name: "fs_read_file", arguments: { path: sampleFile } });
      const readText = ((readRes as { content?: Array<{ text?: string }> }).content ?? [])
        .map((c) => c.text ?? "")
        .join("");
      assert.match(readText, /streamable-ok/);

      const shellRes = await mcpClient.callTool({
        name: "shell_run",
        arguments: { command: "echo MCP_SHELL_OK", shell: "cmd", cwd: tmpRoot },
      });
      const shellText = ((shellRes as { content?: Array<{ text?: string }> }).content ?? [])
        .map((c) => c.text ?? "")
        .join("");
      assert.match(shellText, /MCP_SHELL_OK/);
    } finally {
      await mcpClient.close().catch(() => {});
    }

    // Verify audit log captured tool calls
    const recent = readRecentAuditEntries(paths.auditLogFile, 20);
    assert.ok(recent.some((e) => e.tool === "fs_read_file" && e.ok));
    assert.ok(recent.some((e) => e.tool === "shell_run" && e.ok));

    // 9. Refresh token rotation invalidates old refresh token
    const refreshRes = await fetch(`${base}/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "refresh_token",
        refresh_token: tokens.refresh_token,
        client_id: clientInfo.client_id,
        client_secret: clientInfo.client_secret,
      }),
    });
    assert.equal(refreshRes.status, 200);
    const rotated = (await refreshRes.json()) as { access_token: string; refresh_token: string };
    assert.notEqual(rotated.refresh_token, tokens.refresh_token);

    const reuseOldRefresh = await fetch(`${base}/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "refresh_token",
        refresh_token: tokens.refresh_token,
        client_id: clientInfo.client_id,
        client_secret: clientInfo.client_secret,
      }),
    });
    assert.equal(reuseOldRefresh.status, 400);

    // 10. Revoke rotated access token -> immediately returns 401 on /mcp
    const revokeRes = await fetch(`${base}/revoke`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        token: rotated.access_token,
        client_id: clientInfo.client_id,
        client_secret: clientInfo.client_secret,
      }),
    });
    assert.equal(revokeRes.status, 200);

    const afterRevoke = await fetch(mcpUrl, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${rotated.access_token}`,
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }),
    });
    assert.equal(afterRevoke.status, 401);

    // 11. One-time pairing PIN works once and fails on reuse
    const { pin } = running.store.createPairingPin(60_000);
    const p2 = pkcePair();
    const authUrl2 = new URL(`${base}/authorize`);
    authUrl2.searchParams.set("response_type", "code");
    authUrl2.searchParams.set("client_id", clientInfo.client_id);
    authUrl2.searchParams.set("redirect_uri", "http://localhost:9999/callback");
    authUrl2.searchParams.set("code_challenge", p2.challenge);
    authUrl2.searchParams.set("code_challenge_method", "S256");

    const consent2 = await (await fetch(authUrl2)).text();
    const reqId2 = extractHidden(consent2, "request_id");
    const csrf2 = extractHidden(consent2, "csrf_token");

    const pinOk = await fetch(`${base}/oauth/consent`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", "x-forwarded-for": "203.0.113.12" },
      body: new URLSearchParams({ request_id: reqId2, csrf_token: csrf2, secret: pin, decision: "approve" }),
      redirect: "manual",
    });
    assert.equal(pinOk.status, 302);

    const consent3 = await (await fetch(authUrl2)).text();
    const pinReuse = await fetch(`${base}/oauth/consent`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", "x-forwarded-for": "203.0.113.12" },
      body: new URLSearchParams({
        request_id: extractHidden(consent3, "request_id"),
        csrf_token: extractHidden(consent3, "csrf_token"),
        secret: pin,
        decision: "approve",
      }),
      redirect: "manual",
    });
    assert.equal(pinReuse.status, 401);
  });
});
