import type { Request, Response } from "express";
import type { OAuthRegisteredClientsStore } from "@modelcontextprotocol/sdk/server/auth/clients.js";
import type { AuthorizationParams, OAuthServerProvider } from "@modelcontextprotocol/sdk/server/auth/provider.js";
import type { AuthInfo } from "@modelcontextprotocol/sdk/server/auth/types.js";
import {
  InvalidClientMetadataError,
  InvalidGrantError,
  InvalidRequestError,
  InvalidTokenError,
} from "@modelcontextprotocol/sdk/server/auth/errors.js";
import type {
  OAuthClientInformationFull,
  OAuthTokenRevocationRequest,
  OAuthTokens,
} from "@modelcontextprotocol/sdk/shared/auth.js";
import type { AppConfig } from "../config.js";
import type { AuditLogger } from "../security/audit.js";
import { constantTimeEqualString, randomToken } from "./crypto.js";
import { OAuthStore, validateRedirectUri } from "./store.js";

interface PendingAuthorization {
  requestId: string;
  csrfToken: string;
  clientId: string;
  clientName: string;
  redirectUri: string;
  state?: string;
  scopes: string[];
  codeChallenge: string;
  resource?: string;
  expiresAt: number; // unix ms
}

interface IssuedAuthCode {
  code: string;
  clientId: string;
  redirectUri: string;
  scopes: string[];
  codeChallenge: string;
  resource?: string;
  expiresAt: number; // unix ms
}

interface AttemptBucket {
  failures: number[];
  lockedUntil: number;
}

const PENDING_TTL_MS = 5 * 60 * 1000;
const AUTH_CODE_TTL_MS = 2 * 60 * 1000;
const RATE_LIMIT_WINDOW_MS = 10 * 60 * 1000;
const RATE_LIMIT_MAX_FAILURES = 5;

function escapeHtml(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function renderConsentPage(opts: {
  requestId: string;
  csrfToken: string;
  clientName: string;
  redirectUri: string;
  scopes: string[];
  errorMessage?: string;
  hasPassphrase: boolean;
}): string {
  const scopeText = opts.scopes.length > 0 ? opts.scopes.join(", ") : "mcp:tools";
  const errHtml = opts.errorMessage
    ? `<div class="err">${escapeHtml(opts.errorMessage)}</div>`
    : "";
  const hint = opts.hasPassphrase
    ? "请输入本机设置的管理员口令，或使用 scripts\\pair.cmd 生成的 6 位一次性配对码。"
    : "尚未设置管理员口令。请先运行 scripts\\setup.cmd 设置口令，或运行 scripts\\pair.cmd 生成 6 位一次性配对码。";

  return `<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Gemini Local Harness 授权确认</title>
  <style>
    :root { color-scheme: dark; }
    body {
      margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      background: #0f1115; color: #e6e8ee; display: flex; min-height: 100vh;
      align-items: center; justify-content: center; padding: 20px; box-sizing: border-box;
    }
    .card {
      width: 100%; max-width: 440px; background: #171a21; border: 1px solid #2a2f3a;
      border-radius: 12px; padding: 24px; box-shadow: 0 12px 32px rgba(0,0,0,.45);
    }
    h1 { font-size: 18px; margin: 0 0 8px; }
    p.sub { font-size: 13px; color: #9aa3b2; margin: 0 0 16px; line-height: 1.5; }
    .meta {
      background: #101319; border: 1px solid #252a35; border-radius: 8px;
      padding: 12px; font-size: 12px; margin-bottom: 16px; word-break: break-all;
    }
    .meta div { margin-bottom: 6px; }
    .meta div:last-child { margin-bottom: 0; }
    .label { color: #8c95a6; }
    label { display: block; font-size: 13px; margin-bottom: 6px; color: #cbd2df; }
    input[type="password"] {
      width: 100%; box-sizing: border-box; padding: 10px 12px; border-radius: 8px;
      border: 1px solid #353b48; background: #0f1115; color: #fff; font-size: 14px;
    }
    input[type="password"]:focus { outline: none; border-color: #5b8cff; }
    .actions { display: flex; gap: 10px; margin-top: 16px; }
    button {
      flex: 1; padding: 10px 12px; border-radius: 8px; border: 0; cursor: pointer;
      font-size: 14px; font-weight: 600;
    }
    .approve { background: #3b82f6; color: #fff; }
    .approve:hover { background: #2563eb; }
    .deny { background: #2a2f3a; color: #d5dae3; }
    .deny:hover { background: #363d4b; }
    .err {
      background: rgba(239,68,68,.12); border: 1px solid rgba(239,68,68,.45);
      color: #fca5a5; padding: 10px 12px; border-radius: 8px; font-size: 13px;
      margin-bottom: 14px;
    }
    .hint { font-size: 12px; color: #8c95a6; margin-top: 10px; line-height: 1.5; }
  </style>
</head>
<body>
  <div class="card">
    <h1>授权接入本地 Gemini Harness</h1>
    <p class="sub">该请求正在申请访问你本机的 MCP 工具（文件、Shell、Git、网络诊断）。仅在你本人发起连接时批准。</p>
    <div class="meta">
      <div><span class="label">客户端：</span>${escapeHtml(opts.clientName)}</div>
      <div><span class="label">回调地址：</span>${escapeHtml(opts.redirectUri)}</div>
      <div><span class="label">权限范围：</span>${escapeHtml(scopeText)}</div>
    </div>
    ${errHtml}
    <form method="POST" action="/oauth/consent" autocomplete="off">
      <input type="hidden" name="request_id" value="${escapeHtml(opts.requestId)}" />
      <input type="hidden" name="csrf_token" value="${escapeHtml(opts.csrfToken)}" />
      <label for="secret">管理员口令 或 6 位一次性配对码</label>
      <input id="secret" name="secret" type="password" placeholder="输入口令或 6 位 PIN" autofocus />
      <div class="actions">
        <button class="deny" type="submit" name="decision" value="deny">拒绝</button>
        <button class="approve" type="submit" name="decision" value="approve">批准授权</button>
      </div>
      <div class="hint">${escapeHtml(hint)}</div>
    </form>
  </div>
</body>
</html>`;
}

export class LocalOAuthProvider implements OAuthServerProvider {
  private readonly pendingAuth = new Map<string, PendingAuthorization>();
  private readonly authCodes = new Map<string, IssuedAuthCode>();
  private readonly failedAttempts = new Map<string, AttemptBucket>();

  readonly clientsStore: OAuthRegisteredClientsStore;

  constructor(
    private readonly store: OAuthStore,
    private readonly config: AppConfig,
    private readonly audit: AuditLogger,
  ) {
    this.clientsStore = {
      getClient: (clientId: string) => this.store.getClient(clientId),
      registerClient: (client) => {
        if (!client.redirect_uris || client.redirect_uris.length === 0) {
          throw new InvalidClientMetadataError("redirect_uris must contain at least one URI.");
        }
        for (const uri of client.redirect_uris) {
          if (!validateRedirectUri(uri, this.config.auth)) {
            this.audit.log({
              event: "oauth.register_denied",
              ok: false,
              meta: { clientName: client.client_name, redirectUri: uri },
              error: "redirect_uri not in allowlist",
            });
            throw new InvalidClientMetadataError(
              `Disallowed redirect_uri: ${uri}. Update auth.allowedRedirectUriPrefixes or allowedRedirectDomains in config.json if trusted.`,
            );
          }
        }
        const saved = this.store.saveClient(client as OAuthClientInformationFull);
        this.audit.log({
          event: "oauth.register",
          clientId: saved.client_id,
          ok: true,
          meta: { clientName: saved.client_name, redirectUris: saved.redirect_uris },
        });
        return saved;
      },
    };
  }

  private pruneEphemeral(): void {
    const now = Date.now();
    for (const [id, item] of this.pendingAuth.entries()) {
      if (item.expiresAt <= now) this.pendingAuth.delete(id);
    }
    for (const [code, item] of this.authCodes.entries()) {
      if (item.expiresAt <= now) this.authCodes.delete(code);
    }
  }

  private getClientKey(req: Request): string {
    return req.ip || req.socket.remoteAddress || "unknown";
  }

  private isLockedOut(key: string): number {
    const bucket = this.failedAttempts.get(key);
    if (!bucket) return 0;
    const now = Date.now();
    if (bucket.lockedUntil > now) {
      return Math.ceil((bucket.lockedUntil - now) / 1000);
    }
    return 0;
  }

  private recordFailure(key: string): boolean {
    const now = Date.now();
    const bucket = this.failedAttempts.get(key) ?? { failures: [], lockedUntil: 0 };
    bucket.failures = bucket.failures.filter((ts) => now - ts < RATE_LIMIT_WINDOW_MS);
    bucket.failures.push(now);
    if (bucket.failures.length >= RATE_LIMIT_MAX_FAILURES) {
      bucket.lockedUntil = now + RATE_LIMIT_WINDOW_MS;
      bucket.failures = [];
      this.failedAttempts.set(key, bucket);
      return true;
    }
    this.failedAttempts.set(key, bucket);
    return false;
  }

  private sendConsentHtml(res: Response, status: number, html: string): void {
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("Pragma", "no-cache");
    res.setHeader("X-Frame-Options", "DENY");
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader(
      "Content-Security-Policy",
      "default-src 'none'; style-src 'unsafe-inline'; form-action 'self' https: http://localhost:* http://127.0.0.1:*; frame-ancestors 'none'; base-uri 'none'",
    );
    res.status(status).type("html").send(html);
  }

  async authorize(
    client: OAuthClientInformationFull,
    params: AuthorizationParams,
    res: Response,
  ): Promise<void> {
    this.pruneEphemeral();

    if (!validateRedirectUri(params.redirectUri, this.config.auth)) {
      throw new InvalidRequestError("Disallowed redirect_uri.");
    }
    if (!params.codeChallenge) {
      throw new InvalidRequestError("PKCE code_challenge is required.");
    }

    const requestId = randomToken(24);
    const csrfToken = randomToken(24);
    const scopes = params.scopes && params.scopes.length > 0 ? params.scopes : ["mcp:tools"];

    const pending: PendingAuthorization = {
      requestId,
      csrfToken,
      clientId: client.client_id,
      clientName: client.client_name ?? client.client_id,
      redirectUri: params.redirectUri,
      state: params.state,
      scopes,
      codeChallenge: params.codeChallenge,
      resource: params.resource?.href,
      expiresAt: Date.now() + PENDING_TTL_MS,
    };
    this.pendingAuth.set(requestId, pending);

    this.sendConsentHtml(
      res,
      200,
      renderConsentPage({
        requestId: pending.requestId,
        csrfToken: pending.csrfToken,
        clientName: pending.clientName,
        redirectUri: pending.redirectUri,
        scopes: pending.scopes,
        hasPassphrase: this.store.hasAdminPassphrase(),
      }),
    );
  }

  handleConsentSubmit(req: Request, res: Response): void {
    this.pruneEphemeral();
    const body = (req.body ?? {}) as Record<string, unknown>;
    const requestId = typeof body.request_id === "string" ? body.request_id : "";
    const csrfToken = typeof body.csrf_token === "string" ? body.csrf_token : "";
    const decision = typeof body.decision === "string" ? body.decision : "";
    const secret = typeof body.secret === "string" ? body.secret : "";

    const pending = this.pendingAuth.get(requestId);
    if (!pending) {
      this.sendConsentHtml(
        res,
        400,
        renderConsentPage({
          requestId: "",
          csrfToken: "",
          clientName: "-",
          redirectUri: "-",
          scopes: [],
          hasPassphrase: this.store.hasAdminPassphrase(),
          errorMessage: "授权请求已过期或不存在，请从 Gemini 重新发起连接。",
        }),
      );
      return;
    }

    if (!csrfToken || !constantTimeEqualString(csrfToken, pending.csrfToken)) {
      res.status(403).type("text").send("Invalid CSRF token.");
      return;
    }

    if (decision === "deny") {
      this.pendingAuth.delete(requestId);
      const target = new URL(pending.redirectUri);
      target.searchParams.set("error", "access_denied");
      if (pending.state) target.searchParams.set("state", pending.state);
      this.audit.log({
        event: "oauth.authorize_denied",
        clientId: pending.clientId,
        ok: true,
      });
      res.redirect(302, target.toString());
      return;
    }

    const clientKey = this.getClientKey(req);
    const lockRemaining = this.isLockedOut(clientKey);
    if (lockRemaining > 0) {
      this.sendConsentHtml(
        res,
        429,
        renderConsentPage({
          requestId: pending.requestId,
          csrfToken: pending.csrfToken,
          clientName: pending.clientName,
          redirectUri: pending.redirectUri,
          scopes: pending.scopes,
          hasPassphrase: this.store.hasAdminPassphrase(),
          errorMessage: `失败次数过多，请等待 ${lockRemaining} 秒后再试。`,
        }),
      );
      return;
    }

    const validPassphrase = this.store.verifyAdminPassphrase(secret);
    const validPin = !validPassphrase && this.store.consumePairingPin(secret);

    if (!validPassphrase && !validPin) {
      const locked = this.recordFailure(clientKey);
      this.audit.log({
        event: "oauth.consent_failed",
        clientId: pending.clientId,
        ok: false,
        meta: { clientKey, locked },
      });
      this.sendConsentHtml(
        res,
        locked ? 429 : 401,
        renderConsentPage({
          requestId: pending.requestId,
          csrfToken: pending.csrfToken,
          clientName: pending.clientName,
          redirectUri: pending.redirectUri,
          scopes: pending.scopes,
          hasPassphrase: this.store.hasAdminPassphrase(),
          errorMessage: locked
            ? "口令或配对码错误次数过多，已锁定 10 分钟。"
            : "口令或 6 位配对码不正确，请重试。",
        }),
      );
      return;
    }

    // Success: clear failure bucket & consume pending request.
    this.failedAttempts.delete(clientKey);
    this.pendingAuth.delete(requestId);

    const code = randomToken(32);
    this.authCodes.set(code, {
      code,
      clientId: pending.clientId,
      redirectUri: pending.redirectUri,
      scopes: pending.scopes,
      codeChallenge: pending.codeChallenge,
      resource: pending.resource,
      expiresAt: Date.now() + AUTH_CODE_TTL_MS,
    });

    this.audit.log({
      event: "oauth.authorize_approved",
      clientId: pending.clientId,
      ok: true,
      meta: { method: validPin ? "pairing-pin" : "passphrase", scopes: pending.scopes },
    });

    const target = new URL(pending.redirectUri);
    target.searchParams.set("code", code);
    if (pending.state) target.searchParams.set("state", pending.state);
    res.redirect(302, target.toString());
  }

  async challengeForAuthorizationCode(
    client: OAuthClientInformationFull,
    authorizationCode: string,
  ): Promise<string> {
    this.pruneEphemeral();
    const record = this.authCodes.get(authorizationCode);
    if (!record || record.clientId !== client.client_id) {
      throw new InvalidGrantError("Invalid or expired authorization code.");
    }
    return record.codeChallenge;
  }

  async exchangeAuthorizationCode(
    client: OAuthClientInformationFull,
    authorizationCode: string,
    _codeVerifier?: string,
    redirectUri?: string,
    resource?: URL,
  ): Promise<OAuthTokens> {
    this.pruneEphemeral();
    const record = this.authCodes.get(authorizationCode);
    if (!record || record.clientId !== client.client_id) {
      throw new InvalidGrantError("Invalid or expired authorization code.");
    }
    if (redirectUri && redirectUri !== record.redirectUri) {
      throw new InvalidGrantError("redirect_uri does not match authorization request.");
    }
    this.authCodes.delete(authorizationCode);

    const issued = this.issueTokens(
      client.client_id,
      record.scopes,
      resource?.href ?? record.resource,
    );
    this.audit.log({
      event: "oauth.token_issued",
      clientId: client.client_id,
      ok: true,
      meta: { grant: "authorization_code" },
    });
    return issued;
  }

  async exchangeRefreshToken(
    client: OAuthClientInformationFull,
    refreshToken: string,
    scopes?: string[],
    resource?: URL,
  ): Promise<OAuthTokens> {
    const existing = this.store.consumeRefreshToken(refreshToken, client.client_id);
    if (!existing) {
      this.audit.log({
        event: "oauth.refresh_failed",
        clientId: client.client_id,
        ok: false,
      });
      throw new InvalidGrantError("Invalid or expired refresh token.");
    }

    const effectiveScopes =
      scopes && scopes.length > 0
        ? scopes.filter((s) => existing.scopes.includes(s))
        : existing.scopes;

    const issued = this.issueTokens(
      client.client_id,
      effectiveScopes.length > 0 ? effectiveScopes : existing.scopes,
      resource?.href ?? existing.resource,
    );
    this.audit.log({
      event: "oauth.token_refreshed",
      clientId: client.client_id,
      ok: true,
    });
    return issued;
  }

  async verifyAccessToken(token: string): Promise<AuthInfo> {
    const rec = this.store.getAccessToken(token);
    if (!rec) {
      throw new InvalidTokenError("Access token is invalid, expired, or revoked.");
    }
    return {
      token,
      clientId: rec.clientId,
      scopes: rec.scopes,
      expiresAt: rec.expiresAt,
      resource: rec.resource ? new URL(rec.resource) : undefined,
    };
  }

  async revokeToken(
    client: OAuthClientInformationFull,
    request: OAuthTokenRevocationRequest,
  ): Promise<void> {
    this.store.revokeToken(request.token, client.client_id);
    this.audit.log({
      event: "oauth.token_revoked",
      clientId: client.client_id,
      ok: true,
    });
  }

  private issueTokens(clientId: string, scopes: string[], resource?: string): OAuthTokens {
    const now = Math.floor(Date.now() / 1000);
    const accessToken = randomToken(32);
    const refreshToken = randomToken(32);
    const accessTtl = this.config.auth.accessTokenTtlSeconds;
    const refreshTtl = this.config.auth.refreshTokenTtlSeconds;

    this.store.saveAccessToken(accessToken, {
      clientId,
      scopes,
      resource,
      createdAt: now,
      expiresAt: now + accessTtl,
    });
    this.store.saveRefreshToken(refreshToken, {
      clientId,
      scopes,
      resource,
      createdAt: now,
      expiresAt: now + refreshTtl,
    });

    return {
      access_token: accessToken,
      token_type: "Bearer",
      expires_in: accessTtl,
      refresh_token: refreshToken,
      scope: scopes.join(" "),
    };
  }
}
