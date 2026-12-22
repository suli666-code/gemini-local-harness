import fs from "node:fs";
import path from "node:path";
import type { OAuthClientInformationFull } from "@modelcontextprotocol/sdk/shared/auth.js";
import type { AppConfig, RuntimePaths } from "../config.js";
import {
  StoredSecretHash,
  constantTimeEqualString,
  generatePairingPin,
  hashSecret,
  sha256Hex,
  verifySecret,
} from "./crypto.js";

export interface StoredAccessToken {
  tokenHash: string;
  clientId: string;
  scopes: string[];
  resource?: string;
  expiresAt: number; // unix seconds
  createdAt: number; // unix seconds
}

export interface StoredRefreshToken {
  tokenHash: string;
  clientId: string;
  scopes: string[];
  resource?: string;
  expiresAt: number; // unix seconds
  createdAt: number; // unix seconds
}

export interface OAuthStoreData {
  version: 1;
  clients: Record<string, OAuthClientInformationFull>;
  accessTokens: Record<string, StoredAccessToken>;
  refreshTokens: Record<string, StoredRefreshToken>;
}

interface StoredPairingPin {
  pinHash: string;
  expiresAt: number; // unix ms
  createdAt: string;
}

function emptyStore(): OAuthStoreData {
  return {
    version: 1,
    clients: {},
    accessTokens: {},
    refreshTokens: {},
  };
}

function atomicWriteJson(filePath: string, data: unknown): void {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const tmpPath = `${filePath}.${process.pid}.${Date.now()}.tmp`;
  fs.writeFileSync(tmpPath, JSON.stringify(data, null, 2), "utf8");
  fs.renameSync(tmpPath, filePath);
}

export function validateRedirectUri(uri: string, authConfig: AppConfig["auth"]): boolean {
  let parsed: URL;
  try {
    parsed = new URL(uri);
  } catch {
    return false;
  }

  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    return false;
  }

  // Only loopback hosts may use plain HTTP.
  const isLoopback = parsed.hostname === "localhost" || parsed.hostname === "127.0.0.1";
  if (parsed.protocol === "http:" && !isLoopback) {
    return false;
  }

  if (authConfig.allowedRedirectUriPrefixes.some((prefix) => uri.startsWith(prefix))) {
    return true;
  }

  if (parsed.protocol === "https:") {
    const host = parsed.hostname.toLowerCase();
    for (const domain of authConfig.allowedRedirectDomains) {
      const normalized = domain.toLowerCase();
      if (normalized.startsWith(".")) {
        if (host.endsWith(normalized) || host === normalized.slice(1)) {
          return true;
        }
      } else if (host === normalized) {
        return true;
      }
    }
  }

  return false;
}

export class OAuthStore {
  private data: OAuthStoreData;

  constructor(
    private readonly paths: RuntimePaths,
    private readonly config: AppConfig,
  ) {
    this.data = this.load();
    this.pruneExpired();
  }

  private load(): OAuthStoreData {
    if (!fs.existsSync(this.paths.oauthStoreFile)) {
      return emptyStore();
    }
    try {
      const parsed = JSON.parse(fs.readFileSync(this.paths.oauthStoreFile, "utf8")) as Partial<OAuthStoreData>;
      return {
        version: 1,
        clients: parsed.clients ?? {},
        accessTokens: parsed.accessTokens ?? {},
        refreshTokens: parsed.refreshTokens ?? {},
      };
    } catch {
      return emptyStore();
    }
  }

  private save(): void {
    atomicWriteJson(this.paths.oauthStoreFile, this.data);
  }

  pruneExpired(): void {
    const now = Math.floor(Date.now() / 1000);
    let dirty = false;
    for (const [hash, rec] of Object.entries(this.data.accessTokens)) {
      if (rec.expiresAt <= now) {
        delete this.data.accessTokens[hash];
        dirty = true;
      }
    }
    for (const [hash, rec] of Object.entries(this.data.refreshTokens)) {
      if (rec.expiresAt <= now) {
        delete this.data.refreshTokens[hash];
        dirty = true;
      }
    }
    if (dirty) {
      this.save();
    }
  }

  getClient(clientId: string): OAuthClientInformationFull | undefined {
    const staticClient = this.config.auth.staticClients.find((c) => c.client_id === clientId);
    if (staticClient) {
      return {
        client_id: staticClient.client_id,
        client_secret: staticClient.client_secret,
        client_name: staticClient.client_name ?? staticClient.client_id,
        redirect_uris: staticClient.redirect_uris,
        token_endpoint_auth_method: staticClient.token_endpoint_auth_method ?? (staticClient.client_secret ? "client_secret_post" : "none"),
        grant_types: ["authorization_code", "refresh_token"],
        response_types: ["code"],
      };
    }
    return this.data.clients[clientId];
  }

  saveClient(client: OAuthClientInformationFull): OAuthClientInformationFull {
    this.data.clients[client.client_id] = client;
    this.save();
    return client;
  }

  saveAccessToken(rawToken: string, record: Omit<StoredAccessToken, "tokenHash">): void {
    const tokenHash = sha256Hex(rawToken);
    this.data.accessTokens[tokenHash] = { tokenHash, ...record };
    this.save();
  }

  getAccessToken(rawToken: string): StoredAccessToken | undefined {
    const tokenHash = sha256Hex(rawToken);
    const rec = this.data.accessTokens[tokenHash];
    if (!rec) return undefined;
    if (rec.expiresAt <= Math.floor(Date.now() / 1000)) {
      delete this.data.accessTokens[tokenHash];
      this.save();
      return undefined;
    }
    return rec;
  }

  saveRefreshToken(rawToken: string, record: Omit<StoredRefreshToken, "tokenHash">): void {
    const tokenHash = sha256Hex(rawToken);
    this.data.refreshTokens[tokenHash] = { tokenHash, ...record };
    this.save();
  }

  consumeRefreshToken(rawToken: string, clientId: string): StoredRefreshToken | undefined {
    const tokenHash = sha256Hex(rawToken);
    const rec = this.data.refreshTokens[tokenHash];
    if (!rec) return undefined;
    if (rec.clientId !== clientId) return undefined;
    delete this.data.refreshTokens[tokenHash];
    this.save();
    if (rec.expiresAt <= Math.floor(Date.now() / 1000)) {
      return undefined;
    }
    return rec;
  }

  revokeToken(rawToken: string, clientId: string): void {
    const tokenHash = sha256Hex(rawToken);
    let dirty = false;
    const access = this.data.accessTokens[tokenHash];
    if (access && access.clientId === clientId) {
      delete this.data.accessTokens[tokenHash];
      dirty = true;
    }
    const refresh = this.data.refreshTokens[tokenHash];
    if (refresh && refresh.clientId === clientId) {
      delete this.data.refreshTokens[tokenHash];
      dirty = true;
    }
    if (dirty) {
      this.save();
    }
  }

  revokeAllTokens(): { accessTokensRemoved: number; refreshTokensRemoved: number } {
    const accessTokensRemoved = Object.keys(this.data.accessTokens).length;
    const refreshTokensRemoved = Object.keys(this.data.refreshTokens).length;
    this.data.accessTokens = {};
    this.data.refreshTokens = {};
    this.save();
    return { accessTokensRemoved, refreshTokensRemoved };
  }

  hasAdminPassphrase(): boolean {
    return fs.existsSync(this.paths.authSecretFile);
  }

  setAdminPassphrase(passphrase: string): void {
    const stored = hashSecret(passphrase);
    atomicWriteJson(this.paths.authSecretFile, stored);
  }

  verifyAdminPassphrase(passphrase: string): boolean {
    if (!passphrase || !fs.existsSync(this.paths.authSecretFile)) {
      return false;
    }
    try {
      const stored = JSON.parse(fs.readFileSync(this.paths.authSecretFile, "utf8")) as StoredSecretHash;
      return verifySecret(passphrase, stored);
    } catch {
      return false;
    }
  }

  createPairingPin(ttlMs = 5 * 60 * 1000): { pin: string; expiresAt: string } {
    const pin = generatePairingPin();
    const expiresAtMs = Date.now() + ttlMs;
    const record: StoredPairingPin = {
      pinHash: sha256Hex(pin),
      expiresAt: expiresAtMs,
      createdAt: new Date().toISOString(),
    };
    atomicWriteJson(this.paths.pairingPinFile, record);
    return { pin, expiresAt: new Date(expiresAtMs).toISOString() };
  }

  consumePairingPin(candidate: string): boolean {
    const trimmed = candidate.trim();
    if (!/^\d{6}$/.test(trimmed)) return false;
    if (!fs.existsSync(this.paths.pairingPinFile)) return false;
    try {
      const record = JSON.parse(fs.readFileSync(this.paths.pairingPinFile, "utf8")) as StoredPairingPin;
      if (record.expiresAt <= Date.now()) {
        fs.rmSync(this.paths.pairingPinFile, { force: true });
        return false;
      }
      const match = constantTimeEqualString(sha256Hex(trimmed), record.pinHash);
      if (match) {
        fs.rmSync(this.paths.pairingPinFile, { force: true });
        return true;
      }
      return false;
    } catch {
      return false;
    }
  }

  getStats(): { clients: number; activeAccessTokens: number; activeRefreshTokens: number } {
    this.pruneExpired();
    return {
      clients: Object.keys(this.data.clients).length + this.config.auth.staticClients.length,
      activeAccessTokens: Object.keys(this.data.accessTokens).length,
      activeRefreshTokens: Object.keys(this.data.refreshTokens).length,
    };
  }
}
