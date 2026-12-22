import crypto from "node:crypto";

export interface StoredSecretHash {
  algorithm: "scrypt";
  salt: string;
  hash: string;
  updatedAt: string;
}

const SCRYPT_KEYLEN = 64;

export function hashSecret(secret: string): StoredSecretHash {
  const salt = crypto.randomBytes(16).toString("base64url");
  const derived = crypto.scryptSync(secret, salt, SCRYPT_KEYLEN);
  return {
    algorithm: "scrypt",
    salt,
    hash: derived.toString("base64url"),
    updatedAt: new Date().toISOString(),
  };
}

export function verifySecret(secret: string, stored: StoredSecretHash): boolean {
  if (!secret || stored.algorithm !== "scrypt" || !stored.salt || !stored.hash) {
    return false;
  }
  const expected = Buffer.from(stored.hash, "base64url");
  const actual = crypto.scryptSync(secret, stored.salt, expected.length);
  if (actual.length !== expected.length) {
    return false;
  }
  return crypto.timingSafeEqual(actual, expected);
}

export function sha256Hex(value: string): string {
  return crypto.createHash("sha256").update(value, "utf8").digest("hex");
}

export function randomToken(bytes = 32): string {
  return crypto.randomBytes(bytes).toString("base64url");
}

export function generatePairingPin(): string {
  return String(crypto.randomInt(0, 1_000_000)).padStart(6, "0");
}

export function constantTimeEqualString(a: string, b: string): boolean {
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) {
    return false;
  }
  return crypto.timingSafeEqual(bufA, bufB);
}
