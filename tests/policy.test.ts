import { describe, it, after } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createDefaultConfig, resolveRuntimePaths } from "../src/config.js";
import { PolicyEngine, PolicyError } from "../src/security/policy.js";

const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "gemini-harness-policy-"));
after(() => {
  fs.rmSync(tmpRoot, { recursive: true, force: true });
});

describe("PolicyEngine", () => {
  it("read-only profile blocks mutations and shell commands", () => {
    const cfg = createDefaultConfig();
    cfg.security.profile = "read-only";
    const paths = resolveRuntimePaths(path.join(tmpRoot, "ro"));
    const policy = new PolicyEngine(cfg, paths);

    assert.throws(() => policy.assertToolAllowed("fs_write_file", true), PolicyError);
    assert.doesNotThrow(() => policy.assertToolAllowed("fs_read_file", false));
    assert.throws(() => policy.assertPathAllowed(path.join(tmpRoot, "a.txt"), "write"), PolicyError);
    assert.throws(() => policy.assertCommandAllowed("echo hi"), PolicyError);
  });

  it("workspace profile allows inside allowedRoots and blocks outside and symlink escape", () => {
    const work = path.join(tmpRoot, "workspace");
    const outside = path.join(tmpRoot, "outside");
    fs.mkdirSync(work, { recursive: true });
    fs.mkdirSync(outside, { recursive: true });
    const secretFile = path.join(outside, "secret.txt");
    fs.writeFileSync(secretFile, "nope", "utf8");

    const cfg = createDefaultConfig();
    cfg.security.profile = "workspace";
    cfg.security.allowedRoots = [work];
    const paths = resolveRuntimePaths(path.join(tmpRoot, "ws-app"));
    const policy = new PolicyEngine(cfg, paths);

    assert.doesNotThrow(() => policy.assertPathAllowed(path.join(work, "ok.txt"), "write"));
    assert.throws(() => policy.assertPathAllowed(secretFile, "read"), PolicyError);

    // Junction/symlink escape test (Windows junctions work without admin privilege).
    const linkPath = path.join(work, "escape-link");
    let linkCreated = false;
    try {
      fs.symlinkSync(outside, linkPath, process.platform === "win32" ? "junction" : "dir");
      linkCreated = true;
    } catch {
      linkCreated = false;
    }
    if (linkCreated) {
      assert.throws(() => policy.assertPathAllowed(path.join(linkPath, "secret.txt"), "read"), PolicyError);
    }
  });

  it("full-access allows normal temp paths while blocking server secrets, .ssh, drive root delete, and dangerous commands", () => {
    const cfg = createDefaultConfig();
    cfg.security.profile = "full-access";
    const appDir = path.join(tmpRoot, "fa-app");
    const paths = resolveRuntimePaths(appDir);
    fs.mkdirSync(paths.dataDir, { recursive: true });
    const policy = new PolicyEngine(cfg, paths);

    assert.doesNotThrow(() => policy.assertPathAllowed(path.join(tmpRoot, "normal.txt"), "write"));
    assert.throws(() => policy.assertPathAllowed(paths.authSecretFile, "read"), PolicyError);
    assert.throws(() => policy.assertPathAllowed(paths.oauthStoreFile, "read"), PolicyError);
    assert.throws(() => policy.assertPathAllowed(paths.pairingPinFile, "read"), PolicyError);
    assert.throws(() => policy.assertPathAllowed(paths.ngrokTokenFile, "read"), PolicyError);

    // Even if enforceSensitivePathDenylist is disabled, server secrets stay protected.
    const relaxedCfg = createDefaultConfig();
    relaxedCfg.security.enforceSensitivePathDenylist = false;
    const relaxedPolicy = new PolicyEngine(relaxedCfg, paths);
    assert.throws(() => relaxedPolicy.assertPathAllowed(paths.authSecretFile, "read"), PolicyError);
    assert.throws(() => relaxedPolicy.assertPathAllowed(paths.ngrokTokenFile, "read"), PolicyError);

    // Sensitive path (.ssh)
    const sshKey = path.join(os.homedir(), ".ssh", "id_rsa");
    assert.throws(() => policy.assertPathAllowed(sshKey, "read"), PolicyError);

    // Drive root & home dir deletion guards
    const rootDir = path.parse(tmpRoot).root;
    assert.throws(() => policy.assertPathAllowed(rootDir, "delete"), PolicyError);
    assert.throws(() => policy.assertPathAllowed(os.homedir(), "delete"), PolicyError);

    // Dangerous commands
    assert.throws(() => policy.assertCommandAllowed("rm -rf /"), PolicyError);
    assert.throws(() => policy.assertCommandAllowed("rm -rf ~"), PolicyError);
    assert.throws(() => policy.assertCommandAllowed("format C:"), PolicyError);
    assert.throws(() => policy.assertCommandAllowed("cat data/auth-secret.json"), PolicyError);
    assert.throws(() => policy.assertCommandAllowed("type data\\ngrok-token.txt"), PolicyError);
    assert.throws(() => policy.assertCommandAllowed("Remove-Item -Recurse C:\\Windows"), PolicyError);
    assert.doesNotThrow(() => policy.assertCommandAllowed("echo hello world"));
  });
});
