import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  chooseDefaultFunnelPort,
  formatFunnelPublicUrl,
  parseOccupiedTailscalePorts,
} from "../src/cli.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
// Works from both tests/ and dist-test/tests/
const projectRoot = path.resolve(__dirname, "..", "..");
const scriptsDir = fs.existsSync(path.join(projectRoot, "scripts"))
  ? path.join(projectRoot, "scripts")
  : path.resolve(__dirname, "..", "scripts");

describe("Scripts encoding and Tailscale port helpers", () => {
  it("all scripts/*.cmd and scripts/*.vbs use strict CRLF line endings and pure ASCII", () => {
    const entries = fs
      .readdirSync(scriptsDir)
      .filter((name) => name.endsWith(".cmd") || name.endsWith(".vbs"));
    assert.ok(entries.length >= 7, `Expected script files in ${scriptsDir}`);

    for (const name of entries) {
      const fullPath = path.join(scriptsDir, name);
      const buf = fs.readFileSync(fullPath);
      const text = buf.toString("ascii");

      // Pure ASCII check (every byte < 128)
      for (let i = 0; i < buf.length; i += 1) {
        assert.ok(
          buf[i]! < 128,
          `${name} contains non-ASCII byte 0x${buf[i]!.toString(16)} at offset ${i}`,
        );
      }

      // Must contain CRLF and zero bare LF
      assert.ok(text.includes("\r\n"), `${name} must use CRLF line endings`);
      const withoutCrlf = text.replaceAll("\r\n", "");
      assert.equal(
        withoutCrlf.includes("\n"),
        false,
        `${name} contains bare LF line endings which break cmd.exe parsing with chcp 65001`,
      );
    }
  });

  it("parses occupied Tailscale ports and chooses conflict-free Funnel port and URL", () => {
    const sampleJson = JSON.stringify({
      TCP: { "443": { HTTPS: true } },
      Web: { "my-pc.tailnet.ts.net:443": { Handlers: { "/": { Proxy: "http://127.0.0.1:3000" } } } },
    });
    const occupied = parseOccupiedTailscalePorts(sampleJson);
    assert.deepEqual(Array.from(occupied), [443]);

    assert.equal(chooseDefaultFunnelPort(443, occupied), 8443);
    assert.equal(chooseDefaultFunnelPort(443, new Set([443, 8443])), 10000);
    assert.equal(chooseDefaultFunnelPort(443, new Set()), 443);

    assert.equal(
      formatFunnelPublicUrl("my-pc.tailnet.ts.net", 8443),
      "https://my-pc.tailnet.ts.net:8443",
    );
    assert.equal(
      formatFunnelPublicUrl("https://my-pc.tailnet.ts.net:443/", 8443),
      "https://my-pc.tailnet.ts.net:8443",
    );
    assert.equal(
      formatFunnelPublicUrl("my-pc.tailnet.ts.net", 443),
      "https://my-pc.tailnet.ts.net",
    );
  });
});
