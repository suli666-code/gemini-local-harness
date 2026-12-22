import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { WatcherController } from "../src/watcher/geminiWatcher.js";

describe("WatcherController state machine", () => {
  it("starts on Gemini detect, respects stop grace period, stops after sustained exit, and restarts crashed stack", async () => {
    let time = 0;
    let geminiUp = false;
    let alive = false;
    let starts = 0;
    let stops = 0;

    const controller = new WatcherController(
      {
        isGeminiRunning: () => geminiUp,
        startStack: async () => {
          starts += 1;
          alive = true;
        },
        stopStack: async () => {
          stops += 1;
          alive = false;
        },
        isStackAlive: () => alive,
        now: () => time,
        log: () => {},
      },
      { stopGraceMs: 15_000, restartBackoffMs: 5_000 },
    );

    // Initially idle
    await controller.tick();
    assert.equal(starts, 0);
    assert.equal(controller.isRunning, false);

    // Gemini launches
    geminiUp = true;
    await controller.tick();
    assert.equal(starts, 1);
    assert.equal(controller.isRunning, true);

    // Brief exit shorter than grace period -> does NOT stop
    geminiUp = false;
    time = 10_000;
    await controller.tick();
    assert.equal(stops, 0);
    assert.equal(controller.isRunning, true);

    time = 20_000; // elapsed 10s < 15s
    await controller.tick();
    assert.equal(stops, 0);

    // Gemini reappears before grace expires -> cancels stop
    geminiUp = true;
    time = 22_000;
    await controller.tick();
    assert.equal(stops, 0);

    // Managed stack crashes while Gemini is still running -> restarts after backoff
    alive = false;
    time = 25_000;
    await controller.tick();
    assert.equal(starts, 2);
    assert.equal(stops, 1);

    // Sustained exit beyond grace period -> stops stack
    geminiUp = false;
    time = 30_000;
    await controller.tick();
    assert.equal(controller.isRunning, true);
    time = 45_000; // elapsed 15s >= 15s
    await controller.tick();
    assert.equal(controller.isRunning, false);
    assert.equal(stops, 2);
  });
});
