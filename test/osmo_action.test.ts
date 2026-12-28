// Host unit tests for mods/osmo_action (manifest schema + R SDK / logic C driver).
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const modDir = join(here, "..");
const manifest = JSON.parse(readFileSync(join(modDir, "mod.json"), "utf8"));

test("osmo_action manifest schema, platforms, requires, and config stay valid", () => {
  assert.equal(manifest.schema, 3);
  assert.equal(manifest.id, "osmo_action");
  assert.equal(manifest.maturity, "beta");
  assert.equal(manifest.default, false);
  assert.deepEqual(manifest.platforms, { zv902: "1.0.1600" });
  assert.ok(manifest.requires?.["core.display"]);
  assert.ok(manifest.requires?.["core.menu"]);
  assert.ok(manifest.build?.bins?.osmo_action_cli);
  assert.ok(manifest.build?.bins?.osmo_action_ui);
  assert.equal(manifest.config.camera_mac.type, "string");
  assert.equal(manifest.config.wake_on_trigger.default, true);
  assert.equal(manifest.config.auto_hci_up.default, true);
  assert.equal(manifest.config.hud_toast.default, true);
});

test("osmo_action C protocol & logic driver compiles with -Wall -Wextra -Werror and passes all checks", () => {
  const dir = mkdtempSync(join(tmpdir(), "tg-osmo-test-"));
  try {
    const bin = join(dir, "driver");
    execFileSync("cc", [
      "-O1", "-Wall", "-Wextra", "-Werror", "-std=gnu11",
      join(here, "driver.c"),
      "-o", bin,
    ], { stdio: "pipe" });
    const out = execFileSync(bin, { encoding: "utf8" }).trim();
    assert.equal(out, "osmo_action driver OK");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
