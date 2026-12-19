import assert from "node:assert/strict";
import { test } from "node:test";
import { banner, paint, uiOptions, withSpinner } from "../dist/ui.js";

const tty = { isTTY: true }, pipe = { isTTY: false };

test("ui: animation only on interactive TTY, off for pipes/CI/flags", () => {
  assert.equal(uiOptions([], pipe).animate, false);
  assert.equal(uiOptions([], pipe).color, false);
  assert.equal(uiOptions(["--no-animation"], tty).animate, false);
  assert.equal(uiOptions(["--no-color"], tty).color, false);
  const prev = process.env.CI; process.env.CI = "true";
  try { assert.equal(uiOptions([], tty).animate, false); }
  finally { if (prev === undefined) delete process.env.CI; else process.env.CI = prev; }
});

test("ui: paint is identity when color off, ANSI when on", () => {
  assert.equal(paint(false).red("x"), "x");
  assert.ok(paint(true).red("x").includes("\x1b[31m"));
  assert.ok(banner({ animate: false, color: false }, "0.3.0").includes("mcp-doctor"));
});

test("ui: spinner passes result through untouched when disabled", async () => {
  const v = await withSpinner({ animate: false, color: false }, ["x"], async () => 42);
  assert.equal(v, 42);
});
