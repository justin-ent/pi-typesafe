import assert from "node:assert/strict";
import { test } from "node:test";
import { keyId, normalizeInput } from "../src/omp-compat.js";

test("keyId decodes legacy sequences", () => {
  assert.equal(keyId("\x1b"), "escape");
  assert.equal(keyId("\r"), "enter");
  assert.equal(keyId("\x7f"), "backspace");
  assert.equal(keyId("\x1b[A"), "up");
  assert.equal(keyId("\x03"), "ctrl+c");
  assert.equal(keyId("a"), undefined);
});

test("keyId decodes Kitty CSI-u presses and drops releases", () => {
  assert.equal(keyId("\x1b[27u"), "escape");
  assert.equal(keyId("\x1b[13;1:1u"), "enter");
  assert.equal(keyId("\x1b[99;5u"), "ctrl+c");
  assert.equal(keyId("\x1b[27;1:3u"), undefined);
  assert.equal(keyId("\x1b[13;1:3u"), undefined);
});

test("normalizeInput turns printable CSI-u presses into characters", () => {
  assert.equal(normalizeInput("\x1b[97u"), "a");
  assert.equal(normalizeInput("\x1b[97;1:1u"), "a");
  assert.equal(normalizeInput("\x1b[97;1:3u"), "\x1b[97;1:3u");
  assert.equal(normalizeInput("\x1b[97;5u"), "\x1b[97;5u");
  assert.equal(normalizeInput("abc"), "abc");
});
