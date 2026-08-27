import { test } from "node:test";
import assert from "node:assert/strict";
import { parsePiiCommand, runPiiCommand, PII_COMMAND_WORDS, type PiiCommandState } from "../src/pii/command.ts";

const state = (over: Partial<PiiCommandState> = {}): PiiCommandState => ({
  configured: "warn",
  session: undefined,
  toolExfilPolicy: "warn",
  toolResultPolicy: "warn",
  downgradePolicy: "warn",
  commandName: "pii",
  ...over,
});

// ── parsing ──────────────────────────────────────────────────────────────────

test("parsePiiCommand maps the words and their synonyms", () => {
  assert.deepEqual(parsePiiCommand("off"), { kind: "set", mode: "off" });
  assert.deepEqual(parsePiiCommand("  BYPASS "), { kind: "set", mode: "off" });
  assert.deepEqual(parsePiiCommand("redact"), { kind: "set", mode: "redact" });
  assert.deepEqual(parsePiiCommand("ask"), { kind: "set", mode: "warn" });
  assert.deepEqual(parsePiiCommand("on"), { kind: "restore" });
  assert.deepEqual(parsePiiCommand("status"), { kind: "status" });
});

test("parsePiiCommand: no argument is status, not a change", () => {
  assert.deepEqual(parsePiiCommand(""), { kind: "status" });
  assert.deepEqual(parsePiiCommand("   "), { kind: "status" });
  // A host that hands the handler something other than a string must not crash a
  // guard — and must not be read as a request to change one either.
  assert.deepEqual(parsePiiCommand(undefined), { kind: "status" });
  assert.deepEqual(parsePiiCommand({ off: true }), { kind: "status" });
});

test("parsePiiCommand never guesses a near-miss into a bypass", () => {
  assert.deepEqual(parsePiiCommand("of"), { kind: "unknown", word: "of" });
  assert.deepEqual(parsePiiCommand("0"), { kind: "unknown", word: "0" });
});

// ── the bypass ───────────────────────────────────────────────────────────────

test("/pii off bypasses for the session and says what it did NOT lift", () => {
  const out = runPiiCommand("off", state());
  assert.equal(out.session, "off");
  assert.equal(out.changed, true);
  assert.equal(out.level, "warning", "a guard coming down is not routine output");
  assert.match(out.message, /PII gate OFF for this session/);
  assert.match(out.message, /credentials leaving via a tool call/);
  assert.match(out.message, /credentials arriving in a tool result/);
  assert.match(out.message, /a model downgrade carrying credentials/);
  assert.match(out.message, /this session only/);
  assert.match(out.message, /\/pii on restores "warn"/);
});

test("/pii off only claims the guards that are actually on", () => {
  const out = runPiiCommand("off", state({ toolExfilPolicy: "off", downgradePolicy: "off" }));
  assert.doesNotMatch(out.message, /leaving via a tool call/, "that gate is off — don't claim it");
  assert.doesNotMatch(out.message, /downgrade/);
  assert.match(out.message, /credentials arriving in a tool result/);

  const bare = runPiiCommand("off", state({ toolExfilPolicy: "off", toolResultPolicy: "off", downgradePolicy: "off" }));
  assert.match(bare.message, /Nothing else is gating this session/);
});

test("/pii off twice is not a change (no needless re-arming)", () => {
  const out = runPiiCommand("off", state({ session: "off" }));
  assert.equal(out.session, "off");
  assert.equal(out.changed, false);
});

// ── setting and restoring ────────────────────────────────────────────────────

test("/pii redact overrides the configured policy for the session", () => {
  const out = runPiiCommand("redact", state({ configured: "warn", session: "off" }));
  assert.equal(out.session, "redact");
  assert.equal(out.changed, true);
  assert.match(out.message, /masked before send/);
  assert.match(out.message, /\(Configured: warn\.\)/);
  assert.match(out.message, /Earlier answers this session are cleared/);
});

test("/pii on clears the override and names the configured policy", () => {
  const out = runPiiCommand("on", state({ configured: "redact", session: "off" }));
  assert.equal(out.session, undefined);
  assert.equal(out.changed, true);
  assert.match(out.message, /restored to your configured policy: redact/);
});

test("/pii on with a configured 'off' policy says there is nothing to restore", () => {
  const out = runPiiCommand("on", state({ configured: "off", session: "warn" }));
  assert.equal(out.session, undefined);
  assert.equal(out.changed, true, "warn → off IS a change");
  assert.equal(out.level, "warning");
  assert.match(out.message, /configured PII policy is "off"/);
  assert.match(out.message, /\/pii warn or \/pii redact/);
});

// ── status and mistakes ──────────────────────────────────────────────────────

test("/pii reports what is in force, and where it came from", () => {
  const configured = runPiiCommand("", state());
  assert.equal(configured.changed, false);
  assert.match(configured.message, /PII gate: warn \(configured\)/);
  assert.match(configured.message, /Tool exfil: warn\. Tool result: warn\. Downgrade: warn\./);

  const overridden = runPiiCommand("status", state({ session: "off" }));
  assert.match(overridden.message, /PII gate: off \(set by \/pii this session\)/);
  assert.match(overridden.message, /Configured: warn/);
});

test("an unrecognized word changes nothing and restates what is in force", () => {
  const out = runPiiCommand("of", state({ session: "redact" }));
  assert.equal(out.session, "redact", "unchanged");
  assert.equal(out.changed, false);
  assert.equal(out.level, "warning");
  assert.match(out.message, /"of" is not a \/pii setting/);
  // The point: a mistyped bypass must not be mistaken for a successful one.
  assert.match(out.message, /PII gate: redact/);
});

test("the command honors a renamed command in everything it prints", () => {
  const out = runPiiCommand("off", state({ commandName: "privacy" }));
  assert.match(out.message, /\/privacy on restores/);
  assert.doesNotMatch(out.message, /\/pii /);
});

test("PII_COMMAND_WORDS is the set the parser actually accepts", () => {
  for (const w of PII_COMMAND_WORDS) assert.notDeepEqual(parsePiiCommand(w), { kind: "unknown", word: w });
});
