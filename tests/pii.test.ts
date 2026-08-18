import { test } from "node:test";
import assert from "node:assert/strict";
import { detectPii, hasPii, hasSecrets, redactPii, summarizePii } from "../src/pii/detect.ts";

test("detects emails, SSNs, IPs", () => {
  const hits = detectPii("Contact a@b.com or c@d.org, SSN 123-45-6789, host 10.0.0.5");
  const types = hits.map((h) => h.type).sort();
  assert.deepEqual(types, ["email", "ip", "ssn"]);
  assert.equal(hits.find((h) => h.type === "email")?.count, 2);
});

test("credit card requires a valid Luhn number", () => {
  assert.ok(hasPii("card 4242 4242 4242 4242")); // valid Luhn (Visa test)
  assert.equal(detectPii("id 1234 5678 9012 3456").some((h) => h.type === "credit-card"), false); // fails Luhn
});

test("detects a formatted phone number but not a bare digit run", () => {
  assert.ok(detectPii("call (415) 555-2671").some((h) => h.type === "phone"));
  assert.equal(detectPii("order 4155552671000").some((h) => h.type === "phone"), false);
});

test("IBAN requires a valid mod-97 checksum; MAC by format", () => {
  assert.ok(detectPii("account GB82WEST12345698765432 please").some((h) => h.type === "iban"));
  assert.equal(detectPii("code GB00WEST12345698765432").some((h) => h.type === "iban"), false); // bad checksum
  assert.ok(detectPii("device 00:1A:2B:3C:4D:5E").some((h) => h.type === "mac"));
});

// ── precision guards ─────────────────────────────────────────────────────────
// Each case here is a shape the gate USED to fire on. They matter twice over: an
// alarm on a filename is an alarm you learn to dismiss, and under an unattended
// host (piiUnattended) a false positive is redacted silently — the model then reads
// «email» where the code said `logo@2x.png`. The paired "still detected" assertions
// are the other half: a guard that also drops the real value is not a fix.

test("a filename with an @ is not an email, but a real address at a file-shaped TLD is", () => {
  assert.equal(hasPii("import logo from './assets/logo@2x.png'"), false);
  assert.equal(hasPii("background: url(hero@3x.webp)"), false);
  assert.equal(hasPii("npm i typescript@5.4.0-beta.rc"), false);
  // .md/.sh/.ai/.zip are real TLDs — the guard must not reach them, and a digit-led
  // mail domain (1and1.com) must survive the version-spec rule.
  assert.ok(detectPii("ping ops@example.md").some((h) => h.type === "email"));
  assert.ok(detectPii("billing@1and1.com wrote").some((h) => h.type === "email"));
});

test("a dotted run longer than a quad is not an address", () => {
  assert.equal(detectPii("oid 1.2.3.4.5 and 2.16.840.1.101").some((h) => h.type === "ip"), false);
  assert.equal(detectPii("upgraded to v1.2.3.4 today").some((h) => h.type === "ip"), false);
  // Still an address in the shapes that are one: mid-sentence, with a port, at a
  // full stop. (A bare `8.0.0.0` version quad is indistinguishable from an address
  // and deliberately still fires — the allowlist is the answer there.)
  assert.ok(detectPii("host 192.168.1.24 on the LAN").some((h) => h.type === "ip"));
  assert.ok(detectPii("listening on 127.0.0.1:8080").some((h) => h.type === "ip"));
  assert.ok(detectPii("the server at 10.0.0.5.").some((h) => h.type === "ip"));
});

test("six hex octets inside a longer run are a fingerprint, not a MAC", () => {
  assert.equal(hasPii("SHA256 AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89"), false);
  assert.equal(hasPii("00:11:22:33:44:55:66:77:88:99:aa:bb"), false);
  assert.ok(detectPii("device 00:1A:2B:3C:4D:5E").some((h) => h.type === "mac"));
});

test("a card number has an issuer prefix and an issued length, not just a Luhn digit", () => {
  // Luhn-valid, but no network issues a 9-series number or a 17-digit card.
  assert.equal(detectPii("order id 9111111111111117").some((h) => h.type === "credit-card"), false);
  assert.equal(detectPii("ref 12345678901234561 here").some((h) => h.type === "credit-card"), false);
  // Every network's test number still lands: Visa, Amex (15), Mastercard, Discover.
  for (const card of ["4242 4242 4242 4242", "378282246310005", "5555555555554444", "6011111111111117"]) {
    assert.ok(detectPii(`card ${card}`).some((h) => h.type === "credit-card"), card);
  }
});

test("a phone number inside a longer digit run is an id", () => {
  assert.equal(detectPii("ref 1234-567-8901 filed").some((h) => h.type === "phone"), false);
  assert.ok(detectPii("call (415) 555-2671").some((h) => h.type === "phone"));
  assert.ok(detectPii("call +1 415-555-2671").some((h) => h.type === "phone"));
});

test("clean text has no PII", () => {
  assert.equal(hasPii("refactor the auth module and add tests"), false);
  assert.deepEqual(detectPii(""), []);
});

test("redactPii masks with typed placeholders, keeps the rest", () => {
  const out = redactPii("email a@b.com and ssn 123-45-6789 please");
  assert.match(out, /«email»/);
  assert.match(out, /«ssn»/);
  assert.match(out, /^email .* and ssn .* please$/);
  assert.doesNotMatch(out, /a@b\.com|123-45-6789/);
});

test("summarizePii pluralizes", () => {
  assert.equal(summarizePii([{ type: "email", count: 2 }, { type: "ssn", count: 1 }]), "2 emails, 1 SSN");
});

// ── secrets ──────────────────────────────────────────────────────────────────

test("detects AWS keys, GitHub tokens, sk-/Slack/Google keys, JWTs", () => {
  const text = [
    "aws AKIAIOSFODNN7EXAMPLE",
    "gh ghp_1234567890abcdefghijklmnopqrstuvwxyz",
    "openai sk-proj-abcdefghijklmnopqrstuvwxyz012345",
    "slack xoxb-123456789012-abcdefABCDEF",
    "google AIzaSyABCDEFGHIJKLMNOPQRSTUVWXYZ0123456",
    "jwt eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcDEF123456",
  ].join("\n");
  const types = detectPii(text).map((h) => h.type).sort();
  assert.deepEqual(types, ["api-key", "aws-key", "gh-token", "jwt"]);
  // sk-, Slack, Google all fold into api-key → count 3.
  assert.equal(detectPii(text).find((h) => h.type === "api-key")?.count, 3);
});

test("detects and redacts a PEM private-key block", () => {
  const pem =
    "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\nQQQ\n-----END OPENSSH PRIVATE KEY-----";
  assert.ok(detectPii(`key:\n${pem}\ndone`).some((h) => h.type === "private-key"));
  const out = redactPii(`key:\n${pem}\ndone`);
  assert.match(out, /«private-key»/);
  assert.doesNotMatch(out, /BEGIN OPENSSH/);
});

test("hasSecrets distinguishes credentials from consumer PII", () => {
  assert.equal(hasSecrets(detectPii("email a@b.com")), false);
  assert.equal(hasSecrets(detectPii("token ghp_1234567890abcdefghijklmnopqrstuvwxyz")), true);
});

test("clean prose has no false-positive secrets", () => {
  assert.equal(hasPii("refactor sk- handling and the aws sdk client wrapper"), false);
});

test("summarizePii labels secrets", () => {
  assert.equal(summarizePii([{ type: "aws-key", count: 1 }, { type: "api-key", count: 2 }]), "1 AWS key, 2 API keys");
});
