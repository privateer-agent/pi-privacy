import { test } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { gzipSync } from "node:zlib";
import {
  interpretTinfoilDoc,
  tinfoilTeePosture,
  interpretReport,
  teePosture,
} from "../src/attest/attestation.ts";
import { tierFromTeePosture } from "../src/posture/tiers.ts";

// Build a synthetic SEV-SNP attestation doc whose report_data[0:32] (at offset
// 0x50) is `keyHash` — exactly how Tinfoil packs the enclave TLS key fingerprint.
function makeSevSnpDoc(keyHashHex: string, gzip = false) {
  const report = Buffer.alloc(0x90); // >= 0x90 so the 0x50..0x70 slice exists
  Buffer.from(keyHashHex, "hex").copy(report, 0x50);
  let body = report;
  if (gzip) body = gzipSync(report);
  return {
    format: "https://tinfoil.sh/predicate/sev-snp-guest/v2",
    body: body.toString("base64"),
  };
}

const keyHash = crypto.createHash("sha256").update("enclave-tls-key").digest("hex");

test("tinfoil: matched live key → green (verified TEE)", () => {
  const att = interpretTinfoilDoc("inference.tinfoil.sh", makeSevSnpDoc(keyHash), keyHash);
  assert.deepEqual(att.hardware, ["AMD SEV-SNP"]);
  assert.equal(att.attestedTlsKeyFp, keyHash);
  assert.equal(att.tlsKeyMatched, true);
  assert.equal(tinfoilTeePosture(att), "green");
  assert.equal(tierFromTeePosture(tinfoilTeePosture(att)), "tee-verified");
});

test("tinfoil: gzipped body decodes the same", () => {
  const att = interpretTinfoilDoc("h", makeSevSnpDoc(keyHash, true), keyHash);
  assert.equal(att.tlsKeyMatched, true);
  assert.equal(tinfoilTeePosture(att), "green");
});

test("tinfoil: mismatched live key → yellow (attested, unconfirmed)", () => {
  const otherKey = crypto.createHash("sha256").update("different").digest("hex");
  const att = interpretTinfoilDoc("h", makeSevSnpDoc(keyHash), otherKey);
  assert.equal(att.tlsKeyMatched, false);
  assert.equal(tinfoilTeePosture(att), "yellow");
  assert.equal(tierFromTeePosture(tinfoilTeePosture(att)), "tee-unverified");
});

test("tinfoil: no live key → yellow (can't confirm the binding)", () => {
  const att = interpretTinfoilDoc("h", makeSevSnpDoc(keyHash), undefined);
  assert.equal(att.tlsKeyMatched, false);
  assert.equal(tinfoilTeePosture(att), "yellow");
});

test("tinfoil: empty document → red", () => {
  const att = interpretTinfoilDoc("h", {}, keyHash);
  assert.deepEqual(att.hardware, []);
  assert.equal(att.attestedTlsKeyFp, undefined);
  assert.equal(tinfoilTeePosture(att), "red");
  assert.equal(tierFromTeePosture(tinfoilTeePosture(att)), "standard");
});

// A V3 document as Tinfoil builds one; `over` breaks one part after the report is made.
function makeV3(nonce: string, tlsFp: string, over: Record<string, unknown> = {}, cpu = "sev-snp-report") {
  const sha = (...p: (string | Buffer)[]) => p.reduce((h, x) => h.update(x), crypto.createHash("sha256")).digest();
  const material = Buffer.from(JSON.stringify({ items: [{ id: "tls", format: "https://tinfoil.sh/key/spki-fp-sha256/v1", data: tlsFp }] }));
  const devices = Buffer.from('{"items":[]}');
  const report = Buffer.alloc(1184);
  sha("https://tinfoil.sh/report-data/v1", Buffer.from(nonce, "hex"), sha(material), sha(devices)).copy(report, cpu.startsWith("sev") ? 0x50 : 568);
  return {
    format: "https://tinfoil.sh/predicate/attestation/v3",
    challenge: { nonce },
    cpu_evidence: { format: `https://tinfoil.sh/format/${cpu}/v1`, report_base64: report.toString("base64") },
    crypto_material: material.toString("base64"),
    device_evidence: devices.toString("base64"),
    ...over,
  };
}
const N = "ab".repeat(32);

test("tinfoil V3: our nonce, the key list and the live key all bound to the report → green", () => {
  for (const [cpu, hw] of [["sev-snp-report", "AMD SEV-SNP"], ["tdx-quote", "Intel TDX"]]) {
    const att = interpretTinfoilDoc("h", makeV3(N, keyHash, {}, cpu), keyHash, N);
    assert.deepEqual([att.hardware, att.attestedTlsKeyFp, tinfoilTeePosture(att)], [[hw], keyHash, "green"]);
  }
});

test("tinfoil V3: replayed, swapped or incomplete documents are never green", () => {
  const evil = crypto.createHash("sha256").update("evil").digest("hex");
  const swapped = { crypto_material: makeV3(N, evil).crypto_material };
  const cases: [string, unknown, string | undefined, string | undefined][] = [
    ["old nonce", makeV3("cd".repeat(32), keyHash), keyHash, N],
    ["old nonce, claimed fresh", makeV3("cd".repeat(32), keyHash, { challenge: { nonce: N } }), keyHash, N],
    ["we sent no nonce", makeV3(N, keyHash), keyHash, undefined],
    ["key list swapped", makeV3(N, keyHash, swapped), evil, N],
    ["devices swapped", makeV3(N, keyHash, { device_evidence: "e30=" }), keyHash, N],
    ["another live key", makeV3(N, keyHash), evil, N],
    ["no live key", makeV3(N, keyHash), undefined, N],
  ];
  for (const [name, doc, live, nonce] of cases) assert.equal(tinfoilTeePosture(interpretTinfoilDoc("h", doc, live, nonce)), "yellow", name);
  assert.equal(tinfoilTeePosture(interpretTinfoilDoc("h", makeV3(N, keyHash, { cpu_evidence: {} }), keyHash, N)), "red");
});

test("near: signing key + hardware + nonce echo → green", () => {
  const nonce = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"; // 64-hex, like randomNonce
  const raw = { signing_address: "0xdeadbeef", gpu: "NVIDIA H100", quote: `...${nonce}...` };
  const att = interpretReport("model-x", nonce, raw);
  assert.equal(att.signingAddress, "0xdeadbeef");
  assert.deepEqual(att.hardware, ["NVIDIA"]);
  assert.equal(att.nonceEchoed, true);
  assert.equal(teePosture(att), "green");
});

test("near: empty nonce does NOT count as echoed (no vacuous match) → not green", () => {
  // Regression: blob.includes("") is vacuously true, so an externally-supplied empty
  // nonce (e.g. a server-proxied report omitting it) would otherwise score green even
  // with an otherwise-complete report. The length guard must reject it.
  const raw = { signing_address: "0xdeadbeef", gpu: "NVIDIA H100" };
  const att = interpretReport("model-x", "", raw);
  assert.equal(att.nonceEchoed, false);
  assert.notEqual(teePosture(att), "green"); // signing key + hw but no fresh nonce → yellow
});

test("near: no material → red", () => {
  const att = interpretReport("m", "n", { ok: true });
  assert.equal(teePosture(att), "red");
});

test("near: hardware but no signing key → yellow", () => {
  const att = interpretReport("m", "n", { tdx: "Intel TDX quote" });
  assert.deepEqual(att.hardware, ["Intel TDX"]);
  assert.equal(teePosture(att), "yellow");
});
