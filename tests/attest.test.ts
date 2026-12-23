import { test } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { readFileSync } from "node:fs";
import { gzipSync } from "node:zlib";
import {
  fetchTinfoilAttestation,
  interpretTinfoilDoc,
  tinfoilTeePosture,
  interpretReport,
  teePosture,
} from "../src/attest/attestation.ts";
import { verifyNearReport, verifyPhalaReport, type QuoteVerifier } from "../src/attest/hardware.ts";
import { tierFromTeePosture } from "../src/posture/tiers.ts";
import { verifyModelPosture } from "../src/posture/verify.ts";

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

test("tinfoil: a matching key alone is a claim → yellow", () => {
  const att = interpretTinfoilDoc("inference.tinfoil.sh", makeSevSnpDoc(keyHash), keyHash);
  assert.deepEqual(att.hardware, ["AMD SEV-SNP"]);
  assert.equal(att.attestedTlsKeyFp, keyHash);
  assert.equal(att.tlsKeyMatched, true);
  assert.equal(tinfoilTeePosture(att), "yellow");
  assert.equal(tierFromTeePosture(tinfoilTeePosture(att)), "tee-unverified");
});

test("tinfoil: gzipped body decodes the same", () => {
  const att = interpretTinfoilDoc("h", makeSevSnpDoc(keyHash, true), keyHash);
  assert.equal(att.tlsKeyMatched, true);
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

test("tinfoil V3: our nonce, the key list and the live key all bound to the report", () => {
  for (const [cpu, hw] of [["sev-snp-report", "AMD SEV-SNP"], ["tdx-quote", "Intel TDX"]]) {
    const att = interpretTinfoilDoc("h", makeV3(N, keyHash, {}, cpu), keyHash, N);
    assert.deepEqual([att.hardware, att.attestedTlsKeyFp, att.tlsKeyMatched], [[hw], keyHash, true]);
  }
});

test("tinfoil V3: replayed, swapped or incomplete documents don't match", () => {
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
  for (const [name, doc, live, nonce] of cases) assert.equal(interpretTinfoilDoc("h", doc, live, nonce).tlsKeyMatched, false, name);
  assert.equal(tinfoilTeePosture(interpretTinfoilDoc("h", makeV3(N, keyHash, { cpu_evidence: {} }), keyHash, N)), "red");
});

// A real report from NEAR's gateway and one model machine (2026-12-23), cut to the parts
// we read. The signature is Intel's to check and needs its live certificates, so these
// tests stand in for that one step; scripts/smoke-attest.ts does it for real.
const near = JSON.parse(readFileSync(new URL("./fixtures/near-report.json", import.meta.url), "utf8"));
const signed: QuoteVerifier = async (q) => {
  const b = Buffer.from(q);
  const td = 48; // quote header
  return { mrConfigId: b.subarray(td + 184, td + 232), rtMr3: b.subarray(td + 472, td + 520), reportData: b.subarray(td + 520, td + 584) };
};
const gatewayKey: string = near.report.gateway_attestation.tls_cert_fingerprint;
const edited = (edit: (r: any) => void) => { const r = structuredClone(near.report); edit(r); return r; };

test("near: a real report, on the connection it describes, checks out", async () => {
  await verifyNearReport(near.report, near.nonce, gatewayKey, signed);
});

test("near: anything that breaks the chain is refused, with the reason", async () => {
  const cases: [string, unknown, string, string | undefined, RegExp][] = [
    ["genuine report relayed by someone in the middle", near.report, near.nonce, "ab".repeat(32), /connection doesn't end in/],
    ["connection key unknown", near.report, near.nonce, undefined, /key of the connection/],
    ["replayed", near.report, "ab".repeat(32), gatewayKey, /old/],
    ["TLS key swapped for the attacker's", edited((r) => (r.gateway_attestation.tls_cert_fingerprint = "ab".repeat(32))), near.nonce, "ab".repeat(32), /aren't the ones the hardware signed/],
    ["software shown isn't what booted", edited((r) => (r.model_attestations[0].info.tcb_info.app_compose += " ")), near.nonce, gatewayKey, /isn't the software that was booted/],
    ["boot log edited", edited((r) => r.model_attestations[0].event_log.pop()), near.nonce, gatewayKey, /boot log/],
    ["no gateway", edited((r) => delete r.gateway_attestation), near.nonce, gatewayKey, /server we connected to/],
    ["model not run in an enclave", edited((r) => (r.model_attestations = [])), near.nonce, gatewayKey, /no enclave running this model/],
  ];
  for (const [name, report, nonce, key, reason] of cases) await assert.rejects(verifyNearReport(report, nonce, key, signed), reason, name);
});

// A real report from Phala's gateway (2026-12-23), cut the same way.
const phala = JSON.parse(readFileSync(new URL("./fixtures/phala-report.json", import.meta.url), "utf8"));
const PHALA = "inference.phala.com";
const phalaEdit = (edit: (r: any) => void) => { const r = structuredClone(phala.report); edit(r); return r; };

test("phala: a real report, on the connection it describes, checks out", async () => {
  await verifyPhalaReport(phala.report, phala.nonce, PHALA, phala.key, signed, phala.at);
  // What the hash covers is the content, not the order the members arrived in.
  const reordered = phalaEdit((r) => (r.attestation.workload_keyset = Object.fromEntries(Object.entries(r.attestation.workload_keyset).reverse())));
  await verifyPhalaReport(reordered, phala.nonce, PHALA, phala.key, signed, phala.at);
});

test("phala: the machine must have been launched for the software it shows", async () => {
  const launchedForOther: QuoteVerifier = async (q) => { const f = await signed(q); const id = Buffer.from(f.mrConfigId); id[1] ^= 1; return { ...f, mrConfigId: id }; };
  await assert.rejects(verifyPhalaReport(phala.report, phala.nonce, PHALA, phala.key, launchedForOther, phala.at), /isn't the software that was booted/);
});

test("phala: anything that breaks the chain is refused, with the reason", async () => {
  const evil = "ab".repeat(32);
  type Case = [string, unknown, RegExp, { nonce?: string; host?: string; key?: string | null; at?: number }?];
  const cases: Case[] = [
    ["genuine report relayed by someone in the middle", phala.report, /connection doesn't end in/, { key: evil }],
    ["genuine report, another host's connection", phala.report, /connection doesn't end in/, { host: "api.redpill.ai" }],
    ["connection key unknown", phala.report, /key of the connection/, { key: null }],
    ["replayed", phala.report, /didn't sign these keys for our request/, { nonce: evil }],
    ["TLS key swapped for the attacker's", phalaEdit((r) => r.attestation.workload_keyset.tls_public_keys.forEach((k: any) => (k.spki_sha256 = evil))), /didn't sign these keys/, { key: evil }],
    ["expired", phala.report, /expired/, { at: phala.report.attestation.workload_keyset.not_after * 1000 }],
    ["software shown isn't what booted", phalaEdit((r) => (r.attestation.evidence.app_compose += " ")), /isn't the software that was booted/],
    ["software left out", phalaEdit((r) => delete r.attestation.evidence.app_compose), /doesn't say what software/],
    ["boot log left out", phalaEdit((r) => delete r.attestation.evidence.event_log), /doesn't say what software|boot log/],
    ["may use machines that aren't enclaves", phalaEdit((r) => (r.service_capabilities.tee_only = false)), /aren't enclaves/],
    ["doesn't say", phalaEdit((r) => delete r.service_capabilities), /aren't enclaves/],
    ["no quote", phalaEdit((r) => delete r.attestation.evidence.quote), /malformed/],
    ["not a report", { ok: true }, /format/],
  ];
  for (const [name, report, reason, o = {}] of cases)
    await assert.rejects(verifyPhalaReport(report, o.nonce ?? phala.nonce, o.host ?? PHALA, o.key === null ? undefined : o.key ?? phala.key, signed, o.at ?? phala.at), reason, name);
});

// The bug this replaced: a web server with no enclave says the right words.
test("a forged report is never green, from any provider", async () => {
  const key = "ab".repeat(32);
  const nearTransport = async (url: string) => ({
    liveTlsKeyFp: key,
    doc: { signing_address: "0xfake", nonce: new URL(url).searchParams.get("nonce"), intel_quote: "00", gateway_attestation: { intel_quote: "00".repeat(5000), signing_address: "0xab", tls_cert_fingerprint: key }, model_attestations: [{ intel_quote: "00".repeat(5000) }], gpu: "NVIDIA" },
  });
  const n = await verifyModelPosture("nearai", "any/model", { apiKey: "x", nearTransport });
  assert.deepEqual([n.tier, n.teePosture], ["tee-unverified", "yellow"]);
  assert.ok(n.error);

  const p = await verifyModelPosture("phala", "any/model", { phalaTransport: async () => ({ doc: phalaEdit((r) => (r.attestation.evidence.quote = "00".repeat(5000))), liveTlsKeyFp: phala.key }) });
  assert.deepEqual([p.tier, p.teePosture], ["tee-unverified", "yellow"]);
  assert.ok(p.error);

  for (const doc of [(_: string) => makeSevSnpDoc(key), (nonce: string) => makeV3(nonce, key)]) {
    const t = await verifyModelPosture("tinfoil", "any", { transport: async (_h, nonce) => ({ doc: doc(nonce), liveTlsKeyFp: key }) });
    assert.deepEqual([t.tier, t.teePosture], ["tee-unverified", "yellow"]);
    assert.ok(t.error);
  }
});

test("tinfoil: green needs both a verified document and this connection's key", async () => {
  const run = (attested: string, live?: string) =>
    fetchTinfoilAttestation({}, async (_h, nonce) => ({ doc: makeV3(nonce, attested), liveTlsKeyFp: live }), async () => attested);
  assert.equal(tinfoilTeePosture(await run(keyHash, keyHash)), "green");
  assert.equal(tinfoilTeePosture(await run(keyHash, "ab".repeat(32))), "yellow");
  assert.equal(tinfoilTeePosture(await run(keyHash)), "yellow");
});

test("near: a report graded from its text alone is never green", () => {
  const nonce = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
  const att = interpretReport("model-x", nonce, { signing_address: "0xdeadbeef", gpu: "NVIDIA H100", quote: nonce, verified: true });
  assert.equal(att.nonceEchoed, true);
  assert.equal(teePosture(att), "yellow");
});

test("near: an empty nonce doesn't count as echoed", () => {
  assert.equal(interpretReport("model-x", "", { signing_address: "0xdeadbeef" }).nonceEchoed, false);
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
