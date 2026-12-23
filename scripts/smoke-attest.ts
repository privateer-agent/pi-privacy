// Live attestation smoke — real enclaves, and forgeries of them. No key, nothing billed.
//
//   npm run smoke:attest
//
// The unit tests stand in for the hardware signature; this is where it is checked for
// real. Passing means every provider goes green AND every forgery made from a genuine
// report is refused.

import { fetchAttestation, fetchPhalaAttestation, fetchTinfoilAttestation, getWithPeerKey, httpsTransport, teePosture, tinfoilTeePosture } from "../src/attest/attestation.ts";
import { dispatcherTransport, installAttestationDispatcher } from "../src/attest/dispatcher.ts";
import { verifyTdxQuote } from "../src/attest/hardware.ts";

const MODEL = process.env.NEAR_SMOKE_MODEL ?? "Qwen/Qwen3.8-27B";
const RESOLD = process.env.NEAR_RESOLD_MODEL ?? "openai/gpt-5.4-nano"; // sold by NEAR, not run in its enclaves
const near = (transport = getWithPeerKey, model = MODEL) => fetchAttestation({ apiKey: "not-needed" }, model, (url) => transport(url));
const phala = (edit?: (r: { doc: any; liveTlsKeyFp?: string }) => void, baseURL?: string) => fetchPhalaAttestation({ baseURL }, "any", async (url) => { const r = await getWithPeerKey(url); edit?.(r); return r; });
const hexFlip = (q: string) => q.slice(0, 300) + (q[300] === "0" ? "1" : "0") + q.slice(301);
const flip = (b64: string, at: number) => { const b = Buffer.from(b64, "base64"); b[at] ^= 1; return b.toString("base64"); };

let failed = 0;
async function check(name: string, want: "green" | "yellow", run: () => Promise<{ posture: string; problem?: string }>) {
  const t0 = Date.now();
  let got: { posture: string; problem?: string };
  try { got = await run(); } catch (e) { got = { posture: "error", problem: (e as Error).message }; }
  const ok = want === "green" ? got.posture === "green" : got.posture !== "green";
  if (!ok) failed++;
  console.log(`${ok ? "ok  " : "FAIL"} ${name}: ${got.posture}${got.problem ? ` (${got.problem})` : ""} ${Date.now() - t0}ms`);
}
const n = async (p: ReturnType<typeof near>) => { const a = await p; return { posture: teePosture(a), problem: a.problem }; };
const t = async (p: ReturnType<typeof fetchTinfoilAttestation>) => { const a = await p; return { posture: tinfoilTeePosture(a), problem: a.problem }; };

installAttestationDispatcher();
await Promise.all([
  check("Tinfoil", "green", () => t(fetchTinfoilAttestation({}))),
  check("Tinfoil on the agent's own connection", "green", () => t(fetchTinfoilAttestation({}, dispatcherTransport))),
  check("Tinfoil relayed by a middleman", "yellow", () => t(fetchTinfoilAttestation({}, async (h, x) => ({ ...(await httpsTransport(h, x)), liveTlsKeyFp: "ab".repeat(32) })))),
  // Byte 0x100 is in the signed body of the AMD report, and nothing else covers it.
  check("Tinfoil, one bit of the hardware report changed", "yellow", () => t(fetchTinfoilAttestation({}, async (h, x) => {
    const r = (await httpsTransport(h, x)) as { doc: any; liveTlsKeyFp?: string };
    r.doc.cpu_evidence.report_base64 = flip(r.doc.cpu_evidence.report_base64, 0x100);
    return r;
  }))),
  check("NEAR", "green", () => n(near())),
  check("NEAR relayed by a middleman", "yellow", () => n(near(async (u) => ({ ...(await getWithPeerKey(u)), liveTlsKeyFp: "ab".repeat(32) })))),
  check("NEAR, one bit of the hardware quote changed", "yellow", () => n(near(async (u) => {
    const r = (await getWithPeerKey(u)) as { doc: any; liveTlsKeyFp?: string };
    r.doc.gateway_attestation.intel_quote = hexFlip(r.doc.gateway_attestation.intel_quote);
    return r;
  }))),
  check("NEAR reselling another company's model", "yellow", () => n(near(getWithPeerKey, RESOLD))),
  check("Phala", "green", () => n(phala())),
  check("Phala at its RedPill address", "green", () => n(phala(undefined, "https://api.redpill.ai/v1"))),
  check("Phala relayed by a middleman", "yellow", () => n(phala((r) => { r.liveTlsKeyFp = "ab".repeat(32); }))),
  check("Phala, one bit of the hardware quote changed", "yellow", () => n(phala((r) => { r.doc.attestation.evidence.quote = hexFlip(r.doc.attestation.evidence.quote); }))),
  check("A quote made of zeros", "yellow", async () => { await verifyTdxQuote(new Uint8Array(5000)); return { posture: "green" }; }),
]);
console.log(failed ? `\n${failed} FAILED` : "\nall passed");
process.exit(failed ? 1 : 0);
