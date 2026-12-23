import { createHash } from "node:crypto";

// The part of attestation that can't be argued with: is this report signed by real
// hardware, and does the signature cover the connection we are actually on?
//
// Everything in a report is written by whoever answers the request. A field saying
// "TDX", our nonce echoed back, even a TLS key that matches: a plain web server can
// produce all three. Until 0.15 those were what earned a green shield. Only the
// vendor's signature separates an enclave from something claiming to be one, so
// nothing here returns until that signature has been followed to Intel's or AMD's root.
//
// Every function throws with the reason. There is no "probably".

/** Generous: Intel's certificates are fetched from a mirror (and checked) every time. */
const VERIFY_TIMEOUT_MS = 30_000;

const hex = (v: unknown, bytes?: number): Buffer => {
  const s = typeof v === "string" ? v.replace(/^0x/, "") : "";
  if (!s || s.length % 2 || !/^[0-9a-f]+$/i.test(s) || (bytes !== undefined && s.length !== bytes * 2)) throw new Error("the report is malformed");
  return Buffer.from(s, "hex");
};
const sha = (alg: "sha256" | "sha384", ...parts: (string | Uint8Array)[]) => parts.reduce((h, p) => h.update(p), createHash(alg)).digest();

export async function withTimeout<T>(work: Promise<T>, ms = VERIFY_TIMEOUT_MS): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      work,
      new Promise<never>((_, reject) => { timer = setTimeout(() => reject(new Error(`checking the hardware signature timed out after ${ms / 1000}s`)), ms); }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

export interface TdxFacts {
  reportData: Buffer; // 64 bytes the enclave asked the CPU to sign
  mrConfigId: Buffer;
  rtMr3: Buffer;
}
export type QuoteVerifier = (quote: Uint8Array) => Promise<TdxFacts>;

/** Follow a TDX quote to Intel's root. Refuses debug machines and any missing a current Intel fix. */
export const verifyTdxQuote: QuoteVerifier = async (quote) => {
  // CommonJS: depending on the loader its functions are on the module or on `default`.
  const mod = (await import("@phala/dcap-qvl")) as unknown as Record<string, unknown> & { default?: Record<string, unknown> };
  const check = (mod.getCollateralAndVerify ?? mod.default?.getCollateralAndVerify) as typeof import("@phala/dcap-qvl").getCollateralAndVerify;
  const verified = await check(quote);
  // The type is part of the check: a genuine SGX quote is not a TDX machine.
  const td = verified.report.asTd10?.() ?? verified.report.asTd15?.()?.base ?? null;
  if (!td) throw new Error("the quote is genuine but not from a TDX machine");
  if (String(verified.status) !== "UpToDate") throw new Error(`Intel rates this machine "${verified.status}", not up to date`);
  if (td.tdAttributes.length < 1 || (td.tdAttributes[0] & 1) !== 0) throw new Error("the machine is in debug mode, so its host can read its memory");
  return { reportData: Buffer.from(td.reportData), mrConfigId: Buffer.from(td.mrConfigId), rtMr3: Buffer.from(td.rtMr3) };
};

const DSTACK_RUNTIME_EVENT = 0x08000001;

// Replay the boot log to the register the CPU signed, and check that the configuration
// shown is the one that was booted. Digests are recomputed, never read from the log.
function checkDstackConfig(eventLog: unknown, appCompose: unknown, facts: TdxFacts): void {
  const events = (typeof eventLog === "string" ? JSON.parse(eventLog) : eventLog) as { imr?: number; event_type?: number; digest?: string; event?: string; event_payload?: string }[];
  if (!Array.isArray(events) || typeof appCompose !== "string" || !appCompose) throw new Error("the report doesn't say what software was booted");
  const type = Buffer.alloc(4);
  type.writeUInt32LE(DSTACK_RUNTIME_EVENT);
  let register: Buffer = Buffer.alloc(48);
  let booted: string | undefined;
  for (const e of events) {
    if (e?.imr !== 3) continue;
    let digest: Buffer;
    if (e.event_type === DSTACK_RUNTIME_EVENT) {
      const payload = e.event_payload ? hex(e.event_payload) : Buffer.alloc(0);
      digest = sha("sha384", type, ":", e.event ?? "", ":", payload);
      // The first is the boot measurement; a later one can't replace it.
      if (e.event === "compose-hash") booted ??= payload.toString("hex");
    } else digest = hex(e.digest, 48);
    register = sha("sha384", register, digest);
  }
  if (!register.equals(facts.rtMr3)) throw new Error("the boot log doesn't match what the hardware signed");
  const shown = sha("sha256", appCompose);
  if (booted !== shown.toString("hex") || facts.mrConfigId[0] !== 1 || !facts.mrConfigId.subarray(1, 33).equals(shown)) {
    throw new Error("the software shown isn't the software that was booted");
  }
}

/**
 * Check a NEAR AI report (asked for with include_tls_fingerprint=true): the gateway we
 * are connected to, and every machine it names as running the model.
 *
 * Each quote signs SHA-256(signing key ‖ TLS key) ‖ our nonce. The gateway's TLS key must
 * be the one on this connection. Without that, someone in the middle could fetch NEAR's
 * genuine report, pass it on, and read the prompt.
 */
export async function verifyNearReport(raw: unknown, nonceHex: string, liveTlsKeyFp: string | undefined, verifyQuote: QuoteVerifier = verifyTdxQuote): Promise<void> {
  const report = raw as { gateway_attestation?: unknown; model_attestations?: unknown } | null;
  const nonce = hex(nonceHex, 32);
  const gateway = report?.gateway_attestation;
  const models = Array.isArray(report?.model_attestations) ? report.model_attestations : [];
  if (!gateway) throw new Error("the report doesn't cover the server we connected to");
  // NEAR also resells models it doesn't host. Those have no machine to attest.
  if (!models.length) throw new Error("the report names no enclave running this model");
  if (!liveTlsKeyFp) throw new Error("couldn't read the key of the connection to compare");

  await withTimeout(Promise.all([gateway, ...models].map(async (machine, i) => {
    const m = machine as { intel_quote?: unknown; signing_address?: unknown; tls_cert_fingerprint?: unknown; event_log?: unknown; info?: { tcb_info?: unknown } };
    const facts = await verifyQuote(hex(m?.intel_quote));
    const tlsKey = hex(m.tls_cert_fingerprint, 32);
    if (!facts.reportData.subarray(0, 32).equals(sha("sha256", hex(m.signing_address), tlsKey))) throw new Error("the keys shown aren't the ones the hardware signed");
    if (!facts.reportData.subarray(32).equals(nonce)) throw new Error("the report is old, not an answer to our request");
    if (i === 0 && tlsKey.toString("hex") !== liveTlsKeyFp.toLowerCase()) throw new Error("this connection doesn't end in the machine the report describes");
    const tcb = (typeof m.info?.tcb_info === "string" ? JSON.parse(m.info.tcb_info) : m.info?.tcb_info) as { app_compose?: unknown } | undefined;
    checkDstackConfig(m.event_log, tcb?.app_compose, facts);
  })));
}

const TINFOIL_ROUTER = "tinfoilsh/confidential-model-router";

/**
 * Check a Tinfoil V3 document with Tinfoil's own verifier: AMD's or Intel's signature, and
 * that the machine runs a release of their router from their public registry. Returns the
 * TLS key the enclave holds, for the caller to compare with its connection.
 */
export async function verifyTinfoilDoc(doc: unknown, nonceHex: string): Promise<string> {
  const { Verifier } = await import("@tinfoilsh/verifier");
  const verifier = await Verifier.create();
  const report = await withTimeout(verifier.verifyV3(new TextEncoder().encode(JSON.stringify(doc)), hex(nonceHex, 32), { repo: TINFOIL_ROUTER, project: TINFOIL_ROUTER }));
  const key = report.verifiedFacts?.tlsPublicKeyFP;
  if (!key) throw new Error("the report covers no TLS key");
  return key;
}

/** What a green verdict still doesn't prove. Shown with it, never left to the README. */
export function verifiedLimits(providerId: string): string {
  return providerId === "nearai"
    ? "Checked here: Intel's signature on NEAR's gateway and on each machine listed for this model, that the software shown is what booted, and that this connection ends in that gateway. Not checked: NVIDIA's evidence for the GPU, and whether that software is a release anyone has reviewed (NEAR publishes no list to compare with)."
    : "Checked here: the hardware maker's signature, that the machine runs a release from Tinfoil's public registry, and that this connection ends in it. Not checked: the machines Tinfoil's router passes the request on to. That verified router checks those itself.";
}
