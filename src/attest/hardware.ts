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

// What the machine was launched to run, as the CPU records it (MRCONFIGID). Version 1 is the
// software's hash. Version 3 is the hash of a small document around that hash, which the
// report leaves out. Its other members are all in the boot log or the software list, and
// most are optional, so it is rebuilt here with each combination of them.
function launchConfigs(version: number, software: Buffer, logged: Record<string, string>, appCompose: string): Buffer[] {
  if (version === 1) return [software];
  if (version !== 3) return [];
  const provider = JSON.parse(Buffer.from(logged["key-provider"] ?? "7b7d", "hex").toString("utf8")) as { name?: string; id?: string };
  const scripts = (JSON.parse(appCompose) as { init_script?: string | string[] }).init_script ?? [];
  const optional: [string, unknown][] = [
    ["app_id", logged["app-id"]],
    ["instance_id", logged["instance-id"]],
    ["key_provider_id", provider.id],
    ["gpu_policy_hash", logged["gpu-policy-hash"]],
    ["init_script_hashes", [scripts].flat().map((x) => sha("sha256", x).toString("hex"))],
    ["app_epoch", logged["app-epoch"] && Buffer.from(logged["app-epoch"], "hex").readUInt32BE()],
  ];
  const known = optional.filter(([, v]) => v !== undefined && v !== "");
  return Array.from({ length: 1 << known.length }, (_, pick) => {
    const doc = { version: 3, compose_hash: software.toString("hex"), key_provider: provider.name, ...Object.fromEntries(known.filter((_, i) => pick & (1 << i))) };
    return sha("sha256", "dstack-mr-config-v3:\0", canonicalJson(doc));
  });
}

// Replay the boot log to the register the CPU signed, and check that the configuration
// shown is the one that was booted. Digests are recomputed, never read from the log.
function checkDstackConfig(eventLog: unknown, appCompose: unknown, facts: TdxFacts): void {
  const events = (typeof eventLog === "string" ? JSON.parse(eventLog) : eventLog) as { imr?: number; event_type?: number; digest?: string; event?: string; event_payload?: string }[];
  if (!Array.isArray(events) || typeof appCompose !== "string" || !appCompose) throw new Error("the report doesn't say what software was booted");
  const type = Buffer.alloc(4);
  type.writeUInt32LE(DSTACK_RUNTIME_EVENT);
  let register: Buffer = Buffer.alloc(48);
  const logged: Record<string, string> = {};
  for (const e of events) {
    if (e?.imr !== 3) continue;
    let digest: Buffer;
    if (e.event_type === DSTACK_RUNTIME_EVENT) {
      const payload = e.event_payload ? hex(e.event_payload) : Buffer.alloc(0);
      digest = sha("sha384", type, ":", e.event ?? "", ":", payload);
      // The first is the boot measurement; a later one can't replace it.
      if (e.event) logged[e.event] ??= payload.toString("hex");
    } else digest = hex(e.digest, 48);
    register = sha("sha384", register, digest);
  }
  if (!register.equals(facts.rtMr3)) throw new Error("the boot log doesn't match what the hardware signed");
  const shown = sha("sha256", appCompose);
  if (logged["compose-hash"] !== shown.toString("hex") || !launchConfigs(facts.mrConfigId[0], shown, logged, appCompose).some((c) => c.equals(facts.mrConfigId.subarray(1, 33)))) {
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

// RFC 8785 for the values Phala's reports use: members sorted by name, whole numbers only.
function canonicalJson(v: unknown): string {
  if (Array.isArray(v)) return `[${v.map(canonicalJson).join(",")}]`;
  if (v && typeof v === "object") return `{${Object.entries(v).sort(([a], [b]) => (a < b ? -1 : 1)).map(([k, x]) => `${JSON.stringify(k)}:${canonicalJson(x)}`).join(",")}}`;
  if (typeof v === "number" && !Number.isSafeInteger(v)) throw new Error("the report is malformed");
  return JSON.stringify(v);
}

/**
 * Check a Phala report (GET /v1/aci/attestation?nonce=): the gateway we are connected to.
 *
 * The quote signs a statement of our nonce and a hash of the gateway's list of keys. That
 * list names the TLS key of each of its hostnames, so ours must be there for this host.
 *
 * The gateway passes prompts on to other enclaves, some run by other companies, and checks
 * those itself. That is only worth something if it never uses anything else, so a hostname
 * where it might is refused. It says which on this connection, from software it booted with.
 */
export async function verifyPhalaReport(raw: unknown, nonceHex: string, host: string, liveTlsKeyFp: string | undefined, verifyQuote: QuoteVerifier = verifyTdxQuote, now = Date.now()): Promise<void> {
  const report = raw as { api_version?: unknown; attestation?: { workload_keyset?: { not_after?: unknown; tls_public_keys?: { domain?: unknown; spki_sha256?: unknown }[] }; evidence?: { quote?: unknown; event_log?: unknown; app_compose?: unknown } }; service_capabilities?: { tee_only?: unknown } } | null;
  const nonce = hex(nonceHex, 32).toString("hex");
  const keys = report?.attestation?.workload_keyset;
  const evidence = report?.attestation?.evidence;
  if (report?.api_version !== "aci/1" || !keys || !evidence) throw new Error("the report is in a format we can't check");
  if (!liveTlsKeyFp) throw new Error("couldn't read the key of the connection to compare");

  const facts = await withTimeout(verifyQuote(hex(evidence.quote)));
  const digest = sha("sha256", canonicalJson(keys)).toString("hex");
  const statement = sha("sha256", `{"keyset_digest":"sha256:${digest}","nonce":"${nonce}","purpose":"aci.report_data.v1"}`);
  if (!facts.reportData.equals(Buffer.concat([statement, Buffer.alloc(32)]))) throw new Error("the hardware didn't sign these keys for our request");
  if (typeof keys.not_after !== "number" || now / 1000 >= keys.not_after) throw new Error("the report's keys have expired");
  const ours = Array.isArray(keys.tls_public_keys) && keys.tls_public_keys.some((k) => k?.domain === host && k.spki_sha256 === liveTlsKeyFp.toLowerCase());
  if (!ours) throw new Error("this connection doesn't end in the machine the report describes");
  checkDstackConfig(evidence.event_log, evidence.app_compose, facts);
  if (report.service_capabilities?.tee_only !== true) throw new Error("this address may pass prompts to machines that aren't enclaves");
}

/** What a green verdict still doesn't prove. Shown with it, never left to the README. */
export function verifiedLimits(providerId: string): string {
  if (providerId === "phala") {
    return "Checked here: Intel's signature on Phala's gateway, that the software shown is what booted, that it says it only passes prompts to other enclaves, and that this connection ends in it. Not checked: those other enclaves, which can belong to other companies such as Chutes or NEAR AI (the gateway checks them itself), and whether that software is a release anyone has reviewed (Phala publishes no list to compare with).";
  }
  return providerId === "nearai"
    ? "Checked here: Intel's signature on NEAR's gateway and on each machine listed for this model, that the software shown is what booted, and that this connection ends in that gateway. Not checked: NVIDIA's evidence for the GPU, and whether that software is a release anyone has reviewed (NEAR publishes no list to compare with)."
    : "Checked here: the hardware maker's signature, that the machine runs a release from Tinfoil's public registry, and that this connection ends in it. Not checked: the machines Tinfoil's router passes the request on to. That verified router checks those itself.";
}
