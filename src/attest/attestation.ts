import { randomBytes, createHash, X509Certificate } from "node:crypto";
import { request as httpsRequest } from "node:https";
import type { TLSSocket } from "node:tls";
import { gunzipSync } from "node:zlib";
import { verifyNearReport, verifyPhalaReport, verifyTinfoilDoc, type QuoteVerifier } from "./hardware.ts";

// Ported from privateer 0.2 (tree-cli/src/providers/attestation.ts). The pure
// attestation logic is verbatim; what changed for the public package:
//   - DROPPED the privateer-server-proxy path (fetchAttestationViaServer + the
//     auth/privateer import) — that's the private account channel, not public. The
//     host (privateer-agent) owns it: it authenticates its own OAuth session, hits its
//     own account server, and computes the verified verdict by REUSING interpretReport
//     / teePosture from this package, then injects the result via the extension's
//     resolveTier hook. pi-privacy grades Privateer's PUBLIC key at its zdr-policy floor.
//   - config type + base-URL constants inlined (no config/schema / registry deps).
// The SEV-SNP report_data parse, SPKI match, posture mappings are untouched.

const TIMEOUT_MS = 12_000;

export const NEARAI_BASE_URL = "https://cloud-api.near.ai/v1";
export const PHALA_BASE_URL = "https://inference.phala.com/v1";
export const TINFOIL_BASE_URL = "https://inference.tinfoil.sh/v1";

// Minimal provider config the attestation calls need (replaces ProviderConfig).
export interface AttestConfig {
  apiKey?: string;
  baseURL?: string;
}

export type TeePosture = "green" | "yellow" | "red";

// ── NEAR AI TEE attestation ──────────────────────────────────────────────────
// Every NEAR AI Cloud model runs inside a Trusted Execution Environment (Intel TDX
// confidential VM + NVIDIA confidential-computing GPU). On request, the gateway
// returns a cryptographic attestation report proving the model is running on
// genuine TEE hardware, with a signing key that never leaves the enclave bound to
// a caller-supplied nonce (report_data = signing_address || nonce).
//
// The claims in a report prove nothing by themselves, so interpretReport only reads them;
// the verdict comes from verifyNearReport (./hardware.ts), which follows each machine's
// signature to Intel's root and ties it to our nonce and our connection. Not checked:
// NVIDIA's evidence for the GPU, and whether the software that booted is a release anyone
// reviewed (NEAR publishes no list to compare with).

export interface Attestation {
  model: string;
  nonce: string; // the 32-byte hex nonce we sent (freshness / anti-replay)
  signingAddress?: string; // TEE-bound key that signs inference responses
  nonceEchoed: boolean; // our nonce appears in the report → it's fresh, not replayed
  hardware: string[]; // hardware the report CLAIMS, e.g. ["NVIDIA", "Intel TDX"]
  verified: boolean; // the hardware's own signature checks out and covers this connection
  problem?: string; // why not, when it doesn't
  raw: unknown; // full report, for display + external verification
}

function baseFor(cfg: AttestConfig): string {
  return (cfg.baseURL ?? NEARAI_BASE_URL).replace(/\/+$/, "");
}

// A 32-byte (64 hex char) random nonce, per NEAR's attestation API guidance.
export function randomNonce(): string {
  return randomBytes(32).toString("hex");
}

// Recursively find the first string value under any of `keys` (case-insensitive).
function deepFindString(obj: unknown, keys: string[]): string | undefined {
  const want = new Set(keys.map((k) => k.toLowerCase()));
  const stack: unknown[] = [obj];
  while (stack.length) {
    const cur = stack.pop();
    if (Array.isArray(cur)) {
      stack.push(...cur);
    } else if (cur && typeof cur === "object") {
      for (const [k, v] of Object.entries(cur)) {
        if (typeof v === "string" && want.has(k.toLowerCase()) && v.trim()) return v.trim();
        if (v && typeof v === "object") stack.push(v);
      }
    }
  }
  return undefined;
}

export type NearTransport = (url: string, headers: Record<string, string>) => Promise<{ doc: unknown; liveTlsKeyFp?: string }>;

// Fetch a model's attestation report and check it. Throws a readable error on missing
// key / network / HTTP failure so a caller can show "unverified"; a report that arrives
// but doesn't hold up comes back with `verified: false` and the reason.
export async function fetchAttestation(
  cfg: AttestConfig,
  modelId: string,
  transport: NearTransport = getWithPeerKey,
  verifyQuote?: QuoteVerifier,
): Promise<Attestation> {
  if (!cfg.apiKey) throw new Error("no API key");
  const nonce = randomNonce();
  const url =
    `${baseFor(cfg)}/attestation/report` +
    `?model=${encodeURIComponent(modelId)}&signing_algo=ecdsa&nonce=${nonce}&include_tls_fingerprint=true`;
  const { doc, liveTlsKeyFp } = await transport(url, { authorization: `Bearer ${cfg.apiKey}` });
  const att = interpretReport(modelId, nonce, doc);
  try {
    await verifyNearReport(doc, nonce, liveTlsKeyFp, verifyQuote);
    return { ...att, verified: true };
  } catch (e) {
    return { ...att, problem: (e as Error).message };
  }
}

// Fetch and check the report of Phala's gateway. Public, so it needs no key. It covers the
// gateway rather than one model: see verifyPhalaReport for what that does and doesn't prove.
export async function fetchPhalaAttestation(
  cfg: AttestConfig,
  modelId: string,
  transport: NearTransport = getWithPeerKey,
  verifyQuote?: QuoteVerifier,
): Promise<Attestation> {
  const base = (cfg.baseURL ?? PHALA_BASE_URL).replace(/\/+$/, "");
  const nonce = randomNonce();
  const { doc, liveTlsKeyFp } = await transport(`${base}/aci/attestation?nonce=${nonce}`, {});
  const quoted = !!(doc as { attestation?: { evidence?: { quote?: unknown } } } | null)?.attestation?.evidence?.quote;
  const att: Attestation = { model: modelId, nonce, nonceEchoed: false, hardware: quoted ? ["Intel TDX"] : [], verified: false, raw: doc };
  try {
    await verifyPhalaReport(doc, nonce, new URL(base).hostname, liveTlsKeyFp, verifyQuote);
    return { ...att, nonceEchoed: true, verified: true };
  } catch (e) {
    return { ...att, problem: (e as Error).message };
  }
}

// Read what a raw NEAR report claims. Pure, and never a verdict: `verified` is always
// false here, so a report someone else fetched can't be graded green from its text.
export function interpretReport(modelId: string, nonce: string, raw: unknown): Attestation {
  const signingAddress = deepFindString(raw, ["signing_address", "signingAddress", "address"]);
  // Hardware evidence is detected by scanning the serialized report for the quote
  // markers each vendor uses — robust to the exact response shape.
  const blob = JSON.stringify(raw).toLowerCase();
  const hardware: string[] = [];
  if (/nvidia|gpu/.test(blob)) hardware.push("NVIDIA");
  if (/intel|tdx/.test(blob)) hardware.push("Intel TDX");
  // Freshness/anti-replay: our nonce must appear in the report. Require a non-trivial
  // nonce — a real attestation nonce is 32 bytes (64 hex, see randomNonce). Guard
  // against an empty/short nonce, since blob.includes("") is vacuously true and would
  // score a missing nonce as "echoed" (matters when the nonce is externally supplied,
  // e.g. a server-proxied report rather than one bound to our own randomNonce).
  const nonceEchoed = nonce.length >= 16 && blob.includes(nonce.toLowerCase());

  return { model: modelId, nonce, signingAddress, nonceEchoed, hardware, verified: false, raw };
}

// Map an attestation to a status color. GREEN: the hardware signature was verified.
// YELLOW: a report came back but wasn't, or couldn't be. RED: no material.
export function teePosture(att: Attestation): TeePosture {
  if (att.verified) return "green";
  return !att.signingAddress && att.hardware.length === 0 ? "red" : "yellow";
}

// ── Tinfoil TEE attestation ──────────────────────────────────────────────────
// Tinfoil enclaves publish an attestation document at /.well-known/tinfoil-attestation:
// { format: <predicate URL>, body: <base64 (gzipped) hardware report> }. The
// document attests the *host* — the gateway itself runs in the enclave. For the
// SEV-SNP predicate, report_data[0:32] is the SHA-256 of the enclave's TLS public
// key (SPKI DER): TLS terminates inside the enclave, so matching that hash against
// the key on the connection that served the document proves the channel ends in
// attested hardware, once the hardware's signature on the report has been checked.
// Only a V3 document can be (Tinfoil's verifier dropped the older format), so an older
// one is read for display and never goes green.
//
// V3 (asked for with ?nonce=, the only format Tinfoil accepts from 2027-01-16) binds
// more: report_data is a hash of OUR nonce plus the hashes of a list of the enclave's
// keys and of its devices. So the key list is only believed once it, the nonce and the
// hardware report all agree (see interpretTinfoilV3).

export interface TinfoilAttestation {
  host: string; // host the document came from (attestation is per-host, not per-model)
  format: string; // predicate URL declaring the report type
  hardware: string[]; // TEE platform(s) the predicate names, e.g. ["AMD SEV-SNP"]
  attestedTlsKeyFp?: string; // report_data[0:32]: hash of the enclave's TLS key
  liveTlsKeyFp?: string; // hash of the TLS key that actually served the document
  tlsKeyMatched: boolean; // live key is the one the document names (a claim until `verified`)
  verified: boolean; // AMD/Intel signed this document, and it covers this connection's key
  problem?: string; // why not, when it isn't
  raw: unknown; // full document, for display + external verification
}

// What the transport hands back: the parsed well-known document plus the SPKI
// SHA-256 of the leaf cert on the connection that served it. Injectable so tests
// can exercise interpretation without a TLS handshake, and so the connection can be
// the real inference socket (see dispatcherTransport in ./dispatcher.ts).
// `nonce` (64 hex) goes on the request as ?nonce=; one that isn't sent can't be answered,
// and the document is then not confirmed.
export type TinfoilTransport = (host: string, nonce: string) => Promise<{ doc: unknown; liveTlsKeyFp?: string }>;

export const tinfoilAttestationUrl = (host: string, nonce: string) =>
  `https://${host}/.well-known/tinfoil-attestation?nonce=${nonce}`;

// Node's fetch never exposes the peer certificate, so this drops to https.request and
// reads the leaf cert off the socket that delivered the body — the binding is only
// meaningful against that exact connection.
export const httpsTransport: TinfoilTransport = (host, nonce) => getWithPeerKey(tinfoilAttestationUrl(host, nonce));

export const getWithPeerKey = (href: string, headers: Record<string, string> = {}): Promise<{ doc: unknown; liveTlsKeyFp?: string }> =>
  new Promise((resolve, reject) => {
    const url = new URL(href);
    const req = httpsRequest(
      {
        hostname: url.hostname,
        port: url.port ? Number(url.port) : 443,
        path: url.pathname + url.search,
        method: "GET",
        headers,
        timeout: TIMEOUT_MS,
        // Force a fresh connection + full TLS handshake every time. A pooled/
        // resumed TLS session skips re-sending the server cert, so
        // getPeerCertificate() returns {} on the abbreviated handshake and the
        // key binding silently fails (posture flips green→yellow on re-verify).
        // Attestation must observe a real handshake anyway, so no session reuse.
        agent: false,
      },
      (res) => {
        let liveTlsKeyFp: string | undefined;
        try {
          // getPeerCertificate(true) → include the full chain / raw DER even when
          // the default view would omit it.
          const peer = (res.socket as TLSSocket).getPeerCertificate(true);
          if (peer?.raw) {
            const spki = new X509Certificate(peer.raw).publicKey.export({ type: "spki", format: "der" });
            liveTlsKeyFp = createHash("sha256").update(spki).digest("hex");
          }
        } catch {
          // cert unavailable → binding stays unconfirmed (yellow), not an error
        }
        let body = "";
        res.on("data", (chunk) => (body += chunk));
        res.on("end", () => {
          if (!res.statusCode || res.statusCode < 200 || res.statusCode >= 300) {
            const hint = body.slice(0, 200).trim();
            reject(new Error(`HTTP ${res.statusCode} ${res.statusMessage ?? ""}${hint ? ` — ${hint}` : ""}`));
            return;
          }
          try {
            resolve({ doc: JSON.parse(body), liveTlsKeyFp });
          } catch {
            reject(new Error("attestation endpoint returned non-JSON"));
          }
        });
        res.on("error", reject);
      },
    );
    req.on("timeout", () => req.destroy(new Error(`timed out after ${TIMEOUT_MS / 1000}s`)));
    req.on("error", reject);
    req.end();
  });

// Fetch and interpret the attestation document for the configured Tinfoil endpoint.
// Needs no API key — the well-known endpoint is public.
export async function fetchTinfoilAttestation(
  cfg: AttestConfig,
  transport: TinfoilTransport = httpsTransport,
  verifyDoc: typeof verifyTinfoilDoc = verifyTinfoilDoc,
): Promise<TinfoilAttestation> {
  const host = new URL(cfg.baseURL ?? TINFOIL_BASE_URL).host;
  const nonce = randomBytes(32).toString("hex");
  const { doc, liveTlsKeyFp } = await transport(host, nonce);
  const att = interpretTinfoilDoc(host, doc, liveTlsKeyFp, nonce);
  if (att.format !== "" && (doc as { format?: unknown } | null)?.format !== TINFOIL_V3) {
    return { ...att, problem: "the report is in an old format whose signature can't be checked" };
  }
  try {
    const attestedTlsKeyFp = (await verifyDoc(doc, nonce)).toLowerCase();
    const verified = !!liveTlsKeyFp && attestedTlsKeyFp === liveTlsKeyFp.toLowerCase();
    return { ...att, attestedTlsKeyFp, tlsKeyMatched: verified, verified, ...(verified ? {} : { problem: "this connection doesn't end in the machine the report describes" }) };
  } catch (e) {
    return { ...att, problem: (e as Error).message };
  }
}

// Read what an attestation document claims. Pure, and never a verdict. Lenient: a
// malformed document degrades to "no material" (red) rather than throwing.
export function interpretTinfoilDoc(
  host: string,
  doc: unknown,
  liveTlsKeyFp?: string,
  nonce?: string,
): TinfoilAttestation {
  if ((doc as { format?: unknown } | null)?.format === TINFOIL_V3) return interpretTinfoilV3(host, doc, liveTlsKeyFp, nonce);
  const d = (doc ?? {}) as { format?: unknown; body?: unknown };
  const format = typeof d.format === "string" ? d.format : "";
  // Hardware evidence comes from the predicate URL itself (e.g.
  // ".../predicate/sev-snp-guest/v2", ".../snp-tdx-multiplatform/v1").
  const fmt = format.toLowerCase();
  const hardware: string[] = [];
  if (/sev|snp/.test(fmt)) hardware.push("AMD SEV-SNP");
  if (/tdx/.test(fmt)) hardware.push("Intel TDX");
  if (/nitro/.test(fmt)) hardware.push("AWS Nitro");

  // Decode the report: base64, gunzipped when the gzip magic leads.
  let report: Buffer | undefined;
  if (typeof d.body === "string" && d.body) {
    try {
      let bytes = Buffer.from(d.body, "base64");
      if (bytes[0] === 0x1f && bytes[1] === 0x8b) bytes = gunzipSync(bytes);
      report = bytes;
    } catch {
      // undecodable body → treated as absent
    }
  }

  // The SEV-SNP report layout puts report_data (64 bytes) at 0x50; Tinfoil packs
  // the TLS-key hash into its first half. Only that predicate's layout is known, so
  // other formats fall back to scanning the report for the live key's bytes.
  const attestedTlsKeyFp =
    /sev-snp-guest/.test(fmt) && report && report.length >= 0x90
      ? report.subarray(0x50, 0x70).toString("hex")
      : undefined;
  const tlsKeyMatched =
    !!liveTlsKeyFp &&
    !!report &&
    (attestedTlsKeyFp === liveTlsKeyFp || report.includes(Buffer.from(liveTlsKeyFp, "hex")));

  return { host, format, hardware, attestedTlsKeyFp, liveTlsKeyFp, tlsKeyMatched, verified: false, raw: doc };
}

const TINFOIL_V3 = "https://tinfoil.sh/predicate/attestation/v3";
const REPORT_DATA_V1 = "https://tinfoil.sh/report-data/v1";

// report_data = SHA-256(algorithm ‖ nonce ‖ SHA-256(crypto_material) ‖ SHA-256(device_evidence)),
// zero-padded to 64 bytes. It is recomputed here from the bytes we received and the nonce
// we sent, never read from the document's own `challenge` or `endorsed` copies.
function interpretTinfoilV3(host: string, doc: unknown, liveTlsKeyFp?: string, nonce?: string): TinfoilAttestation {
  const d = doc as { cpu_evidence?: { format?: unknown; report_base64?: unknown }; crypto_material?: unknown; device_evidence?: unknown };
  const bytes = (v: unknown) => Buffer.from(typeof v === "string" ? v : "", "base64");
  const sha256 = (...parts: (string | Buffer)[]) => parts.reduce((h, p) => h.update(p), createHash("sha256")).digest();

  const format = typeof d.cpu_evidence?.format === "string" ? d.cpu_evidence.format : "";
  const report = bytes(d.cpu_evidence?.report_base64);
  const sevSnp = /sev-snp/i.test(format);
  const hardware = !report.length ? [] : sevSnp ? ["AMD SEV-SNP"] : /tdx/i.test(format) ? ["Intel TDX"] : [];

  const material = bytes(d.crypto_material);
  let attestedTlsKeyFp: string | undefined;
  if (nonce && /^[0-9a-f]{64}$/.test(nonce) && material.length && hardware.length) {
    const expected = Buffer.concat([
      sha256(REPORT_DATA_V1, Buffer.from(nonce, "hex"), sha256(material), sha256(bytes(d.device_evidence))),
      Buffer.alloc(32),
    ]);
    // 64 bytes at 0x50 of an SEV-SNP report; at 568 of a TDX quote (48-byte header, then 520 into the body).
    const at = sevSnp ? 0x50 : 568;
    if (report.subarray(at, at + 64).equals(expected)) {
      try {
        const items = (JSON.parse(material.toString("utf8")) as { items?: { id?: unknown; format?: unknown; data?: unknown }[] }).items ?? [];
        const tls = items.find((i) => i.id === "tls" && i.format === "https://tinfoil.sh/key/spki-fp-sha256/v1")?.data;
        if (typeof tls === "string" && /^[0-9a-f]{64}$/.test(tls)) attestedTlsKeyFp = tls;
      } catch {
        // unreadable key list → no attested key
      }
    }
  }
  return { host, format, hardware, attestedTlsKeyFp, liveTlsKeyFp, tlsKeyMatched: !!liveTlsKeyFp && attestedTlsKeyFp === liveTlsKeyFp, verified: false, raw: doc };
}

// Posture mapping for Tinfoil, mirroring teePosture. GREEN: the hardware signature was
// verified and covers the live TLS key. YELLOW: a report came back but that wasn't
// established. RED: no attestation material at all.
export function tinfoilTeePosture(att: TinfoilAttestation): TeePosture {
  if (att.verified) return "green";
  return att.hardware.length === 0 && !att.attestedTlsKeyFp ? "red" : "yellow";
}
