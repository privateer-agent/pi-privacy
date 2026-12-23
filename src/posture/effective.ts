import { PROVIDER_BY_ID, isLocalEndpoint } from "../providers/catalog.ts";
import type { PrivacyTier } from "./tiers.ts";

// Resolve a provider's effective tier, accounting for on-device detection and
// posture-aware providers. `zdrEnforced` reflects whether ZDR routing is actively
// pinned this session (OpenRouter). The one honest source of truth shared by the
// badge layer, the picker sort, and posture verification.
//
// NOTE: for TEE providers this returns only the pre-attestation CEILING
// (tee-verified as an advertised capability). The real green/yellow/red verdict
// comes from verifyModelPosture() at runtime — never claim tee-verified from this
// function alone.
export function effectiveTier(
  providerId: string,
  opts: { baseUrl?: string; modelId?: string; zdrEnforced?: boolean; verifiedTee?: boolean } = {},
): PrivacyTier {
  const p = PROVIDER_BY_ID[providerId];
  if (!p) return "standard";
  // Where the prompt goes decides, not what the provider is called: "ollama" can be
  // another computer (OLLAMA_HOST), and any provider can be pointed at another address.
  if (opts.baseUrl ? isLocalEndpoint(opts.baseUrl) : p.local) return onDeviceTier(opts.modelId);
  if (opts.baseUrl && !servedBy(opts.baseUrl, p.baseUrl)) return "standard";
  if (p.postureAware && p.id === "openrouter") {
    return opts.zdrEnforced ? "zdr-enforced" : "zdr-policy";
  }
  // Privateer: the tee-verified ceiling is reachable ONLY through the in-app account
  // channel. The public developer key (sk-priv-…) is server-proxied — the proxy
  // mediates attestation, so we can't verify the enclave itself — and floors to
  // zdr-policy. Never claim tee-verified from the public key alone.
  if (p.postureAware && p.id === "privateer") {
    return opts.verifiedTee ? "tee-verified" : "zdr-policy";
  }
  return p.tier;
}

// Ollama's cloud models answer on localhost like the rest, but Ollama passes the prompt on
// to its own servers. Its tags for them end in "cloud" ("kimi-k3:cloud", "gpt-oss:120b-cloud").
export function onDeviceTier(modelId?: string): PrivacyTier {
  return /[:-]cloud$/i.test(modelId ?? "") ? "standard" : "local";
}

// The provider's own host, or a subdomain of it such as a regional one.
function servedBy(baseUrl: string, own?: string): boolean {
  if (!own) return false;
  try {
    const url = new URL(baseUrl);
    const host = new URL(own).hostname;
    return url.protocol === "https:" && (url.hostname === host || url.hostname.endsWith(`.${host}`));
  } catch {
    return false;
  }
}
