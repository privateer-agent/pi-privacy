// The `/pii` command — the user's own lever on the PII gate, at the keyboard.
//
// Every other control over PII in this package is set BEFORE the session starts (an
// env var, a config file, a code option). That is the wrong end of the day for the
// case this exists for: you are mid-task, the payload is a fixture file full of
// email-shaped strings, and the gate is asking about all of them. The honest answer
// to "I know, and I want it off for this session" is a command that turns it off —
// not training the user to hammer "Send as-is" until they stop reading the prompt.
//
// Pure: parses one argument string and renders what the user is told. The session
// state it describes lives in extension.ts, which applies the returned mode.
//
// Two properties this module exists to keep honest:
//
//   * A bypass says exactly what it bypassed. `/pii off` drops the PII gate and the
//     PII half of the tool-exfil gate — it does NOT touch credentials arriving in a
//     tool result, credentials leaving via a tool, or a downgrade carrying them. The
//     message lists what is still on, computed from the policies actually in force,
//     so it can never claim a guard the session doesn't have.
//   * It is SESSION-scoped, and says so. A bypass that outlived the session it was
//     typed in would be a config change wearing a command's clothes.

export type PiiMode = "warn" | "redact" | "off";

// What the user asked for. `restore` clears the session override; `status` changes
// nothing. Unknown words are their own case — never coerced to a mode, since guessing
// "of" meant "off" is guessing about a guard.
export type PiiCommandAction =
  | { kind: "set"; mode: PiiMode }
  | { kind: "restore" }
  | { kind: "status" }
  | { kind: "unknown"; word: string };

// The words the command accepts, and the completions it offers.
export const PII_COMMAND_WORDS = ["off", "warn", "redact", "on", "status"] as const;

const SYNONYMS: Record<string, PiiCommandAction> = {
  off: { kind: "set", mode: "off" },
  bypass: { kind: "set", mode: "off" },
  disable: { kind: "set", mode: "off" },
  warn: { kind: "set", mode: "warn" },
  ask: { kind: "set", mode: "warn" },
  prompt: { kind: "set", mode: "warn" },
  redact: { kind: "set", mode: "redact" },
  mask: { kind: "set", mode: "redact" },
  on: { kind: "restore" },
  restore: { kind: "restore" },
  reset: { kind: "restore" },
  default: { kind: "restore" },
  status: { kind: "status" },
  show: { kind: "status" },
};

// Parse the raw argument string. Pi hands the handler a string, but the structural
// type is `unknown` (a host that passes something else must not crash a guard), so
// anything non-string is treated as no argument at all → status.
export function parsePiiCommand(args: unknown): PiiCommandAction {
  const word = (typeof args === "string" ? args : "").trim().split(/\s+/)[0]?.toLowerCase() ?? "";
  if (!word) return { kind: "status" };
  return SYNONYMS[word] ?? { kind: "unknown", word };
}

export interface PiiCommandState {
  // The policy the session was configured with (option/env/file).
  configured: PiiMode;
  // The current session override, if any — undefined means "the configured one".
  session: PiiMode | undefined;
  // The policies whose gates the bypass does NOT lift, so the message can name the
  // ones actually in force rather than a hopeful list.
  toolExfilPolicy: "warn" | "block" | "off";
  toolResultPolicy: "warn" | "redact" | "off";
  downgradePolicy: "warn" | "block" | "off";
  // How the command is spelled in this install (it is renameable).
  commandName: string;
}

export interface PiiCommandOutcome {
  // The session override to store. undefined = follow the configured policy.
  session: PiiMode | undefined;
  // Did the effective mode actually change? extension.ts clears the session's
  // remembered PII answers on a change — a new instruction from the user replaces
  // the old ones rather than layering on top of them.
  changed: boolean;
  message: string;
  level: "info" | "warning";
}

const MODE_BLURB: Record<PiiMode, string> = {
  warn: "you are asked before PII goes down an unverified channel",
  redact: "PII is masked before send, without asking",
  off: "outbound requests are not gated on PII at all",
};

// What still fires after a bypass, given the policies in force. Only guards that are
// actually ON are listed — a "still protected by" line naming a disabled gate is the
// exact overclaim this package exists to avoid.
function stillOn(s: PiiCommandState): string[] {
  const on: string[] = [];
  if (s.toolExfilPolicy !== "off") on.push("credentials leaving via a tool call");
  if (s.toolResultPolicy !== "off") on.push("credentials arriving in a tool result");
  if (s.downgradePolicy !== "off") on.push("a model downgrade carrying credentials");
  return on;
}

function statusLine(s: PiiCommandState): string {
  const effective = s.session ?? s.configured;
  const source = s.session ? `set by /${s.commandName} this session` : "configured";
  return (
    `PII gate: ${effective} (${source}) — ${MODE_BLURB[effective]}. ` +
    `Configured: ${s.configured}. Tool exfil: ${s.toolExfilPolicy}. Tool result: ${s.toolResultPolicy}. ` +
    `Downgrade: ${s.downgradePolicy}.`
  );
}

const usage = (name: string) => `Usage: /${name} ${PII_COMMAND_WORDS.join(" | ")}.`;

// Apply one invocation to the current state. Pure — returns the new session override
// and exactly what the user is told about it.
export function runPiiCommand(args: unknown, s: PiiCommandState): PiiCommandOutcome {
  const action = parsePiiCommand(args);
  const before = s.session ?? s.configured;

  if (action.kind === "status")
    return { session: s.session, changed: false, message: `${statusLine(s)} ${usage(s.commandName)}`, level: "info" };

  if (action.kind === "unknown")
    return {
      session: s.session,
      changed: false,
      // Say what is still in force, so a mistyped bypass can't be mistaken for a
      // successful one: the user who typed `/pii of` must not walk away believing
      // the gate is down.
      message: `"${action.word}" is not a /${s.commandName} setting — nothing changed. ${statusLine(s)} ${usage(s.commandName)}`,
      level: "warning",
    };

  if (action.kind === "restore") {
    if (s.configured === "off")
      return {
        session: undefined,
        changed: before !== "off",
        message:
          `Your configured PII policy is "off", so there is nothing to restore — the gate stays off. ` +
          `Use /${s.commandName} warn or /${s.commandName} redact to turn it on for this session.`,
        level: "warning",
      };
    return {
      session: undefined,
      changed: before !== s.configured,
      message: `PII gate restored to your configured policy: ${s.configured} — ${MODE_BLURB[s.configured]}.`,
      level: "info",
    };
  }

  const changed = before !== action.mode;
  if (action.mode === "off") {
    const on = stillOn(s);
    const remains = on.length
      ? `Still on: ${on.join(", ")}.`
      : `Nothing else is gating this session — the tool, result and downgrade guards are all off too.`;
    return {
      session: "off",
      changed,
      message:
        `⚑ PII gate OFF for this session. Outbound requests are no longer scanned-and-gated for PII, and a ` +
        `tool call carrying PII but no credential no longer prompts. ${remains} ` +
        `This lasts for this session only — /${s.commandName} on restores "${s.configured}", and so does a restart.`,
      // A bypass is not routine output. It stays at warning level so it reads as the
      // guard coming down, which is what it is.
      level: "warning",
    };
  }

  return {
    session: action.mode,
    changed,
    message:
      `PII gate: ${action.mode} for this session — ${MODE_BLURB[action.mode]}.` +
      (action.mode === s.configured ? "" : ` (Configured: ${s.configured}.)`) +
      (changed ? " Earlier answers this session are cleared, so the gate re-asks about PII already in context." : ""),
    level: "info",
  };
}
