/**
 * ISO/IEC 7816-4 + ETSI TS 102 221 / 3GPP status-word (SW1 SW2) dictionary.
 *
 * Entries support wildcards: `X` matches any nibble in that position. Ranged
 * meanings (61xx, 6Cxx, 63Cx, 9Fxx) carry a formatter that explains the
 * variable low byte. Wildcards belong to the table only — an input status word
 * must be four concrete hex digits.
 */

export type SwCategory = "ok" | "warning" | "error" | "info";

/** Optional command context: some status words mean different things per command. */
export interface SwContext {
  /** INS byte of the command the status word answers. */
  ins?: number;
  /** True only for a valid UICC retry-counter query with an empty data field. */
  pinRetryQuery?: boolean;
}

interface SwEntry {
  pattern: string; // 4 hex chars, `X` = wildcard
  category: SwCategory;
  meaning: string | ((ctx: SwContext) => string);
  detail?: (sw1: number, sw2: number, ctx: SwContext) => string;
}

/** INS values of the PIN commands (VERIFY, CHANGE, DISABLE, ENABLE, UNBLOCK). */
const PIN_INS = new Set([0x20, 0x24, 0x26, 0x28, 0x2c]);

const hex2 = (n: number) => n.toString(16).toUpperCase().padStart(2, "0");

/**
 * A length carried in one byte. '00' is not "zero bytes": as an Le value it
 * means the maximum, 256 (ETSI TS 102 221 §10.1.6).
 */
function leText(sw2: number): string {
  return sw2 === 0
    ? "Le = 00 (as an Le byte, '00' means up to 256 bytes, not zero)"
    : `Le = ${sw2} (0x${hex2(sw2)})`;
}

const TABLE: SwEntry[] = [
  { pattern: "9000", category: "ok", meaning: "Normal ending, command successful." },
  {
    pattern: "91XX",
    category: "ok",
    meaning: "Normal ending with a proactive command pending (SIM Toolkit).",
    detail: (_1, sw2) => `Proactive command data is waiting. Issue FETCH with ${leText(sw2)}.`,
  },
  {
    pattern: "92XX",
    category: "info",
    meaning:
      "On a UICC (TS 102 221): normal ending, with extra information concerning an ongoing data transfer session. Classic SIMs (TS 51.011) use 92XX for other conditions, which this table does not cover.",
  },
  {
    pattern: "9300",
    category: "warning",
    meaning:
      "SIM Application Toolkit is busy. The command cannot be executed at present; further normal commands are allowed.",
  },
  {
    pattern: "9FXX",
    category: "ok",
    meaning: "Normal ending, response data available (classic GSM A0 cards).",
    detail: (_1, sw2) => `Issue GET RESPONSE with ${leText(sw2)}.`,
  },
  {
    pattern: "61XX",
    category: "ok",
    meaning: "Normal ending, response bytes available.",
    detail: (_1, sw2) => `Issue GET RESPONSE with ${leText(sw2)} on T=0.`,
  },
  {
    pattern: "62XX",
    category: "warning",
    meaning: "Warning: state of non-volatile memory unchanged.",
  },
  { pattern: "6281", category: "warning", meaning: "Part of returned data may be corrupted." },
  { pattern: "6282", category: "warning", meaning: "End of file/record reached before reading Le bytes, or unsuccessful search." },
  { pattern: "6283", category: "warning", meaning: "Selected file invalidated / deactivated." },
  { pattern: "6284", category: "warning", meaning: "FCI not formatted per ISO 7816-4." },
  { pattern: "6285", category: "warning", meaning: "Selected file in termination state." },
  { pattern: "62F1", category: "warning", meaning: "More data available." },
  { pattern: "62F2", category: "warning", meaning: "More data available and proactive command pending." },
  { pattern: "62F3", category: "warning", meaning: "Response data available." },
  {
    pattern: "63XX",
    category: "warning",
    meaning: "Warning: state of non-volatile memory changed.",
  },
  { pattern: "63F1", category: "warning", meaning: "More data expected." },
  { pattern: "63F2", category: "warning", meaning: "More data expected and proactive command pending." },
  {
    // TS 102 221 Table 10.9 and §§11.1.9–11.1.13: PIN commands report
    // retries left; empty VERIFY/UNBLOCK query without spending an attempt.
    pattern: "63CX",
    category: "warning",
    meaning: (ctx) =>
      ctx.ins === undefined
        ? "Counter in the low nibble; its meaning depends on the command."
        : PIN_INS.has(ctx.ins)
          ? ctx.pinRetryQuery
            ? "PIN retry counter query; no verification attempted."
            : "PIN retry counter; verification failed if a code was supplied."
          : "Command successful, but only after the card used its internal update retry routine.",
    detail: (_1, sw2, ctx) => {
      const x = sw2 & 0x0f;
      if (ctx.ins === undefined) {
        return `After a PIN command: ${x} attempt(s) remain; an empty VERIFY PIN or UNBLOCK PIN queries the counter without an attempt. For other commands: ${x} internal retry(ies).`;
      }
      if (ctx.pinRetryQuery) return `${x} PIN attempt(s) remaining; no attempt was spent.`;
      return PIN_INS.has(ctx.ins)
        ? `${x} PIN attempt(s) remaining before the code blocks.`
        : `${x} internal retry(ies) were needed.`;
    },
  },
  { pattern: "6400", category: "error", meaning: "Execution error; state unchanged." },
  { pattern: "6500", category: "error", meaning: "Execution error; state may have changed." },
  { pattern: "6581", category: "error", meaning: "Memory failure / problem." },
  { pattern: "6700", category: "error", meaning: "Wrong length (Lc/Le incorrect)." },
  { pattern: "6800", category: "error", meaning: "CLA function not supported." },
  { pattern: "6881", category: "error", meaning: "Logical channel not supported." },
  { pattern: "6882", category: "error", meaning: "Secure messaging not supported." },
  { pattern: "6900", category: "error", meaning: "Command not allowed." },
  { pattern: "6981", category: "error", meaning: "Command incompatible with file structure." },
  { pattern: "6982", category: "error", meaning: "Security status not satisfied. Check the operation's access rule." },
  { pattern: "6983", category: "error", meaning: "Authentication method blocked (PIN/PUK exhausted)." },
  { pattern: "6984", category: "error", meaning: "Referenced data invalidated." },
  { pattern: "6985", category: "error", meaning: "Conditions of use not satisfied." },
  { pattern: "6986", category: "error", meaning: "Command not allowed (no current EF)." },
  { pattern: "6987", category: "error", meaning: "Expected secure-messaging data objects missing." },
  { pattern: "6988", category: "error", meaning: "Secure-messaging data objects incorrect." },
  { pattern: "6989", category: "error", meaning: "Command not allowed — secure channel — security not satisfied." },
  { pattern: "6A80", category: "error", meaning: "Incorrect parameters in the data field." },
  { pattern: "6A81", category: "error", meaning: "Function not supported." },
  { pattern: "6A82", category: "error", meaning: "File or application not found." },
  { pattern: "6A83", category: "error", meaning: "Record not found." },
  { pattern: "6A84", category: "error", meaning: "Not enough memory space in the file." },
  { pattern: "6A86", category: "error", meaning: "Incorrect parameters P1-P2." },
  { pattern: "6A87", category: "error", meaning: "Lc inconsistent with P1-P2." },
  { pattern: "6A88", category: "error", meaning: "Referenced data / reference data not found." },
  { pattern: "6B00", category: "error", meaning: "Wrong parameters P1-P2 (offset outside the EF)." },
  {
    pattern: "6CXX",
    category: "error",
    meaning: "Wrong Le; exact length is available.",
    detail: (_1, sw2) => `Re-issue the command with ${leText(sw2)}.`,
  },
  { pattern: "6D00", category: "error", meaning: "Instruction (INS) not supported or invalid." },
  { pattern: "6E00", category: "error", meaning: "Class (CLA) not supported." },
  { pattern: "6F00", category: "error", meaning: "No precise diagnosis (technical problem)." },
  { pattern: "9850", category: "error", meaning: "INCREASE cannot be performed, maximum value reached." },
  // 98 6X: TS 102 221 Table 10.15 gives the generic meaning; 3GPP TS 31.102
  // §7.3 gives the USIM AUTHENTICATE meaning of the same codes.
  {
    pattern: "9862",
    category: "error",
    meaning: "Authentication error, application specific (USIM AUTHENTICATE: incorrect MAC).",
  },
  { pattern: "9863", category: "error", meaning: "Security session or association expired." },
  {
    pattern: "9864",
    category: "error",
    meaning: (ctx) =>
      ctx.ins === 0x76
        ? "Minimum UICC suspension time is too long."
        : ctx.ins === 0x88 || ctx.ins === 0x89
          ? "Authentication error, security context not supported."
          : "After SUSPEND UICC: minimum UICC suspension time is too long. After USIM AUTHENTICATE: authentication error, security context not supported.",
  },
  { pattern: "9865", category: "error", meaning: "Key freshness failure (USIM AUTHENTICATE)." },
  { pattern: "9866", category: "error", meaning: "Authentication error, no memory space available (USIM AUTHENTICATE)." },
  { pattern: "9867", category: "error", meaning: "Authentication error, no memory space available in EF_MUK (USIM AUTHENTICATE)." },
  // ISO/IEC 7816-4 and ETSI TS 102 222 (file creation).
  { pattern: "6A85", category: "error", meaning: "Lc inconsistent with the TLV structure of the data field." },
  { pattern: "6A89", category: "error", meaning: "File already exists (CREATE FILE: the file ID is already in use)." },
  { pattern: "6A8A", category: "error", meaning: "DF name already exists (CREATE FILE: the AID / DF name is already in use)." },
  // Classic GSM SIM (CLA A0), 3GPP TS 51.011 §9.4.
  { pattern: "9400", category: "error", meaning: "No EF selected (classic SIM, TS 51.011 §9.4.4)." },
  { pattern: "9402", category: "error", meaning: "Out of range: invalid address (classic SIM, TS 51.011 §9.4.4)." },
  {
    pattern: "9404",
    category: "error",
    meaning: "File ID not found, or pattern not found by SEEK (classic SIM, TS 51.011 §9.4.4). The UICC equivalent is 6A82.",
  },
  { pattern: "9408", category: "error", meaning: "File is inconsistent with the command (classic SIM, TS 51.011 §9.4.4). The UICC equivalent is 6981." },
  { pattern: "9802", category: "error", meaning: "No CHV initialised (classic SIM, TS 51.011 §9.4.5)." },
  {
    pattern: "9804",
    category: "error",
    meaning:
      "Access condition not fulfilled; or CHV / UNBLOCK CHV verification failed with at least one attempt left; or authentication failed (classic SIM, TS 51.011 §9.4.5).",
  },
  { pattern: "9808", category: "error", meaning: "In contradiction with CHV status (classic SIM, TS 51.011 §9.4.5)." },
  { pattern: "9810", category: "error", meaning: "In contradiction with invalidation status (classic SIM, TS 51.011 §9.4.5)." },
  {
    pattern: "9840",
    category: "error",
    meaning: "CHV or UNBLOCK CHV verification failed with no attempt left; the CHV or UNBLOCK CHV is now blocked (classic SIM, TS 51.011 §9.4.5).",
  },
];

export interface SwResult {
  sw: string;
  category: SwCategory;
  meaning: string;
  detail?: string;
}

/**
 * Look up a 2-byte status word (e.g. "9000", "61 20", "6A82"). Whitespace,
 * `0x` prefixes and `: _ -` separators are ignored; anything other than exactly
 * four hex digits is rejected. Pass the command's INS as context where known.
 */
export function decodeStatusWord(input: string, ctx: SwContext = {}): SwResult {
  const hex = input.replace(/0x/gi, "").replace(/[\s:_-]/g, "").toUpperCase();
  if (!/^[0-9A-F]{4}$/.test(hex)) {
    throw new Error("A status word is exactly 2 bytes (4 hex digits), e.g. 9000.");
  }
  const sw1 = parseInt(hex.slice(0, 2), 16);
  const sw2 = parseInt(hex.slice(2, 4), 16);

  // Most-specific match first (fewest wildcards).
  const ranked = [...TABLE].sort(
    (a, b) => countWildcards(a.pattern) - countWildcards(b.pattern)
  );
  for (const entry of ranked) {
    if (matches(entry.pattern, hex)) {
      return {
        sw: hex,
        category: entry.category,
        meaning: typeof entry.meaning === "function" ? entry.meaning(ctx) : entry.meaning,
        detail: entry.detail?.(sw1, sw2, ctx),
      };
    }
  }
  return {
    sw: hex,
    category: "info",
    meaning:
      "Not in this tool's bundled table. It may be proprietary, application-specific or a classic-SIM (TS 51.011) code.",
  };
}

function countWildcards(pattern: string): number {
  return (pattern.match(/X/g) || []).length;
}

function matches(pattern: string, hex: string): boolean {
  for (let i = 0; i < 4; i++) {
    if (pattern[i] === "X") continue;
    if (pattern[i] !== hex[i]) return false;
  }
  return true;
}

/** Full table export for the SW-lookup reference page. */
export function statusWordTable(): { sw: string; category: SwCategory; meaning: string }[] {
  return TABLE.map((e) => ({
    sw: e.pattern,
    category: e.category,
    meaning: typeof e.meaning === "function" ? e.meaning({}) : e.meaning,
  }));
}
