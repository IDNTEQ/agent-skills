/**
 * Recognise what kind of SIM identifier a pasted string is, and decode it with the matching
 * parser: ICCID (printed or raw EF_ICCID), IMSI (printed or raw EF_IMSI), EID or an SGP.22
 * activation code.
 *
 * IMEIs are not detected: a 15-digit IMEI and a 15-digit IMSI look the same. Call
 * `parseImei` when you know the input is an IMEI.
 */

import { parseActivationCode, type ActivationCodeResult } from "./activationCode.js";
import { parseEid, type EidResult } from "./eid.js";
import { nibbleSwap, normalizeHex } from "./hex.js";
import { parseIccid, type IccidResult } from "./iccid.js";
import { looksLikeRawEfImsi, parseImsiInput, type ImsiInput } from "./imsi.js";
import type { NumberingData } from "./numbering.js";

export type Detected =
  | { kind: "activation-code"; result: ActivationCodeResult }
  | { kind: "eid"; result: EidResult }
  | { kind: "iccid"; result: IccidResult }
  | { kind: "imsi"; result: ImsiInput }
  | { kind: "unknown"; reason: string };

const UNKNOWN_DIGITS = (n: number) =>
  `${n} digits. ICCIDs have 18 to 20 digits and start with 89, IMSIs have up to 15, EIDs have 32.`;

/** Null for empty input. Never throws: parser errors come back as "unknown" with the reason. */
export function detectIdentifier(raw: string, opts: { data?: NumberingData } = {}): Detected | null {
  const { data } = opts;
  const s = raw.trim();
  if (!s) return null;
  try {
    if (/^LPA:/i.test(s) || s.includes("$")) return { kind: "activation-code", result: parseActivationCode(s) };

    const compact = s.replace(/[\s:.,_-]/g, "");
    if (/^\d+$/.test(compact)) {
      if (compact.length === 32) return { kind: "eid", result: parseEid(compact) };
      if (looksLikeRawEfImsi(s)) return { kind: "imsi", result: parseImsiInput(s, { data }) };
      if (compact.length >= 18 && compact.length <= 20 && compact.startsWith("89")) return { kind: "iccid", result: parseIccid(compact, { data }) };
      if (compact.length % 2 === 0 && compact.length >= 18 && compact.length <= 20 && nibbleSwap(compact).startsWith("89"))
        return { kind: "iccid", result: parseIccid(compact, { data }) };
      if (compact.length >= 6 && compact.length <= 15) return { kind: "imsi", result: parseImsiInput(compact, { data }) };
      return { kind: "unknown", reason: UNKNOWN_DIGITS(compact.length) };
    }

    const hex = normalizeHex(s);
    if (/^[0-9A-F]+$/.test(hex)) {
      // A printed ICCID with F padding.
      const digits = hex.replace(/F+$/, "");
      if (/^89\d{16,18}$/.test(digits)) return { kind: "iccid", result: parseIccid(hex, { data }) };
      // Raw card content: EF_ICCID (swapped BCD, F padding) or EF_IMSI (length byte first).
      if (hex.length === 20 && nibbleSwap(hex).startsWith("89")) return { kind: "iccid", result: parseIccid(hex, { forceRaw: true, data }) };
      if (looksLikeRawEfImsi(hex)) return { kind: "imsi", result: parseImsiInput(hex, { data }) };
      return { kind: "unknown", reason: "Hex that is neither EF_ICCID nor EF_IMSI content." };
    }
    return { kind: "unknown", reason: "Paste digits (ICCID, IMSI, EID), raw EF_ICCID or EF_IMSI hex, or an LPA:1$… activation code." };
  } catch (e) {
    return { kind: "unknown", reason: (e as Error).message };
  }
}
