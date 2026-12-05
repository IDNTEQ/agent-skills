/**
 * USSD string coding, as carried in the MAP ussd-String parameter.
 *
 * - The USSD data coding scheme is coded like the Cell Broadcast DCS
 *   (3GPP TS 23.038 §5; TS 29.002 USSD-DataCodingScheme). 0x0F is coding
 *   group 0000 with "language unspecified": GSM 7-bit default alphabet.
 *   0x48 is coding group 01xx (general data coding), uncompressed, no
 *   message class, character set UCS2.
 * - GSM 7-bit text is packed 8 characters to 7 octets (TS 23.038 §6.1.2.3).
 *   USSD has one extra rule: when the text is 8n-1 septets long, the 7 spare
 *   bits at the end would read as "@", so they are filled with <CR>; and when
 *   the text itself ends in <CR> on an octet boundary, a second <CR> is added
 *   (TS 23.038 §6.1.2.3.1).
 * - A USSD string is at most 160 octets: 182 packed septets or 80 UCS-2
 *   characters.
 */

import { pack7bit, unpack7bit, septetsToString, stringToSeptets } from "../../../smpp-pdu/text/gsm7.js";

export const DCS_GSM7 = 0x0f;
export const DCS_UCS2 = 0x48;
export const USSD_STRING_MAX_OCTETS = 160;
const CR = 0x0d;

export type UssdPadding = "none" | "CR" | "CR CR";

export interface UssdCoding {
  text: string;
  dcs: number;
  dcsMeaning: string;
  encoding: "GSM 7-bit" | "UCS-2";
  /** Characters in the text (user-perceived code points). */
  chars: number;
  /** GSM 7-bit: septets for the text (extension characters count two), before padding. */
  septets?: number;
  /** <CR> padding added under TS 23.038 §6.1.2.3.1. */
  padding: UssdPadding;
  /** The ussd-String octets. */
  bytes: Uint8Array;
  hex: string;
  /** More than 160 octets: does not fit one USSD string. */
  over: boolean;
}

const toHex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).toUpperCase().padStart(2, "0")).join(" ");

/** Pack septets for a USSD string, applying the <CR> padding rule. */
export function packUssd7(septets: number[]): { bytes: Uint8Array; padding: UssdPadding } {
  const s = septets.slice();
  let padding: UssdPadding = "none";
  if (s.length % 8 === 7) {
    s.push(CR);
    padding = "CR";
  } else if (s.length > 0 && s.length % 8 === 0 && s[s.length - 1] === CR) {
    s.push(CR);
    padding = "CR CR";
  }
  return { bytes: pack7bit(s), padding };
}

/** Code a text as a USSD string: GSM 7-bit packed when every character is in the default alphabet, UCS-2 otherwise. */
export function encodeUssdString(text: string): UssdCoding {
  const chars = [...text].length;
  const septets = stringToSeptets(text);
  if (septets) {
    const { bytes, padding } = packUssd7(septets);
    return {
      text, chars, septets: septets.length, padding, bytes, hex: toHex(bytes),
      dcs: DCS_GSM7, dcsMeaning: "GSM 7-bit default alphabet, language unspecified",
      encoding: "GSM 7-bit", over: bytes.length > USSD_STRING_MAX_OCTETS,
    };
  }
  const bytes = new Uint8Array(text.length * 2);
  for (let i = 0; i < text.length; i++) {
    const u = text.charCodeAt(i);
    bytes[2 * i] = u >> 8;
    bytes[2 * i + 1] = u & 0xff;
  }
  return {
    text, chars, padding: "none", bytes, hex: toHex(bytes),
    dcs: DCS_UCS2, dcsMeaning: "UCS2, uncompressed, no message class",
    encoding: "UCS-2", over: bytes.length > USSD_STRING_MAX_OCTETS,
  };
}

/** Decode a ussd-String back to text (used to check the packing round trip). */
export function decodeUssdString(bytes: Uint8Array, dcs: number): string {
  if (dcs === DCS_UCS2) {
    let s = "";
    for (let i = 0; i + 1 < bytes.length; i += 2) s += String.fromCharCode((bytes[i] << 8) | bytes[i + 1]);
    return s;
  }
  const count = Math.floor((bytes.length * 8) / 7);
  const septets = unpack7bit(bytes, count);
  const last = septets.length - 1;
  // 8n septets ending in <CR>: that <CR> filled the 7 spare bits.
  if (septets.length % 8 === 0 && septets[last] === CR) septets.pop();
  // 8n+1 septets ending <CR><CR>: the second <CR> was added after a wanted <CR>.
  else if (septets.length % 8 === 1 && last > 0 && septets[last] === CR && septets[last - 1] === CR) septets.pop();
  return septetsToString(septets);
}

/**
 * An E.164 number as a MAP ISDN-AddressString: one octet for nature of
 * address and numbering plan (0x91: international number, ISDN/E.164), then
 * the digits as TBCD, two to an octet with the first digit in the low nibble
 * and an F filler for an odd count (TS 29.002 AddressString; TS 24.008 BCD).
 */
export function isdnAddress(e164: string): { digits: string; hex: string } {
  const digits = e164.replace(/\D/g, "");
  const out = ["91"];
  for (let i = 0; i < digits.length; i += 2) out.push((digits[i + 1] ?? "F") + digits[i]);
  return { digits, hex: out.join(" ") };
}
