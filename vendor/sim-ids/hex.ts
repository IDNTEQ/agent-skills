/**
 * Hex and swapped-nibble BCD primitives.
 *
 * The SIM stores digit strings (EF_ICCID, EF_IMSI, dialling numbers) as BCD
 * with the two nibbles of every byte swapped: ETSI TS 102 221 §13.2 and
 * 3GPP TS 31.102 §4.2.2. Everything here accepts the hex people actually
 * paste: spaces, newlines, `0x` prefixes, `: , _ -` separators, mixed case.
 */

/** Strip whitespace, `0x` prefixes and separators; upper-case. */
export function normalizeHex(input: string): string {
  return input
    .replace(/0x/gi, "")
    .replace(/[\s:,_-]/g, "")
    .toUpperCase();
}

/** True when a normalized string is valid, even-length hex. */
export function isHex(input: string): boolean {
  const h = normalizeHex(input);
  return h.length > 0 && h.length % 2 === 0 && /^[0-9A-F]+$/.test(h);
}

/** Parse a hex string into a byte array. Throws on malformed input. */
export function hexToBytes(input: string): number[] {
  const h = normalizeHex(input);
  if (h.length % 2 !== 0) {
    throw new Error(`Hex string has an odd number of nibbles (${h.length}).`);
  }
  if (!/^[0-9A-F]*$/.test(h)) {
    throw new Error("Hex string contains non-hex characters.");
  }
  const out: number[] = [];
  for (let i = 0; i < h.length; i += 2) {
    out.push(parseInt(h.slice(i, i + 2), 16));
  }
  return out;
}

/** Format a byte as two upper-case hex chars. */
export function byteToHex(b: number): string {
  return b.toString(16).toUpperCase().padStart(2, "0");
}

/** Join bytes into a spaced upper-case hex string. */
export function bytesToHex(bytes: number[], sep = " "): string {
  return bytes.map(byteToHex).join(sep);
}

/**
 * Swap the two nibbles of every byte of a hex string — the BCD "nibble-swap"
 * used on the card for EF_ICCID, EF_IMSI and phone-number fields. `12 34`
 * becomes `21 43`. Odd trailing nibbles are preserved as an `F` where present.
 */
export function nibbleSwap(hex: string): string {
  const h = normalizeHex(hex);
  let out = "";
  for (let i = 0; i + 1 < h.length; i += 2) {
    out += h[i + 1] + h[i];
  }
  if (h.length % 2 === 1) out += h[h.length - 1];
  return out;
}

/**
 * Decode swapped-nibble BCD to a digit string, dropping trailing `F` padding.
 * Throws on anything that is not whole bytes of decimal digits followed only
 * by `F` filler — malformed input is rejected, never silently altered.
 */
export function bcdSwapToDigits(hex: string): string {
  const h = normalizeHex(hex);
  if (h.length === 0) throw new Error("No BCD bytes found in input.");
  if (!/^[0-9A-F]+$/.test(h)) {
    throw new Error("BCD input contains non-hex characters.");
  }
  if (h.length % 2 !== 0) {
    throw new Error(`BCD input has an odd number of nibbles (${h.length}); whole bytes are required.`);
  }
  const swapped = nibbleSwap(h);
  const digits = swapped.replace(/F+$/g, "");
  if (!/^\d*$/.test(digits)) {
    throw new Error(
      "BCD input contains a nibble that is not a decimal digit (A–F is only valid as trailing F padding)."
    );
  }
  return digits;
}

/**
 * Encode a decimal digit string as swapped-nibble BCD, padding an odd length
 * with a trailing `F`. When `totalBytes` is given the result is right-padded
 * with `FF` bytes to that fixed file size (EF_ICCID is 10 bytes, ETSI
 * TS 102 221 §13.2: "BCD, left justified and padded with 'F'").
 * Throws on non-digit input.
 */
export function digitsToBcdSwap(digits: string, totalBytes?: number): string {
  const d = digits.replace(/\s/g, "");
  if (!/^\d+$/.test(d)) {
    throw new Error("BCD encoding needs decimal digits only.");
  }
  let padded = d.length % 2 === 1 ? d + "F" : d;
  if (totalBytes !== undefined) {
    if (padded.length > totalBytes * 2) {
      throw new Error(`${d.length} digits do not fit in ${totalBytes} bytes.`);
    }
    padded = padded.padEnd(totalBytes * 2, "F");
  }
  return nibbleSwap(padded);
}

/** Render a byte as an 8-bit binary string, MSB first. */
export function byteToBits(b: number): string {
  return b.toString(2).padStart(8, "0");
}
