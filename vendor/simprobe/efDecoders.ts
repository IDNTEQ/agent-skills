/**
 * Field decoders for well-known EFs — pasted raw content → labelled fields.
 * Kept small and defensive: decode what is present, list what is missing.
 */

import { hexToBytes, byteToBits, byteToHex } from "./hex.ts";

export interface DecodedField {
  label: string;
  value: string;
}

/** EF_AD (6FAD) — administrative data (3GPP TS 31.102 §4.2.18). */
export function decodeEfAd(rawHex: string): DecodedField[] {
  const b = hexToBytes(rawHex);
  if (b.length < 3) throw new Error("EF_AD is at least 3 bytes (4 with MNC length).");
  const modeMap: Record<number, string> = {
    0x00: "normal operation",
    0x80: "type approval operations",
    0x01: "normal + specific facilities",
    0x81: "type approval + specific facilities",
    0x02: "maintenance (off-line)",
    0x04: "cell test operation",
  };
  const out: DecodedField[] = [
    { label: "MS operation mode", value: `${modeMap[b[0]] ?? "reserved"} (0x${byteToHex(b[0])})` },
    { label: "Additional info", value: `0x${byteToHex(b[1])}${byteToHex(b[2])}` },
  ];
  if (b.length >= 4) {
    // Byte 4, low nibble: only 0, 2 and 3 are specified; everything else is RFU.
    const n = b[3] & 0x0f;
    const value =
      n === 2 || n === 3
        ? `${n} digits`
        : n === 0
          ? "0: not given (the value used when service n°130 is available)"
          : `reserved value (0x${byteToHex(b[3])}); only 0, 2 and 3 are specified`;
    out.push({ label: "MNC length in IMSI", value });
  } else {
    out.push({ label: "MNC length in IMSI", value: "(byte 4 absent; length not specified)" });
  }
  return out;
}

// ---------------------------------------------------------------------------
// Alpha-field text decoding (GSM 7-bit default alphabet / UCS2)
// ---------------------------------------------------------------------------

/** GSM 7-bit default alphabet, 3GPP TS 23.038 §6.2.1 (index = septet value). */
const GSM7_BASIC =
  "@£$¥èéùìòÇ\nØø\rÅå" +
  "Δ_ΦΓΛΩΠΨΣΘΞ\u001bÆæßÉ" +
  " !\"#¤%&'()*+,-./" +
  "0123456789:;<=>?" +
  "¡ABCDEFGHIJKLMNO" +
  "PQRSTUVWXYZÄÖÑÜ§" +
  "¿abcdefghijklmno" +
  "pqrstuvwxyzäöñüà";

/** GSM 7-bit default alphabet extension table (reached via escape 0x1B). */
const GSM7_EXT: Record<number, string> = {
  0x0a: "\f",
  0x14: "^",
  0x28: "{",
  0x29: "}",
  0x2f: "\\",
  0x3c: "[",
  0x3d: "~",
  0x3e: "]",
  0x40: "|",
  0x65: "€",
};

/** Decode unpacked GSM 7-bit characters (one septet per byte, bit 8 = 0). */
function decodeGsm7Unpacked(bytes: number[]): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    const c = bytes[i];
    if (c > 0x7f) {
      out += "�";
    } else if (c === 0x1b && i + 1 < bytes.length && GSM7_EXT[bytes[i + 1]] !== undefined) {
      out += GSM7_EXT[bytes[++i]];
    } else if (c === 0x1b) {
      out += " "; // escape with no extension-table entry displays as a space
    } else {
      out += GSM7_BASIC[c];
    }
  }
  return out;
}

export interface AlphaDecode {
  text: string;
  encoding: string;
}

/**
 * Decode a UICC alpha field: either the GSM 7-bit default alphabet (bit 8 = 0,
 * unused bytes FF) or one of the three UCS2 codings of ETSI TS 102 221 Annex A
 * (first byte 80, 81 or 82).
 */
export function decodeAlphaField(bytes: number[]): AlphaDecode {
  if (bytes.length === 0 || bytes.every((x) => x === 0xff)) {
    return { text: "", encoding: "empty (all FF)" };
  }
  const first = bytes[0];

  if (first === 0x80) {
    // 16-bit UCS2 characters, MSB first; unused bytes FF.
    let text = "";
    for (let i = 1; i + 1 < bytes.length; i += 2) {
      const code = (bytes[i] << 8) | bytes[i + 1];
      if (code === 0xffff) break;
      text += String.fromCharCode(code);
    }
    return { text, encoding: "UCS2 (coding 80)" };
  }

  if (first === 0x81 || first === 0x82) {
    // 81: length, 1-byte base pointer (bits 15..8 of the base);
    // 82: length, 2-byte base pointer. Then `length` characters: bit 8 = 0 →
    // GSM default alphabet, bit 8 = 1 → base + low 7 bits.
    const headerLen = first === 0x81 ? 3 : 4;
    if (bytes.length < headerLen) {
      throw new Error(`UCS2 coding ${byteToHex(first)} needs a length byte and a base pointer.`);
    }
    const count = bytes[1];
    const base = first === 0x81 ? bytes[2] << 7 : (bytes[2] << 8) | bytes[3];
    const chars = bytes.slice(headerLen, headerLen + count);
    if (chars.length < count) {
      throw new Error(
        `UCS2 coding ${byteToHex(first)} declares ${count} character(s) but only ${chars.length} byte(s) follow.`
      );
    }
    let text = "";
    for (let i = 0; i < chars.length; i++) {
      const c = chars[i];
      if (c & 0x80) {
        text += String.fromCharCode((base + (c & 0x7f)) & 0xffff);
      } else if (c === 0x1b && i + 1 < chars.length && GSM7_EXT[chars[i + 1]] !== undefined) {
        text += GSM7_EXT[chars[++i]];
      } else {
        text += GSM7_BASIC[c];
      }
    }
    return { text, encoding: `UCS2 (coding ${byteToHex(first)})` };
  }

  // GSM default alphabet: left justified, unused trailing bytes set to FF.
  let end = bytes.length;
  while (end > 0 && bytes[end - 1] === 0xff) end--;
  return {
    text: decodeGsm7Unpacked(bytes.slice(0, end)),
    encoding: "GSM 7-bit default alphabet",
  };
}

/** EF_SPN (6F46) — service provider name (3GPP TS 31.102 §4.2.12). */
export function decodeEfSpn(rawHex: string): DecodedField[] {
  const b = hexToBytes(rawHex);
  if (b.length < 2) throw new Error("EF_SPN is a display byte followed by the name.");
  const disp = b[0];
  const name = decodeAlphaField(b.slice(1));
  // b1: display of the registered PLMN name when registered on the HPLMN (or a
  //     PLMN in the service provider PLMN list, EF_SPDI): 1 = required.
  // b2: display of the SPN when registered elsewhere (roaming):
  //     0 = required, 1 = not required.
  const plmnNameRequiredAtHome = (disp & 0x01) === 0x01;
  const spnNotRequiredRoaming = (disp & 0x02) === 0x02;
  return [
    { label: "Display condition", value: `0x${byteToHex(disp)} = ${byteToBits(disp)}` },
    {
      label: "Registered PLMN name in HPLMN / SPDI list (b1)",
      value: plmnNameRequiredAtHome ? "display required" : "display not required",
    },
    {
      label: "SPN when roaming, outside HPLMN / SPDI list (b2)",
      value: spnNotRequiredRoaming ? "display not required" : "display required",
    },
    { label: "Service provider name", value: name.text || "(empty)" },
    { label: "Name encoding", value: name.encoding },
  ];
}

/**
 * One-bit-per-service table as used by EF_UST (services "available") and
 * EF_EST (services "enabled"): 3GPP TS 31.102 §4.2.8 / §4.2.47. Returns the
 * service numbers whose bit is set. Numbering is 1-based: service n is bit
 * ((n-1) mod 8) of byte floor((n-1)/8).
 *
 * Not valid for the classic-SIM EF_SST (TS 51.011), which uses two bits per
 * service (allocated + activated).
 */
export function decodeServiceTable(rawHex: string): { services: number[]; bytes: number } {
  const b = hexToBytes(rawHex);
  const services: number[] = [];
  b.forEach((byte, byteIdx) => {
    for (let bit = 0; bit < 8; bit++) {
      if ((byte >> bit) & 0x1) {
        services.push(byteIdx * 8 + bit + 1);
      }
    }
  });
  return { services, bytes: b.length };
}
