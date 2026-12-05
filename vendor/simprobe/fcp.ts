/**
 * FCP template decoder: the response data of a UICC SELECT with P2 = '04'
 * (ETSI TS 102 221 §11.1.1.3, Tables 11.4–11.7 and §9.5 for the PIN status
 * template).
 *
 * The template is BER-TLV, tag '62'. Each data object is returned as one row
 * with its tag, raw value and meaning; nested objects (proprietary information
 * 'A5', PIN status template 'C6') are flattened with a "parent/child" tag.
 */

import { bytesToHex, byteToHex, hexToBytes } from "./hex.ts";

export interface FcpRow {
  /** Tag in hex; nested tags are written "A5/80". */
  tag: string;
  name: string;
  value: string;
  meaning: string;
}

export interface FcpResult {
  rows: FcpRow[];
  warnings: string[];
}

interface Tlv {
  tag: number;
  value: number[];
}

/** Parse a run of BER-TLV objects with one-byte tags (all FCP tags are one byte). */
function parseTlvs(bytes: number[], warnings: string[], where: string): Tlv[] {
  const out: Tlv[] = [];
  let i = 0;
  while (i < bytes.length) {
    const tag = bytes[i++];
    if (tag === 0x00 || tag === 0xff) continue; // padding between objects
    if ((tag & 0x1f) === 0x1f) {
      warnings.push(`${where}: multi-byte tag ${byteToHex(tag)}… is not used in an FCP template; stopped reading here.`);
      break;
    }
    if (i >= bytes.length) {
      warnings.push(`${where}: tag ${byteToHex(tag)} has no length byte.`);
      break;
    }
    let len = bytes[i++];
    if (len === 0x81 || len === 0x82) {
      const n = len - 0x80;
      if (i + n > bytes.length) {
        warnings.push(`${where}: tag ${byteToHex(tag)} has a truncated length field.`);
        break;
      }
      len = n === 1 ? bytes[i] : (bytes[i] << 8) | bytes[i + 1];
      i += n;
    } else if (len > 0x80) {
      warnings.push(`${where}: tag ${byteToHex(tag)} has an unsupported length coding ${byteToHex(len)}.`);
      break;
    }
    if (i + len > bytes.length) {
      warnings.push(`${where}: tag ${byteToHex(tag)} claims ${len} byte(s) but only ${bytes.length - i} remain.`);
      out.push({ tag, value: bytes.slice(i) });
      break;
    }
    out.push({ tag, value: bytes.slice(i, i + len) });
    i += len;
  }
  return out;
}

const num = (v: number[]) => v.reduce((a, b) => a * 256 + b, 0);

/** File descriptor byte, TS 102 221 Table 11.5. */
function fileDescriptor(v: number[]): string {
  if (v.length === 0) return "empty";
  const fd = v[0];
  const parts: string[] = [];
  if ((fd & 0xbf) === 0x39) {
    parts.push("BER-TLV structure EF");
  } else if ((fd & 0x38) === 0x38) {
    parts.push("DF or ADF");
  } else {
    const type = (fd >> 3) & 0x07;
    parts.push(type === 0 ? "working EF" : type === 1 ? "internal EF" : `file type ${type.toString(2).padStart(3, "0")} (RFU)`);
    const st = fd & 0x07;
    const structure: Record<number, string> = { 0: "no structure information", 1: "transparent", 2: "linear fixed", 6: "cyclic" };
    parts.push(structure[st] ?? `structure ${st.toString(2).padStart(3, "0")} (RFU)`);
  }
  parts.push(fd & 0x40 ? "shareable" : "not shareable");
  if (fd & 0x80) parts.push("b8 set: not a TS 102 221 coding");
  if (v.length >= 2) parts.push(`data coding byte ${byteToHex(v[1])}`);
  if (v.length >= 4) parts.push(`record length ${num(v.slice(2, 4))}`);
  if (v.length >= 5) parts.push(`${v[4]} record(s)`);
  return parts.join("; ");
}

/** Life cycle status integer, TS 102 221 Table 11.7 / ISO/IEC 7816-4. */
function lifeCycle(v: number[]): string {
  if (v.length !== 1) return `${v.length} byte(s); expected 1`;
  const b = v[0];
  if (b === 0x00) return "no information given";
  if (b === 0x01) return "creation state";
  if (b === 0x03) return "initialisation state";
  if ((b & 0xfd) === 0x05) return "operational state: activated";
  if ((b & 0xfd) === 0x04) return "operational state: deactivated";
  if ((b & 0xfc) === 0x0c) return "termination state";
  if (b >= 0x10) return "proprietary";
  return "RFU";
}

const PROPRIETARY: Record<number, string> = {
  0x80: "UICC characteristics",
  0x81: "Application power consumption",
  0x82: "Minimum application clock frequency",
  0x83: "Amount of available memory",
  0x84: "File details",
  0x85: "Reserved file size",
  0x86: "Maximum file size",
  0x87: "Supported system commands",
  0x88: "Specific UICC environmental conditions",
  0x89: "Platform to Platform CAT Secured APDU",
};

function proprietaryMeaning(tag: number, v: number[]): string {
  if (tag === 0x83 || tag === 0x85 || tag === 0x86) return `${num(v)} byte(s)`;
  if (tag === 0x82) return v.length === 1 ? `${v[0] / 10} MHz` : bytesToHex(v);
  if (tag === 0x84) return v.length && v[0] & 0x01 ? "DER coding only" : "BER coding";
  return "";
}

/** Key reference → name, TS 102 221 Table 9.3. */
function keyRef(ref: number): string {
  if (ref >= 0x01 && ref <= 0x08) return `PIN Appl ${ref}`;
  if (ref >= 0x0a && ref <= 0x0e) return `ADM${ref - 0x09}`;
  if (ref === 0x11) return "Universal PIN";
  if (ref >= 0x81 && ref <= 0x88) return `Second PIN Appl ${ref - 0x80}`;
  if (ref >= 0x8a && ref <= 0x8e) return `ADM${ref - 0x8a + 6}`;
  return `key reference ${byteToHex(ref)}`;
}

/** PIN status template DO 'C6', TS 102 221 §9.5.2: PS_DO bit map, then key references in order. */
function pinStatus(v: number[], rows: FcpRow[], warnings: string[]): void {
  const objs = parseTlvs(v, warnings, "C6");
  const psdo = objs.find((o) => o.tag === 0x90)?.value ?? [];
  const refs = objs.filter((o) => o.tag === 0x83).map((o) => o.value[0]);
  for (const o of objs) {
    if (o.tag === 0x90) rows.push({ tag: "C6/90", name: "PS_DO", value: bytesToHex(o.value), meaning: "bit map of enabled PINs, b8 of the first byte = first key reference" });
    else if (o.tag === 0x95) rows.push({ tag: "C6/95", name: "Usage qualifier", value: bytesToHex(o.value), meaning: "applies to the key reference that follows" });
  }
  refs.forEach((ref, i) => {
    const bit = psdo.length > i >> 3 ? (psdo[i >> 3] >> (7 - (i & 7))) & 1 : 0;
    rows.push({
      tag: "C6/83",
      name: "Key reference",
      value: byteToHex(ref),
      meaning: `${keyRef(ref)}: ${bit ? "enabled" : "disabled"}`,
    });
  });
}

function securityAttributes(tag: number, v: number[]): string {
  if (tag === 0x8b) {
    if (v.length === 3) return `EF_ARR ${bytesToHex(v.slice(0, 2), "")}, record ${v[2]}`;
    if (v.length >= 4 && v.length % 2 === 0) {
      const pairs: string[] = [];
      for (let i = 2; i + 1 < v.length; i += 2) pairs.push(`SE ${byteToHex(v[i])} → record ${v[i + 1]}`);
      return `EF_ARR ${bytesToHex(v.slice(0, 2), "")}; ${pairs.join(", ")}`;
    }
    return "referenced format (EF_ARR file ID and record number)";
  }
  if (tag === 0x8c) return "compact format (access mode byte and security conditions, ISO/IEC 7816-4)";
  return "expanded format (access mode and security condition data objects, ISO/IEC 7816-4)";
}

/** True when the hex is a complete or partial FCP template (starts with tag '62'). */
export function looksLikeFcp(hex: string): boolean {
  return /^62/i.test(hex.replace(/0x/gi, "").replace(/[\s:,_-]/g, ""));
}

/**
 * Decode an FCP template. A trailing status word (9000 / 61XX / 91XX) pasted
 * after the template is ignored with a note.
 */
export function decodeFcp(hex: string): FcpResult {
  const warnings: string[] = [];
  let bytes = hexToBytes(hex);
  if (bytes.length < 2 || bytes[0] !== 0x62) {
    throw new Error("An FCP template starts with tag 62 followed by its length.");
  }
  let len = bytes[1];
  let start = 2;
  if (len === 0x81) {
    len = bytes[2];
    start = 3;
  }
  if (bytes.length === start + len + 2) {
    warnings.push(`The last two bytes (${bytesToHex(bytes.slice(-2), "")}) were read as the status word and left out.`);
    bytes = bytes.slice(0, -2);
  } else if (bytes.length !== start + len) {
    warnings.push(`Tag 62 claims ${len} byte(s), but ${bytes.length - start} follow.`);
  }
  const rows: FcpRow[] = [];
  for (const o of parseTlvs(bytes.slice(start, start + len), warnings, "62")) {
    const value = bytesToHex(o.value);
    switch (o.tag) {
      case 0x82:
        rows.push({ tag: "82", name: "File descriptor", value, meaning: fileDescriptor(o.value) });
        break;
      case 0x83:
        rows.push({ tag: "83", name: "File identifier", value, meaning: `FID ${bytesToHex(o.value, "")}` });
        break;
      case 0x84:
        rows.push({ tag: "84", name: "DF name (AID)", value, meaning: "application identifier of the ADF" });
        break;
      case 0xa5:
        rows.push({ tag: "A5", name: "Proprietary information", value, meaning: "constructed; contents below" });
        for (const p of parseTlvs(o.value, warnings, "A5")) {
          rows.push({
            tag: `A5/${byteToHex(p.tag)}`,
            name: PROPRIETARY[p.tag] ?? (p.tag >= 0xc0 ? "Proprietary (card-specific)" : "RFU"),
            value: bytesToHex(p.value),
            meaning: proprietaryMeaning(p.tag, p.value),
          });
        }
        break;
      case 0x8a:
        rows.push({ tag: "8A", name: "Life cycle status", value, meaning: lifeCycle(o.value) });
        break;
      case 0x8b:
      case 0x8c:
      case 0xab:
        rows.push({ tag: byteToHex(o.tag), name: "Security attributes", value, meaning: securityAttributes(o.tag, o.value) });
        break;
      case 0xc6:
        rows.push({ tag: "C6", name: "PIN status template", value, meaning: "constructed; contents below" });
        pinStatus(o.value, rows, warnings);
        break;
      case 0x80:
        rows.push({ tag: "80", name: "File size", value, meaning: `${num(o.value)} byte(s) of data` });
        break;
      case 0x81:
        rows.push({ tag: "81", name: "Total file size", value, meaning: `${num(o.value)} byte(s) including structural information` });
        break;
      case 0x88:
        rows.push({
          tag: "88",
          name: "Short file identifier",
          value: value || "(empty)",
          meaning: o.value.length === 0 ? "the file has no SFI" : `SFI ${o.value[0] >> 3} (0x${byteToHex(o.value[0] >> 3)})`,
        });
        break;
      default:
        rows.push({ tag: byteToHex(o.tag), name: "Not defined in TS 102 221 §11.1.1.3", value, meaning: "" });
    }
  }
  if (!rows.some((r) => r.tag === "82")) warnings.push("The mandatory file descriptor (tag 82) is missing.");
  if (!rows.some((r) => r.tag === "8A")) warnings.push("The mandatory life cycle status integer (tag 8A) is missing.");
  return { rows, warnings };
}
