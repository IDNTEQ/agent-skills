/**
 * APDU builder / decoder — ISO/IEC 7816-4 with a SIM/UICC command layer
 * (ETSI TS 102 221 + 3GPP TS 31.102 / 51.011).
 *
 * Decodes a command APDU field-by-field (CLA/INS/P1/P2/Lc/Data/Le), classifies
 * it as Case 1–4 (short or extended length), explains the instruction, and
 * optionally decodes a status word supplied alongside it.
 */

import { hexToBytes, bytesToHex, byteToBits, byteToHex } from "./hex.ts";
import { decodeStatusWord, type SwResult } from "./statusWords.ts";

/** INS dictionary. Some INS values differ in meaning by CLA family. */
interface InsEntry {
  name: string;
  note?: string;
}

/** UICC / interindustry names (ETSI TS 102 221 Table 10.5, ISO/IEC 7816-4). */
const INS_TABLE: Record<number, InsEntry> = {
  0x04: { name: "DEACTIVATE FILE" },
  0x0c: { name: "ERASE RECORD(S)" },
  0x0e: { name: "ERASE BINARY" },
  0x10: { name: "TERMINAL PROFILE", note: "SIM/UICC: download terminal capabilities" },
  0x12: { name: "FETCH", note: "SIM Toolkit: retrieve a proactive command" },
  0x14: { name: "TERMINAL RESPONSE", note: "SIM Toolkit: response to a proactive command" },
  0x20: { name: "VERIFY PIN" },
  0x22: { name: "MANAGE SECURITY ENVIRONMENT" },
  0x24: { name: "CHANGE PIN" },
  0x26: { name: "DISABLE PIN" },
  0x28: { name: "ENABLE PIN" },
  0x2c: { name: "UNBLOCK PIN" },
  0x32: { name: "INCREASE", note: "cyclic EF value increment" },
  0x44: { name: "ACTIVATE FILE" },
  0x70: { name: "MANAGE CHANNEL" },
  0x73: { name: "MANAGE SECURE CHANNEL" },
  0x75: { name: "TRANSACT DATA" },
  0x76: { name: "SUSPEND UICC" },
  0x78: { name: "GET IDENTITY" },
  0x7a: { name: "EXCHANGE CAPABILITIES" },
  0x82: { name: "EXTERNAL / MUTUAL AUTHENTICATE" },
  0x84: { name: "GET CHALLENGE" },
  0x86: { name: "GENERAL AUTHENTICATE" },
  0x88: { name: "AUTHENTICATE / INTERNAL AUTHENTICATE" },
  0x89: { name: "AUTHENTICATE", note: "odd INS variant, BER-TLV data" },
  0xa2: { name: "SEARCH RECORD" },
  0xa4: { name: "SELECT" },
  0xaa: { name: "TERMINAL CAPABILITY" },
  0xb0: { name: "READ BINARY" },
  0xb2: { name: "READ RECORD(S)" },
  0xc0: { name: "GET RESPONSE" },
  0xc2: { name: "ENVELOPE", note: "SIM Toolkit: deliver an event/SMS-PP download" },
  0xca: { name: "GET DATA" },
  0xcb: { name: "RETRIEVE DATA", note: "BER-TLV structure EF" },
  0xd6: { name: "UPDATE BINARY" },
  0xdb: { name: "SET DATA", note: "BER-TLV structure EF" },
  0xdc: { name: "UPDATE RECORD" },
  0xe0: { name: "CREATE FILE", note: "administrative command, ETSI TS 102 222" },
  0xe2: { name: "APPEND RECORD" },
  0xe4: { name: "DELETE FILE", note: "administrative command, ETSI TS 102 222" },
  0xe6: { name: "TERMINATE DF", note: "administrative command, ETSI TS 102 222" },
  0xe8: { name: "TERMINATE EF", note: "administrative command, ETSI TS 102 222" },
  0xf2: { name: "STATUS" },
  0xfe: { name: "TERMINATE CARD USAGE", note: "administrative command, ETSI TS 102 222" },
};

/**
 * GlobalPlatform card-content-management and secure-channel commands
 * (GlobalPlatform Card Specification v2.3, chapter 11). They use the
 * proprietary class (b8 = 1: '8X', 'CX', 'EX'), where the same INS byte can
 * mean something else than in the interindustry class: '00 E2' is APPEND
 * RECORD, '80 E2' is STORE DATA. On an eUICC every ES10 function of GSMA
 * SGP.22 is a STORE DATA to the ISD-R.
 */
const GP_INS: Record<number, InsEntry> = {
  0x50: { name: "INITIALIZE UPDATE", note: "GlobalPlatform: opens a secure channel (SCP02 / SCP03)" },
  0xd8: { name: "PUT KEY", note: "GlobalPlatform §11.8: add or replace Security Domain keys" },
  0xe2: { name: "STORE DATA", note: "GlobalPlatform §11.11: data for a Security Domain or application; SGP.22 ES10 functions go to the ISD-R this way" },
  0xe4: { name: "DELETE", note: "GlobalPlatform §11.2: delete an application, load file or key" },
  0xe6: { name: "INSTALL", note: "GlobalPlatform §11.5: load, install, make selectable, personalise" },
  0xe8: { name: "LOAD", note: "GlobalPlatform §11.6: one block of a load file" },
  0xf0: { name: "SET STATUS", note: "GlobalPlatform §11.10: change a life-cycle state" },
  0xf2: { name: "GET STATUS", note: "GlobalPlatform §11.4: read the card registry" },
};

/** P1 values of GlobalPlatform GET STATUS (§11.4.2.1). Other P1 values on 80 F2 are the UICC STATUS command. */
const GP_GET_STATUS_P1: Record<number, string> = {
  0x80: "Issuer Security Domain only",
  0x40: "applications, including Security Domains",
  0x20: "Executable Load Files only",
  0x10: "Executable Load Files and their Executable Modules",
};

/** True for the proprietary class bytes GlobalPlatform uses ('8X', 'CX', 'EX'; not the classic SIM 'A0'). */
function isGpClass(cla: number): boolean {
  const top4 = cla & 0xf0;
  return top4 === 0x80 || top4 === 0xc0 || top4 === 0xe0;
}

/**
 * The INS name for this class byte: classic SIM names under A0, GlobalPlatform
 * names under the proprietary class where GlobalPlatform defines the INS, and
 * the UICC / interindustry names otherwise.
 */
function insEntryFor(cla: number, ins: number, p1: number): InsEntry | undefined {
  if (cla === 0xa0) return CLASSIC_INS[ins] ?? INS_TABLE[ins];
  if (isGpClass(cla)) {
    if (ins === 0xf2) return p1 in GP_GET_STATUS_P1 ? GP_INS[0xf2] : INS_TABLE[0xf2];
    if (ins === 0x82) {
      return { name: "EXTERNAL AUTHENTICATE", note: "GlobalPlatform: completes the secure channel opened by INITIALIZE UPDATE" };
    }
    return GP_INS[ins] ?? INS_TABLE[ins];
  }
  return INS_TABLE[ins];
}

/**
 * Names used on a classic GSM SIM (CLA A0, TS 51.011) where they differ from
 * the UICC name for the same INS. Both names are shown.
 */
const CLASSIC_INS: Record<number, InsEntry> = {
  0x04: { name: "INVALIDATE", note: "classic SIM (TS 51.011); DEACTIVATE FILE on a UICC" },
  0x20: { name: "VERIFY CHV", note: "classic SIM (TS 51.011); VERIFY PIN on a UICC" },
  0x24: { name: "CHANGE CHV", note: "classic SIM (TS 51.011); CHANGE PIN on a UICC" },
  0x26: { name: "DISABLE CHV", note: "classic SIM (TS 51.011); DISABLE PIN on a UICC" },
  0x28: { name: "ENABLE CHV", note: "classic SIM (TS 51.011); ENABLE PIN on a UICC" },
  0x2c: { name: "UNBLOCK CHV", note: "classic SIM (TS 51.011); UNBLOCK PIN on a UICC" },
  0x44: { name: "REHABILITATE", note: "classic SIM (TS 51.011); ACTIVATE FILE on a UICC" },
  0x88: { name: "RUN GSM ALGORITHM", note: "classic SIM (TS 51.011); AUTHENTICATE on a UICC" },
  0xa2: { name: "SEEK", note: "classic SIM (TS 51.011); SEARCH RECORD on a UICC" },
};

export interface ClaDecode {
  hex: string;
  family: string;
  /** Logical channel 0–19, or null where the class byte coding does not define one. */
  logicalChannel: number | null;
  secureMessaging: string;
  chaining: boolean;
}

const SM_STANDARD = [
  "none",
  "proprietary",
  "ISO 7816 SM, command header not authenticated",
  "ISO 7816 SM, command header authenticated",
];

/**
 * Class byte per ETSI TS 102 221 §10.1.1:
 * - Table 10.3 — '0X', 'AX', '8X' (standard logical channels): b2 b1 = channel
 *   0–3, b4 b3 = secure messaging (Table 10.4).
 * - Table 10.4a — '01x0 xxxx' ('4X'/'6X') and '11x0 xxxx' ('CX'/'EX'), extended
 *   logical channels: b4..b1 + 4 = channel 4–19, b6 = secure messaging
 *   (Table 10.4b).
 * b5 is the ISO/IEC 7816-4 command-chaining bit in the interindustry classes;
 * TS 102 221 always sets it to 0.
 */
function decodeCla(cla: number): ClaDecode {
  const hex = byteToHex(cla);
  const top4 = cla & 0xf0;

  // Standard logical channels: 0X (and ISO 1X = 0X with chaining), AX, 8X.
  if ((cla & 0xe0) === 0x00 || top4 === 0xa0 || top4 === 0x80) {
    const family =
      cla === 0xa0
        ? "Classic GSM SIM (A0)"
        : top4 === 0xa0
          ? "UICC class AX (coded as 0X)"
          : top4 === 0x80
            ? "UICC / GlobalPlatform proprietary class (8X, structured as 0X)"
            : "ISO / UICC interindustry (0X)";
    return {
      hex,
      family,
      logicalChannel: cla & 0x03,
      secureMessaging: SM_STANDARD[(cla >> 2) & 0x03],
      chaining: (cla & 0xe0) === 0x00 && (cla & 0x10) !== 0,
    };
  }

  // Extended logical channels: 01xx xxxx (4X–7X) and 11x0 xxxx (CX, EX).
  const furtherInterindustry = (cla & 0xc0) === 0x40;
  if (furtherInterindustry || top4 === 0xc0 || top4 === 0xe0) {
    return {
      hex,
      family: furtherInterindustry
        ? "ISO / UICC further interindustry (4X/6X, extended logical channels)"
        : "UICC proprietary class (CX/EX, extended logical channels)",
      logicalChannel: 4 + (cla & 0x0f),
      secureMessaging: cla & 0x20 ? "ISO 7816 SM, command header not authenticated" : "none",
      chaining: furtherInterindustry && (cla & 0x10) !== 0,
    };
  }

  // 9X, BX, DX, FX: not covered by the TS 102 221 class byte tables.
  return {
    hex,
    family: "Other / proprietary (not defined by TS 102 221)",
    logicalChannel: null,
    secureMessaging: "not defined for this class",
    chaining: false,
  };
}

/** Prefix match, first hit wins: keep longer, more specific AIDs first. */
const KNOWN_AIDS: { aid: string; name: string }[] = [
  { aid: "A0000005591010FFFFFFFF8900000100", name: "ISD-R, the eUICC root Security Domain (GSMA SGP.02 / SGP.22)" },
  { aid: "A0000005591010FFFFFFFF8900000200", name: "ECASD, the eUICC Controlling Authority Security Domain (GSMA SGP.02 / SGP.22)" },
  { aid: "A0000005591010FFFFFFFF890000", name: "GSMA eUICC Security Domain range (RID A000000559; ISD-P AIDs start at …8900001000, SGP.02 / SGP.22)" },
  { aid: "A000000151000000", name: "Issuer Security Domain (GlobalPlatform default ISD AID)" },
  { aid: "A0000000871002", name: "USIM (ADF_USIM)" },
  { aid: "A0000000871004", name: "ISIM (ADF_ISIM)" },
  { aid: "A0000000030000", name: "card manager / ISD under RID A000000003 (legacy GlobalPlatform)" },
  { aid: "A000000003", name: "RID A000000003 (Visa; also used by legacy GlobalPlatform card managers)" },
  { aid: "A0000000090001", name: "GSM SIM application" },
];

const KNOWN_FIDS: Record<string, string> = {
  "3F00": "MF (Master File)",
  "2FE2": "EF_ICCID",
  "2F00": "EF_DIR",
  "2F05": "EF_PL (preferred languages)",
  "7F10": "DF_TELECOM",
  "7F20": "DF_GSM",
  "7FFF": "current ADF (reserved FID)",
  "6F07": "EF_IMSI",
  "6F46": "EF_SPN",
  "6F7E": "EF_LOCI",
  "6F7B": "EF_FPLMN",
  "6FAD": "EF_AD",
  "6F38": "EF_UST",
  "6F31": "EF_HPPLMN",
  "6F40": "EF_MSISDN",
};

/** FIDs whose name differs on a classic SIM (CLA A0, under DF_GSM). */
const CLASSIC_FIDS: Record<string, string> = {
  "6F38": "EF_SST",
};

function fidName(cla: number, fid: string): string | undefined {
  return (cla === 0xa0 ? CLASSIC_FIDS[fid] : undefined) ?? KNOWN_FIDS[fid];
}

export interface ApduField {
  label: string;
  hex: string;
  meaning: string;
}

export interface ApduResult {
  /** 1–4, or 0 when the length fields are inconsistent. */
  case: 1 | 2 | 3 | 4 | 0;
  caseName: string;
  cla: ClaDecode;
  ins: { hex: string; name: string; note?: string };
  p1: string;
  p2: string;
  p1p2Meaning?: string;
  lc?: number;
  data?: string;
  /** Expected response length; "max" = Le of 00 (256) or 0000 (65 536). */
  le?: number | "max";
  extendedLength: boolean;
  fields: ApduField[];
  statusWord?: SwResult;
  /** Set when a status word was supplied but could not be decoded (e.g. incomplete). */
  statusWordError?: string;
  warnings: string[];
  notes: string[];
}

/**
 * Parse a command APDU. If `statusWordHex` is supplied it is decoded too; a
 * status word that is incomplete or invalid is reported in `statusWordError`
 * and never prevents the command from being decoded.
 */
export function parseApdu(commandHex: string, statusWordHex?: string): ApduResult {
  const warnings: string[] = [];
  const notes: string[] = [];
  const bytes = hexToBytes(commandHex);

  if (bytes.length < 4) {
    throw new Error("A command APDU needs at least a 4-byte header (CLA INS P1 P2).");
  }

  const claByte = bytes[0];
  const cla = decodeCla(claByte);
  const insByte = bytes[1];
  const insEntry = insEntryFor(claByte, insByte, bytes[2]);
  const ins = {
    hex: byteToHex(insByte),
    name: insEntry?.name ?? "Unknown / proprietary INS",
    note: insEntry?.note,
  };
  const p1 = byteToHex(bytes[2]);
  const p2 = byteToHex(bytes[3]);

  const channelText =
    cla.logicalChannel === null ? "channel n/a" : `channel ${cla.logicalChannel}`;
  const fields: ApduField[] = [
    { label: "CLA", hex: cla.hex, meaning: `${cla.family}; ${channelText}; SM: ${cla.secureMessaging}${cla.chaining ? "; chaining" : ""}` },
    { label: "INS", hex: ins.hex, meaning: ins.name + (ins.note ? ` (${ins.note})` : "") },
    { label: "P1", hex: p1, meaning: p1Meaning(claByte, insByte, bytes[2]) },
    { label: "P2", hex: p2, meaning: p2Meaning(claByte, insByte, bytes[2], bytes[3]) },
  ];

  const body = bytes.slice(4);
  let apduCase: ApduResult["case"] = 0;
  let caseName = "Unknown";
  let lc: number | undefined;
  let dataBytes: number[] | undefined;
  let le: number | "max" | undefined;
  let extendedLength = false;

  const pushData = (lcHex: string, lcVal: number, d: number[]) => {
    lc = lcVal;
    dataBytes = d;
    fields.push({ label: "Lc", hex: lcHex, meaning: `${lcVal} byte(s) of command data` });
    fields.push({ label: "Data", hex: bytesToHex(d), meaning: describeData(claByte, insByte, bytes[2], d) });
  };
  const pushShortLe = (leByte: number) => {
    le = leByte === 0 ? "max" : leByte;
    fields.push({ label: "Le", hex: byteToHex(leByte), meaning: le === "max" ? "up to 256 bytes expected" : `${le} byte(s) expected` });
  };
  const pushExtendedLe = (hi: number, lo: number, withLeadingZero: boolean) => {
    const v = (hi << 8) | lo;
    le = v === 0 ? "max" : v;
    fields.push({
      label: "Le",
      hex: (withLeadingZero ? "00 " : "") + bytesToHex([hi, lo]),
      meaning: le === "max" ? "up to 65536 bytes expected" : `${le} byte(s) expected`,
    });
  };
  const invalid = (name: string, warning: string) => {
    apduCase = 0;
    caseName = name;
    warnings.push(warning);
  };

  if (body.length === 0) {
    apduCase = 1;
    caseName = "Case 1: no command data, no response expected";
  } else if (body.length === 1) {
    apduCase = 2;
    caseName = "Case 2: no command data, response expected (short Le)";
    pushShortLe(body[0]);
  } else if (body[0] !== 0x00) {
    // Short length fields: Lc is one byte, 1–255.
    const lcVal = body[0];
    const remaining = body.length - 1;
    if (remaining === lcVal) {
      apduCase = 3;
      caseName = "Case 3: command data, no response expected";
      pushData(byteToHex(lcVal), lcVal, body.slice(1));
    } else if (remaining === lcVal + 1) {
      apduCase = 4;
      caseName = "Case 4: command data and response expected";
      pushData(byteToHex(lcVal), lcVal, body.slice(1, 1 + lcVal));
      pushShortLe(body[body.length - 1]);
    } else {
      invalid(
        "Inconsistent: Lc does not match the remaining data length",
        `Lc = ${lcVal} but ${remaining} byte(s) follow; a valid command has ${lcVal} (no Le) or ${lcVal + 1} (with Le). Check for a missing byte or a status word pasted onto the command.`
      );
      lc = lcVal;
      dataBytes = body.slice(1);
      fields.push({ label: "Lc?", hex: byteToHex(lcVal), meaning: `claims ${lcVal} data byte(s)` });
      fields.push({ label: "Data?", hex: bytesToHex(dataBytes), meaning: "unverified (length mismatch)" });
    }
  } else if (body.length === 2) {
    // 00 followed by a single byte: Lc = 0 is not a valid short Lc, and an
    // extended length field needs two bytes after the 00.
    invalid(
      "Invalid: a length byte of 00 followed by one byte",
      "The byte after P2 is 00 and one byte follows. That is neither a short form (Lc must be 1–255) nor an extended form (00 plus two length bytes)."
    );
    fields.push({ label: "?", hex: bytesToHex(body), meaning: "not a valid Lc / Le encoding" });
  } else {
    // Extended length fields (ISO/IEC 7816-4): a leading 00, then two bytes.
    extendedLength = true;
    notes.push(
      "Extended-length APDU (ISO/IEC 7816-4: a 00 byte, then 2-byte length fields). ETSI TS 102 221 §10.1.4 and §10.1.6 only define short lengths for the UICC (Lc 1–255, Le up to 256), so a SIM/UICC will normally reject this form."
    );
    if (body.length === 3) {
      apduCase = 2;
      caseName = "Case 2 extended: no command data, response expected (extended Le)";
      pushExtendedLe(body[1], body[2], true);
    } else {
      const lcVal = (body[1] << 8) | body[2];
      const remaining = body.length - 3;
      const lcHex = bytesToHex(body.slice(0, 3));
      if (lcVal === 0) {
        invalid(
          "Invalid: extended Lc of 0000",
          "Extended Lc is 0000, but command data follows. Lc must be 1–65535 when a data field is present."
        );
        fields.push({ label: "Lc?", hex: lcHex, meaning: "extended Lc of zero is not valid" });
      } else if (remaining === lcVal) {
        apduCase = 3;
        caseName = "Case 3 extended: command data, no response expected";
        pushData(lcHex, lcVal, body.slice(3));
      } else if (remaining === lcVal + 2) {
        apduCase = 4;
        caseName = "Case 4 extended: command data and response expected";
        pushData(lcHex, lcVal, body.slice(3, 3 + lcVal));
        pushExtendedLe(body[body.length - 2], body[body.length - 1], false);
      } else {
        invalid(
          "Inconsistent: extended Lc does not match the remaining data length",
          `Extended Lc = ${lcVal} but ${remaining} byte(s) follow; a valid command has ${lcVal} (no Le) or ${lcVal + 2} (with a 2-byte Le).`
        );
        lc = lcVal;
        dataBytes = body.slice(3);
        fields.push({ label: "Lc?", hex: lcHex, meaning: `claims ${lcVal} data byte(s)` });
        fields.push({ label: "Data?", hex: bytesToHex(dataBytes), meaning: "unverified (length mismatch)" });
      }
    }
  }

  const consistent = apduCase !== 0;
  const p1p2Meaning = consistent
    ? selectHint(claByte, insByte, bytes[2], dataBytes)
    : undefined;

  const result: ApduResult = {
    case: apduCase,
    caseName,
    cla,
    ins,
    p1,
    p2,
    p1p2Meaning,
    lc,
    data: dataBytes ? bytesToHex(dataBytes) : undefined,
    le,
    extendedLength,
    fields,
    warnings,
    notes,
  };

  if (statusWordHex && statusWordHex.replace(/\s/g, "").length > 0) {
    try {
      result.statusWord = decodeStatusWord(statusWordHex, {
        ins: insByte,
        // TS 102 221 §§11.1.9.1.2 and 11.1.13.1.2: empty data queries
        // the counter. Classic A0 CHV commands do not define this form.
        pinRetryQuery: apduCase === 1 && (claByte & 0x80) === 0 &&
          (insByte === 0x20 || insByte === 0x2c) && bytes[2] === 0,
      });
    } catch (e) {
      result.statusWordError = (e as Error).message;
    }
  }

  return result;
}

const PIN_INS = new Set([0x20, 0x24, 0x26, 0x28, 0x2c]);

function p1Meaning(cla: number, ins: number, p1: number): string {
  if (isGpClass(cla)) {
    const gp = gpP1Meaning(ins, p1);
    if (gp) return gp;
  }
  if (ins === 0xa4) {
    // SELECT P1 = selection control (TS 102 221 Table 11.1; 02 is ISO-only).
    const map: Record<number, string> = {
      0x00: "Select MF/DF/EF by file ID",
      0x01: "Select child DF of the current DF",
      0x02: "Select EF under current DF",
      0x03: "Select parent DF of the current DF",
      0x04: "Select by DF name (AID)",
      0x08: "Select by path from MF",
      0x09: "Select by path from current DF",
    };
    return map[p1] ?? `Selection control 0x${byteToHex(p1)}`;
  }
  if (ins === 0xb0 || ins === 0xd6) {
    // TS 102 221 Table 11.10: b8 = 0 → offset high; b8 b7 b6 = 100 → SFI in b5..b1.
    if ((p1 & 0x80) === 0) return `Offset high byte = 0x${byteToHex(p1)}`;
    if ((p1 & 0x60) === 0) return `SFI referencing: short file identifier ${p1 & 0x1f} (P2 is the whole offset)`;
    return `0x${byteToHex(p1)}: not a defined coding (b8 = 1 requires b7 b6 = 00)`;
  }
  if (ins === 0xb2 || ins === 0xdc) return `Record number = ${p1} (0 = current)`;
  if (PIN_INS.has(ins)) {
    if (p1 === 0x00) return "0x00 (the key reference is in P2)";
    if (ins === 0x26 && p1 & 0x80) {
      return `0x${byteToHex(p1)}: use key reference 0x${byteToHex(p1 & 0x1f)} as verification replacement`;
    }
    return `0x${byteToHex(p1)}: unexpected; TS 102 221 sets P1 to 00 for this command`;
  }
  return `0x${byteToHex(p1)}`;
}

/** GlobalPlatform P1 codings (Card Specification v2.3, chapter 11). */
function gpP1Meaning(ins: number, p1: number): string | undefined {
  const h = byteToHex(p1);
  if (ins === 0xe2) {
    // §11.11.2.1: b8 last block, b7-b6 encryption, b5-b4 data structure, b1 response.
    const enc = ["no encryption information", "application-dependent encryption", "RFU encryption coding", "encrypted data"][(p1 >> 5) & 0x03];
    const struct = ["no structure information", "DGI format", "BER-TLV format", "RFU structure coding"][(p1 >> 3) & 0x03];
    return `${p1 & 0x80 ? "last (or only) block" : "more blocks follow"}; ${enc}; ${struct}${p1 & 0x01 ? "; response data may be returned" : ""} (P1=0x${h})`;
  }
  if (ins === 0xe6) {
    const roles: [number, string][] = [
      [0x02, "for load"],
      [0x04, "for install"],
      [0x08, "for make selectable"],
      [0x10, "for extradition"],
      [0x20, "for personalization"],
      [0x40, "for registry update"],
    ];
    const set = roles.filter(([bit]) => p1 & bit).map(([, t]) => t);
    return `${set.length ? set.join(" + ") : "no install role set"}${p1 & 0x80 ? "; more INSTALL commands follow" : ""} (P1=0x${h})`;
  }
  if (ins === 0xe8) return `${p1 & 0x80 ? "last block" : "more blocks follow"} (P1=0x${h})`;
  if (ins === 0xe4) return `${p1 & 0x80 ? "more DELETE commands follow" : "last (or only) DELETE command"} (P1=0x${h})`;
  if (ins === 0xf2 && GP_GET_STATUS_P1[p1]) return `${GP_GET_STATUS_P1[p1]} (P1=0x${h})`;
  if (ins === 0xf0) {
    const target: Record<number, string> = {
      0x80: "Issuer Security Domain",
      0x40: "application or Supplementary Security Domain",
      0x60: "Security Domain and its associated applications",
      0x20: "Executable Load File",
    };
    return `${target[p1] ?? "status type"} (P1=0x${h})`;
  }
  if (ins === 0xd8) {
    return p1 === 0
      ? "add a new key version (P1=0x00)"
      : `key version ${p1 & 0x7f}${p1 & 0x80 ? "; more PUT KEY commands follow" : ""} (P1=0x${h})`;
  }
  if (ins === 0x50) return p1 === 0 ? "key version: first available (P1=0x00)" : `key version number ${p1} (P1=0x${h})`;
  return undefined;
}

function gpP2Meaning(ins: number, p1: number, p2: number): string | undefined {
  const h = byteToHex(p2);
  if (ins === 0xe2 || ins === 0xe8) return `block number ${p2} (P2=0x${h})`;
  if (ins === 0xe4) return `${p2 & 0x80 ? "delete the object and its related objects" : "delete the object"} (P2=0x${h})`;
  if (ins === 0xf2 && GP_GET_STATUS_P1[p1]) {
    return `${p2 & 0x01 ? "next occurrence(s)" : "first or all occurrence(s)"}; ${p2 & 0x02 ? "GlobalPlatform TLV response format" : "legacy (non-TLV) response format"} (P2=0x${h})`;
  }
  if (ins === 0xf0) return `new life-cycle state 0x${h}`;
  if (ins === 0xd8) return `key identifier ${p2 & 0x7f}${p2 & 0x80 ? "; several keys in this command" : ""} (P2=0x${h})`;
  return undefined;
}

/** Key reference → PIN, ETSI TS 102 221 Table 9.3. */
function pinReference(ref: number): string {
  if (ref >= 0x01 && ref <= 0x08) return `PIN Appl ${ref} (application PIN / PIN1)`;
  if (ref >= 0x0a && ref <= 0x0e) return `ADM${ref - 0x09}`;
  if (ref === 0x11) return "Universal PIN";
  if (ref >= 0x81 && ref <= 0x88) return `Second PIN Appl ${ref - 0x80} (local PIN / PIN2)`;
  if (ref >= 0x8a && ref <= 0x8e) return `ADM${ref - 0x8a + 6}`;
  return "reserved / not assigned in TS 102 221 Table 9.3";
}

function p2Meaning(cla: number, ins: number, p1: number, p2: number): string {
  if (isGpClass(cla)) {
    const gp = gpP2Meaning(ins, p1, p2);
    if (gp) return gp;
  }
  if (ins === 0xa4) {
    if (cla === 0xa0) {
      return `P2=0x${byteToHex(p2)} (classic SIM SELECT does not use P2)`;
    }
    // TS 102 221 Table 11.2: b4 b3 = return data, b7 b6 = application session
    // control and b2 b1 = occurrence (both only for selection by AID).
    const retMap: Record<number, string> = {
      0x00: "return FCI template",
      0x04: "return FCP template",
      0x08: "return FMD template",
      0x0c: "no response data",
    };
    const parts = [retMap[p2 & 0x0c]];
    if (p1 === 0x04) {
      parts.push(["first or only occurrence", "last occurrence", "next occurrence", "previous occurrence"][p2 & 0x03]);
      const session = p2 & 0x60;
      if (session === 0x40) parts.push("application session termination");
      else if (session === 0x00) parts.push("application session activation/reset");
    }
    return `${parts.join("; ")} (P2=0x${byteToHex(p2)})`;
  }
  if (ins === 0xb2 || ins === 0xdc) {
    const mode = p2 & 0x07;
    const modeMap: Record<number, string> = {
      0x02: "read/update next record",
      0x03: "read/update previous record",
      0x04: "absolute/current record (P1 = number)",
    };
    const sfi = p2 >> 3;
    return `${modeMap[mode] ?? "record mode"}${sfi ? `; short file identifier ${sfi}` : ""} (P2=0x${byteToHex(p2)})`;
  }
  if (PIN_INS.has(ins)) {
    if (cla === 0xa0) {
      const chv = p2 === 0x01 ? "CHV1" : p2 === 0x02 ? "CHV2" : "CHV number";
      return `${chv} on a classic SIM; as a UICC key reference 0x${byteToHex(p2)} would be ${pinReference(p2)} (P2=0x${byteToHex(p2)})`;
    }
    return `Key reference 0x${byteToHex(p2)} → ${pinReference(p2)}`;
  }
  if (ins === 0xb0 || ins === 0xd6) {
    return (p1 & 0x80) === 0
      ? `Offset low byte = 0x${byteToHex(p2)} (offset ${(p1 << 8) | p2})`
      : `Offset = ${p2}`;
  }
  return `0x${byteToHex(p2)}`;
}

function aidText(data: number[]): string {
  const aidHex = bytesToHex(data, "").toUpperCase();
  const match = KNOWN_AIDS.find((k) => aidHex.startsWith(k.aid));
  return match ? `AID ${aidHex} → ${match.name}` : `AID ${aidHex}`;
}

/** Split SELECT-by-path data into 2-byte file IDs, e.g. 7FFF/5F3A/4F30. */
function pathText(data: number[]): string | undefined {
  if (data.length === 0 || data.length % 2 !== 0) return undefined;
  const fids: string[] = [];
  for (let i = 0; i < data.length; i += 2) fids.push(bytesToHex(data.slice(i, i + 2), ""));
  return fids.join("/");
}

/**
 * SGP.22 ES10 request tags (context-specific constructed, class byte 'BF')
 * (checked against the ASN.1 of SGP.22 v3.1 and v2.7)
 * carried in STORE DATA to the ISD-R, from the SGP.22 ASN.1 definitions.
 */
const ES10_TAGS: Record<string, string> = {
  BF20: "GetEuiccInfo1 (ES10b)",
  BF21: "PrepareDownload (ES10b)",
  BF22: "GetEuiccInfo2 (ES10b)",
  BF23: "InitialiseSecureChannel (first part of a Bound Profile Package)",
  BF28: "ListNotification (ES10b)",
  BF29: "SetNickname (ES10c)",
  BF2B: "RetrieveNotificationsList (ES10b)",
  BF2D: "GetProfilesInfo / ProfileInfoList (ES10c)",
  BF2E: "GetEuiccChallenge (ES10b)",
  BF30: "RemoveNotificationFromList / NotificationSent (ES10b)",
  BF31: "EnableProfile (ES10c)",
  BF32: "DisableProfile (ES10c)",
  BF33: "DeleteProfile (ES10c)",
  BF34: "eUICCMemoryReset (ES10c)",
  BF35: "LoadCRL (ES10b, SGP.22 v2)",
  BF36: "LoadBoundProfilePackage (ES10b)",
  BF38: "AuthenticateServer (ES10b)",
  BF3C: "GetEuiccConfiguredAddresses / EuiccConfiguredData (ES10a)",
  BF3E: "GetEuiccData, e.g. GetEID (ES10c)",
  BF3F: "SetDefaultDpAddress (ES10a)",
  BF41: "CancelSession (ES10b)",
  BF43: "GetRAT (ES10b)",
};

function es10Tag(data: number[] | undefined): string | undefined {
  if (!data || data.length < 2 || data[0] !== 0xbf) return undefined;
  return bytesToHex(data.slice(0, 2), "").toUpperCase();
}

function describeStoreData(data: number[]): string | undefined {
  const tag = es10Tag(data);
  if (!tag) return undefined;
  const name = ES10_TAGS[tag];
  if (!name) return `${data.length} byte(s); BER-TLV, tag ${tag}`;
  // GetEuiccData with tag list 5C containing 5A asks for the EID.
  const eid = tag === "BF3E" && bytesToHex(data, "").toUpperCase().includes("5C015A") ? "; tag list 5A = the EID" : "";
  return `${data.length} byte(s); tag ${tag} → SGP.22 ${name}${eid}`;
}

function describeData(cla: number, ins: number, p1: number, data: number[]): string {
  if (ins === 0xe2 && isGpClass(cla)) {
    const es10 = describeStoreData(data);
    if (es10) return es10;
  }
  if (ins === 0xa4) {
    if (p1 === 0x04) return aidText(data);
    if (p1 === 0x08 || p1 === 0x09) {
      const path = pathText(data);
      return path
        ? `Path ${path} (from ${p1 === 0x08 ? "the MF" : "the current DF"})`
        : `${data.length} byte(s): a path must be a whole number of 2-byte file IDs`;
    }
    if (data.length === 2) {
      const fid = bytesToHex(data, "").toUpperCase();
      const known = fidName(cla, fid);
      return known ? `File ID ${fid} → ${known}` : `File ID ${fid}`;
    }
  }
  return `${data.length} byte(s)`;
}

function selectHint(cla: number, ins: number, p1: number, data?: number[]): string | undefined {
  if (ins === 0xe2 && isGpClass(cla)) {
    const tag = es10Tag(data);
    return tag && ES10_TAGS[tag] ? `STORE DATA → SGP.22 ${ES10_TAGS[tag]}` : "GlobalPlatform STORE DATA";
  }
  if (ins !== 0xa4 || !data) return undefined;
  if (p1 === 0x00 && data.length === 2) {
    const fid = bytesToHex(data, "").toUpperCase();
    const known = fidName(cla, fid);
    if (known) return `SELECT ${known} (${fid})`;
  }
  if (p1 === 0x04 && data.length > 0) {
    const aidHex = bytesToHex(data, "").toUpperCase();
    const match = KNOWN_AIDS.find((k) => aidHex.startsWith(k.aid));
    if (match) return `SELECT application by AID → ${match.name}`;
  }
  if (p1 === 0x08 || p1 === 0x09) {
    const path = pathText(data);
    if (path) return `SELECT by path ${path}`;
  }
  return undefined;
}

// ---------------------------------------------------------------------------
// Builder
// ---------------------------------------------------------------------------

export interface BuildApduInput {
  cla: string; // hex byte
  ins: string; // hex byte
  p1: string; // hex byte
  p2: string; // hex byte
  data?: string; // hex string (optional)
  le?: string; // hex byte, "00" for max, or empty
}

export interface BuiltApdu {
  hex: string;
  case: number;
  bytes: number[];
}

/** Largest command data field a short-length APDU can carry. */
const MAX_SHORT_LC = 255;

/**
 * Assemble a short-length command APDU from parts, computing Lc automatically.
 * Every header byte must be one or two hex digits; anything else is an error.
 * More than 255 data bytes would need extended length fields, which ETSI
 * TS 102 221 does not define for the UICC, so that is rejected too.
 */
export function buildApdu(input: BuildApduInput): BuiltApdu {
  const b = (label: string, h: string) => {
    const t = h.trim().replace(/^0x/i, "");
    if (!/^[0-9A-Fa-f]{1,2}$/.test(t)) {
      throw new Error(`${label} must be one byte of hex (00–FF); got "${h.trim()}".`);
    }
    return parseInt(t, 16);
  };
  const header = [b("CLA", input.cla), b("INS", input.ins), b("P1", input.p1), b("P2", input.p2)];
  const dataBytes = input.data && input.data.trim() ? hexToBytes(input.data) : [];
  if (dataBytes.length > MAX_SHORT_LC) {
    throw new Error(
      `Data is ${dataBytes.length} bytes; a short-length APDU carries at most ${MAX_SHORT_LC}. Extended length is not built here because TS 102 221 does not define it for the UICC.`
    );
  }
  const hasLe = input.le !== undefined && input.le.trim() !== "";

  const out = [...header];
  let apduCase = 1;
  if (dataBytes.length > 0 && hasLe) {
    out.push(dataBytes.length, ...dataBytes, b("Le", input.le!));
    apduCase = 4;
  } else if (dataBytes.length > 0) {
    out.push(dataBytes.length, ...dataBytes);
    apduCase = 3;
  } else if (hasLe) {
    out.push(b("Le", input.le!));
    apduCase = 2;
  }

  return { hex: bytesToHex(out), case: apduCase, bytes: out };
}

/** Convenience: bit breakdown of the CLA for the UI. */
export function claBits(cla: string): string {
  return byteToBits(parseInt(cla, 16));
}
