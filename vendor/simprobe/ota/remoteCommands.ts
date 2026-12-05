/**
 * RFM and RAM command strings (ETSI TS 102 226 §5) with the tags of TS 101 220 §7.2.
 * Ported from SimProbe.Ota/RemoteCommands.cs (IDNTEQ, MIT).
 */
import { concatBytes, formatHex, hexOf, OtaError } from "./hex.ts";

/** How RFM/RAM commands are put in the secured data (TS 102 226 §5). */
export const RemoteFormat = {
  /** §5.1: the commands one after another as T=0 commands (CLA INS P1 P2 P3 data). */
  Compact: "Compact",
  /** §5.2: a Command Scripting template 'AA' with definite length, holding C-APDU TLVs. */
  ExpandedDefinite: "ExpandedDefinite",
  /** §5.2: a Command Scripting template 'AE' with indefinite length, ended by '00 00'. */
  ExpandedIndefinite: "ExpandedIndefinite",
} as const;
export type RemoteFormat = (typeof RemoteFormat)[keyof typeof RemoteFormat];

/** One entry of a script or a response: a C-APDU, an R-APDU, or one of the other TLVs of TS 102 226 §5.2. */
export interface ScriptEntry {
  /** What it is, e.g. "C-APDU" or "Immediate Action". */
  readonly kind: string;
  /** The entry's bytes as found (the whole TLV in the expanded format). */
  readonly raw: Uint8Array;
  /** The command, or the R-APDU (data then status word), or the TLV's value. */
  readonly value: Uint8Array;
  /** What it means, in a few words. */
  readonly text: string;
}

/** A command string as found in the secured data. */
export interface RemoteScript {
  readonly format: RemoteFormat | null;
  readonly entries: readonly ScriptEntry[];
  readonly problem: string | null;
}

/** The additional response data of a PoR from a remote management application (TS 102 226 §5.1.2, §5.2.2). */
export interface RemoteResponse {
  readonly format: RemoteFormat | null;
  readonly executedCount: number | null;
  readonly entries: readonly ScriptEntry[];
  readonly problem: string | null;
}

const COMMAND_DEFINITE = 0xaa;
const COMMAND_INDEFINITE = 0xae;
const RESPONSE_DEFINITE = 0xab;
const RESPONSE_INDEFINITE = 0xaf;

const entry = (kind: string, raw: Uint8Array, value: Uint8Array, text: string): ScriptEntry => ({ kind, raw, value, text });

/** A one-byte value's only byte, or null when the value is not one byte (C# `value is [0x01]`). */
const single = (value: Uint8Array): number | null => (value.length === 1 ? value[0]! : null);

/**
 * Put commands in a command string. Compact takes T=0 commands: a 5-byte header, and P3 data bytes when there
 * is data (§5.1.1). Expanded takes C-APDUs as in TS 102 223 §8.35 (CLA INS P1 P2 [Lc data] [Le]), each in a
 * C-APDU TLV '22' (§5.2.1.1).
 */
export function encode(apdus: readonly Uint8Array[], format: RemoteFormat): Uint8Array {
  if (apdus.length === 0) throw new OtaError("Give at least one command.");
  for (let i = 0; i < apdus.length; i++) {
    const a = apdus[i]!;
    if (format === RemoteFormat.Compact) {
      if (a.length < 5) throw new OtaError(`Command ${i + 1}: the compact format takes T=0 commands, CLA INS P1 P2 P3 at least.`);
      if (a.length !== 5 && a.length !== 5 + a[4]!)
        throw new OtaError(
          `Command ${i + 1}: P3 is ${hexOf(a[4]!)} but ${a.length - 5} bytes follow. In the compact format P3 is the data length, or Le with no data; there is no separate Le.`,
        );
    } else if (a.length < 4) throw new OtaError(`Command ${i + 1} is shorter than CLA INS P1 P2.`);
  }
  if (format === RemoteFormat.Compact) return concatBytes(...apdus);
  const body = concatBytes(...apdus.map((a) => concatBytes(0x22, berLength(a.length), a)));
  return format === RemoteFormat.ExpandedDefinite
    ? concatBytes(COMMAND_DEFINITE, berLength(body.length), body)
    : concatBytes(COMMAND_INDEFINITE, 0x80, body, 0x00, 0x00);
}

/** Read a command string, choosing the format as TS 102 226 §5.3 does: b2b1 of the first byte 00 is compact. */
export function parseScript(data: Uint8Array): RemoteScript {
  if (data.length === 0) return { format: null, entries: [], problem: "No secured data." };
  if ((data[0]! & 0x03) === 0) {
    const commands = splitCompact(data);
    return commands === null
      ? { format: RemoteFormat.Compact, entries: [], problem: "These bytes do not split into T=0 commands." }
      : { format: RemoteFormat.Compact, entries: commands.map((c) => entry("Command", c, c, describe(c))), problem: null };
  }
  if (data[0] !== COMMAND_DEFINITE && data[0] !== COMMAND_INDEFINITE)
    return {
      format: null,
      entries: [],
      problem: `The first byte, ${hexOf(data[0]!)}, is neither a compact command (b2b1 = 00) nor a Command Scripting template (AA or AE).`,
    };
  const t = template(data, data[0] === COMMAND_DEFINITE);
  const entries: ScriptEntry[] = [];
  const problem =
    t.problem ??
    readTlvs(t.body, (tag, raw, value) => {
      switch (tag) {
        case 0x22:
        case 0xa2:
          entries.push(entry("C-APDU", raw, value, value.length < 4 ? "Too short for a C-APDU" : describe(value)));
          break;
        case 0x81:
          entries.push(entry("Immediate Action", raw, value, immediateAction(value)));
          break;
        case 0x82:
          entries.push(
            entry(
              "Error Action",
              raw,
              value,
              value.length === 0
                ? "No action"
                : value.length === 1
                  ? value[0]! >= 0x01 && value[0]! <= 0x7f
                    ? `Record ${value[0]} of EF_RMA`
                    : "RFU"
                  : "Proactive command TLVs (DISPLAY TEXT or PLAY TONE)",
            ),
          );
          break;
        case 0x83:
          entries.push(entry("Script Chaining", raw, value, value.length === 1 ? scriptChaining(value[0]!) : "Wrong length"));
          break;
        default:
          entries.push(entry(`Unknown tag ${hexOf(tag)}`, raw, value, "A card answers with a Bad format TLV (unknown tag)"));
      }
    });
  return { format: t.format, entries, problem };
}

function scriptChaining(b: number): string {
  switch (b) {
    case 0x01:
      return "First script; chaining dropped on card reset";
    case 0x11:
      return "First script; chaining kept across card reset (RFM only)";
    case 0x02:
      return "Subsequent script; more follow";
    case 0x03:
      return "Subsequent script; the last one";
    default:
      return "RFU";
  }
}

/** Read the additional response data of a PoR: expanded when it starts with 'AB' or 'AF', otherwise compact. */
export function parseResponse(data: Uint8Array): RemoteResponse {
  if (data.length === 0) return { format: null, executedCount: null, entries: [], problem: null };
  if (data[0] !== RESPONSE_DEFINITE && data[0] !== RESPONSE_INDEFINITE) {
    // §5.1.2: number of commands executed, then the last status word, then the last command's data.
    if (data.length < 3)
      return { format: RemoteFormat.Compact, executedCount: null, entries: [], problem: "Compact response data has at least 3 bytes." };
    const rapdu = concatBytes(data.slice(3), data[1]!, data[2]!);
    return {
      format: RemoteFormat.Compact,
      executedCount: data[0]!,
      entries: [entry("Last R-APDU", data.slice(1), rapdu, responseText(rapdu))],
      problem: null,
    };
  }
  const t = template(data, data[0] === RESPONSE_DEFINITE);
  const entries: ScriptEntry[] = [];
  let count: number | null = null;
  const problem =
    t.problem ??
    readTlvs(t.body, (tag, raw, value) => {
      switch (tag) {
        case 0x80: {
          let n = 0;
          for (const b of value) n = (n << 8) | b;
          count = n;
          entries.push(entry("Executed", raw, value, `${n} command TLV${n === 1 ? "" : "s"} executed`));
          break;
        }
        case 0x23:
        case 0xa3:
          entries.push(entry("R-APDU", raw, value, value.length < 2 ? "Too short for an R-APDU" : responseText(value)));
          break;
        case 0x81:
          entries.push(entry("Immediate Action Response", raw, value, single(value) === 0x01 ? "Suspension error" : "RFU"));
          break;
        case 0x83: {
          const v = single(value);
          entries.push(
            entry(
              "Script Chaining Response",
              raw,
              value,
              v === 0x01
                ? "No previous script"
                : v === 0x02
                  ? "Script chaining not supported by this application"
                  : v === 0x03
                    ? "Unable to process script chaining"
                    : "RFU",
            ),
          );
          break;
        }
        case 0x90: {
          const v = single(value);
          entries.push(
            entry(
              "Bad format",
              raw,
              value,
              v === 0x01 ? "Unknown tag found" : v === 0x02 ? "Wrong length found" : v === 0x03 ? "Length not found" : "RFU",
            ),
          );
          break;
        }
        default:
          entries.push(entry(`Unknown tag ${hexOf(tag)}`, raw, value, ""));
      }
    });
  return { format: t.format, executedCount: count, entries, problem };
}

function template(data: Uint8Array, definite: boolean): { format: RemoteFormat; body: Uint8Array; problem: string | null } {
  if (definite) {
    const len = readBerLength(data, 1);
    if (len === null || 1 + len.size + len.length > data.length)
      return { format: RemoteFormat.ExpandedDefinite, body: new Uint8Array(0), problem: "The template's length does not fit the data." };
    const end = 1 + len.size + len.length;
    return {
      format: RemoteFormat.ExpandedDefinite,
      body: data.slice(1 + len.size, end),
      problem: end < data.length ? `${data.length - end} bytes follow the template.` : null,
    };
  }
  if (data.length < 2 || data[1] !== 0x80)
    return { format: RemoteFormat.ExpandedIndefinite, body: new Uint8Array(0), problem: "An indefinite-length template has '80' after the tag." };
  return { format: RemoteFormat.ExpandedIndefinite, body: data.slice(2), problem: null };
}

/** Walk BER-TLVs; in an indefinite template, '00 00' ends the content. Returns a problem or null. */
function readTlvs(body: Uint8Array, onTlv: (tag: number, raw: Uint8Array, value: Uint8Array) => void): string | null {
  let pos = 0;
  while (pos < body.length) {
    if (body[pos] === 0x00 && pos + 1 < body.length && body[pos + 1] === 0x00)
      return pos + 2 === body.length ? null : `${body.length - pos - 2} bytes follow the end-of-content '00 00'.`;
    const len = readBerLength(body, pos + 1);
    if (len === null || pos + 1 + len.size + len.length > body.length) return `The TLV at offset ${pos} has a length that does not fit.`;
    const start = pos + 1 + len.size;
    onTlv(body[pos]!, body.slice(pos, start + len.length), body.slice(start, start + len.length));
    pos = start + len.length;
  }
  return null;
}

function immediateAction(value: Uint8Array): string {
  if (value.length !== 1) return "Proactive command TLVs (DISPLAY TEXT, PLAY TONE or REFRESH)";
  const b = value[0]!;
  if (b >= 0x01 && b <= 0x7f) return `Record ${b} of EF_RMA`;
  if (b === 0x81) return "Proactive session indication";
  if (b === 0x82) return "Early response";
  return "RFU";
}

/**
 * Split compact data into T=0 commands. P3 is either the data length (case 3/4) or Le (case 1/2), which the
 * bytes alone do not tell; commands that take no data are read without first, and the split that uses up all
 * bytes wins.
 */
export function splitCompact(data: Uint8Array): Uint8Array[] | null {
  const dead = new Set<number>();
  const walk = (pos: number): Uint8Array[] | null => {
    if (pos === data.length) return [];
    if (data.length - pos < 5 || dead.has(pos)) return null;
    const p3 = data[pos + 4]!;
    const noDataFirst = takesNoData(data[pos]!, data[pos + 1]!, data[pos + 2]!);
    const order = p3 === 0 ? [false] : noDataFirst ? [false, true] : [true, false];
    for (const withData of order) {
      const next = pos + 5 + (withData ? p3 : 0);
      if (next > data.length) continue;
      const rest = walk(next);
      if (rest === null) continue;
      return [data.slice(pos, next), ...rest];
    }
    dead.add(pos);
    return null;
  };
  return walk(0);
}

/** Case 2 commands, whose P3 is Le. */
function takesNoData(cla: number, ins: number, p1: number): boolean {
  switch (ins) {
    case 0xb0:
    case 0xb2:
    case 0xc0:
    case 0x12:
    case 0x84:
    case 0xca:
      return true;
    case 0xf2:
      return ((cla & 0x80) !== 0 && p1 <= 0x02) || cla === 0xa0; // UICC STATUS; GlobalPlatform GET STATUS has P1 10..80 and data
    default:
      return false;
  }
}

const INSTALL_FOR: Record<number, string> = {
  0x02: " [for load]",
  0x04: " [for install]",
  0x08: " [for make selectable]",
  0x0c: " [for install and make selectable]",
  0x10: " [for extradition]",
  0x20: " [for personalization]",
  0x40: " [for registry update]",
};

/** A command's name from CLA and INS (TS 102 221 table 10.5, TS 102 222 table 1, GSM 11.11, GlobalPlatform). */
export function describe(apdu: Uint8Array): string {
  if (apdu.length < 4) return "Too short";
  const cla = apdu[0]!;
  const ins = apdu[1]!;
  const p1 = apdu[2]!;
  const proprietary = (cla & 0x80) !== 0 && cla !== 0xa0;
  let name: string | null = proprietary ? proprietaryName(ins, p1) : interindustryName(cla, ins);
  name ??= `INS ${hexOf(ins)}`;
  // A SELECT's file ID or path is what a reader wants to see.
  if (ins === 0xa4 && apdu.length > 5 && apdu[4]! > 0 && apdu.length >= 5 + apdu[4]!) name += " " + formatHex(apdu.subarray(5, 5 + apdu[4]!));
  return name;
}

function proprietaryName(ins: number, p1: number): string | null {
  switch (ins) {
    case 0xf2:
      return p1 <= 0x02 ? "STATUS" : "GET STATUS";
    case 0x32:
      return "INCREASE";
    case 0xcb:
      return "RETRIEVE DATA";
    case 0xdb:
      return "SET DATA";
    case 0xd4:
      return "RESIZE FILE";
    case 0xaa:
      return "TERMINAL CAPABILITY";
    case 0x10:
      return "TERMINAL PROFILE";
    case 0xc2:
      return "ENVELOPE";
    case 0x12:
      return "FETCH";
    case 0x14:
      return "TERMINAL RESPONSE";
    case 0x70:
      return "MANAGE CHANNEL";
    case 0xe6:
      return "INSTALL" + (INSTALL_FOR[p1] ?? "");
    case 0xe8:
      return "LOAD";
    case 0xe4:
      return "DELETE";
    case 0xd8:
      return "PUT KEY";
    case 0xf0:
      return "SET STATUS";
    case 0xca:
      return "GET DATA";
    case 0xe2:
      return "STORE DATA";
    case 0x50:
      return "INITIALIZE UPDATE";
    case 0x82:
      return "EXTERNAL AUTHENTICATE";
    default:
      return null;
  }
}

function interindustryName(cla: number, ins: number): string | null {
  const gsm = cla === 0xa0;
  switch (ins) {
    case 0xa4:
      return "SELECT";
    case 0xb0:
      return "READ BINARY";
    case 0xd6:
      return "UPDATE BINARY";
    case 0xb2:
      return "READ RECORD";
    case 0xdc:
      return "UPDATE RECORD";
    case 0xa2:
      return gsm ? "SEEK" : "SEARCH RECORD";
    case 0x32:
      return "INCREASE";
    case 0x20:
      return "VERIFY PIN";
    case 0x24:
      return "CHANGE PIN";
    case 0x26:
      return "DISABLE PIN";
    case 0x28:
      return "ENABLE PIN";
    case 0x2c:
      return "UNBLOCK PIN";
    case 0x04:
      return gsm ? "INVALIDATE" : "DEACTIVATE FILE";
    case 0x44:
      return gsm ? "REHABILITATE" : "ACTIVATE FILE";
    case 0x88:
      return gsm ? "RUN GSM ALGORITHM" : "AUTHENTICATE";
    case 0x84:
      return "GET CHALLENGE";
    case 0xc0:
      return "GET RESPONSE";
    case 0xf2:
      return "STATUS";
    case 0xe0:
      return "CREATE FILE";
    case 0xe4:
      return "DELETE FILE";
    case 0xe6:
      return "TERMINATE DF";
    case 0xe8:
      return "TERMINATE EF";
    case 0xfe:
      return "TERMINATE CARD USAGE";
    case 0xca:
      return "GET DATA";
    case 0x70:
      return "MANAGE CHANNEL";
    default:
      return null;
  }
}

function responseText(rapdu: Uint8Array): string {
  const sw = (rapdu[rapdu.length - 2]! << 8) | rapdu[rapdu.length - 1]!;
  const data = rapdu.length - 2;
  return `${hexOf(sw, 4)} ${statusText(sw)}` + (data > 0 ? `, ${data} data byte${data === 1 ? "" : "s"}` : "");
}

/** A short meaning for common status words (ISO 7816-4, TS 102 221 §10.2). */
export function statusText(sw: number): string {
  switch (sw >> 8) {
    case 0x90:
      return sw === 0x9000 ? "OK" : "";
    case 0x91:
      return "OK, proactive command pending";
    case 0x92:
      return "OK after internal retry";
    case 0x93:
      return "Toolkit busy";
    case 0x61:
    case 0x9f:
      return `OK, ${sw & 0xff} bytes to get`;
    case 0x62:
      return sw === 0x62f1 ? "Data truncated" : sw === 0x6282 ? "End of file or record reached" : sw === 0x6283 ? "File deactivated" : "Warning";
    case 0x63:
      return (sw & 0xf0) === 0xc0 ? `Verification failed, ${sw & 0x0f} tries left` : "Warning";
    case 0x64:
      return "Execution error";
    case 0x65:
      return "Memory problem";
    case 0x67:
      return "Wrong length";
    case 0x68:
      return "Function in CLA not supported";
    case 0x69:
      switch (sw) {
        case 0x6981:
          return "Command incompatible with file structure";
        case 0x6982:
          return "Security status not satisfied";
        case 0x6983:
          return "Authentication method blocked";
        case 0x6985:
          return "Conditions of use not satisfied";
        case 0x6986:
          return "Command not allowed, no EF selected";
        default:
          return "Command not allowed";
      }
    case 0x6a:
      switch (sw) {
        case 0x6a80:
          return "Incorrect data";
        case 0x6a81:
          return "Function not supported";
        case 0x6a82:
          return "File or application not found";
        case 0x6a83:
          return "Record not found";
        case 0x6a84:
          return "Not enough memory";
        case 0x6a86:
          return "Incorrect P1 P2";
        case 0x6a88:
          return "Referenced data not found";
        default:
          return "Wrong parameters";
      }
    case 0x6b:
      return "Wrong P1 P2";
    case 0x6c:
      return `Wrong Le, ${sw & 0xff} available`;
    case 0x6d:
      return "INS not supported";
    case 0x6e:
      return "CLA not supported";
    case 0x6f:
      return "Technical problem";
    default:
      return "";
  }
}

// ---------------------------------------------------------------- BER lengths (ISO/IEC 8825-1)

export function berLength(length: number): Uint8Array {
  if (length < 0x80) return Uint8Array.of(length);
  if (length <= 0xff) return Uint8Array.of(0x81, length);
  if (length <= 0xffff) return Uint8Array.of(0x82, length >> 8, length & 0xff);
  return Uint8Array.of(0x83, (length >> 16) & 0xff, (length >> 8) & 0xff, length & 0xff);
}

export function readBerLength(data: Uint8Array, pos: number): { length: number; size: number } | null {
  if (pos >= data.length) return null;
  const first = data[pos]!;
  if (first < 0x80) return { length: first, size: 1 };
  const n = first & 0x7f;
  if (n === 0 || n > 3 || pos + n >= data.length) return null;
  let length = 0;
  for (let i = 1; i <= n; i++) length = (length << 8) | data[pos + i]!;
  return { length, size: 1 + n };
}
