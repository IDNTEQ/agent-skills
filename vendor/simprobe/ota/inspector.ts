/**
 * Reads pasted hex, one item per line, and explains every field.
 * Ported from SimProbe.Ota/Inspector.cs (IDNTEQ, MIT).
 */
import { CheckStatus, CommandPacket } from "./commandPacket.ts";
import type { CheckResult } from "./commandPacket.ts";
import { formatHex, hexOf, OtaError, parseHex } from "./hex.ts";
import { formatMismatch, findTar } from "./knownTars.ts";
import { parseResponse, parseScript, RemoteFormat } from "./remoteCommands.ts";
import type { RemoteResponse, RemoteScript } from "./remoteCommands.ts";
import { porContextOf, ResponsePacket } from "./responsePacket.ts";
import type { PorContext } from "./responsePacket.ts";
import { Integrity, KeyIdentifiers, Spi } from "./security.ts";
import type { OtaKeys } from "./security.ts";
import * as SmsPp from "./smsPp.ts";
import type { Concatenation } from "./smsPp.ts";

/** How a value reads: plain, checked and fine, wrong, worth a look, or not available. */
export const Tone = {
  Normal: "Normal",
  Good: "Good",
  Bad: "Bad",
  Warning: "Warning",
  Muted: "Muted",
} as const;
export type Tone = (typeof Tone)[keyof typeof Tone];

/** One line of the field tree an inspection produces. */
export class Field {
  readonly children: Field[] = [];

  constructor(
    readonly name: string,
    readonly value: string = "",
    readonly note: string | null = null,
    readonly tone: Tone = Tone.Normal,
  ) {}

  /** Add a child field, or make one from a name, value, note and tone. Returns the child. */
  add(child: Field): Field;
  add(name: string, value?: string, note?: string | null, tone?: Tone): Field;
  add(child: Field | string, value = "", note: string | null = null, tone: Tone = Tone.Normal): Field {
    const f = typeof child === "string" ? new Field(child, value, note, tone) : child;
    this.children.push(f);
    return f;
  }

  warn(notes: Iterable<string>): void {
    for (const n of notes) this.add("Note", "", n, Tone.Warning);
  }

  /** The tree as indented text, for tests and copying. */
  toString(): string {
    return this.text(0);
  }

  private text(depth: number): string {
    return (
      " ".repeat(depth * 2) +
      this.name +
      (this.value.length > 0 ? ": " + this.value : "") +
      (this.note === null ? "" : " (" + this.note + ")") +
      this.children.map((c) => "\n" + c.text(depth + 1)).join("")
    );
  }
}

/** What a pasted line is. Auto tries each in turn. */
export const InputKind = {
  Auto: "Auto",
  /** ENVELOPE (SMS-PP DOWNLOAD): the APDU, or its data from tag D1. */
  Envelope: "Envelope",
  /** An SMS-DELIVER or SMS-SUBMIT TPDU. */
  Tpdu: "Tpdu",
  /** SMS user data starting with the UDH, as a card returns a PoR in the ENVELOPE response. */
  UserData: "UserData",
  /** A command packet from the CPL on. */
  CommandPacket: "CommandPacket",
  /** A response packet (PoR) from the RPL on. */
  ResponsePacket: "ResponsePacket",
  /** RFM/RAM secured data: a compact or expanded command string. */
  Script: "Script",
  /** RFM/RAM additional response data from a PoR. */
  ScriptResponse: "ScriptResponse",
} as const;
export type InputKind = (typeof InputKind)[keyof typeof InputKind];

export interface InspectOptions {
  keys: OtaKeys;
  /** The command a PoR answers, when no command came before it in the input. */
  context?: PorContext | null;
  kind?: InputKind;
}

/**
 * Reads pasted hex, one item per line, and explains every field. Lines run in order: a PoR after a command is read
 * with that command's SPI, KIc and KID; parts of a concatenated message are joined once all are there.
 */
export function inspect(text: string, options: InspectOptions): Field[] {
  const session = new Session(options);
  const lines = text
    .split("\n")
    .map((l) => l.trim())
    .filter((l) => l.length > 0);
  for (let i = 0; i < lines.length; i++) {
    let bytes: Uint8Array;
    try {
      bytes = parseHex(lines[i]!);
    } catch (ex) {
      session.output.push(new Field(lines.length > 1 ? `Line ${i + 1}` : "Input", "", `Not hex: ${(ex as Error).message}`, Tone.Bad));
      continue;
    }
    session.line(bytes, lines.length > 1 ? i + 1 : null);
  }
  session.unfinished();
  return session.output;
}

/** C#-style binary with at least `digits` digits ("b2", "b4"). */
const bin = (v: number, digits: number) => v.toString(2).padStart(digits, "0");

class Session {
  readonly output: Field[] = [];
  private context: PorContext | null;
  private readonly parts = new Map<string, { reference: number; total: number; parts: Map<number, Uint8Array> }>();
  // The first part carries the CPI or RPI (TS 31.115 §4.3, §4.5); the others continue the packet.
  private readonly isResponse = new Map<string, boolean>();
  private readonly options: InspectOptions;

  constructor(options: InspectOptions) {
    this.options = options;
    this.context = options.context ?? null;
  }

  private get keys(): OtaKeys {
    return this.options.keys;
  }

  line(b: Uint8Array, n: number | null): void {
    const kind = this.options.kind ?? InputKind.Auto;
    let field: Field | null;
    switch (kind) {
      case InputKind.Envelope:
        field = this.envelope(b);
        break;
      case InputKind.Tpdu:
        field = this.tpdu(b);
        break;
      case InputKind.UserData:
        field = this.userData(b, true);
        break;
      case InputKind.CommandPacket:
        field = this.command(b);
        break;
      case InputKind.ResponsePacket:
        field = this.response(b);
        break;
      case InputKind.Script:
        field = this.script(b);
        break;
      case InputKind.ScriptResponse:
        field = this.scriptResponse(b);
        break;
      default:
        field = this.auto(b);
    }
    field ??= new Field(
      "Not recognised",
      formatHex(b),
      kind === InputKind.Auto
        ? "Not an ENVELOPE, SMS TPDU, SMS user data, command or response packet, or RFM/RAM data."
        : "These bytes do not read as the kind chosen.",
      Tone.Bad,
    );
    if (n !== null) field = wrapField(`Line ${n}`, field);
    this.output.push(field);
  }

  private auto(b: Uint8Array): Field | null {
    return (
      this.envelope(b) ??
      (looksLikeCommand(b) ? this.command(b) : null) ??
      (looksLikeResponse(b) ? this.response(b) : null) ??
      (looksLikeUserData(b) ? this.userData(b, true) : null) ??
      this.tpdu(b) ??
      (b.length > 0 && (b[0] === 0xab || b[0] === 0xaf) ? this.scriptResponse(b) : null) ??
      scriptIfValid(b)
    );
  }

  // ---------------------------------------------------------------- SMS layers

  private envelope(b: Uint8Array): Field | null {
    const env = SmsPp.tryParseEnvelope(b);
    if (env === null) return null;
    const f = new Field("ENVELOPE (SMS-PP DOWNLOAD)", "", "TS 31.111 §7.1.1.2: what the handset sends the card");
    const h = env.header;
    if (h !== null) {
      f.add(
        "APDU header",
        formatHex(h),
        h[0] === 0x80 && h[1] === 0xc2 ? `ENVELOPE, Lc = ${h[4]}` : "Not the usual 80 C2",
        h[0] === 0x80 ? Tone.Normal : Tone.Warning,
      );
      if (h[4] !== b.length - 5) f.add("Lc", hexOf(h[4]!), `${b.length - 5} data bytes follow`, Tone.Warning);
    }
    f.add("SMS-PP download tag", "D1");
    const d = env.deviceIdentities;
    if (d !== null && d.length === 2)
      f.add(
        "Device identities",
        formatHex(d),
        `from ${SmsPp.deviceName(d[0]!)} to ${SmsPp.deviceName(d[1]!)}`,
        d[0] === 0x83 && d[1] === 0x81 ? Tone.Normal : Tone.Warning,
      );
    else f.add("Device identities", d === null ? "missing" : formatHex(d), "Should be 83 81: network to UICC", Tone.Warning);
    if (env.addressDigits !== null)
      f.add("Address (service centre)", SmsPp.addressText(env.addressType!, env.addressDigits), `type of address ${hexOf(env.addressType!)}`);
    for (const { tag, value } of env.other) f.add(`Tag ${hexOf(tag)}`, formatHex(value), "Not read here");
    if (env.tpdu === null) f.add("SMS TPDU", "missing", null, Tone.Bad);
    else f.add(this.tpdu(env.tpdu) ?? new Field("SMS TPDU", formatHex(env.tpdu), "Does not read as an SMS-DELIVER", Tone.Bad));
    return f;
  }

  private tpdu(b: Uint8Array): Field | null {
    const t = SmsPp.tryParseTpdu(b);
    if (t === null) return null;
    const f = new Field(t.isSubmit ? "SMS-SUBMIT" : "SMS-DELIVER", "", "TS 23.040 §9.2.2");
    const fo = t.firstOctet;
    const flags = [t.isSubmit ? "TP-MTI SMS-SUBMIT" : "TP-MTI SMS-DELIVER"];
    if (!t.isSubmit) flags.push((fo & 0x04) !== 0 ? "no more messages" : "more messages waiting");
    if (t.udhi) flags.push("TP-UDHI: user data starts with a header");
    if ((fo & 0x80) !== 0) flags.push("reply path");
    if ((fo & 0x20) !== 0) flags.push(t.isSubmit ? "status report requested" : "status report indication");
    f.add("First octet", hexOf(fo), flags.join(", "));
    if (t.messageReference !== null) f.add("TP-MR", hexOf(t.messageReference), "Message reference");
    f.add(t.isSubmit ? "TP-DA" : "TP-OA", t.address, `type of address ${hexOf(t.addressType)}`);
    const pidNote =
      t.protocolId === 0x7f ? "(U)SIM data download" : t.protocolId === 0x7c ? "ANSI-136 R-DATA" : t.protocolId === 0x00 ? "Plain short message" : null;
    f.add("TP-PID", hexOf(t.protocolId), pidNote, !t.isSubmit && t.protocolId !== 0x7f ? Tone.Warning : Tone.Normal);
    const cls = classOf(t.dataCoding);
    const dcsNote = (t.eightBit ? "8-bit data" : "not 8-bit data") + (cls !== null ? `, class ${cls}` : "");
    f.add("TP-DCS", hexOf(t.dataCoding), dcsNote, t.eightBit && (t.isSubmit || cls === 2) ? Tone.Normal : Tone.Warning);
    if (!t.isSubmit && (t.protocolId !== 0x7f || cls !== 2))
      f.add("Note", "", "A handset passes an SMS to the card only with PID 7F (data download) and a class 2 DCS (TS 31.111 §7.1.1.1).", Tone.Warning);
    if (!t.eightBit) f.add("Note", "", "Secured packets need 8-bit data (TS 31.115 §4.1).", Tone.Warning);
    if (t.timestamp !== null) f.add("TP-SCTS", formatHex(t.timestamp), SmsPp.timestampText(t.timestamp));
    if (t.validityPeriod !== null && t.validityPeriod.length > 0) f.add("TP-VP", formatHex(t.validityPeriod));
    f.add("TP-UDL", hexOf(t.userDataLength), `${t.userDataLength} ${t.eightBit ? "octets" : "characters"}`);
    // A PoR in an SMS-SUBMIT may lack TP-UDHI: the card cannot ask the handset to set it (TS 31.115 §4.1).
    const ud = t.userData;
    const udhi = t.udhi || (ud.length >= 3 && ud[0] === 0x02 && ud[1] === 0x71 && ud[2] === 0x00);
    f.add(this.userData(ud, udhi) ?? new Field("User data", formatHex(ud)));
    return f;
  }

  private userData(ud: Uint8Array, udhi: boolean): Field | null {
    const f = new Field("User data", "", `${ud.length} octets`);
    if (!udhi) {
      f.add("Data", formatHex(ud), "No user data header, so no secured packet");
      return f;
    }
    const udh = SmsPp.readUdh(ud);
    if (udh === null) return null;
    const header = f.add("User data header", formatHex(ud.subarray(0, 1 + ud[0]!)), `UDHL ${ud[0]}`);
    for (const e of udh) {
      const c = e.iei === 0x00 || e.iei === 0x08 ? SmsPp.concatenationOf([e]) : null;
      header.add(
        e.name,
        `${hexOf(e.iei)} ${hexOf(e.data.length)} ${formatHex(e.data)}`.trimEnd(),
        c !== null ? `part ${c.sequence} of ${c.total}, reference ${c.reference}` : null,
      );
    }
    const payload = ud.slice(1 + ud[0]!);
    const concat = SmsPp.concatenationOf(udh);
    const cpi = udh.some((e) => e.iei === 0x70);
    const rpi = udh.some((e) => e.iei === 0x71);
    if (concat !== null && concat.total > 1) {
      f.add("Part", formatHex(payload), `part ${concat.sequence} of ${concat.total}; joined below once all parts are in`);
      this.collect(concat, payload, cpi, rpi);
    } else if (cpi) f.add(this.command(payload) ?? new Field("Command packet", formatHex(payload), "Too short or malformed", Tone.Bad));
    else if (rpi) f.add(this.response(payload) ?? new Field("Response packet", formatHex(payload), "Too short or malformed", Tone.Bad));
    else f.add("Data", formatHex(payload), "No CPI or RPI: not a secured packet", Tone.Warning);
    return f;
  }

  private collect(c: Concatenation, payload: Uint8Array, cpi: boolean, rpi: boolean): void {
    const key = `${c.reference}/${c.total}`;
    let entry = this.parts.get(key);
    if (entry === undefined) {
      entry = { reference: c.reference, total: c.total, parts: new Map() };
      this.parts.set(key, entry);
    }
    const parts = entry.parts;
    parts.set(c.sequence, payload);
    if (cpi || rpi) this.isResponse.set(key, rpi);
    if (parts.size !== c.total) return;
    for (let s = 1; s <= c.total; s++) if (!parts.has(s)) return;
    this.parts.delete(key);
    const sequences = [...parts.keys()].sort((a, b) => a - b);
    const chunks = sequences.map((s) => parts.get(s)!);
    const packet = new Uint8Array(chunks.reduce((n, p) => n + p.length, 0));
    let pos = 0;
    for (const p of chunks) {
      packet.set(p, pos);
      pos += p.length;
    }
    const response = this.isResponse.get(key) ?? false;
    const joined = new Field(
      `Joined ${response ? "response" : "command"} packet`,
      "",
      `${c.total} short messages, reference ${c.reference}, ${packet.length} octets`,
    );
    joined.add((response ? this.response(packet) : this.command(packet)) ?? new Field("Packet", formatHex(packet), "Malformed", Tone.Bad));
    this.output.push(joined);
  }

  unfinished(): void {
    for (const { reference, total, parts } of this.parts.values()) {
      const have = [...parts.keys()].sort((a, b) => a - b).join(", ");
      this.output.push(
        new Field("Incomplete concatenated message", "", `reference ${reference}: ${parts.size} of ${total} parts (have ${have})`, Tone.Warning),
      );
    }
  }

  // ---------------------------------------------------------------- packets

  private command(b: Uint8Array): Field | null {
    let p: CommandPacket;
    try {
      p = CommandPacket.parse(b, this.keys);
    } catch (ex) {
      if (ex instanceof OtaError) return null;
      throw ex;
    }
    this.context = porContextOf(p);
    const f = new Field("Command packet", "", `TS 102 225 §5.1 in its SMS form (TS 31.115 §4.2), ${b.length} octets`);
    f.add(
      "CPL",
      formatHex(b.subarray(0, 2)),
      `${p.cpl} octets from the CHL to the end (CHI is a null field in SMS)`,
      p.cpl === b.length - 2 ? Tone.Normal : Tone.Bad,
    );
    f.add("CHL", hexOf(p.chl), `${p.chl} octets from the SPI to the end of the RC/CC/DS`);
    f.add(spiField(p.spi));
    f.add(kicField(p.kic, p.spi.ciphered));
    f.add(kidField(p.kid, p.spi.integrity));
    f.add(tarField(p.tar));
    if (p.spi.ciphered)
      f.add(
        "Ciphered part",
        formatHex(p.sentTail),
        p.deciphered ? `CNTR to the end, deciphered with ${KeyIdentifiers.name(p.cipher)}` : "CNTR to the end, still ciphered",
        p.deciphered ? Tone.Normal : Tone.Muted,
      );
    if (p.plainTail !== null) {
      f.add("CNTR", formatHex(p.counter!), Spi.describeCounter(p.spi.counter));
      const pad = p.paddingCount!;
      f.add("PCNTR", hexOf(pad), `${pad} padding octet${pad === 1 ? "" : "s"} at the end`);
      if (p.checksumLength > 0) f.add(checkField(p.spi.integrity, p.checksum, p.check));
      const data = p.securedData!;
      const parsed = parseScript(data);
      const script = f.add(scriptField("Secured data", parsed, data));
      if (parsed.format !== null) {
        const mismatch = formatMismatch(p.tar, parsed.format);
        if (mismatch !== null) script.add("Note", "", mismatch, Tone.Warning);
      }
      if (p.padding!.length > 0) f.add("Padding", formatHex(p.padding!));
    } else if (p.checksumLength > 0) f.add(checkField(p.spi.integrity, null, p.check));
    f.warn(p.notes);
    return f;
  }

  private response(b: Uint8Array): Field | null {
    let p: ResponsePacket;
    try {
      p = ResponsePacket.parse(b, this.context, this.keys);
    } catch (ex) {
      if (ex instanceof OtaError) return null;
      throw ex;
    }
    const f = new Field("Response packet (PoR)", "", "TS 102 225 §5.2 in its SMS form (TS 31.115 §4.4)");
    if (p.hadUdh) f.add("User data header", "027100", "UDHL 02, RPI '71' with no data");
    f.add("RPL", formatHex(p.bytes.subarray(0, 2)), `${p.rpl} octets from the RHL to the end`, p.rpl === p.bytes.length - 2 ? Tone.Normal : Tone.Bad);
    f.add("RHL", hexOf(p.rhl), `${p.rhl} octets from the TAR to the end of the RC/CC/DS`);
    f.add(tarField(p.tar));
    const ctx = this.context;
    if (ctx !== null) f.add("Read with", `SPI ${ctx.spi} KIc ${hexOf(ctx.kic)} KID ${hexOf(ctx.kid)}`, "the command's security settings");
    if (p.ciphered)
      f.add(
        "Ciphered part",
        formatHex(p.sentTail),
        p.plainTail === null ? "CNTR to the end, still ciphered" : "CNTR to the end, deciphered",
        p.plainTail === null ? Tone.Muted : Tone.Normal,
      );
    if (p.plainTail !== null) {
      f.add("CNTR", formatHex(p.counter!), "copy of the command's counter");
      const pad = p.paddingCount!;
      f.add("PCNTR", hexOf(pad), `${pad} padding octet${pad === 1 ? "" : "s"}`);
      const status = p.status!;
      f.add("Status", hexOf(status), ResponsePacket.statusName(status), status === 0 ? Tone.Good : Tone.Bad);
      if (p.checksumLength > 0)
        f.add(checkField(ctx?.spi.porIntegrity ?? Integrity.CryptographicChecksum, p.checksum, p.check, ctx === null));
      const data = p.additionalData!;
      if (data.length > 0) f.add(scriptResponseField("Additional response data", parseResponse(data), data));
      if (p.padding!.length > 0) f.add("Padding", formatHex(p.padding!));
    }
    if (p.statusWord !== null) f.add("Status word", hexOf(p.statusWord, 4), "after the packet: the card's answer to the ENVELOPE");
    f.warn(p.notes);
    return f;
  }

  private script(b: Uint8Array): Field {
    return scriptField("RFM/RAM command string", parseScript(b), b);
  }

  private scriptResponse(b: Uint8Array): Field {
    return scriptResponseField("RFM/RAM response data", parseResponse(b), b);
  }
}

function wrapField(name: string, inner: Field): Field {
  const f = new Field(name, inner.name);
  f.children.push(inner);
  return f;
}

// A command's CHL is 13 + 0, 2, 4 or 8 (odd); a response's RHL is 10 + the same (even).
function looksLikeCommand(b: Uint8Array): boolean {
  return b.length >= 16 && ((b[0]! << 8) | b[1]!) === b.length - 2 && b[2]! >= 13 && b[2]! % 2 === 1 && 3 + b[2]! <= b.length;
}

function looksLikeResponse(b: Uint8Array): boolean {
  if (b.length < 13) return false;
  const rpl = (b[0]! << 8) | b[1]!;
  return (rpl === b.length - 2 || rpl === b.length - 4) && b[2]! >= 10 && b[2]! % 2 === 0 && 3 + b[2]! <= b.length;
}

function looksLikeUserData(b: Uint8Array): boolean {
  const udh = SmsPp.readUdh(b);
  return udh !== null && (udh.some((e) => e.iei === 0x70 || e.iei === 0x71) || SmsPp.concatenationOf(udh) !== null) && b.length > b[0]! + 1;
}

function scriptIfValid(b: Uint8Array): Field | null {
  const script = parseScript(b);
  return script.problem === null && script.entries.length > 0 ? scriptField("RFM/RAM command string", script) : null;
}

function classOf(dcs: number): number | null {
  return (dcs & 0xf0) === 0xf0 || ((dcs & 0xc0) === 0x00 && (dcs & 0x10) !== 0) ? dcs & 0x03 : null;
}

function scriptField(name: string, s: RemoteScript, raw: Uint8Array | null = null): Field {
  const note =
    s.format === RemoteFormat.Compact
      ? "compact format, TS 102 226 §5.1"
      : s.format === RemoteFormat.ExpandedDefinite
        ? "expanded format, definite length (tag AA), TS 102 226 §5.2"
        : s.format === RemoteFormat.ExpandedIndefinite
          ? "expanded format, indefinite length (tag AE), TS 102 226 §5.2"
          : "application data";
  const f = new Field(name, raw === null ? "" : formatHex(raw), note);
  s.entries.forEach((e, i) =>
    f.add(e.kind === "Command" ? `Command ${i + 1}` : e.kind, formatHex(e.raw), e.text, e.kind.startsWith("Unknown") ? Tone.Warning : Tone.Normal),
  );
  if (s.problem !== null) f.add("Note", "", s.problem, Tone.Warning);
  return f;
}

function scriptResponseField(name: string, r: RemoteResponse, raw: Uint8Array): Field {
  const note =
    r.format === RemoteFormat.Compact
      ? "compact format, TS 102 226 §5.1.2"
      : r.format === RemoteFormat.ExpandedDefinite
        ? "expanded format (tag AB), TS 102 226 §5.2.2"
        : r.format === RemoteFormat.ExpandedIndefinite
          ? "expanded format (tag AF), TS 102 226 §5.2.2"
          : null;
  const f = new Field(name, formatHex(raw), note);
  if (r.format === RemoteFormat.Compact && r.executedCount !== null) f.add("Commands executed", hexOf(r.executedCount), `${r.executedCount}`);
  for (const e of r.entries) {
    const sw1 = e.value.length >= 2 ? e.value[e.value.length - 2]! : -1;
    const bad =
      e.kind === "Bad format" ||
      e.kind === "Immediate Action Response" ||
      e.kind === "Script Chaining Response" ||
      (e.kind.endsWith("R-APDU") && e.value.length >= 2 && ![0x90, 0x91, 0x92, 0x61, 0x9f].includes(sw1));
    f.add(e.kind, formatHex(e.kind === "Last R-APDU" ? e.value : e.raw), e.text, bad ? Tone.Bad : Tone.Normal);
  }
  if (r.problem !== null) f.add("Note", "", r.problem, Tone.Warning);
  return f;
}

// ---------------------------------------------------------------- header fields

function spiField(spi: Spi): Field {
  const f = new Field("SPI", spi.toString(), "Security Parameter Indicator, TS 102 225 §5.1.1");
  f.add("Integrity", bin(spi.integrity, 2), Spi.describeIntegrity(spi.integrity));
  f.add("Ciphering", spi.ciphered ? "1" : "0", spi.ciphered ? "ciphered" : "not ciphered");
  f.add("Counter", bin(spi.counter, 2), Spi.describeCounter(spi.counter));
  f.add("PoR", bin(spi.por, 2), Spi.describePor(spi.por));
  f.add("PoR integrity", bin(spi.porIntegrity, 2), Spi.describeIntegrity(spi.porIntegrity));
  f.add("PoR ciphering", spi.porCiphered ? "1" : "0", spi.porCiphered ? "PoR ciphered" : "PoR not ciphered");
  f.add("PoR via", spi.porViaSubmit ? "1" : "0", spi.porViaSubmit ? "SMS-SUBMIT (TS 31.115 §4.2)" : "SMS-DELIVER-REPORT (TS 31.115 §4.2)");
  return f;
}

function kicField(kic: number, used: boolean): Field {
  const algorithm = KeyIdentifiers.cipherOf(kic);
  const f = new Field(
    "KIc",
    hexOf(kic),
    used ? `${KeyIdentifiers.name(algorithm)}, key version ${KeyIdentifiers.version(kic)}` : "unused: no ciphering",
    used ? Tone.Normal : Tone.Muted,
  );
  if (used) {
    f.add("Algorithm", bin(kic & 0x0f, 4), KeyIdentifiers.name(algorithm) + ", TS 102 225 §5.1.2");
    f.add("Key version", `${KeyIdentifiers.version(kic)}`);
  }
  return f;
}

function kidField(kid: number, integrity: Integrity): Field {
  if (integrity === Integrity.None || integrity === Integrity.DigitalSignature)
    return new Field("KID", hexOf(kid), integrity === Integrity.None ? "unused: no RC or CC" : "DS is reserved", Tone.Muted);
  const algorithm = KeyIdentifiers.checksumOf(kid, integrity);
  const f = new Field("KID", hexOf(kid), `${KeyIdentifiers.name(algorithm)}, key version ${KeyIdentifiers.version(kid)}`);
  f.add(
    "Algorithm",
    bin(kid & 0x0f, 4),
    KeyIdentifiers.name(algorithm) + (integrity === Integrity.RedundancyCheck ? ", TS 102 225 §5.1.3.2" : ", TS 102 225 §5.1.3.1"),
  );
  f.add("Key version", `${KeyIdentifiers.version(kid)}`);
  return f;
}

function tarField(tar: Uint8Array): Field {
  return new Field("TAR", formatHex(tar), findTar(tar)?.name ?? "Toolkit Application Reference");
}

function checkField(integrity: Integrity, value: Uint8Array | null, check: CheckResult, rcFromLength = false): Field {
  const name =
    integrity === Integrity.RedundancyCheck || (rcFromLength && value !== null && value.length === 2)
      ? "RC"
      : integrity === Integrity.CryptographicChecksum
        ? "CC"
        : "RC/CC/DS";
  const tone =
    check.status === CheckStatus.Verified
      ? Tone.Good
      : check.status === CheckStatus.Failed
        ? Tone.Bad
        : check.status === CheckStatus.NotChecked
          ? Tone.Warning
          : Tone.Normal;
  return new Field(name, value === null ? "(ciphered)" : formatHex(value), check.text, tone);
}
