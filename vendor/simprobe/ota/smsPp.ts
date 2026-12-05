/**
 * The SMS-PP form of secured packets (3GPP TS 31.115 §4) and what a handset hands the card: an SMS-DELIVER
 * (TS 23.040) inside an ENVELOPE (SMS-PP DOWNLOAD) (TS 31.111 §7.1.1.2).
 * Ported from SimProbe.Ota/SmsPp.cs (IDNTEQ, MIT).
 */
import { checkByte, concatBytes, formatHex, hexOf, OtaError } from "./hex.ts";
import { berLength, readBerLength } from "./remoteCommands.ts";

/**
 * A local date and time with its offset from UTC, as the C# DateTimeOffset gives TP-SCTS. The fields are the
 * local ones (month 1 to 12); `offsetMinutes` is east of UTC (UTC-3 is -180).
 */
export interface SmsTimestamp {
  year: number;
  month: number;
  day: number;
  hour: number;
  minute: number;
  second: number;
  offsetMinutes: number;
}

/** The local fields of an instant at a given offset from UTC (minutes east; the browser's own by default). */
export function smsTimestamp(date: Date, offsetMinutes: number = -date.getTimezoneOffset()): SmsTimestamp {
  const local = new Date(date.getTime() + offsetMinutes * 60000);
  return {
    year: local.getUTCFullYear(),
    month: local.getUTCMonth() + 1,
    day: local.getUTCDate(),
    hour: local.getUTCHours(),
    minute: local.getUTCMinutes(),
    second: local.getUTCSeconds(),
    offsetMinutes,
  };
}

/** The SMS-DELIVER around a command packet. Defaults are what TS 31.111 §7.1.1.1 needs for SMS-PP data download. */
export interface SmsDeliverOptions {
  /** TP-OA: digits, with a leading + for an international number. */
  originatingAddress: string;
  timestamp: SmsTimestamp;
  /** TP-PID: 7F, (U)SIM data download (TS 23.040 §9.2.3.9). */
  protocolId?: number;
  /** TP-DCS: F6, 8-bit data, class 2 (TS 23.038 §4). */
  dataCoding?: number;
  /** TP-MMS: whether more messages are waiting at the service centre. */
  moreMessages?: boolean;
}

/** One short message of a (possibly concatenated) command: its user data, SMS-DELIVER TPDU and ENVELOPE APDU. */
export interface SmsPart {
  readonly sequence: number;
  readonly total: number;
  readonly userData: Uint8Array;
  readonly tpdu: Uint8Array;
  readonly envelope: Uint8Array;
}

/** A user data header element (TS 23.040 §9.2.3.24). */
export class UdhElement {
  constructor(
    readonly iei: number,
    readonly data: Uint8Array,
  ) {}

  get name(): string {
    const iei = this.iei;
    if (iei === 0x00) return "Concatenated SM, 8-bit reference";
    if (iei === 0x08) return "Concatenated SM, 16-bit reference";
    if (iei === 0x70) return "Command Packet Identifier (CPI)";
    if (iei === 0x71) return "Response Packet Identifier (RPI)";
    if (iei >= 0x72 && iei <= 0x7d) return "Reserved for TS 31.115";
    if (iei === 0x7e || iei === 0x7f) return "Proprietary (TS 31.115)";
    return `IEI ${hexOf(iei)}`;
  }
}

/** Concatenation control (IEI 00 or 08): which part of how many, under which reference. */
export interface Concatenation {
  readonly reference: number;
  readonly total: number;
  readonly sequence: number;
}

/** An SMS-DELIVER or SMS-SUBMIT TPDU (TS 23.040 §9.2.2.1, §9.2.2.2). */
export class SmsTpdu {
  constructor(
    readonly isSubmit: boolean,
    readonly firstOctet: number,
    readonly messageReference: number | null,
    readonly addressType: number,
    readonly addressDigits: string,
    readonly protocolId: number,
    readonly dataCoding: number,
    readonly timestamp: Uint8Array | null,
    readonly validityPeriod: Uint8Array | null,
    readonly userDataLength: number,
    readonly userData: Uint8Array,
  ) {}

  get udhi(): boolean {
    return (this.firstOctet & 0x40) !== 0;
  }
  get eightBit(): boolean {
    return isEightBit(this.dataCoding);
  }
  get address(): string {
    return addressText(this.addressType, this.addressDigits);
  }
}

/** An ENVELOPE (SMS-PP DOWNLOAD), TS 31.111 §7.1.1.2. */
export interface SmsPpEnvelope {
  /** CLA INS P1 P2 Lc when the APDU header was there. */
  readonly header: Uint8Array | null;
  readonly deviceIdentities: Uint8Array | null;
  readonly addressType: number | null;
  readonly addressDigits: string | null;
  readonly tpdu: Uint8Array | null;
  readonly other: readonly { tag: number; value: Uint8Array }[];
}

/** User data of one short message in 8-bit coding. */
export const MAX_USER_DATA = 140;

/**
 * The user data for a command packet. One message when the UDH '02 70 00' and the packet fit in 140 octets
 * (§4.2); otherwise concatenated (§4.3): the first part carries concatenation control and the CPI (UDHL '07'),
 * the others only concatenation control (UDHL '05').
 */
export function commandUserData(packet: Uint8Array, reference: number): Uint8Array[] {
  checkByte(reference, "The concatenation reference");
  if (3 + packet.length <= MAX_USER_DATA) return [concatBytes(0x02, 0x70, 0x00, packet)];
  const first = MAX_USER_DATA - 8;
  const next = MAX_USER_DATA - 6;
  const total = 1 + Math.floor((packet.length - first + next - 1) / next);
  if (total > 255) throw new OtaError(`The packet needs ${total} short messages; concatenation allows 255.`);
  const parts = [concatBytes(0x07, 0x00, 0x03, reference, total, 0x01, 0x70, 0x00, packet.slice(0, first))];
  for (let i = 1; i < total; i++) {
    const start = first + (i - 1) * next;
    parts.push(concatBytes(0x05, 0x00, 0x03, reference, total, i + 1, packet.slice(start, Math.min(packet.length, start + next))));
  }
  return parts;
}

/** The SMS-DELIVER TPDU (TS 23.040 §9.2.2.1) carrying user data that starts with a UDH (TP-UDHI set). */
export function smsDeliver(userData: Uint8Array, options: SmsDeliverOptions): Uint8Array {
  if (userData.length > MAX_USER_DATA) throw new OtaError(`Short message user data is at most ${MAX_USER_DATA} octets.`);
  const pid = checkByte(options.protocolId ?? 0x7f, "TP-PID");
  const dcs = checkByte(options.dataCoding ?? 0xf6, "TP-DCS");
  // TP-MTI 00 (SMS-DELIVER), TP-MMS (b3, 1 = no more messages), TP-UDHI (b7).
  const first = 0x40 | (options.moreMessages ? 0 : 0x04);
  return concatBytes(first, address(options.originatingAddress, true), pid, dcs, timestamp(options.timestamp), userData.length, userData);
}

/**
 * The ENVELOPE (SMS-PP DOWNLOAD) APDU: SMS-PP download tag D1 with device identities (network to UICC), the
 * service centre address when given, and the SMS TPDU (TS 31.111 §7.1.1.2; tags from TS 102 223).
 */
export function envelope(tpdu: Uint8Array, serviceCentre: string | null): Uint8Array {
  const parts: Uint8Array[] = [Uint8Array.of(0x82, 0x02, 0x83, 0x81)];
  if (serviceCentre !== null && serviceCentre.trim() !== "") {
    const a = address(serviceCentre, false);
    parts.push(concatBytes(0x06, berLength(a.length), a));
  }
  parts.push(concatBytes(0x8b, berLength(tpdu.length), tpdu));
  const body = concatBytes(...parts);
  const data = concatBytes(0xd1, berLength(body.length), body);
  if (data.length > 255) throw new OtaError(`The ENVELOPE data is ${data.length} bytes; a short APDU carries at most 255.`);
  return concatBytes(0x80, 0xc2, 0x00, 0x00, data.length, data);
}

/** Everything a command packet becomes on the way to the card: one entry per short message. */
export function wrap(packet: Uint8Array, options: SmsDeliverOptions, serviceCentre: string | null, reference = 1): SmsPart[] {
  const userData = commandUserData(packet, reference);
  return userData.map((ud, i) => {
    const tpdu = smsDeliver(ud, options);
    return { sequence: i + 1, total: userData.length, userData: ud, tpdu, envelope: envelope(tpdu, serviceCentre) };
  });
}

// ---------------------------------------------------------------- addresses and time stamps (TS 23.040 §9.1.2)

const ADDRESS_NIBBLES: Record<string, number> = { "*": 0xa, "#": 0xb, a: 0xc, A: 0xc, b: 0xd, B: 0xd, c: 0xe, C: 0xe };

/**
 * An address field: TP-OA/TP-DA count the digits in their length octet (§9.1.2.5); the ENVELOPE's Address
 * object has the type of address and digits only. '+' gives type 91 (international, ISDN), otherwise 81.
 */
export function address(text: string, digitCount: boolean): Uint8Array {
  let clean = "";
  for (const c of text) if (!/\s/.test(c) && c !== "-" && c !== "(" && c !== ")") clean += c;
  const international = clean.startsWith("+");
  const digits = international ? clean.slice(1) : clean;
  if (digits.length === 0) throw new OtaError("An address needs at least one digit.");
  if (digits.length > 20) throw new OtaError("An address has at most 20 digits.");
  const bcd = new Uint8Array(Math.ceil(digits.length / 2));
  for (let i = 0; i < digits.length; i++) {
    const d = digits[i]!;
    const nibble = d >= "0" && d <= "9" ? d.charCodeAt(0) - 48 : ADDRESS_NIBBLES[d];
    if (nibble === undefined) throw new OtaError(`"${d}" is not a digit an address can hold.`);
    bcd[i >> 1]! |= i % 2 === 0 ? nibble : nibble << 4;
  }
  if (digits.length % 2 === 1) bcd[bcd.length - 1]! |= 0xf0;
  const toa = international ? 0x91 : 0x81;
  return digitCount ? concatBytes(digits.length, toa, bcd) : concatBytes(toa, bcd);
}

export function digits(bcd: Uint8Array, count: number): string {
  let out = "";
  for (let i = 0; i < bcd.length * 2 && out.length < count; i++) {
    const nibble = i % 2 === 0 ? bcd[i >> 1]! & 0x0f : bcd[i >> 1]! >> 4;
    if (nibble === 0xf) break;
    out += "0123456789*#abc?"[nibble];
  }
  return out;
}

export function addressText(toa: number, digitText: string): string {
  return ((toa >> 4) & 0x07) === 1 ? "+" + digitText : digitText;
}

/** TP-SCTS: seven semi-octet fields, the time zone in quarter hours with its sign in bit 3 (§9.2.3.11). */
export function timestamp(t: SmsTimestamp): Uint8Array {
  checkTimestamp(t);
  const swap = (v: number) => (((v % 10) << 4) | Math.floor(v / 10)) & 0xff;
  const quarters = Math.round(Math.abs(t.offsetMinutes) / 15);
  let tz = swap(quarters);
  if (t.offsetMinutes < 0) tz |= 0x08;
  return Uint8Array.of(swap(t.year % 100), swap(t.month), swap(t.day), swap(t.hour), swap(t.minute), swap(t.second), tz);
}

// What the C# DateTimeOffset guarantees by its type: a real date and time, an offset of whole minutes up to 14 hours.
function checkTimestamp(t: SmsTimestamp): void {
  const whole = (v: number, lo: number, hi: number) => Number.isInteger(v) && v >= lo && v <= hi;
  const ok =
    whole(t.year, 1, 9999) &&
    whole(t.month, 1, 12) &&
    whole(t.day, 1, new Date(Date.UTC(t.year, t.month, 0)).getUTCDate()) &&
    whole(t.hour, 0, 23) &&
    whole(t.minute, 0, 59) &&
    whole(t.second, 0, 59) &&
    whole(t.offsetMinutes, -840, 840);
  if (!ok) throw new OtaError("The time stamp is not a valid date and time with an offset of at most 14 hours.");
}

export function timestampText(scts: Uint8Array): string {
  if (scts.length !== 7) return formatHex(scts);
  const d = (b: number) => (b & 0x0f) * 10 + (b >> 4);
  const two = (v: number) => String(v).padStart(2, "0");
  const quarters = (scts[6]! & 0x07) * 10 + (scts[6]! >> 4);
  const sign = (scts[6]! & 0x08) !== 0 ? "-" : "+";
  return (
    `20${two(d(scts[0]!))}-${two(d(scts[1]!))}-${two(d(scts[2]!))} ` +
    `${two(d(scts[3]!))}:${two(d(scts[4]!))}:${two(d(scts[5]!))} UTC${sign}${two(Math.floor(quarters / 4))}:${two((quarters % 4) * 15)}`
  );
}

/** Whether TP-DCS says 8-bit data (TS 23.038 §4): general group with alphabet 01, or group F with bit 2. */
export function isEightBit(dcs: number): boolean {
  return (dcs & 0xc0) === 0x00 ? (dcs & 0x0c) === 0x04 : (dcs & 0xf0) === 0xf0 && (dcs & 0x04) !== 0;
}

// ---------------------------------------------------------------- reading

/** The UDH at the start of user data, or null if the bytes do not form one. */
export function readUdh(userData: Uint8Array): UdhElement[] | null {
  if (userData.length === 0 || userData[0]! + 1 > userData.length) return null;
  const elements: UdhElement[] = [];
  let pos = 1;
  const end = 1 + userData[0]!;
  while (pos < end) {
    if (pos + 2 > end || pos + 2 + userData[pos + 1]! > end) return null;
    elements.push(new UdhElement(userData[pos]!, userData.slice(pos + 2, pos + 2 + userData[pos + 1]!)));
    pos += 2 + userData[pos + 1]!;
  }
  return elements;
}

export function concatenationOf(udh: readonly UdhElement[]): Concatenation | null {
  for (const e of udh) {
    if (e.iei === 0x00 && e.data.length === 3) return { reference: e.data[0]!, total: e.data[1]!, sequence: e.data[2]! };
    if (e.iei === 0x08 && e.data.length === 4) return { reference: (e.data[0]! << 8) | e.data[1]!, total: e.data[2]!, sequence: e.data[3]! };
  }
  return null;
}

/** Read an SMS-DELIVER (MTI 00) or SMS-SUBMIT (MTI 01). Null unless every length adds up. */
export function tryParseTpdu(b: Uint8Array): SmsTpdu | null {
  if (b.length < 2) return null;
  const mti = b[0]! & 0x03;
  if (mti > 1) return null;
  const submit = mti === 1;
  let pos = 1;
  let mr: number | null = null;
  if (submit) mr = b[pos++]!;
  if (pos + 2 > b.length) return null;
  const digitCount = b[pos]!;
  if (digitCount > 20) return null;
  const addressBytes = (digitCount + 1) >> 1;
  if (pos + 2 + addressBytes > b.length) return null;
  const toa = b[pos + 1]!;
  if ((toa & 0x80) === 0) return null;
  const addressDigits = digits(b.subarray(pos + 2, pos + 2 + addressBytes), digitCount);
  pos += 2 + addressBytes;
  if (pos + 2 > b.length) return null;
  const pid = b[pos++]!;
  const dcs = b[pos++]!;
  let scts: Uint8Array | null = null;
  let vp: Uint8Array | null = null;
  if (!submit) {
    if (pos + 7 > b.length) return null;
    scts = b.slice(pos, pos + 7);
    pos += 7;
  } else {
    const vpf = (b[0]! >> 3) & 0x03;
    const vpLength = vpf === 0 ? 0 : vpf === 2 ? 1 : 7;
    if (pos + vpLength > b.length) return null;
    vp = b.slice(pos, pos + vpLength);
    pos += vpLength;
  }
  if (pos + 1 > b.length) return null;
  const udl = b[pos++]!;
  const expected = isEightBit(dcs) || (dcs & 0xcc) === 0x08 ? udl : Math.floor((udl * 7 + 7) / 8);
  if (b.length - pos !== expected) return null;
  return new SmsTpdu(submit, b[0]!, mr, toa, addressDigits, pid, dcs, scts, vp, udl, b.slice(pos));
}

/** Read an ENVELOPE (SMS-PP DOWNLOAD): the whole APDU (80 C2 ...) or its data from tag D1. Null if it is not one. */
export function tryParseEnvelope(b: Uint8Array): SmsPpEnvelope | null {
  let header: Uint8Array | null = null;
  let data = b;
  if (b.length > 5 && b[1] === 0xc2 && b[5] === 0xd1) {
    header = b.slice(0, 5);
    data = b.slice(5);
  }
  if (data.length < 2 || data[0] !== 0xd1) return null;
  const len = readBerLength(data, 1);
  if (len === null || 1 + len.size + len.length !== data.length) return null;
  let devices: Uint8Array | null = null;
  let tpdu: Uint8Array | null = null;
  let toa: number | null = null;
  let addressDigits: string | null = null;
  const other: { tag: number; value: Uint8Array }[] = [];
  let pos = 1 + len.size;
  while (pos < data.length) {
    const l = readBerLength(data, pos + 1);
    if (l === null || pos + 1 + l.size + l.length > data.length) return null;
    const value = data.slice(pos + 1 + l.size, pos + 1 + l.size + l.length);
    const tag = data[pos]! & 0x7f;
    if (tag === 0x02) devices = value;
    else if (tag === 0x06 && value.length >= 1) {
      toa = value[0]!;
      addressDigits = digits(value.subarray(1), value.length * 2);
    } else if (tag === 0x0b) tpdu = value;
    else other.push({ tag: data[pos]!, value });
    pos += 1 + l.size + l.length;
  }
  return { header, deviceIdentities: devices, addressType: toa, addressDigits, tpdu, other };
}

export function deviceName(id: number): string {
  switch (id) {
    case 0x01:
      return "keypad";
    case 0x02:
      return "display";
    case 0x03:
      return "earpiece";
    case 0x81:
      return "UICC";
    case 0x82:
      return "terminal";
    case 0x83:
      return "network";
    default:
      return id >= 0x21 && id <= 0x27 ? `channel ${id - 0x20}` : hexOf(id);
  }
}
