/** SMPP PDUs, SMS text coding, segments, data_coding, UDH, receipts, USSD strings. */
import { UsageError, type Command } from '../common/cli';
import {
  decodePdu,
  encodePdu,
  splitPdus,
  lookupStatus,
  COMMAND_STATUS,
  esmMessageType,
  type PduInput,
} from '../../vendor/smpp-pdu/index';
import {
  decodeDcs,
  encodeText,
  decodeText,
  parseUdh,
  splitMessage,
  smsSegments,
  gsmLookalikes,
  type TextEncoding,
} from '../../vendor/smpp-pdu/text/index';
import {
  readSmppInput,
  decodeStream,
  parseDeliveryReceipt,
  decodeEsmClass,
  decodeRegisteredDelivery,
  CHARSET_OVERRIDES,
  type CharsetOverride,
} from '../../vendor/smpp-pdu/inspect/index';
import { encodeUssdString, decodeUssdString, DCS_GSM7 } from '../../vendor/telcobench/lib/ussd/coding';
import { hexBytes, parseIntValue, toHex, chompOne } from './util';

/** `{ "hex": "..." }` anywhere in the JSON becomes bytes; short_message and body strings are hex. */
function reviveBytes(v: unknown, key = ''): unknown {
  if (Array.isArray(v)) return v.map((x) => reviveBytes(x));
  if (v && typeof v === 'object') {
    const o = v as Record<string, unknown>;
    const keys = Object.keys(o);
    if (keys.length === 1 && keys[0] === 'hex' && typeof o.hex === 'string') return hexBytes(o.hex, 'hex value');
    const out: Record<string, unknown> = {};
    for (const k of keys) out[k] = reviveBytes(o[k], k);
    return out;
  }
  if (typeof v === 'string' && (key === 'short_message' || key === 'body')) return hexBytes(v, key);
  return v;
}

function readJson(text: string): Record<string, unknown> {
  let v: unknown;
  try {
    v = JSON.parse(text);
  } catch (e) {
    throw new Error(`input is not valid JSON: ${(e as Error).message}`);
  }
  if (!v || typeof v !== 'object' || Array.isArray(v)) throw new Error('input must be a JSON object, e.g. {"command":"enquire_link","sequence_number":1}');
  return v as Record<string, unknown>;
}

const ENCODINGS = ['gsm7', 'ucs2', 'latin1'] as const;

export const smppCommands: Command[] = [
  {
    name: 'smpp-decode',
    summary: 'Decode SMPP PDUs (hex, hex dump, captured TCP frame or base64): every field with offset, TLVs, text, concatenation',
    args: '<input>',
    options: {
      charset: { desc: 'Decode message text with this charset instead of data_coding', choices: CHARSET_OVERRIDES },
      plain: { desc: 'Return each PDU as a plain object with the spec field names (strict codec; fails on a malformed PDU)', type: 'flag' },
    },
    details: `
Input: one or more PDUs as hex (spaces, 0x prefixes and line breaks allowed), a Wireshark or tcpdump -X
hex dump, an Ethernet/IP/TCP frame (the TCP payload is used) or base64. PDUs are framed on command_length.
Output (default, annotated): input notes, then pdus[] with commandName, statusName/statusMeaning,
sequenceNumber, fields[] (name, offset, length, raw, value, note, spec, flag, children), errors[],
warnings[], decodedText, concat; then concatGroups[] (parts present/missing, reassembled text) and errors[].
The annotated decoder never fails on a malformed PDU: problems are listed in errors/warnings.
With --plain: pdus[] as objects with the SMPP v3.4 field names (short_message as hex, TLVs by name)
and rest (hex of an incomplete trailing PDU).`,
    examples: ['smpp-decode 000000108000000400000058000000005', 'smpp-decode @capture.txt', 'smpp-decode 00000010000000150000000000000001 --plain'],
    run(a) {
      const text = a.pos(0, 'input (hex, hex dump or base64)');
      const input = readSmppInput(text);
      if (input.bytes.length === 0) throw new Error(input.warnings[0] ?? 'no SMPP bytes found in the input');
      const meta = { bytes: input.bytes.length, notes: input.notes, warnings: input.warnings, frame: input.frame, base64: input.base64 };
      if (a.flag('plain')) {
        const { pdus, rest } = splitPdus(input.bytes);
        if (pdus.length === 0) throw new Error(`no whole PDU in ${input.bytes.length} octets (a PDU is at least 16 octets and command_length long)`);
        return { input: meta, pdus: pdus.map((p) => decodePdu(p)), rest: toHex(rest) };
      }
      const charset = a.str('charset') as CharsetOverride | undefined;
      return { input: meta, ...decodeStream(input.bytes, { charset }) };
    },
  },
  {
    name: 'smpp-encode',
    summary: 'Encode an SMPP v3.4 PDU from JSON (command, sequence_number, body fields, TLVs) to hex',
    args: '<json>',
    details: `
Input: a JSON object with "command" (e.g. "submit_sm", "deliver_sm", "bind_transceiver",
"enquire_link", "submit_sm_resp") and "sequence_number", plus body fields with their v3.4 names
(source_addr, destination_addr, esm_class, data_coding, registered_delivery, system_id, password,
command_status, ...). Left-out fields are sent empty or 0; command_length and sm_length are computed.
Bytes: "short_message" (and "body") as a hex string, or any value as {"hex": "..."}.
Text: "text": "Hello" sets short_message and data_coding (GSM 7-bit unpacked when possible, else UCS-2);
"encoding": "gsm7" | "ucs2" | "latin1" forces one. TLVs: "tlvs": {"message_payload": {"hex": "..."},
"receipted_message_id": "1a2b", "message_state": 2} (integers as numbers, C-Octet Strings as text,
other octet strings as {"hex": ...}).
Output: hex, length, and the PDU decoded back (plain codec form).`,
    examples: [
      `smpp-encode '{"command":"submit_sm","sequence_number":1,"source_addr":"40404","destination_addr":"5551234","text":"Hello"}'`,
      'smpp-encode @pdu.json',
    ],
    run(a) {
      const obj = reviveBytes(readJson(a.pos(0, 'JSON PDU'))) as Record<string, unknown>;
      if (typeof obj.text === 'string') {
        if (obj.short_message !== undefined) throw new Error('give either "text" or "short_message", not both');
        const enc = obj.encoding as TextEncoding | undefined;
        if (enc !== undefined && !ENCODINGS.includes(enc as (typeof ENCODINGS)[number])) throw new Error(`"encoding" must be one of ${ENCODINGS.join(', ')}`);
        const t = encodeText(obj.text, { encoding: enc });
        obj.short_message = t.bytes;
        if (obj.data_coding === undefined) obj.data_coding = t.data_coding;
      }
      delete obj.text;
      delete obj.encoding;
      if (obj.command === undefined && obj.command_id === undefined) throw new Error('missing "command" (e.g. "submit_sm")');
      if (obj.sequence_number === undefined) throw new Error('missing "sequence_number"');
      const bytes = encodePdu(obj as unknown as PduInput);
      return { hex: toHex(bytes), length: bytes.length, decoded: decodePdu(bytes) };
    },
  },
  {
    name: 'sms-split',
    summary: 'Split a long text into submit_sm parts (UDH or sar_* TLVs) and optionally encode the PDUs',
    args: '<text>',
    options: {
      encoding: { desc: 'Force an encoding (default: GSM 7-bit when the text allows it, else UCS-2)', choices: ['gsm7', 'ucs2'] },
      concat: { desc: 'Concatenation marking', choices: ['udh', 'sar'], default: 'udh' },
      ref: { desc: 'Concatenation reference number', default: '1' },
      ref16: { desc: '16-bit reference (7-octet UDH)', type: 'flag' },
      packed: { desc: 'Pack GSM 7-bit septets (normally unpacked over SMPP)', type: 'flag' },
      dest: { desc: 'destination_addr: also encode one submit_sm per part' },
      source: { desc: 'source_addr for the encoded PDUs' },
    },
    details: `
The text is used as given, except that one trailing line break (from a file or echo) is removed.
Output: encoding, parts[] with esm_class, data_coding, short_message (hex), udh (parsed) and tlvs;
with --dest also pdus[] (hex of each submit_sm, sequence numbers 1..n).`,
    examples: ['sms-split "$(cat long.txt)" --dest 447700900123 --source 40404', 'sms-split @long.txt --concat sar'],
    run(a) {
      const text = chompOne(a.pos(0, 'text'));
      const ref = a.int('ref', 1)!;
      const parts = splitMessage(text, {
        encoding: a.str('encoding') as 'gsm7' | 'ucs2' | undefined,
        concat: (a.str('concat') as 'udh' | 'sar' | undefined) ?? 'udh',
        ref,
        ref16: a.flag('ref16'),
        packed: a.flag('packed'),
      });
      const out = parts.map((p) => ({
        esm_class: p.esm_class,
        data_coding: p.data_coding,
        short_message: toHex(p.short_message),
        octets: p.short_message.length,
        udh: p.esm_class & 0x40 ? parseUdh(p.short_message) : undefined,
        tlvs: p.tlvs,
      }));
      const dest = a.str('dest');
      const pdus = dest
        ? parts.map((p, i) =>
            toHex(encodePdu({ command: 'submit_sm', sequence_number: i + 1, source_addr: a.str('source') ?? '', destination_addr: dest, ...p } as PduInput)),
          )
        : undefined;
      return { parts: out.length, encoding: parts[0]!.data_coding === 8 ? 'UCS-2' : 'GSM 7-bit', items: out, pdus };
    },
  },
  {
    name: 'sms-segments',
    summary: 'Count SMS parts: GSM 7-bit or UCS-2, characters that force UCS-2, extension characters, where each part ends',
    args: '<text>',
    options: {
      encoding: { desc: 'Force an encoding', choices: ['GSM-7', 'UCS-2'] },
      ref16: { desc: 'Assume a 16-bit concatenation reference (7-octet UDH)', type: 'flag' },
      chars: { desc: 'Include the per-character breakdown', type: 'flag' },
    },
    details: `
One trailing line break (from a file or echo) is removed. Limits: GSM 7-bit 160 single / 153 per part,
UCS-2 70 / 67 (152 / 66 with --ref16). Extension-table characters ([]{}|^~\\ €) cost 2 septets.
Output: encoding, dataCoding, parts[] (text, units, max), totalUnits, remaining, perPart, udhOctets,
forcing[] (characters that force UCS-2), extension[], lookalikes (look-alike characters that have a
GSM 7-bit replacement, and the text with them replaced).`,
    examples: ['sms-segments "Price: 10€ — today only"', 'sms-segments @message.txt --chars'],
    run(a) {
      const text = chompOne(a.pos(0, 'text'));
      let r;
      try {
        r = smsSegments(text, { encoding: a.str('encoding') as 'GSM-7' | 'UCS-2' | undefined, ref16: a.flag('ref16') });
      } catch (e) {
        throw new Error((e as Error).message);
      }
      const { chars, ...rest } = r;
      const look = gsmLookalikes(text);
      return { characters: Array.from(text).length, ...rest, chars: a.flag('chars') ? chars : undefined, lookalikes: look.found.length ? look : undefined };
    },
  },
  {
    name: 'sms-encode',
    summary: 'Encode text as SMS user data: GSM 7-bit (unpacked or packed), UCS-2 or Latin-1, with data_coding',
    args: '<text>',
    options: {
      encoding: { desc: 'Encoding (default: GSM 7-bit when possible, else UCS-2)', choices: ENCODINGS },
      packed: { desc: 'Pack GSM 7-bit septets (TS 23.038 §6.1.2.1.1)', type: 'flag' },
    },
    details: 'One trailing line break is removed. Output: hex, octets, data_coding and the encoding used.',
    examples: ['sms-encode "Olá"', 'sms-encode "hello" --packed'],
    run(a) {
      const text = chompOne(a.pos(0, 'text'));
      const r = encodeText(text, { encoding: a.str('encoding') as TextEncoding | undefined, packed: a.flag('packed') });
      return { ...r, hex: toHex(r.bytes), octets: r.bytes.length, bytes: undefined };
    },
  },
  {
    name: 'sms-decode',
    summary: 'Decode SMS user data (hex) to text by data_coding (GSM 7-bit unpacked/packed, UCS-2, Latin-1, ...)',
    args: '<hex>',
    options: {
      dcs: { desc: 'data_coding value (decimal or 0x..)', default: '0' },
      packed: { desc: 'GSM 7-bit septets are packed', type: 'flag' },
      udh: { desc: 'The data starts with a User Data Header (esm_class UDHI set): parse and skip it', type: 'flag' },
    },
    examples: ['sms-decode 004F006C00E1 --dcs 8', 'sms-decode E8329BFD06 --packed', 'sms-decode 05000342020148656C6C6F --udh'],
    run(a) {
      let bytes = hexBytes(a.pos(0, 'hex'), 'user data');
      const dcs = parseIntValue(a.str('dcs', '0')!, '--dcs');
      let udh;
      if (a.flag('udh')) {
        if (bytes.length === 0) throw new Error('no octets for the UDH');
        udh = parseUdh(bytes);
        bytes = bytes.subarray(1 + bytes[0]!);
      }
      return { text: decodeText(bytes, dcs, { packed: a.flag('packed') }), dataCoding: { value: dcs, ...decodeDcs(dcs) }, udh };
    },
  },
  {
    name: 'dcs',
    summary: 'Explain a data_coding (DCS) value: SMPP table and TS 23.038 coding groups, message class',
    args: '<value>',
    examples: ['dcs 0x08', 'dcs 240'],
    run(a) {
      const v = parseIntValue(a.pos(0, 'data_coding value'), 'data_coding');
      if (v > 0xff) throw new Error('data_coding is one octet (0-255)');
      return { value: v, hex: '0x' + v.toString(16).padStart(2, '0').toUpperCase(), ...decodeDcs(v) };
    },
  },
  {
    name: 'udh',
    summary: 'Parse a User Data Header (hex, starting with UDHL): concatenation, application ports, other IEs',
    args: '<hex>',
    details: 'Give the UDH, or the whole short_message that starts with it. Output: length, elements[], concat, ports.',
    examples: ['udh 050003420201', 'udh 0C05040B8423F0080412340301'],
    run(a) {
      const bytes = hexBytes(a.pos(0, 'hex'), 'UDH');
      if (bytes.length === 0) throw new Error('no octets');
      if (1 + bytes[0]! > bytes.length) throw new Error(`UDHL says ${bytes[0]} octets but only ${bytes.length - 1} follow`);
      const r = parseUdh(bytes);
      return { ...r, rest: toHex(bytes.subarray(1 + bytes[0]!)) };
    },
  },
  {
    name: 'smpp-flags',
    summary: 'Explain esm_class and/or registered_delivery values',
    options: {
      'esm-class': { desc: 'esm_class value (decimal or 0x..)' },
      'registered-delivery': { desc: 'registered_delivery value (decimal or 0x..)' },
    },
    examples: ['smpp-flags --esm-class 0x40', 'smpp-flags --esm-class 4 --registered-delivery 1'],
    run(a) {
      const e = a.str('esm-class');
      const r = a.str('registered-delivery');
      if (e === undefined && r === undefined) throw new UsageError('give --esm-class and/or --registered-delivery');
      const out: Record<string, unknown> = {};
      if (e !== undefined) {
        const v = parseIntValue(e, '--esm-class');
        out.esm_class = { value: v, messageType: esmMessageType(v), meaning: decodeEsmClass(v) };
      }
      if (r !== undefined) {
        const v = parseIntValue(r, '--registered-delivery');
        out.registered_delivery = { value: v, meaning: decodeRegisteredDelivery(v) };
      }
      return out;
    },
  },
  {
    name: 'dlr',
    summary: 'Parse a delivery receipt text ("id:... sub:... dlvrd:... submit date:... done date:... stat:... err:... text:...")',
    args: '<receipt-text>',
    details: 'SMPP v3.4 Appendix B format (vendor-specific in practice). Output: fields[] with name, raw, value and notes (stat meaning, dates).',
    examples: ['dlr "id:1a2b3c sub:001 dlvrd:001 submit date:2612021000 done date:2612021001 stat:DELIVRD err:000 text:Hello"'],
    run(a) {
      const text = chompOne(a.pos(0, 'receipt text'));
      const fields = parseDeliveryReceipt(text);
      if (!fields) throw new Error('not a delivery receipt: expected "id:... stat:..." fields (SMPP v3.4 Appendix B)');
      return { fields };
    },
  },
  {
    name: 'smpp-status',
    summary: 'Look up an SMPP command_status (error code) by value or name: meaning and likely cause',
    args: '[<code-or-name>]',
    options: { all: { desc: 'List every defined command_status', type: 'flag' } },
    details: 'Accepts 0x58, 88, 00000058h or ESME_RTHROTTLED. Covers SMPP v3.4 and v5.0; 0x400-0x4FF are vendor-specific.',
    examples: ['smpp-status 0x58', 'smpp-status ESME_RINVDSTADR', 'smpp-status --all'],
    run(a) {
      const row = (code: number) => ({ code, hex: '0x' + code.toString(16).padStart(8, '0').toUpperCase(), ...lookupStatus(code) });
      if (a.flag('all')) return Object.keys(COMMAND_STATUS).map(Number).sort((x, y) => x - y).map(row);
      const q = a.pos(0, 'command_status value or name').trim();
      if (/^ESME_/i.test(q)) {
        const hit = Object.entries(COMMAND_STATUS).find(([, v]) => v.name.toUpperCase() === q.toUpperCase());
        if (!hit) throw new Error(`no command_status named ${q}`);
        return row(Number(hit[0]));
      }
      const n = /^[0-9a-f]{8}$/i.test(q) ? parseInt(q, 16) : parseIntValue(q, 'command_status');
      return row(n);
    },
  },
  {
    name: 'ussd-encode',
    summary: 'Code a text as a MAP ussd-String: GSM 7-bit packed with the <CR> padding rule (DCS 0x0F) or UCS-2 (0x48)',
    args: '<text>',
    details: 'One trailing line break is removed. Output: dcs, encoding, septets, padding, hex, over (more than 160 octets).',
    examples: ['ussd-encode "*100#"'],
    run(a) {
      const r = encodeUssdString(chompOne(a.pos(0, 'text')));
      return { ...r, hex: r.hex.replace(/ /g, ''), octets: r.bytes.length, bytes: undefined };
    },
  },
  {
    name: 'ussd-decode',
    summary: 'Decode a ussd-String (hex) with its DCS (0x0F GSM 7-bit packed, 0x48 UCS-2)',
    args: '<hex>',
    options: { dcs: { desc: 'USSD data coding scheme', default: '0x0F' } },
    examples: ['ussd-decode AA180C3602', 'ussd-decode 004F006C00E1 --dcs 0x48'],
    run(a) {
      const bytes = hexBytes(a.pos(0, 'hex'), 'ussd-String');
      const dcs = parseIntValue(a.str('dcs', '0x0F')!, '--dcs');
      const gsm = (dcs & 0xf0) === 0x00 || dcs === DCS_GSM7;
      if (!gsm && dcs !== 0x48) throw new Error(`DCS 0x${dcs.toString(16)} is not decoded here; use 0x0F (GSM 7-bit) or 0x48 (UCS-2)`);
      return { text: decodeUssdString(bytes, gsm ? DCS_GSM7 : dcs), dcs, octets: bytes.length };
    },
  },
];
