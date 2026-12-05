/** Card data: APDUs, AFL and static data, DGI / CPS perso data, binary files and DES parity. */
import type { Command } from '../common/cli';
import { Args, UsageError } from '../common/cli';
import { decodeApduLog, decodeCommand, decodeResponse } from '../../vendor/idnteq/apdu';
import { buildStaticData, parseGpoInput, parseAfl, type GpoReadAs } from '../../vendor/idnteq/afl';
import { parseDgi, describeDgis, type DgiFraming } from '../../vendor/idnteq/dgi';
import { extractCps, parseCpsData, CPS_DEFAULT_START, CPS_DEFAULT_END } from '../../vendor/idnteq/cps';
import { renderHex } from '../../vendor/idnteq/hexedit';
import { fixParity, describeParity } from '../../vendor/idnteq/crypto';
import { clean, pick } from './util';

const READ_AS = ['auto', 'gpo', 'afl'] as const;

/** Drop the data of masked (encrypted) DGIs from the output: the library keeps it for display toggles. */
function hideMasked<T extends { entries: { masked?: boolean; dataHex: string }[] }>(r: T): T {
  return { ...r, entries: r.entries.map((e) => (e.masked ? { ...e, dataHex: undefined, note: 'encrypted DGI: data hidden (use --show-encrypted)' } : e)) } as T;
}

export const cardCommands: Command[] = [
  {
    name: 'apdu-decode',
    summary: 'Decode command/response APDUs or a whole tracer log (ISO 7816-4 + EMV commands, status words, TLV data)',
    args: '<apdu-hex | log>',
    options: {
      command: { desc: 'Read the input as one command APDU', type: 'flag' },
      response: { desc: 'Read the input as one response APDU (data + SW1 SW2)', type: 'flag' },
      ins: { desc: 'With --response: the INS of the command it answers (names the data and SW)' },
    },
    details: `
Input: one APDU in hex, or a log with one APDU per line. Direction markers such as ">>" / "<<",
"C-APDU" / "R-APDU", "terminal" / "card", "send" / "recv" set the direction; without one it is
inferred from the previous line and the line's shape, and a note says so. A "SW" label before
the status word is accepted. Use "@file" for a log file.
Output: lines[] with kind (command/response), cla/ins/insName/p1/p2/p1p2Note, apduCase, lc, data,
le, dataTlv (decoded TLV data), sw and swMeaning, and notes or errors per line.`,
    examples: ['apdu-decode 00A404000E325041592E5359532E444446303100', 'apdu-decode 6F108408A0000000031010A5049F38009000 --response --ins A4', 'apdu-decode @trace.txt'],
    run(a) {
      const input = a.pos(0, 'APDU or log');
      if (a.flag('command') && a.flag('response')) throw new UsageError('use --command or --response, not both');
      if (a.flag('command')) return clean({ lines: [decodeCommand(input)] });
      if (a.flag('response')) return clean({ lines: [decodeResponse(input, a.str('ins'))] });
      return clean({ lines: decodeApduLog(input) });
    },
  },
  {
    name: 'afl',
    summary: 'Decode the AFL (from a GPO response or alone) and, with the records, build the static data to authenticate',
    args: '<gpo-response | afl-hex> [<records>]',
    options: {
      'read-as': { desc: 'How to read the first argument', choices: READ_AS, default: 'auto' },
    },
    details: `
First argument: a GET PROCESSING OPTIONS response (format 1 "80..." or format 2 "77...", SW1 SW2
optional) or the AFL value alone (4 bytes per entry: SFI<<3, first record, last record, number
of records for offline data authentication).
Second argument (optional): the READ RECORD responses, either an APDU log (">> 00B2..." /
"<< 70...9000"; a GPO in the log is picked up too) or one record per line (template 70, SW1 SW2
optional), in the order the AFL reads them. Use "@file".
Output: entries[] (the AFL), reads[] (each READ RECORD the terminal sends, with the bytes each
record adds), tagList (9F4A), staticDataHex (records + AIP when 9F4A lists 82) and its sha1,
errors and notes.`,
    examples: ['afl 800E3C00080101001001020158010101', 'afl @gpo.txt @records.txt'],
    run(a) {
      const gpo = a.pos(0, 'GPO response or AFL');
      const readAs = pick(a.str('read-as'), READ_AS, 'read-as', 'auto') as GpoReadAs;
      const records = a.optPos(1);
      if (records !== undefined) return clean(buildStaticData(gpo, records, readAs));
      const parsed = parseGpoInput(gpo, readAs);
      return clean({ gpo: parsed, entries: parseAfl(parsed.afl) });
    },
  },
  {
    name: 'dgi-decode',
    summary: 'Decode a CPS / STORE DATA DGI stream (EMV CPS v1.0), with an optional DGI presence checklist',
    args: '<hex>',
    options: {
      template: { desc: 'Presence checklist', choices: ['none', 'cps-payment', 'cps-pse'], default: 'none' },
      framing: { desc: 'plain: DGI|len|data; marked: 8802 before each DGI', choices: ['auto', 'plain', 'marked'], default: 'auto' },
      'show-encrypted': { desc: 'Show the data of encrypted DGIs (first byte 80-8F); hidden by default', type: 'flag' },
    },
    details: `
Input: DGI (2 bytes) | length (1 byte, or FF + 2 bytes) | data, repeated; hex.
Output: entries[] with dgi, meta (name, kind, CPS Annex A reference), length, decoded or tlv
(record and FCI/GPO DGIs are TLV), masked (encrypted DGI, data hidden), plus framing and checklist.
Scheme-specific DGIs are not named (their definitions are in scheme personalization specs).`,
    examples: ['dgi-decode "0101 10 70 0E 5A 08 4000000000000002 5F34 01 00 9000 03 08D7B4" --template cps-payment'],
    run(a) {
      const template = pick(a.str('template'), ['none', 'cps-payment', 'cps-pse'] as const, 'template', 'none');
      const framing = pick(a.str('framing'), ['auto', 'plain', 'marked'] as const, 'framing', 'auto') as DgiFraming;
      return clean(hideMasked(parseDgi(a.pos(0, 'hex'), template, a.flag('show-encrypted'), framing)));
    },
  },
  {
    name: 'cps-decode',
    summary: 'Extract and decode a bureau CPS perso file (binary, between #SMC#1[ and #END# delimiters)',
    args: '<file>',
    options: {
      start: { desc: 'Start delimiter', default: CPS_DEFAULT_START },
      end: { desc: 'End delimiter', default: CPS_DEFAULT_END },
      template: { desc: 'DGI presence checklist per application', choices: ['none', 'cps-payment', 'cps-pse'], default: 'none' },
      'show-encrypted': { desc: 'Show the data of encrypted DGIs', type: 'flag' },
    },
    details: `
Input: path to the binary file (read as bytes). Layout read: start delimiter, 6 ASCII digits of
length, binary CPS data, end delimiter. The binary holds one block per application: header (10),
key ID (8), application data length (2), AID TLV (84), DGIs each after an 8802 marker, trailer (12).
This is a bureau output format, not a public standard.
Output: offset and length of the binary, apps[] (header, keyId, AID, DGIs decoded as dgi-decode,
unparsed bytes, problems).`,
    examples: ['cps-decode perso.bin --template cps-payment'],
    run(a) {
      const file = Args.readBinary(a.positional[0] ?? (() => { throw new UsageError('missing file'); })());
      const x = extractCps(file, a.str('start', CPS_DEFAULT_START), a.str('end', CPS_DEFAULT_END));
      const parsed = parseCpsData(x.binary);
      const template = pick(a.str('template'), ['none', 'cps-payment', 'cps-pse'] as const, 'template', 'none');
      return clean({
        offset: x.offset,
        length: x.length,
        problems: parsed.problems,
        apps: parsed.apps.map((app) => ({ ...app, dgis: hideMasked(describeDgis(app.dgis, template, a.flag('show-encrypted'))) })),
      });
    },
  },
  {
    name: 'hex-dump',
    summary: 'Show a binary file (or part of it) as hex',
    args: '<file>',
    options: {
      offset: { desc: 'First byte (decimal, or 0x hex)', default: '0' },
      length: { desc: 'Number of bytes', default: 'to the end' },
      spaced: { desc: 'Space the bytes', type: 'flag' },
    },
    examples: ['hex-dump card.bin --offset 0x20 --length 64 --spaced'],
    run(a) {
      const path = a.positional[0];
      if (!path) throw new UsageError('missing file');
      const bytes = Args.readBinary(path);
      const num = (name: string, def: number) => {
        const v = a.str(name);
        if (v === undefined) return def;
        const n = /^0x[0-9a-f]+$/i.test(v) ? parseInt(v, 16) : /^\d+$/.test(v) ? Number(v) : NaN;
        if (!Number.isFinite(n)) throw new UsageError(`--${name} must be a number`);
        return n;
      };
      const offset = num('offset', 0);
      if (offset > bytes.length) throw new Error(`offset ${offset} is beyond the end of the file (${bytes.length} bytes)`);
      const length = num('length', bytes.length - offset);
      const slice = bytes.slice(offset, offset + length);
      return { file: path, size: bytes.length, offset, length: slice.length, hex: renderHex(slice, a.flag('spaced')) };
    },
  },
  {
    name: 'parity',
    summary: 'Check DES key parity per byte, and set odd or even parity',
    args: '<key-hex>',
    options: {
      set: { desc: 'Return the key with this parity set on every byte', choices: ['odd', 'even'], default: 'odd' },
    },
    details: 'DES keys use odd parity: each byte has an odd number of 1 bits (bit 1 is the parity bit).',
    examples: ['parity 0123456789ABCDEF', 'parity 0001 --set even'],
    run(a) {
      const key = a.pos(0, 'key');
      const set = pick(a.str('set'), ['odd', 'even'] as const, 'set', 'odd');
      const bytes = describeParity(key);
      return { allOdd: bytes.every((b) => b.parity === 'odd'), bytes, [`with${set === 'odd' ? 'Odd' : 'Even'}Parity`]: fixParity(key, set) };
    },
  },
];
