/** ISO 8583 (1987 field layout): decode, compare, build. */
import type { Command } from '../common/cli';
import { UsageError } from '../common/cli';
import { decodeIso, compareIso, maskValue, type IsoDecoded, type DecodedField } from '../../vendor/idnteq/iso8583-decode';
import { buildIso, ISO_TEMPLATES, problemEn } from '../../vendor/idnteq/iso8583-build';
import { DIALECTS, type DialectId, type HeaderId } from '../../vendor/idnteq/iso8583-fields';
import { clean, keyValues, pick } from './util';

const DIALECT_IDS = ['ascii', 'asciihex', 'bcd'] as const;
const HEADER_IDS = ['none', 'bin2', 'ascii4'] as const;
const TEMPLATE_IDS = ISO_TEMPLATES.map((t) => t.id);

const DIALECT_HELP = DIALECTS.map((d) => `  ${d.id}: ${d.summary}`).join('\n');
const HEADER_HELP = '  none: the message starts with the MTI; bin2: 2-byte binary length; ascii4: 4 ASCII digits of length';

const commonOptions = {
  dialect: { desc: 'Encoding of the MTI, numeric fields, lengths and bitmap', choices: DIALECT_IDS, default: 'ascii' },
  header: { desc: 'Length header before the MTI', choices: HEADER_IDS, default: 'none' },
};

function settings(a: { str(n: string): string | undefined }) {
  return {
    dialect: pick(a.str('dialect'), DIALECT_IDS, 'dialect', 'ascii') as DialectId,
    header: pick(a.str('header'), HEADER_IDS, 'header', 'none') as HeaderId,
  };
}

function fieldOut(f: DecodedField, mask: boolean) {
  return clean({
    de: f.de,
    name: f.name,
    type: f.type,
    value: mask ? maskValue(f) : f.value,
    explain: f.explain,
    offset: f.offset,
    size: f.size,
    prefixHex: f.prefixHex || undefined,
    contentHex: mask && f.sensitive ? undefined : f.contentHex,
    tlv: f.tlv,
    notes: f.notes.length ? f.notes : undefined,
  });
}

function decodedOut(d: IsoDecoded, mask: boolean) {
  return clean({
    dialect: d.dialect,
    header: d.header,
    mti: d.mti,
    bitmaps: d.bitmaps,
    bits: d.bits,
    fields: d.fields.map((f) => fieldOut(f, mask)),
    error: d.error,
    notes: d.notes.length ? d.notes : undefined,
  });
}

export const isoCommands: Command[] = [
  {
    name: 'iso8583-decode',
    summary: 'Decode an ISO 8583 message (MTI, bitmaps, every field, DE 55 EMV data) in a declared dialect',
    args: '<message-hex>',
    options: {
      ...commonOptions,
      mask: { desc: 'Mask PAN and track data in the output (first 6 / last 4 shown)', type: 'flag' },
    },
    details: `
Input: the message bytes as hex. Field layout: ISO 8583:1987.
Dialects:
${DIALECT_HELP}
Headers:
${HEADER_HELP}
Output: mti (value, meaning), bitmaps, bits, fields[] (de, name, type, value, explain for
coded fields such as DE 3, 22, 39, offset/size on the wire, tlv for DE 55), error (offset and
field where decoding stopped), notes.`,
    examples: ['iso8583-decode @auth-request.hex --dialect ascii', 'iso8583-decode 0100... --dialect bcd --header bin2 --mask'],
    run(a) {
      const { dialect, header } = settings(a);
      return decodedOut(decodeIso(a.pos(0, 'message'), dialect, header), a.flag('mask'));
    },
  },
  {
    name: 'iso8583-compare',
    summary: 'Compare two ISO 8583 messages field by field (and DE 55 tag by tag)',
    args: '<message-a-hex> <message-b-hex>',
    options: commonOptions,
    details: 'Both messages are decoded with the same dialect and header. Output: mti (both), counts per status, rows[] per data element and de55Rows[] per DE 55 tag, each with status (same / diff / a-only / b-only) and the two values; decode errors.',
    examples: ['iso8583-compare @request.hex @replayed.hex --dialect ascii'],
    run(a) {
      const { dialect, header } = settings(a);
      const da = decodeIso(a.pos(0, 'message A'), dialect, header);
      const db = decodeIso(a.pos(1, 'message B'), dialect, header);
      const c = compareIso(da, db);
      const row = (r: (typeof c.rows)[number]) => clean({ key: r.key, de: r.de, tag: r.tag, name: r.name, status: r.status, a: r.a, b: r.b });
      return clean({ mti: c.mti, counts: c.counts, rows: c.rows.map(row), de55Rows: c.tlvRows.length ? c.tlvRows.map(row) : undefined, errorA: da.error, errorB: db.error });
    },
  },
  {
    name: 'iso8583-build',
    summary: 'Build an ISO 8583 test message from the MTI and DE=VALUE fields (bitmap computed), or from a template',
    args: '[<DE=VALUE>...]',
    options: {
      ...commonOptions,
      mti: { desc: 'Message type indicator, 4 digits', default: 'the template\'s, else 0100' },
      template: { desc: 'Start from a template of made-up test data (fields given override it)', choices: TEMPLATE_IDS },
    },
    details: `
Field values are given as typed: digits for numeric fields, text for text fields, track 2 with
"=" or "D" as separator, hex for binary fields (DE 52, 55, 64, 128). DE 55 is hex TLV.
Templates: ${ISO_TEMPLATES.map((t) => `${t.id} (MTI ${t.mti})`).join(', ')}.
Output: hex (the message), length, bits, bitmapHex, parts[] (each part with its offset, size,
length prefix and content). Field or MTI problems are reported as an error.`,
    examples: ['iso8583-build --template echo', 'iso8583-build --mti 0800 7=1205120000 11=000001 70=301 --dialect bcd'],
    run(a) {
      const { dialect, header } = settings(a);
      const tid = a.str('template');
      const tpl = tid ? ISO_TEMPLATES.find((t) => t.id === tid) : undefined;
      if (tid && !tpl) throw new UsageError(`--template must be one of: ${TEMPLATE_IDS.join(', ')}`);
      const fields: Record<number, string> = {};
      for (const [de, v] of tpl?.fields ?? []) fields[de] = v;
      for (const [k, v] of keyValues(a.rest(0), 'iso8583-build')) {
        const de = Number(k.replace(/^DE/i, ''));
        if (!Number.isInteger(de) || de < 2 || de > 128) throw new UsageError(`field number "${k}" must be 2 to 128`);
        if (v === '') delete fields[de];
        else fields[de] = v;
      }
      const mti = a.str('mti') ?? tpl?.mti ?? '0100';
      const r = buildIso({ mti, fields, dialect, header });
      if (!r.ok) {
        const problems = Object.entries(r.problems).map(([de, p]) => `DE ${de}: ${problemEn(p)}`);
        if (r.mtiProblem) problems.unshift(r.mtiProblem === 'digits' ? 'MTI must be 4 digits' : `MTI version digit ${mti[0]} is not supported (1987 layout: 0)`);
        if (r.headerProblem) problems.push(`The length header holds at most ${r.headerProblem.max} bytes; the message is ${r.headerProblem.got}`);
        throw new Error(problems.join('; ') || 'the message could not be built');
      }
      return { mti, dialect, header, hex: r.hex, length: r.length, bits: r.bits, bitmapHex: r.bitmapHex, parts: r.parts.map((p) => clean(p)) };
    },
  },
];
