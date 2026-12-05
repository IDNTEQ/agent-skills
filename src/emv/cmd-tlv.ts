/** TLV, DOL and the tag dictionary (emv-tlv). */
import type { Command } from '../common/cli';
import { UsageError } from '../common/cli';
import { parseTlv, parseDol, tlvIsClean, tlvToText, encodeLength, normalizeHex, hexToBytes } from '../../vendor/emv-tlv/index';
import { emvDictionary, lookupTag, decodeTagValue, EMV_TAGS, type TagDef } from '../../vendor/emv-tlv/tags/index';
import { clean, keyValues, projectNode } from './util';

function tagInfo(d: TagDef) {
  const out: Record<string, unknown> = { tag: d.tag, name: d.name };
  if (d.format) out.format = d.format;
  if (d.length) out.length = d.length;
  if (d.source) out.source = `EMV ${d.source}`;
  if (d.template) out.template = d.template;
  if (d.description) out.description = d.description;
  if (d.bits?.length) out.bits = d.bits.map((b) => `byte ${b.byte} bit ${b.bit}: ${b.meaning}`);
  if (d.enums?.length) out.fields = d.enums.map((e) => ({ byte: e.byte, mask: '0x' + e.mask.toString(16).toUpperCase().padStart(2, '0'), field: e.label, values: e.values }));
  return out;
}

interface BuildSpec { tag: string; value?: string; children?: BuildSpec[] }

function buildHex(items: BuildSpec[], path = ''): string {
  return items
    .map((it, i) => {
      const where = `${path}[${i}]`;
      if (!it || typeof it.tag !== 'string') throw new UsageError(`tlv-build: item ${where} needs a "tag"`);
      const tag = normalizeHex(it.tag).toUpperCase();
      if (!/^([0-9A-F]{2})+$/.test(tag)) throw new Error(`tlv-build: tag "${it.tag}" at ${where} is not hex`);
      let value: string;
      if (it.children) value = buildHex(it.children, where);
      else {
        value = normalizeHex(it.value ?? '').toUpperCase();
        hexToBytes(value); // throws on bad hex
      }
      return tag + encodeLength(value.length / 2) + value;
    })
    .join('');
}

export const tlvCommands: Command[] = [
  {
    name: 'tlv-decode',
    summary: 'Decode BER-TLV (EMV records, FCI, GPO, GENERATE AC responses, DE 55) with tag names and decoded values',
    args: '<hex>',
    options: {
      text: { desc: 'Also return an indented plain-text dump', type: 'flag' },
    },
    details: `
Input: hex; spaces, line breaks, ":" "," "_" "-" separators and a "0x" prefix per token are accepted.
Output: nodes[] with tag, name, length, value (primitive), offset, decoded (dates, amounts,
currency/country, text), bitsSet (bitmap tags 82, 95, 9B, 9F07, 9F27, 9F33, 9F40, 9F66, 9F6C),
details (AFL, CVM List, CVM Results), warning (value breaks the tag's rules), error (BER problem),
children (templates). "clean" is false when the BER did not parse completely.
Tag 9F10 (Issuer Application Data) is shown raw: its layout is issuer/scheme-specific.`,
    examples: ['tlv-decode 6F1A840E315041592E5359532E4444463031A5088801025F2D02656E', 'tlv-decode @record.txt --text'],
    run(a) {
      const hex = a.pos(0, 'hex');
      const r = parseTlv(hex, { dictionary: emvDictionary });
      if (!r.nodes.length && r.error) throw new Error(r.error);
      const out: Record<string, unknown> = { clean: tlvIsClean(r), nodes: r.nodes.map(projectNode) };
      if (r.error) out.error = r.error;
      if (r.errorOffset !== undefined) out.errorOffset = r.errorOffset;
      if (r.trailingPadding) out.trailingPadding = r.trailingPadding;
      if (a.flag('text')) out.text = tlvToText(r.nodes);
      return out;
    },
  },
  {
    name: 'dol-decode',
    summary: 'Decode a DOL (PDOL, CDOL1/2, DDOL, TDOL): tag + one-byte length entries, no values',
    args: '<hex>',
    details: `
Input: the DOL value (e.g. the value of tag 9F38 or 8C), hex.
Output: entries[] (tag, name, length), totalLength = the bytes of data the terminal must supply.`,
    examples: ['dol-decode 9F66049F02069F03069F1A0295055F2A029A039C019F3704'],
    run(a) {
      const r = parseDol(a.pos(0, 'hex'), { dictionary: emvDictionary });
      if (!r.nodes.length && r.error) throw new Error(r.error);
      const entries = r.nodes.map((n) => ({ tag: n.tag, name: n.name, length: n.length, ...(n.error ? { error: n.error } : {}) }));
      const out: Record<string, unknown> = { clean: tlvIsClean(r), entries, totalLength: entries.reduce((s, e) => s + e.length, 0) };
      if (r.error) out.error = r.error;
      return out;
    },
  },
  {
    name: 'tlv-build',
    summary: 'Build BER-TLV from TAG=VALUE pairs or a JSON tree (lengths computed)',
    args: '<TAG=VALUE>... | <json>',
    details: `
Input, either:
  TAG=VALUE pairs (hex), e.g.  9F02=000000001000 5F2A=0978
  or one JSON array: [{"tag":"70","children":[{"tag":"5A","value":"4000000000000002"}]}]
Output: hex (the encoded TLV) and nodes (the result decoded again, as tlv-decode).`,
    examples: ['tlv-build 9F02=000000001000 5F2A=0978 9A=261205', `tlv-build '[{"tag":"70","children":[{"tag":"5F34","value":"01"}]}]'`],
    run(a) {
      const items = a.rest(0);
      if (!items.length) throw new UsageError('missing TAG=VALUE pairs or a JSON array');
      let spec: BuildSpec[];
      const first = items[0]!.trim();
      if (first.startsWith('[') || first.startsWith('{')) {
        try {
          const j = JSON.parse(items.join(' '));
          spec = Array.isArray(j) ? j : [j];
        } catch (e) {
          throw new UsageError(`tlv-build: invalid JSON: ${(e as Error).message}`);
        }
      } else {
        spec = keyValues(items, 'tlv-build').map(([tag, value]) => ({ tag, value }));
      }
      const hex = buildHex(spec);
      const r = parseTlv(hex, { dictionary: emvDictionary });
      return { hex, nodes: r.nodes.map(projectNode) };
    },
  },
  {
    name: 'tag',
    summary: 'Look up an EMV tag in the dictionary, and decode a value of it',
    args: '<tag> [<value-hex>]',
    details: `
Output: the dictionary entry (name, format, length, source book, template, description, bit
meanings) and, with a value, the decoded value (as tlv-decode prints one node).
Tags not in the dictionary (scheme-proprietary) return found: false.`,
    examples: ['tag 95', 'tag 95 0000048000', 'tag 9F27 80'],
    run(a) {
      const tag = normalizeHex(a.pos(0, 'tag')).toUpperCase();
      const def = lookupTag(tag);
      const value = a.optPos(1);
      const out: Record<string, unknown> = def ? { found: true, ...tagInfo(def) } : { found: false, tag };
      if (value !== undefined) {
        delete out.bits;
        delete out.fields;
        const d = decodeTagValue(tag, value);
        if (d?.error && !d.node) throw new Error(d.error);
        if (d?.node) out.decodedValue = clean(d.node);
        if (d?.error) out.error = d.error;
      }
      return out;
    },
  },
  {
    name: 'tag-search',
    summary: 'Search the EMV tag dictionary by name or description words',
    args: '<words>',
    examples: ['tag-search cryptogram', 'tag-search "terminal capabilities"'],
    run(a) {
      const q = a.rest(0).join(' ').toLowerCase().trim();
      if (!q) throw new UsageError('missing search words');
      const words = q.split(/\s+/);
      const hits = EMV_TAGS.filter((d) => {
        const hay = `${d.tag} ${d.name} ${d.description ?? ''}`.toLowerCase();
        return words.every((w) => hay.includes(w));
      });
      return { query: q, count: hits.length, tags: hits.map((d) => ({ tag: d.tag, name: d.name, source: d.source ? `EMV ${d.source}` : undefined })) };
    },
  },
];
