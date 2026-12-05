/**
 * BER-TLV parser for EMV data. Tolerant of formatting, graceful on partial
 * failure (decode as far as possible, flag the failing offset), and no silent
 * repair.
 *
 * Coding rules: EMV 4.4 Book 3 Annex B (BER-TLV; '00' bytes may occur before,
 * between or after data objects) and §5.4 (a DOL entry is a tag followed by a
 * ONE-byte length). Tag and length coding: ISO/IEC 8825-1.
 *
 * Two levels of checking are kept apart:
 *  - BER validity (`error`): tags, lengths and nesting. A node with an error,
 *    or a result with `error`, did not parse; tlvIsClean() is false.
 *  - Field validity (`warning`): the BER is fine, but the value breaks the
 *    rules of the tag. Only a dictionary (see `emv-tlv/tags`) sets warnings.
 *
 * Limits: input of at most MAX_TLV_BYTES, nesting of at most MAX_TLV_DEPTH
 * templates and at most MAX_TLV_NODES data objects. Beyond a limit parsing
 * stops with an error naming the byte offset, and the nodes read so far are
 * returned (no recursion without a bound).
 */
import { hexToBytes, bytesToHex } from './hex.js';

/** Largest input parsed (bytes). EMV records and responses are far smaller (a short APDU carries at most 256). */
export const MAX_TLV_BYTES = 65536;
/** Deepest template nesting parsed. EMV responses nest three or four levels. */
export const MAX_TLV_DEPTH = 32;
/** Most data objects parsed from one input. */
export const MAX_TLV_NODES = 5000;

/** The least a dictionary entry must carry. `emv-tlv/tags` supplies a richer `TagDef`. */
export interface TagInfo {
  tag: string;
  name: string;
}

export interface TlvNode<D extends TagInfo = TagInfo> {
  tag: string;
  /** true if constructed (bit 6 of the first tag byte set). */
  constructed: boolean;
  length: number;
  /** raw value hex (empty for constructed nodes and DOL entries). */
  valueHex: string;
  /** byte offset of the tag in the input. */
  offset: number;
  /** total bytes consumed by this TLV (tag+len+value). */
  size: number;
  /** the dictionary entry, when a dictionary was given and knows the tag. */
  def?: D;
  name: string;
  children?: TlvNode<D>[];
  /** decoded interpretation (dates, amounts, ascii...), set by a dictionary. */
  decoded?: string;
  /** named bits, set by a dictionary for bitmap tags. */
  bitmap?: { label: string; set: boolean }[];
  /** structured reading, one line each (AFL entries, CV Rules...), set by a dictionary. */
  details?: string[];
  /** for DOL context (tag + length, no value). */
  isDol?: boolean;
  /** structural problem (truncation, bad child). */
  error?: string;
  /** the structure is fine but the value is not valid for this tag. */
  warning?: string;
}

export interface TlvResult<D extends TagInfo = TagInfo> {
  nodes: TlvNode<D>[];
  /** offset where parsing broke, if any. */
  errorOffset?: number;
  error?: string;
  /** trailing bytes that were filler (00, or FF from erased memory): informational. */
  trailingPadding?: string;
}

/**
 * Names and value checks for tags. `emv-tlv/tags` exports `emvDictionary`;
 * any object with this shape works.
 */
export interface TlvDictionary<D extends TagInfo = TagInfo> {
  /** The entry for an upper-case hex tag, or undefined. */
  lookup(tag: string): D | undefined;
  /** Called for every complete primitive node whose tag has an entry: set `decoded`, `bitmap`, `details`, `warning`. */
  decode?(node: TlvNode<D>): void;
  /** Called once with the whole tree, for readings that need another data object (for example the currency of an amount). */
  annotate?(nodes: TlvNode<D>[]): void;
}

export interface ParseOptions<D extends TagInfo = TagInfo> {
  /** Parse the input as a DOL (tag + one-byte length, no values). */
  dol?: boolean;
  /** Tag names and value checks. Without one, nodes are named 'Unknown tag' / 'Constructed (unknown template)'. */
  dictionary?: TlvDictionary<D>;
}

type Read<T> = ({ ok: true } & T) | { ok: false; error: string };

/** Read a tag starting at i, never reading at or beyond `end`. */
function readTag(bytes: Uint8Array, i: number, end: number): Read<{ tag: string; next: number }> {
  if (i >= end) return { ok: false, error: `Truncated tag at byte ${i}` };
  let tag = bytes[i]!.toString(16).padStart(2, '0');
  // Multi-byte tag: low 5 bits of first byte all set.
  if ((bytes[i]! & 0x1f) === 0x1f) {
    let j = i + 1;
    for (;;) {
      if (j >= end) return { ok: false, error: `Truncated tag at byte ${i}` };
      const b = bytes[j]!;
      // ISO/IEC 8825-1: the first subsequent byte may not carry a zero tag-number group.
      if (j === i + 1 && (b & 0x7f) === 0) return { ok: false, error: `Invalid tag at byte ${i}: subsequent byte ${b.toString(16).padStart(2, '0').toUpperCase()} carries no tag number` };
      tag += b.toString(16).padStart(2, '0');
      j++;
      if ((b & 0x80) === 0) break;
    }
    return { ok: true, tag: tag.toUpperCase(), next: j };
  }
  return { ok: true, tag: tag.toUpperCase(), next: i + 1 };
}

/** Read a BER length starting at i, never reading at or beyond `end`. */
function readLength(bytes: Uint8Array, i: number, end: number): Read<{ length: number; next: number }> {
  if (i >= end) return { ok: false, error: `Truncated length at byte ${i}` };
  const first = bytes[i]!;
  if (first < 0x80) return { ok: true, length: first, next: i + 1 };
  const numBytes = first & 0x7f;
  if (numBytes === 0) return { ok: false, error: `Indefinite length (80) at byte ${i} is not allowed in EMV` };
  if (numBytes > 4) return { ok: false, error: `Length field of ${numBytes} bytes at byte ${i} is not supported` };
  if (i + 1 + numBytes > end) return { ok: false, error: `Truncated length at byte ${i}` };
  let len = 0;
  // Multiplication, not <<: a 4-byte length must not wrap to a negative or zero value.
  for (let k = 0; k < numBytes; k++) len = len * 256 + bytes[i + 1 + k]!;
  return { ok: true, length: len, next: i + 1 + numBytes };
}

function isConstructed(tag: string): boolean {
  return (parseInt(tag.slice(0, 2), 16) & 0x20) === 0x20;
}

function flatten<D extends TagInfo>(nodes: TlvNode<D>[], out: TlvNode<D>[] = []): TlvNode<D>[] {
  for (const n of nodes) { out.push(n); if (n.children) flatten(n.children, out); }
  return out;
}

function addWarning(node: TlvNode<TagInfo>, msg: string): void {
  node.warning = node.warning ? `${node.warning}; ${msg}` : msg;
}

/**
 * Parse a DOL (list of tag + length, no values), e.g. CDOL1/PDOL/TDOL.
 * Returns nodes with isDol=true and length = expected value length. Per EMV
 * Book 3 §5.4 the length is always one byte (0–255), not a BER length.
 */
export function parseDol<D extends TagInfo = TagInfo>(input: string, opts: { dictionary?: TlvDictionary<D> } = {}): TlvResult<D> {
  let bytes: Uint8Array;
  try { bytes = hexToBytes(input); } catch (e) { return { nodes: [], error: (e as Error).message }; }
  if (bytes.length > MAX_TLV_BYTES) return { nodes: [], errorOffset: MAX_TLV_BYTES, error: `Input is ${bytes.length} bytes; this parser reads at most ${MAX_TLV_BYTES}` };
  const nodes: TlvNode<D>[] = [];
  let i = 0;
  while (i < bytes.length) {
    if (nodes.length >= MAX_TLV_NODES) return { nodes, errorOffset: i, error: `More than ${MAX_TLV_NODES} DOL entries: parsing stopped at byte ${i}` };
    const t = readTag(bytes, i, bytes.length);
    if (!t.ok) return { nodes, errorOffset: i, error: `${t.error} (DOL)` };
    if (t.next >= bytes.length) return { nodes, errorOffset: t.next, error: `Truncated length at byte ${t.next} (DOL)` };
    const length = bytes[t.next]!;
    const def = opts.dictionary?.lookup(t.tag);
    nodes.push({
      tag: t.tag, constructed: false, length, valueHex: '', offset: i,
      size: t.next + 1 - i, def, name: def?.name ?? 'Unknown tag', isDol: true,
    });
    i = t.next + 1;
  }
  return { nodes };
}

interface ParseState<D extends TagInfo> { nodes: number; limit?: { offset: number; error: string }; dict?: TlvDictionary<D> }

/** BER-TLV parse. Never throws; bad hex, structural errors and limits are reported as `error` with the offset. */
export function parseTlv<D extends TagInfo = TagInfo>(input: string, opts: ParseOptions<D> = {}): TlvResult<D> {
  if (opts.dol) return parseDol(input, opts);
  let bytes: Uint8Array;
  try {
    bytes = hexToBytes(input);
  } catch (e) {
    return { nodes: [], error: (e as Error).message };
  }
  if (bytes.length > MAX_TLV_BYTES) {
    return { nodes: [], errorOffset: MAX_TLV_BYTES, error: `Input is ${bytes.length} bytes; this parser reads at most ${MAX_TLV_BYTES}` };
  }
  const state: ParseState<D> = { nodes: 0, dict: opts.dictionary };
  const result = parseBuffer(bytes, 0, bytes.length, 0, state);
  if (state.limit) { result.error = state.limit.error; result.errorOffset = state.limit.offset; }
  opts.dictionary?.annotate?.(result.nodes);
  return result;
}

function parseBuffer<D extends TagInfo>(bytes: Uint8Array, start: number, end: number, depth: number, state: ParseState<D>): TlvResult<D> {
  const nodes: TlvNode<D>[] = [];
  let i = start;
  while (i < end) {
    // Nothing but 00 / FF left: filler, not data. 00 is the padding EMV defines;
    // FF is what erased memory looks like and is reported, not silently dropped.
    let j = i;
    while (j < end && (bytes[j] === 0x00 || bytes[j] === 0xff)) j++;
    if (j >= end) return { nodes, trailingPadding: bytesToHex(bytes.slice(i, end)) };
    // '00' bytes between data objects have no meaning (Book 3 Annex B).
    if (bytes[i] === 0x00) { i++; continue; }

    if (state.nodes >= MAX_TLV_NODES) {
      state.limit = { offset: i, error: `More than ${MAX_TLV_NODES} data objects: parsing stopped at byte ${i}` };
      return { nodes, errorOffset: i, error: state.limit.error };
    }
    const t = readTag(bytes, i, end);
    if (!t.ok) return { nodes, errorOffset: i, error: t.error };
    const l = readLength(bytes, t.next, end);
    if (!l.ok) return { nodes, errorOffset: t.next, error: l.error };

    const valStart = l.next;
    let valEnd = valStart + l.length;
    let truncated = false;
    if (valEnd > end) { valEnd = end; truncated = true; }

    const constructed = isConstructed(t.tag);
    const def = state.dict?.lookup(t.tag);
    const node: TlvNode<D> = {
      tag: t.tag,
      constructed,
      length: l.length,
      valueHex: constructed ? '' : bytesToHex(bytes.slice(valStart, valEnd)),
      offset: i,
      size: valEnd - i,
      def,
      name: def?.name ?? (constructed ? 'Constructed (unknown template)' : 'Unknown tag'),
    };
    state.nodes++;
    if (truncated) node.error = `Value truncated: declared ${l.length} bytes, only ${valEnd - valStart} present`;

    if (constructed) {
      if (depth + 1 > MAX_TLV_DEPTH) {
        node.error = `Templates nested more than ${MAX_TLV_DEPTH} deep: the content of this one (byte ${valStart}) is not parsed`;
        state.limit = { offset: valStart, error: node.error };
        nodes.push(node);
        return { nodes, errorOffset: valStart, error: node.error };
      }
      const sub = parseBuffer(bytes, valStart, valEnd, depth + 1, state);
      node.children = sub.nodes;
      if (sub.error) node.error = (node.error ? node.error + '; ' : '') + sub.error;
      if (sub.trailingPadding && /F/.test(sub.trailingPadding)) addWarning(node, `Trailing filler bytes inside the template ignored: ${sub.trailingPadding}`);
    } else if (!truncated && def) {
      state.dict?.decode?.(node);
    }
    nodes.push(node);
    if (state.limit) return { nodes, errorOffset: state.limit.offset, error: state.limit.error };
    i = valEnd;
    if (truncated) return { nodes, errorOffset: valStart, error: node.error };
  }
  return { nodes };
}

/** True when the input parsed completely: no top-level error and no node error at any depth. */
export function tlvIsClean(result: TlvResult<TagInfo>): boolean {
  return !result.error && result.nodes.length > 0 && !flatten(result.nodes).some((n) => n.error);
}

/** Flatten to a plain annotated-text export. */
export function tlvToText(nodes: TlvNode<TagInfo>[], depth = 0): string {
  let out = '';
  const pad = '  '.repeat(depth);
  for (const n of nodes) {
    const lenHex = n.length.toString(16).padStart(2, '0').toUpperCase();
    if (n.isDol) {
      out += `${pad}${n.tag} [len ${n.length}] ${n.name}\n`;
    } else if (n.constructed) {
      out += `${pad}${n.tag} (${lenHex}) ${n.name}\n`;
      if (n.children) out += tlvToText(n.children, depth + 1);
    } else {
      out += `${pad}${n.tag} (${lenHex}) ${n.name}: ${n.valueHex}`;
      if (n.decoded) out += `  = ${n.decoded}`;
      out += '\n';
      if (n.details) for (const d of n.details) out += `${pad}    - ${d}\n`;
      if (n.bitmap) for (const b of n.bitmap) if (b.set) out += `${pad}    [x] ${b.label}\n`;
    }
    if (n.warning) out += `${pad}    ? ${n.warning}\n`;
    if (n.error) out += `${pad}    ! ${n.error}\n`;
  }
  return out;
}

/** BER length field (hex) for a value of `byteLen` bytes. */
export function encodeLength(byteLen: number): string {
  if (byteLen < 0x80) return byteLen.toString(16).padStart(2, '0').toUpperCase();
  const lh = byteLen.toString(16);
  const padded = lh.length % 2 ? '0' + lh : lh;
  return ((0x80 + padded.length / 2).toString(16).padStart(2, '0') + padded).toUpperCase();
}

/** Serialise nodes back to hex. Constructed nodes are rebuilt from their children, so lengths are recomputed. */
export function serializeTlv(nodes: Pick<TlvNode<TagInfo>, 'tag' | 'constructed' | 'valueHex' | 'children'>[]): string {
  let out = '';
  for (const n of nodes) {
    const valueHex = n.constructed && n.children ? serializeTlv(n.children) : n.valueHex;
    out += n.tag + encodeLength(valueHex.length / 2) + valueHex;
  }
  return out.toUpperCase();
}

/** A PSE FCI (1PAY.SYS.DDF01, directory SFI 2, language "en"): a small, complete example input. */
export const TLV_SAMPLE = '6F1A840E315041592E5359532E4444463031A5088801025F2D02656E';
