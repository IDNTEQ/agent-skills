/**
 * Hex / binary inspector helpers. Ported from the idnteq.net emvtools Hex
 * Manipulator (countHexBytesInString, addSpacesBetweenBytesToText,
 * removeAllWhitespaceFromText, changeParityOfHexString).
 *
 * The text may hold comments and formatting (a pasted CPS dump, for example).
 * Byte offsets count only real hex digits, read with this grammar:
 *   - comments: `//`, `#` or `;` to the end of the line, and `/* … *\/`;
 *   - separators: whitespace and `: , _ -` (as in hex.ts);
 *   - a token is hex digits, optionally preceded by one `0x` / `0X`.
 * A token that breaks the grammar (a word such as `Tag`, or an embedded
 * prefix such as `A0xB`) is "not hex": its characters are not counted as
 * bytes and it is listed, so character positions and byte offsets stay
 * separate.
 */
import { setByteParity } from './crypto';
import { EmvError } from './errors';

type SegKind = 'hex' | 'prefix' | 'comment' | 'space' | 'sep' | 'invalid';
interface Segment { kind: SegKind; start: number; end: number }

/** Split the text into hex digits, 0x prefixes, comments, separators and invalid tokens. */
function scanText(text: string): { segs: Segment[]; unterminated?: number } {
  const segs: Segment[] = [];
  let unterminated: number | undefined;
  let i = 0;
  const n = text.length;
  while (i < n) {
    const c = text[i]!;
    if (c === '/' && text[i + 1] === '*') {
      const close = text.indexOf('*/', i + 2);
      const end = close < 0 ? n : close + 2;
      if (close < 0) unterminated = i;
      segs.push({ kind: 'comment', start: i, end });
      i = end;
    } else if ((c === '/' && text[i + 1] === '/') || c === '#' || c === ';') {
      let end = text.indexOf('\n', i);
      if (end < 0) end = n;
      if (text[end - 1] === '\r') end--;
      segs.push({ kind: 'comment', start: i, end });
      i = end;
    } else if (/\s/.test(c)) {
      let end = i + 1;
      while (end < n && /\s/.test(text[end]!)) end++;
      segs.push({ kind: 'space', start: i, end });
      i = end;
    } else if (/[:,_-]/.test(c)) {
      segs.push({ kind: 'sep', start: i, end: i + 1 });
      i++;
    } else {
      // A token runs to the next separator, whitespace or comment start.
      let end = i;
      while (end < n) {
        const d = text[end]!;
        if (/[\s:,_\-#;]/.test(d) || (d === '/' && (text[end + 1] === '/' || text[end + 1] === '*'))) break;
        end++;
      }
      const tok = text.slice(i, end);
      const prefixed = /^0x/i.test(tok);
      const body = prefixed ? tok.slice(2) : tok;
      if (!body || /[^0-9a-fA-F]/.test(body)) {
        segs.push({ kind: 'invalid', start: i, end });
      } else {
        if (prefixed) segs.push({ kind: 'prefix', start: i, end: i + 2 });
        segs.push({ kind: 'hex', start: prefixed ? i + 2 : i, end });
      }
      i = end;
    }
  }
  return { segs, unterminated };
}

/** Hex digits of valid tokens in [from, to). */
function digitsIn(segs: Segment[], from: number, to: number): number {
  let d = 0;
  for (const s of segs) {
    if (s.kind !== 'hex') continue;
    const a = Math.max(s.start, from), b = Math.min(s.end, to);
    if (b > a) d += b - a;
  }
  return d;
}

/** Number of complete bytes (hex digit pairs) in the text; comments, prefixes and invalid tokens are not counted. */
export function countHexBytes(text: string): number {
  return Math.floor(digitsIn(scanText(text).segs, 0, text.length) / 2);
}

export interface HexTextIssue { offset: number; text: string; message: string }

/** Tokens that are not hex (character offset, 0-based), and an unterminated block comment. */
export function hexTextIssues(text: string): HexTextIssue[] {
  const { segs, unterminated } = scanText(text);
  const out: HexTextIssue[] = segs.filter((s) => s.kind === 'invalid').map((s) => {
    const t = text.slice(s.start, s.end);
    return { offset: s.start, text: t, message: /0x/i.test(t) ? '0x is only allowed at the start of a value' : 'not hex; not counted as bytes' };
  });
  if (unterminated !== undefined) out.push({ offset: unterminated, text: '/*', message: 'comment is not closed; the rest of the text is a comment' });
  return out;
}

export interface HexOffsets {
  /** cursor (selection start) position in characters. */
  cursorChar: number;
  /** byte offset of the cursor: complete hex digit pairs before it. */
  cursorByte: number;
  selectedChars: number;
  selectedBytes: number;
}

/** Offsets for a cursor / selection. The whole text is scanned, so a selection inside a comment counts no bytes. */
export function hexOffsets(text: string, start: number, end: number): HexOffsets {
  const { segs } = scanText(text);
  return {
    cursorChar: start,
    cursorByte: Math.floor(digitsIn(segs, 0, start) / 2),
    selectedChars: end - start,
    selectedBytes: start === end ? 0 : Math.floor(digitsIn(segs, start, end) / 2),
  };
}

function refuseInvalid(text: string): ReturnType<typeof scanText> {
  const scan = scanText(text);
  const bad = scan.segs.find((s) => s.kind === 'invalid');
  if (bad) throw new EmvError('hexedit.notHex', `"${text.slice(bad.start, bad.end)}" at character ${bad.start} is not hex. Remove it or put it in a comment (//, #, ; or /* */) first.`, { text: text.slice(bad.start, bad.end), at: bad.start });
  return scan;
}

/**
 * Re-lay the text with `sep` between bytes: hex digits are paired across
 * tokens, 0x prefixes and whitespace are dropped, comments are kept (a line
 * comment keeps its line break so the next byte does not end up inside it).
 */
function relayout(text: string, sep: string): string {
  const { segs } = refuseInvalid(text);
  let out = '';
  let digits = 0;
  let afterLineComment = false;
  for (const s of segs) {
    const t = text.slice(s.start, s.end);
    if (s.kind === 'hex') {
      for (const ch of t) {
        if (afterLineComment) { out += '\n'; afterLineComment = false; }
        else if (digits % 2 === 0 && out && !/[\s]$/.test(out)) out += sep;
        out += ch;
        digits++;
      }
    } else if (s.kind === 'comment') {
      if (afterLineComment) { out += '\n'; afterLineComment = false; }
      else if (out && !/\s$/.test(out)) out += ' ';
      out += t;
      if (!t.startsWith('/*')) afterLineComment = true;
      else out += ' ';
    }
    // space, sep and prefix segments are dropped
  }
  return out.replace(/ +$/, '');
}

/** Put one space between hex digit pairs (whitespace and 0x prefixes are removed first; comments are kept). */
export function addByteSpaces(text: string): string {
  return relayout(text, ' ');
}

/** Remove whitespace, separators and 0x prefixes between hex digits; comments are kept. */
export function removeWhitespace(text: string): string {
  return relayout(text, '');
}

/**
 * Set even or odd parity on every byte of a hex selection. The selection must
 * be whole bytes of hex (whitespace allowed); a stray character or a half byte
 * is an error rather than being dropped. When the selection had whitespace the
 * result is re-spaced one byte per group, as the old tool did.
 */
export function setParityInText(selected: string, parity: 'odd' | 'even'): string {
  const hex = selected.replace(/\s+/g, '');
  if (!hex) throw new EmvError('hexedit.selectBytes', 'Select the bytes to change.');
  const bad = hex.match(/[^0-9a-fA-F]/);
  if (bad) throw new EmvError('hexedit.selectionNotHex', `The selection contains "${bad[0]}", which is not a hex digit. Select hex bytes only.`, { char: bad[0] });
  if (hex.length % 2) throw new EmvError('hexedit.selectionOdd', `The selection has ${hex.length} hex digits; select whole bytes.`, { n: hex.length });
  let out = '';
  for (let i = 0; i < hex.length; i += 2) {
    out += setByteParity(parseInt(hex.slice(i, i + 2), 16), parity).toString(16).padStart(2, '0').toUpperCase();
  }
  return /\s/.test(selected) ? addByteSpaces(out) : out;
}

export interface TextEdit { text: string; start: number; end: number }

/**
 * Apply a transform to the selected range, or to the whole text when nothing
 * is selected. Returns the new text and the range of the transformed part, so
 * the caller can re-select it.
 */
export function editSelection(text: string, start: number, end: number, fn: (s: string) => string): TextEdit {
  if (start === end) {
    const all = fn(text);
    return { text: all, start: 0, end: all.length };
  }
  const changed = fn(text.slice(start, end));
  return { text: text.slice(0, start) + changed + text.slice(end), start, end: start + changed.length };
}

/** Bytes as one continuous upper-case hex string (optionally byte-spaced). */
export function renderHex(bytes: Uint8Array, spaced = false): string {
  let s = '';
  for (let i = 0; i < bytes.length; i++) {
    s += bytes[i]!.toString(16).padStart(2, '0').toUpperCase();
    if (spaced && i < bytes.length - 1) s += ' ';
  }
  return s;
}
