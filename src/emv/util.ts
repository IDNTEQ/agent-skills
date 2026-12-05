/** Helpers shared by the EMV commands: output clean-up and small parsers. */
import { UsageError } from '../common/cli';

interface NodeLike {
  tag: string;
  name: string;
  constructed: boolean;
  length: number;
  valueHex: string;
  offset: number;
  size: number;
  decoded?: string;
  bitmap?: { label: string; set: boolean }[];
  details?: string[];
  isDol?: boolean;
  error?: string;
  warning?: string;
  children?: NodeLike[];
}

const isNode = (v: unknown): v is NodeLike =>
  !!v && typeof v === 'object' && 'tag' in v && 'valueHex' in v && 'constructed' in v && 'offset' in v;

/** A parsed TLV node as printed: no dictionary entry, only the bits that are set. */
export function projectNode(n: NodeLike): Record<string, unknown> {
  const out: Record<string, unknown> = { tag: n.tag, name: n.name, length: n.length };
  if (!n.isDol && !n.constructed) out.value = n.valueHex;
  out.offset = n.offset;
  if (n.decoded !== undefined) out.decoded = n.decoded;
  if (n.bitmap) out.bitsSet = n.bitmap.filter((b) => b.set).map((b) => b.label);
  if (n.details?.length) out.details = n.details;
  if (n.warning) out.warning = n.warning;
  if (n.error) out.error = n.error;
  if (n.children) out.children = n.children.map(projectNode);
  return out;
}

/** Deep copy for output: TLV nodes projected, undefined dropped, functions removed. */
export function clean(v: unknown): unknown {
  if (isNode(v)) return projectNode(v);
  if (Array.isArray(v)) return v.map(clean);
  if (v instanceof Uint8Array) return v;
  if (v && typeof v === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, x] of Object.entries(v)) {
      if (x === undefined || typeof x === 'function') continue;
      out[k] = clean(x);
    }
    return out;
  }
  return v;
}

/** An option value from a fixed list (case-insensitive), or the default. */
export function pick<T extends string>(value: string | undefined, allowed: readonly T[], name: string, def: T): T {
  if (value === undefined) return def;
  const v = allowed.find((a) => a.toLowerCase() === value.trim().toLowerCase());
  if (!v) throw new UsageError(`--${name} must be one of: ${allowed.join(', ')}`);
  return v;
}

/** "KEY=VALUE" items (positional arguments, or one string split at commas/newlines). */
export function keyValues(items: string[], what: string): [string, string][] {
  return items.map((item) => {
    const i = item.indexOf('=');
    if (i <= 0) throw new UsageError(`${what}: expected KEY=VALUE, got "${item}"`);
    return [item.slice(0, i).trim(), item.slice(i + 1)];
  });
}

/** Digits with spaces and dashes removed (PANs). */
export const digits = (s: string) => s.replace(/[\s-]/g, '');

/** Hex with whitespace removed, upper case (for echoing inputs). */
export const hexOf = (s: string) => s.replace(/\s+/g, '').toUpperCase();
