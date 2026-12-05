/**
 * SIP trace anonymiser: rewrites what identifies people and networks in a trace and keeps its
 * structure, so the anonymised trace still parses, lints and draws the same ladder.
 *
 * Each value is mapped consistently (the same address, number or tag gets the same replacement
 * everywhere in the trace) and the replacements are numbered in order of first appearance, so the
 * same input always gives the same output and nothing about the original can be computed from it.
 *
 * - IPv4: public addresses to 192.0.2.x (then 203.0.113.x), private and CGNAT addresses to
 *   198.51.100.x, so a private address in Contact or SDP stays visible as "the other range".
 *   Loopback and 0.0.0.0 are kept. IPv6: 2001:db8::x (private and link-local: 2001:db8:1::x).
 * - Host names in SIP URIs, Via, Call-ID, realm and SDP: hostN.example.net.
 * - User parts of SIP URIs, tel: numbers and Authorization username: numbers to numbers of the same
 *   length starting 999 (separators and "+" kept), other names to userN.
 * - Display names: NameN (numbers as numbers).
 * - Call-ID (also in Replaces and Join), tags, Via branches (the z9hG4bK cookie kept), digest
 *   nonce, cnonce, response, opaque, nextnonce and rspauth, +sip.instance UUIDs, SDP o= user and
 *   address, ICE ufrag and pwd, SDES keys: random-looking values of the same length and alphabet.
 * - Content-Length: changed by exactly as many octets as the body changed, so a correct length
 *   stays correct (and a wrong one stays wrong by the same amount).
 */
import { canonicalName, scanTrace, splitCommaOutsideQuotes, stripLogPrefix, type TraceMessage } from "./parse";

const NAME_ADDR = new Set([
  "from", "to", "contact", "p-asserted-identity", "p-preferred-identity", "remote-party-id", "diversion",
  "history-info", "referred-by", "refer-to", "reply-to", "p-called-party-id", "route", "record-route",
]);
const AUTH = new Set([
  "authorization", "proxy-authorization", "www-authenticate", "proxy-authenticate", "authentication-info",
  "proxy-authentication-info",
]);
const CALL_ID_FIRST = new Set(["replaces", "join"]);
/** user parts that say nothing about anyone */
const KEEP_USERS = new Set(["anonymous", "unknown", "restricted", "unavailable", "invalid"]);

const enc = new TextEncoder();
const octets = (s: string) => enc.encode(s).length;

/** mulberry32: a small deterministic generator */
function rng(seed: number) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function hashStr(s: string): number {
  let h = 0x811c9dc5;
  for (let i = 0; i < s.length; i++) h = Math.imul(h ^ s.charCodeAt(i), 0x01000193);
  return h >>> 0;
}

const LOWER_HEX = "0123456789abcdef";
const UPPER_HEX = "0123456789ABCDEF";
const DIGITS = "0123456789";
const LOWER_ALNUM = "abcdefghijklmnopqrstuvwxyz0123456789";
const ALNUM = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

function isPrivateV4(o: number[]): boolean {
  return o[0] === 10 || (o[0] === 172 && o[1] >= 16 && o[1] <= 31) || (o[0] === 192 && o[1] === 168)
    || (o[0] === 100 && o[1] >= 64 && o[1] <= 127) || (o[0] === 169 && o[1] === 254);
}

/** a valid IPv6 address in text form (no embedded IPv4) */
export function isIPv6(s: string): boolean {
  if (!s.includes(":") || s.split("::").length > 2) return false;
  const halves = s.split("::");
  const groups = halves.flatMap((h) => (h ? h.split(":") : []));
  if (!groups.every((g) => /^[0-9A-Fa-f]{1,4}$/.test(g))) return false;
  return halves.length === 2 ? groups.length <= 7 : groups.length === 8;
}

const IPV6_RE = /(?<![\w:.])[0-9A-Fa-f:]{2,39}(?![\w:.])/g;
const IPV4_RE = /(?<![\d.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?!\d|\.\d)/g;
const URI_RE = /\b(sips?):(?:([^\s<>"',@]+)@)?(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9._-]+)/gi;
const TEL_RE = /\btel:(\+?[0-9A-Fa-f*#().-]+)/gi;
const TAG_RE = /([;?&]\s*(?:tag|to-tag|from-tag)\s*=\s*)([^;,>\s&?"]+)/gi;
const BRANCH_RE = /(;\s*branch\s*=\s*)(z9hG4bK)?([^;,>\s"]+)/gi;
const VIA_RE = /(SIP\s*\/\s*2\.0\s*\/\s*[A-Za-z]+\s+)([A-Za-z0-9._-]+)/gi;
const UUID_RE = /(urn:uuid:)([0-9A-Fa-f-]{36})/gi;
const AUTH_RE = /\b(username|realm|nonce|cnonce|response|opaque|nextnonce|rspauth)(\s*=\s*)("[^"]*"|[^\s,]+)/gi;
const HEADER_RE = /^([A-Za-z][-\w.!%*+`'~]*)(\s*:\s*)(.*)$/;

export class Anonymizer {
  private maps = new Map<string, Map<string, string>>();
  private counts = new Map<string, number>();

  private lookup(kind: string, key: string, make: (n: number) => string): string {
    let m = this.maps.get(kind);
    if (!m) this.maps.set(kind, (m = new Map()));
    let v = m.get(key);
    if (v === undefined) {
      const n = (this.counts.get(kind) ?? 0) + 1;
      this.counts.set(kind, n);
      v = make(n);
      m.set(key, v);
    }
    return v;
  }

  /** An IPv4 address (dotted) or IPv6 address (no brackets); others unchanged. */
  ip(addr: string): string {
    const v4 = addr.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
    if (v4) {
      const o = v4.slice(1).map(Number);
      if (o.some((x) => x > 255)) return addr;
      if (o[0] === 0 && o[1] === 0 && o[2] === 0 && o[3] === 0) return addr;
      if (o[0] === 127 || o.every((x) => x === 255)) return addr;
      const priv = isPrivateV4(o);
      return this.lookup(priv ? "v4p" : "v4", addr, (n) => {
        if (priv) return n <= 254 ? `198.51.100.${n}` : `198.18.${Math.floor((n - 255) / 254) % 256}.${((n - 255) % 254) + 1}`;
        if (n <= 254) return `192.0.2.${n}`;
        if (n <= 508) return `203.0.113.${n - 254}`;
        return `198.19.${Math.floor((n - 509) / 254) % 256}.${((n - 509) % 254) + 1}`;
      });
    }
    if (isIPv6(addr)) {
      const low = addr.toLowerCase();
      if (low === "::" || low === "::1") return addr;
      const priv = /^f[cd]/.test(low) || /^fe[89ab]/.test(low);
      return this.lookup(priv ? "v6p" : "v6", low, (n) => (priv ? `2001:db8:1::${n.toString(16)}` : `2001:db8::${n.toString(16)}`));
    }
    return addr;
  }

  /** "ip:port" or "[ip6]:port" */
  endpoint(ep: string): string {
    return this.ips(ep);
  }

  /** A host name (not an address): hostN.example.net. */
  host(h: string): string {
    if (!/[A-Za-z]/.test(h) || h.startsWith("[") || isIPv6(h)) return h;
    if (/^(localhost|invalid)$/i.test(h)) return h;
    return this.lookup("host", h.toLowerCase(), (n) => `host${n}.example.net`);
  }

  /** A telephone number: the same count of digits, starting 999, "+" and separators kept. */
  number(s: string): string {
    const digits = s.replace(/\D/g, "");
    if (digits.length < 3) return s;
    const fake = this.lookup("num", digits, (n) => {
      const len = digits.length;
      return len >= 6 ? "999" + String(n).padStart(len - 3, "0") : String(n).padStart(len, "0");
    });
    let k = 0;
    const out = s.replace(/\d/g, () => (k < fake.length ? fake[k++] : ""));
    return k < fake.length ? out + fake.slice(k) : out;
  }

  private isNumber(s: string): boolean {
    return /^\+?[\d*#().\s-]+$/.test(s) && s.replace(/\D/g, "").length >= 3;
  }

  /** The user part of a SIP URI (user params and password kept apart). */
  user(u: string): string {
    const semi = u.indexOf(";");
    const base = semi >= 0 ? u.slice(0, semi) : u;
    const params = semi >= 0 ? u.slice(semi) : "";
    const colon = base.indexOf(":");
    const name = colon >= 0 ? base.slice(0, colon) : base;
    const pw = colon >= 0 ? ":" + this.token("pw", base.slice(colon + 1)) : "";
    let mapped: string;
    if (this.isNumber(name)) mapped = this.number(name);
    else if (KEEP_USERS.has(name.toLowerCase()) || /^\+?\d{0,2}$/.test(name)) mapped = name;
    else mapped = this.lookup("user", name, (n) => `user${n}`);
    return mapped + pw + params;
  }

  /** A display name (unquoted). */
  displayName(d: string): string {
    if (this.isNumber(d)) return this.number(d);
    if (KEEP_USERS.has(d.toLowerCase())) return d;
    return this.lookup("name", d, (n) => `Name${n}`);
  }

  /** A random-looking value of the same length and alphabet, numbered by kind. */
  token(kind: string, v: string): string {
    if (!v) return v;
    return this.lookup(`tok:${kind}`, v, (n) => {
      const next = rng(hashStr(kind) ^ Math.imul(n, 0x9e3779b9));
      const alpha = /^\d+$/.test(v) ? DIGITS : /^[0-9a-f]+$/.test(v) ? LOWER_HEX : /^[0-9A-F]+$/.test(v) ? UPPER_HEX : /^[a-z0-9]+$/.test(v) ? LOWER_ALNUM : ALNUM;
      let out = "";
      for (const ch of v) out += /[A-Za-z0-9]/.test(ch) ? alpha[Math.floor(next() * alpha.length)] : ch;
      return out;
    });
  }

  private callId(v: string): string {
    const at = v.indexOf("@");
    if (at < 0) return this.token("callid", v);
    return this.token("callid", v.slice(0, at)) + "@" + this.host(v.slice(at + 1));
  }

  /** Addresses only (IPv6 then IPv4). */
  private ips(s: string): string {
    return s
      .replace(IPV6_RE, (m) => (isIPv6(m) ? this.ip(m) : m))
      .replace(IPV4_RE, (m) => this.ip(m));
  }

  private nameAddr(value: string): string {
    return splitCommaOutsideQuotes(value)
      .map((part) => part.replace(/^(\s*)("(?:[^"\\]|\\.)*"|[^<"]*?)(\s*<)/, (all, sp: string, d: string, lt: string) => {
        if (!d.trim()) return all;
        if (d.startsWith('"')) {
          const inner = d.slice(1, -1).replace(/\\(.)/g, "$1");
          return `${sp}"${this.displayName(inner).replace(/(["\\])/g, "\\$1")}"${lt}`;
        }
        const trail = d.match(/\s*$/)![0];
        return `${sp}${this.displayName(d.trim())}${trail}${lt}`;
      }))
      .join(",");
  }

  private auth(value: string): string {
    return value.replace(AUTH_RE, (_all, name: string, eq: string, raw: string) => {
      const quoted = raw.startsWith('"');
      const v = quoted ? raw.slice(1, -1) : raw;
      const key = name.toLowerCase();
      let out: string;
      if (key === "username") out = this.user(v);
      else if (key === "realm") out = v.includes(".") ? this.host(v) : v;
      else out = this.token(key === "nextnonce" ? "nonce" : key, v);
      return `${name}${eq}${quoted ? `"${out}"` : out}`;
    });
  }

  /** One line of a trace. */
  line(line: string): string {
    let s = this.ips(line);
    const stripped = stripLogPrefix(s);
    const prefix = s.slice(0, s.length - stripped.length);
    let rest = stripped;
    const h = rest.match(HEADER_RE);
    if (h) {
      const name = canonicalName(h[1]).toLowerCase();
      let value = h[3];
      if (name === "call-id") value = this.callId(value.trim());
      else if (name === "in-reply-to") value = value.split(",").map((x) => x.replace(/\S+/, (id) => this.callId(id))).join(",");
      else if (CALL_ID_FIRST.has(name)) value = value.replace(/^\s*([^;\s]+)/, (m, id: string) => m.replace(id, this.callId(id)));
      else if (NAME_ADDR.has(name)) value = this.nameAddr(value);
      else if (AUTH.has(name)) value = this.auth(value);
      rest = h[1] + h[2] + value;
    }
    // SDP
    rest = rest
      .replace(/^(o=)(\S+)(\s+\S+\s+\S+\s+IN\s+IP[46]\s+)(\S+)/, (_a, o: string, u: string, mid: string, addr: string) =>
        `${o}${u === "-" ? u : this.user(u)}${mid}${this.host(addr)}`)
      .replace(/^(c=IN\s+IP[46]\s+)([A-Za-z][\w.-]*)/, (_a, c: string, host: string) => c + this.host(host))
      .replace(/^(a=ice-(?:ufrag|pwd):)(\S+)/, (_a, k: string, v: string) => k + this.token(k, v))
      .replace(/(inline:)([A-Za-z0-9+/=]+)/g, (_a, k: string, v: string) => k + this.token("sdes", v));
    rest = rest
      .replace(URI_RE, (_a, scheme: string, user: string | undefined, host: string) =>
        `${scheme}:${user !== undefined ? this.user(user) + "@" : ""}${this.host(host)}`)
      .replace(TEL_RE, (_a, n: string) => `${_a.slice(0, 4)}${this.number(n)}`)
      .replace(TAG_RE, (_a, k: string, v: string) => k + this.token("tag", v))
      .replace(BRANCH_RE, (_a, k: string, cookie: string | undefined, v: string) => k + (cookie ?? "") + this.token("branch", v))
      .replace(VIA_RE, (_a, k: string, host: string) => k + this.host(host))
      .replace(UUID_RE, (_a, k: string, v: string) => k + this.token("uuid", v));
    s = prefix + rest;
    return s;
  }

  /**
   * A whole trace as text: every line rewritten, line breaks and everything else kept, and each
   * message's Content-Length moved by as many octets as its body changed.
   */
  text(input: string): string {
    const parts = input.split(/(\r\n|\r|\n)/);
    const lines = parts.filter((_, i) => i % 2 === 0);
    const out = lines.map((l) => this.line(l));
    for (const span of scanTrace(lines).spans) {
      let blank = -1;
      for (let i = span.start + 1; i < span.end; i++) if (!lines[i].trim()) { blank = i; break; }
      if (blank < 0) continue;
      let cl = -1;
      for (let i = span.start + 1; i < blank; i++) {
        if (/^\s*(?:content-length|l)\s*:\s*\d+/i.test(stripLogPrefix(lines[i]))) { cl = i; break; }
      }
      if (cl < 0) continue;
      let delta = 0;
      for (let i = blank + 1; i < span.end; i++) delta += octets(out[i]) - octets(lines[i]);
      if (!delta) continue;
      const l = out[cl];
      const body = stripLogPrefix(l);
      out[cl] = l.slice(0, l.length - body.length) + body.replace(/^(\s*(?:content-length|l)\s*:\s*)(\d+)/i, (_a, k: string, n: string) => k + Math.max(0, Number(n) + delta));
    }
    return out.map((l, i) => l + (parts[i * 2 + 1] ?? "")).join("");
  }

  /** How many distinct values of each kind were replaced so far. */
  summary(): { addresses: number; hosts: number; numbers: number; users: number; names: number; ids: number } {
    const n = (k: string) => this.maps.get(k)?.size ?? 0;
    let ids = 0;
    for (const [k, m] of this.maps) if (k.startsWith("tok:")) ids += m.size;
    return {
      addresses: n("v4") + n("v4p") + n("v6") + n("v6p"),
      hosts: n("host"),
      numbers: n("num"),
      users: n("user"),
      names: n("name"),
      ids,
    };
  }

  /** Captured messages: text, source and destination. */
  trace(msgs: TraceMessage[]): TraceMessage[] {
    return msgs.map((m) => ({
      ...m,
      text: this.text(m.text),
      src: m.src && this.endpoint(m.src),
      dst: m.dst && this.endpoint(m.dst),
    }));
  }
}

/** Anonymise a pasted trace (one or more SIP messages, log lines and address lines allowed). */
export function anonymizeTrace(input: string): string {
  return new Anonymizer().text(input);
}
