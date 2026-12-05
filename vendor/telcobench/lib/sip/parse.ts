/**
 * SIP message parser (RFC 3261) — permissive first.
 *
 * Real-world logs are messy: CRLF or LF, leading timestamps / log-level
 * prefixes, compact header forms (v, f, t, i, m, c, l, k, s), folded (multi-line)
 * headers, and multiple headers vs comma-joined values. The parser collects
 * errors and keeps going — broken messages are exactly what users paste.
 */

export interface SipHeader {
  name: string; // canonical (long) name
  rawName: string; // as written (may be compact)
  value: string;
}

export type SipType = "request" | "response" | "unknown";

export interface ViaEntry {
  raw: string;
  protocol?: string;
  host?: string;
  branch?: string;
  received?: string;
  rport?: string;
}

export interface SipMessage {
  type: SipType;
  // request
  method?: string;
  requestUri?: string;
  // response
  statusCode?: number;
  reasonPhrase?: string;
  version?: string;
  headers: SipHeader[];
  via: ViaEntry[];
  /** Body text with line breaks normalised to LF (for display and SDP parsing). */
  body: string;
  /**
   * Body size in octets as it travels on the wire: UTF-8, with every line
   * break counted as CRLF. A paste (and a browser text box) may hold LF only,
   * so the pasted character count is not what Content-Length describes.
   */
  bodyOctets: number;
  errors: string[];
  warnings: string[];
}

// Compact header form → canonical name (RFC 3261 §20 + common extensions).
const COMPACT: Record<string, string> = {
  v: "Via",
  f: "From",
  t: "To",
  i: "Call-ID",
  m: "Contact",
  c: "Content-Type",
  l: "Content-Length",
  k: "Supported",
  s: "Subject",
  e: "Content-Encoding",
  o: "Event",
  r: "Refer-To",
  b: "Referred-By",
  x: "Session-Expires",
  u: "Allow-Events",
  a: "Accept-Contact",
  j: "Reject-Contact",
  d: "Request-Disposition",
  y: "Identity",
};

// Canonical casing for common headers so grouping/lint is deterministic.
const CANONICAL: Record<string, string> = {
  via: "Via",
  from: "From",
  to: "To",
  "call-id": "Call-ID",
  cseq: "CSeq",
  contact: "Contact",
  "max-forwards": "Max-Forwards",
  "content-type": "Content-Type",
  "content-length": "Content-Length",
  "record-route": "Record-Route",
  route: "Route",
  "www-authenticate": "WWW-Authenticate",
  authorization: "Authorization",
  "proxy-authenticate": "Proxy-Authenticate",
  "proxy-authorization": "Proxy-Authorization",
  allow: "Allow",
  supported: "Supported",
  require: "Require",
  "user-agent": "User-Agent",
  server: "Server",
  expires: "Expires",
  "session-expires": "Session-Expires",
  "p-asserted-identity": "P-Asserted-Identity",
  "refer-to": "Refer-To",
  event: "Event",
  reason: "Reason",
};

export function canonicalName(name: string): string {
  const lower = name.toLowerCase();
  if (lower.length === 1 && COMPACT[lower]) return COMPACT[lower];
  return CANONICAL[lower] ?? name.replace(/\b\w/g, (c) => c.toUpperCase());
}

/** Strip common log-line prefixes (timestamps, level tags, sngrep arrows). */
export function stripLogPrefix(line: string): string {
  let l = line;
  // Leading ISO timestamp or "HH:MM:SS.ms".
  l = l.replace(/^\s*\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}[.,]?\d*\s*/, "");
  l = l.replace(/^\s*\d{2}:\d{2}:\d{2}[.,]?\d*\s*/, "");
  // Log level tags.
  l = l.replace(/^\s*\[(DEBUG|INFO|NOTICE|WARNING|ERROR|VERBOSE)\]\s*/i, "");
  // sngrep / ngrep direction arrows.
  l = l.replace(/^\s*(=>|<=|->|<-|U\s)\s*/, "");
  return l;
}

const REQUEST_METHODS = new Set([
  "INVITE", "ACK", "BYE", "CANCEL", "REGISTER", "OPTIONS", "PRACK", "SUBSCRIBE",
  "NOTIFY", "PUBLISH", "INFO", "REFER", "MESSAGE", "UPDATE",
]);

export function parseSip(input: string): SipMessage {
  const msg: SipMessage = {
    type: "unknown",
    headers: [],
    via: [],
    body: "",
    bodyOctets: 0,
    errors: [],
    warnings: [],
  };

  // Normalise newlines; split header block from body on the first blank line.
  const normalized = input.replace(/\r\n/g, "\n").replace(/\r/g, "\n");
  const blankIdx = normalized.indexOf("\n\n");
  const headerBlock = blankIdx >= 0 ? normalized.slice(0, blankIdx) : normalized;
  msg.body = blankIdx >= 0 ? normalized.slice(blankIdx + 2) : "";
  msg.bodyOctets = new TextEncoder().encode(msg.body.replace(/\n/g, "\r\n")).length;

  const rawLines = headerBlock.split("\n").filter((l) => l.trim() !== "" || false);
  if (rawLines.length === 0) {
    msg.errors.push("Empty message.");
    return msg;
  }

  // Unfold continuation lines (a line beginning with SP/TAB continues previous).
  const logical: string[] = [];
  for (let raw of rawLines) {
    const stripped = stripLogPrefix(raw);
    if (/^[ \t]/.test(raw) && logical.length > 0 && !isStartLine(stripped)) {
      logical[logical.length - 1] += " " + stripped.trim();
    } else {
      logical.push(stripped);
    }
  }

  // Start line.
  const startLine = logical.shift()!.trim();
  parseStartLine(startLine, msg);

  // Header lines.
  for (const line of logical) {
    const idx = line.indexOf(":");
    if (idx < 0) {
      if (line.trim()) msg.warnings.push(`Ignored malformed header line: "${line.trim()}"`);
      continue;
    }
    const rawName = line.slice(0, idx).trim();
    const value = line.slice(idx + 1).trim();
    const name = canonicalName(rawName);
    // A single header may carry comma-separated values for list headers (Via,
    // Route, Record-Route, Contact). Split those so the Via stack is complete.
    if (name === "Via") {
      for (const part of splitCommaOutsideQuotes(value)) {
        msg.headers.push({ name, rawName, value: part.trim() });
        msg.via.push(parseVia(part.trim()));
      }
    } else {
      msg.headers.push({ name, rawName, value });
    }
  }

  validateStructural(msg);
  return msg;
}

function isStartLine(line: string): boolean {
  const t = line.trim();
  return /^SIP\/2\.0\s+\d{3}/.test(t) || REQUEST_METHODS.has(t.split(/\s+/)[0]);
}

// RFC 3261 §25.1: Method = one of the defined names / extension-method (a token).
const TOKEN = "[-.!%*_+`'~0-9A-Za-z]+";
const REQUEST_LINE = new RegExp(`^(${TOKEN})\\s+(\\S+)\\s+SIP\\/(\\d+\\.\\d+)$`);

function parseStartLine(line: string, msg: SipMessage): void {
  const respMatch = line.match(/^SIP\/(\d+\.\d+)\s+(\d{3})\s*(.*)$/);
  if (respMatch) {
    msg.type = "response";
    msg.version = respMatch[1];
    msg.statusCode = parseInt(respMatch[2], 10);
    msg.reasonPhrase = respMatch[3];
    if (msg.statusCode < 100 || msg.statusCode > 699) {
      msg.errors.push(`Status code ${msg.statusCode} is not a valid SIP status (RFC 3261 defines 100-699).`);
    }
    return;
  }
  const reqMatch = line.match(REQUEST_LINE);
  if (reqMatch) {
    msg.type = "request";
    // Method names are case-sensitive (RFC 3261 §7.1), so keep it as written.
    msg.method = reqMatch[1];
    msg.requestUri = reqMatch[2];
    msg.version = reqMatch[3];
    if (!REQUEST_METHODS.has(msg.method)) {
      const upper = msg.method.toUpperCase();
      msg.warnings.push(
        REQUEST_METHODS.has(upper)
          ? `Method "${msg.method}" is not ${upper}: SIP method names are case-sensitive, so this is treated as an extension method.`
          : `Extension method "${msg.method}" (not one of the standard SIP methods).`,
      );
    }
    return;
  }
  msg.type = "unknown";
  msg.errors.push(`Could not parse start line: "${line}"`);
}

/** Split `;name=value` parameters; names are case-insensitive, whitespace around `;` and `=` is allowed. */
function parseParams(segments: string[]): Record<string, string | null> {
  const params: Record<string, string | null> = {};
  for (const seg of segments) {
    const eq = seg.indexOf("=");
    const name = (eq >= 0 ? seg.slice(0, eq) : seg).trim().toLowerCase();
    if (!name || name in params) continue;
    params[name] = eq >= 0 ? seg.slice(eq + 1).trim() : null;
  }
  return params;
}

function parseVia(value: string): ViaEntry {
  const entry: ViaEntry = { raw: value };
  const segments = value.split(";");
  const m = segments[0].match(/SIP\s*\/\s*2\.0\s*\/\s*(\w+)\s+(\S+)/i);
  if (m) {
    entry.protocol = m[1];
    entry.host = m[2];
  }
  const params = parseParams(segments.slice(1));
  if (params.branch) entry.branch = params.branch;
  if (params.received) entry.received = params.received;
  if ("rport" in params) entry.rport = params.rport || "(present, no value)";
  return entry;
}

export function splitCommaOutsideQuotes(value: string): string[] {
  const out: string[] = [];
  let depth = 0;
  let inQuote = false;
  let cur = "";
  for (const ch of value) {
    if (ch === '"') inQuote = !inQuote;
    if (ch === "<" && !inQuote) depth++;
    if (ch === ">" && !inQuote) depth--;
    if (ch === "," && !inQuote && depth === 0) {
      out.push(cur);
      cur = "";
    } else {
      cur += ch;
    }
  }
  if (cur.trim()) out.push(cur);
  return out;
}

export function getHeader(msg: SipMessage, name: string): string | undefined {
  const lower = name.toLowerCase();
  return msg.headers.find((h) => h.name.toLowerCase() === lower)?.value;
}

export function getHeaders(msg: SipMessage, name: string): string[] {
  const lower = name.toLowerCase();
  return msg.headers.filter((h) => h.name.toLowerCase() === lower).map((h) => h.value);
}

function validateStructural(msg: SipMessage): void {
  // Content-Length vs the body size in octets (RFC 3261 §20.14).
  const cl = getHeader(msg, "Content-Length");
  if (cl === undefined) return;
  if (!/^\d+$/.test(cl.trim())) {
    msg.warnings.push(`Content-Length "${cl}" is not a decimal number of octets.`);
    return;
  }
  const declared = parseInt(cl, 10);
  if (declared !== msg.bodyOctets) {
    msg.warnings.push(
      `Content-Length is ${declared} but the body is ${msg.bodyOctets} octets (each line break counted as CRLF). ` +
        "A line break lost or added at the end when copying changes the count by 2.",
    );
  }
}

/**
 * Parse a name-addr / addr-spec header into display-name + URI + tag.
 * Parameter names are case-insensitive and are returned in lower case.
 */
export function parseNameAddr(value: string): { display?: string; uri?: string; tag?: string; params: Record<string, string> } {
  const params: Record<string, string> = {};
  let display: string | undefined;
  let uri: string | undefined;
  let rest: string[];

  // Quoted display name (may hold \" and <>), or an unquoted one, then <uri>.
  const angle = value.match(/^\s*(?:"((?:[^"\\]|\\.)*)"|([^<"]*?))\s*<([^>]*)>(.*)$/s);
  if (angle) {
    const quoted = angle[1];
    display = (quoted !== undefined ? quoted.replace(/\\(.)/g, "$1") : angle[2]?.trim()) || undefined;
    uri = angle[3];
    rest = angle[4].split(";").slice(1);
  } else {
    const parts = value.split(";");
    uri = parts[0].trim();
    rest = parts.slice(1);
  }
  for (const [k, v] of Object.entries(parseParams(rest))) params[k] = v ?? "";
  return { display, uri, tag: params["tag"] || undefined, params };
}

/** Host part of a SIP/SIPS/tel-style URI (no user, port, parameters or headers). */
export function uriHost(uri: string): string | undefined {
  let s = uri.trim().replace(/^[a-z][a-z0-9+.-]*:/i, "");
  s = s.split(/[;?]/)[0];
  const at = s.lastIndexOf("@");
  if (at >= 0) s = s.slice(at + 1);
  if (s.startsWith("[")) {
    const end = s.indexOf("]");
    return end > 0 ? s.slice(1, end) : undefined;
  }
  s = s.split(":")[0];
  return s || undefined;
}

// A start line for splitting: a request line with a URI scheme, or a status line.
const SPLIT_REQUEST_LINE = new RegExp(String.raw`^${TOKEN}\s+[A-Za-z][A-Za-z0-9+.-]*:\S+\s+SIP\/\d+\.\d+$`);
const SPLIT_STATUS_LINE = /^SIP\/\d+\.\d+\s+\d{3}(\s|$)/;

function isSplitStartLine(line: string): boolean {
  const t = stripLogPrefix(line).trim();
  return SPLIT_REQUEST_LINE.test(t) || SPLIT_STATUS_LINE.test(t);
}

/** Where a message was seen: from a capture, or from an address line above it in a pasted trace. */
export interface TraceMeta {
  /** capture time, milliseconds since 1970 (UTC), sub-millisecond as a fraction */
  time?: number;
  /** "ip:port", IPv6 as "[addr]:port" */
  src?: string;
  dst?: string;
  transport?: "UDP" | "TCP";
}

/** One SIP message of a trace, with where and when it was seen when known. */
export interface TraceMessage extends TraceMeta {
  text: string;
}

const ADDR = String.raw`(?:\[[0-9A-Fa-f:.]+\]|\d{1,3}(?:\.\d{1,3}){3}):\d{1,5}`;
const ADDR_LINE = new RegExp(
  String.raw`^\s*(?:([UT])\s+)?(?:(\d{4})[-/](\d{2})[-/](\d{2})[ T](\d{2}):(\d{2}):(\d{2})(?:[.,](\d{1,9}))?\s+)?(?:\[[A-Za-z]+\]\s+)?(?:([UT])\s+)?(${ADDR})\s*-{1,2}>\s*(${ADDR})(?:\s.*)?$`,
);

/**
 * An address line as sngrep and ngrep write them, and as a capture is copied out as text:
 * "U 2026/12/02 10:00:00.123456 192.0.2.1:5060 -> 198.51.100.2:5060" (protocol letter and time optional;
 * times are UTC).
 */
export function parseAddrLine(line: string): TraceMeta | null {
  const m = line.match(ADDR_LINE);
  if (!m) return null;
  const meta: TraceMeta = { src: m[10], dst: m[11] };
  const proto = m[1] ?? m[9];
  if (proto) meta.transport = proto === "T" ? "TCP" : "UDP";
  if (m[2]) {
    const frac = m[8] ? Number(`0.${m[8]}`) * 1000 : 0;
    meta.time = Date.UTC(+m[2], +m[3] - 1, +m[4], +m[5], +m[6], +m[7]) + frac;
  }
  return meta;
}

const pad = (n: number, w = 2) => String(n).padStart(w, "0");

/** The address line for a message: "U 2026/12/02 10:00:00.123456 192.0.2.1:5060 -> 198.51.100.2:5060". */
export function formatAddrLine(m: TraceMeta): string {
  const parts: string[] = [m.transport === "TCP" ? "T" : "U"];
  if (m.time !== undefined) {
    const d = new Date(Math.floor(m.time));
    const us = Math.round((m.time - Math.floor(m.time / 1000) * 1000) * 1000);
    parts.push(`${d.getUTCFullYear()}/${pad(d.getUTCMonth() + 1)}/${pad(d.getUTCDate())}`);
    parts.push(`${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())}.${pad(Math.min(us, 999_999), 6)}`);
  }
  parts.push(`${m.src ?? "?"} -> ${m.dst ?? "?"}`);
  return parts.join(" ");
}

/** Messages as text, each after its address line when it has one (sngrep's text export layout). */
export function formatTrace(msgs: TraceMessage[]): string {
  return msgs
    .map((m) => {
      const text = m.text.replace(/\r\n/g, "\n");
      return (m.src && m.dst ? formatAddrLine(m) + "\n" : "") + (text.endsWith("\n") ? text : text + "\n");
    })
    .join("\n");
}

/** A message found by scanTrace: lines [start, end) of the input, and its address line if any. */
export interface TraceSpan {
  start: number;
  end: number;
  meta?: TraceMeta;
}

/**
 * Find the messages in a paste (split into lines on CRLF, CR or LF). A new message starts at a
 * request line (`METHOD scheme:uri SIP/2.0`) or a status line (`SIP/2.0 NNN`). When a
 * message/sipfrag, message/sip or multipart body declares Content-Length, that many octets are taken
 * first (each line break counted as CRLF), so a status line inside the body is not split off. An
 * address line (parseAddrLine) ends the message before it and describes the next one. Other lines
 * between messages (separators, capture headers) belong to no message.
 */
export function scanTrace(lines: string[]): { spans: TraceSpan[]; preamble: boolean } {
  const enc = new TextEncoder();
  const spans: TraceSpan[] = [];
  let cur: TraceSpan | null = null;
  let meta: TraceMeta | undefined;
  let inBody = false;
  let bodyLeft: number | null = null; // octets still owed to the declared body
  let bodyHoldsSip = false; // message/sipfrag, message/sip or multipart: may contain start lines
  let head: string[] = []; // header lines of the current message
  let pending = -1; // first line after a complete body, kept only if no message follows
  let preamble = false;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const bodyOpen = inBody && bodyHoldsSip && bodyLeft !== null && bodyLeft > 0;
    if (!bodyOpen && isSplitStartLine(line)) {
      cur = { start: i, end: i + 1, meta };
      spans.push(cur);
      meta = undefined;
      inBody = false;
      bodyLeft = null;
      bodyHoldsSip = false;
      head = [line];
      pending = -1;
      continue;
    }
    if (!bodyOpen && (!cur || inBody)) {
      const addr = parseAddrLine(line);
      if (addr) {
        meta = addr;
        preamble = true;
        cur = null;
        pending = -1;
        continue;
      }
    }
    if (!cur) {
      if (line.trim()) preamble = true;
      continue;
    }
    if (!inBody) {
      cur.end = i + 1;
      head.push(line);
      if (line.trim() === "") {
        inBody = true;
        const cl = head
          .map((l) => stripLogPrefix(l).match(/^\s*(?:content-length|l)\s*:\s*(\d+)\s*$/i))
          .find(Boolean);
        bodyLeft = cl ? parseInt(cl[1], 10) : null;
        bodyHoldsSip = head.some((l) => /^\s*(?:content-type|c)\s*:\s*(message\/sip|multipart\/)/i.test(stripLogPrefix(l)));
      }
      continue;
    }
    if (bodyLeft !== null && bodyLeft <= 0) {
      if (pending < 0) pending = i;
      continue;
    }
    pending = -1;
    cur.end = i + 1;
    if (bodyLeft !== null) bodyLeft -= enc.encode(line).length + 2;
  }
  // Trailing lines after the last complete body stay with it (so a too-long
  // body is still reported), unless they are blank.
  if (cur && pending >= 0 && lines.slice(pending).some((l) => l.trim())) cur.end = lines.length;
  // Blank lines after a message only separated it from the next one.
  for (const s of spans) while (s.end - s.start > 1 && lines[s.end - 1].trim() === "") s.end--;
  return { spans, preamble };
}

/**
 * Split a paste that holds several SIP messages (a call flow copied from a log, sngrep or ngrep)
 * into one text per message, in order (see scanTrace), each with the address and time from an
 * address line above it. Each message ends with one line break, which a declared body length
 * includes. One message without an address line comes back unchanged.
 */
export function splitSipTrace(input: string): TraceMessage[] {
  const lines = input.replace(/\r\n/g, "\n").replace(/\r/g, "\n").split("\n");
  const { spans, preamble } = scanTrace(lines);
  if (spans.length === 0 || (spans.length === 1 && !preamble)) return [{ text: input }];
  return spans.map((s) => ({ ...s.meta, text: lines.slice(s.start, s.end).join("\n") + "\n" }));
}

/** The texts of splitSipTrace: one per message. */
export function splitSipMessages(input: string): string[] {
  return splitSipTrace(input).map((m) => m.text);
}
