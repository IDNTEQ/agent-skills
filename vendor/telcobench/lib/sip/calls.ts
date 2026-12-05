/**
 * Calls in a trace: each message's start line and the few headers the call list needs (sipHead, a
 * light read without the full parser, for captures with tens of thousands of messages), the
 * messages grouped by Call-ID with a one-line summary per call, and the ladder for a set of
 * messages (columns and arrows).
 */
import { canonicalName, parseNameAddr, stripLogPrefix, type TraceMessage } from "./parse";

export interface SipHead {
  kind: "request" | "response" | "unknown";
  method?: string;
  code?: number;
  reason?: string;
  callId?: string;
  /** user part of the From / To URI (or its host) */
  from?: string;
  to?: string;
  cseq?: number;
  cseqMethod?: string;
  /** host of the top Via, without port */
  viaHost?: string;
  /** the body is SDP (or multipart holding an m= line) */
  sdp: boolean;
}

const START_REQ = /^([-.!%*_+`'~0-9A-Za-z]+)\s+\S+\s+SIP\/\d+\.\d+$/;
const START_RESP = /^SIP\/\d+\.\d+\s+(\d{3})\s*(.*)$/;

/** User part of a From/To value, or its host when the URI has no user. */
export function partyOf(value: string): string {
  const { uri, display } = parseNameAddr(value);
  if (!uri) return display ?? value.trim();
  const s = uri.replace(/^[a-z][a-z0-9+.-]*:/i, "").split(/[;?]/)[0];
  const at = s.lastIndexOf("@");
  return at >= 0 ? s.slice(0, at) : s;
}

/** The start line and the headers the call list and the ladder need, without the full parser. */
export function sipHead(text: string): SipHead {
  const head: SipHead = { kind: "unknown", sdp: false };
  const norm = text.indexOf("\r") >= 0 ? text.replace(/\r\n?/g, "\n") : text;
  const blank = norm.indexOf("\n\n");
  const lines = (blank >= 0 ? norm.slice(0, blank) : norm).split("\n");
  let first = true;
  let ctype = "";
  for (const raw of lines) {
    if (!raw.trim()) continue;
    const line = stripLogPrefix(raw).trim();
    if (first) {
      first = false;
      const resp = line.match(START_RESP);
      if (resp) { head.kind = "response"; head.code = +resp[1]; head.reason = resp[2]; continue; }
      const req = line.match(START_REQ);
      if (req) { head.kind = "request"; head.method = req[1]; }
      continue;
    }
    const c = line.indexOf(":");
    if (c <= 0) continue;
    const name = canonicalName(line.slice(0, c).trim());
    const value = line.slice(c + 1).trim();
    switch (name) {
      case "Call-ID": head.callId ??= value; break;
      case "From": head.from ??= partyOf(value); break;
      case "To": head.to ??= partyOf(value); break;
      case "CSeq": {
        const m = value.match(/^(\d+)\s+(\S+)/);
        if (m && head.cseq === undefined) { head.cseq = +m[1]; head.cseqMethod = m[2]; }
        break;
      }
      case "Via": {
        if (head.viaHost !== undefined) break;
        const m = value.match(/SIP\s*\/\s*2\.0\s*\/\s*\w+\s+(\[[^\]]+\]|[^\s;:,]+)/i);
        if (m) head.viaHost = m[1].replace(/^\[|\]$/g, "");
        break;
      }
      case "Content-Type": ctype = value.toLowerCase(); break;
    }
  }
  if (blank >= 0 && (ctype.includes("sdp") || ctype.startsWith("multipart/"))) head.sdp = /(^|\n)\s*m=/.test(norm.slice(blank));
  return head;
}

export interface CallSummary {
  /** the Call-ID ("" when the messages have none) */
  callId: string;
  /** indexes into the message list, in order */
  indices: number[];
  from: string;
  to: string;
  /** method of the first request (or of the CSeq of the first message) */
  method: string;
  /** the last final response to that method, e.g. 486 after a 401 and a retry */
  final?: { code: number; reason: string };
  /** no final response, or a final response of 400 or above */
  failed: boolean;
  /** first and last message time, milliseconds (captures and timed traces) */
  start?: number;
  end?: number;
}

/** Messages grouped by Call-ID, in order of each call's first message. */
export function groupCalls(heads: SipHead[], times: (number | undefined)[] = []): CallSummary[] {
  const byId = new Map<string, number[]>();
  heads.forEach((h, i) => {
    const id = h.callId ?? "";
    let list = byId.get(id);
    if (!list) byId.set(id, (list = []));
    list.push(i);
  });
  const calls: CallSummary[] = [];
  for (const [callId, indices] of byId) {
    const firstReq = indices.map((i) => heads[i]).find((h) => h.kind === "request");
    const lead = firstReq ?? heads[indices[0]];
    const method = firstReq?.method ?? lead.cseqMethod ?? "?";
    let final: CallSummary["final"];
    for (const i of indices) {
      const h = heads[i];
      if (h.kind === "response" && h.cseqMethod === method && (h.code ?? 0) >= 200) final = { code: h.code!, reason: h.reason ?? "" };
    }
    let start: number | undefined, end: number | undefined;
    for (const i of indices) {
      const t = times[i];
      if (t === undefined) continue;
      if (start === undefined || t < start) start = t;
      if (end === undefined || t > end) end = t;
    }
    calls.push({
      callId,
      indices,
      from: lead.from ?? "?",
      to: lead.to ?? "?",
      method,
      final,
      failed: !final || final.code >= 400,
      start,
      end,
    });
  }
  return calls;
}

/** "2.4 s", "180 ms", "3 min 05 s" */
export function formatDuration(ms: number): string {
  if (ms < 1000) return `${Math.round(ms)} ms`;
  if (ms < 60_000) return `${(ms / 1000).toFixed(ms < 10_000 ? 2 : 1)} s`;
  const s = Math.round(ms / 1000);
  return `${Math.floor(s / 60)} min ${String(s % 60).padStart(2, "0")} s`;
}

/** "+0.120 s" between two messages; "+12 ms" under a second. */
export function formatDelta(ms: number): string {
  if (ms < 1) return `+${ms.toFixed(3)} ms`;
  if (ms < 1000) return `+${ms < 10 ? ms.toFixed(1) : Math.round(ms)} ms`;
  return `+${(ms / 1000).toFixed(3)} s`;
}

/** "10:00:00.123" (UTC) */
export function formatClock(ms: number): string {
  const d = new Date(Math.floor(ms));
  const p = (n: number, w = 2) => String(n).padStart(w, "0");
  return `${p(d.getUTCHours())}:${p(d.getUTCMinutes())}:${p(d.getUTCSeconds())}.${p(d.getUTCMilliseconds(), 3)}`;
}

export interface LadderRow {
  /** index into the messages given to ladder() */
  i: number;
  /** column the arrow starts in and the one it points to */
  from: number;
  to: number;
  label: string;
  /** req, prov (1xx), final (2xx/3xx), fail (4xx-6xx) */
  cls: "req" | "prov" | "final" | "fail";
  sdp: boolean;
  time?: number;
  /** milliseconds since the previous message with a time */
  delta?: number;
}

export interface Ladder {
  /** column heads: "ip:port" from the capture, or the Via host and "other side" */
  columns: string[];
  /** the columns are real addresses (every message has a source and destination) */
  real: boolean;
  rows: LadderRow[];
}

export function headLabel(h: SipHead): string {
  if (h.kind === "request") return h.method ?? "?";
  if (h.kind === "response") return `${h.code} ${h.reason ?? ""}`.trim();
  return "unparsed";
}

/**
 * The ladder for a list of messages. With a source and destination on every message (a capture,
 * or address lines in the paste), each address is a column in order of first appearance and each
 * arrow goes from source to destination. Otherwise there are two columns: the top Via host of the
 * first request on the left, "other side" on the right; a request travels away from its top Via
 * host and a response travels back to it.
 */
export function ladder(msgs: TraceMessage[], heads: SipHead[]): Ladder {
  const real = msgs.length > 0 && msgs.every((m) => m.src && m.dst);
  let prev: number | undefined;
  const timing = (m: TraceMessage) => {
    if (m.time === undefined) return {};
    const delta = prev === undefined ? undefined : m.time - prev;
    prev = m.time;
    return { time: m.time, delta };
  };
  const cls = (h: SipHead): LadderRow["cls"] => {
    if (h.kind !== "response") return "req";
    const c = h.code ?? 0;
    return c >= 400 ? "fail" : c >= 200 ? "final" : "prov";
  };
  if (real) {
    const columns: string[] = [];
    const col = (ep: string) => {
      let k = columns.indexOf(ep);
      if (k < 0) { k = columns.length; columns.push(ep); }
      return k;
    };
    const rows = msgs.map((m, i) => {
      const from = col(m.src!), to = col(m.dst!);
      return { i, from, to, label: headLabel(heads[i]), cls: cls(heads[i]), sdp: heads[i].sdp, ...timing(m) };
    });
    return { columns, real, rows };
  }
  const left = heads.find((h) => h.kind === "request")?.viaHost;
  const rows = msgs.map((m, i) => {
    const h = heads[i];
    const fromLeft = !left || !h.viaHost || h.viaHost === left;
    const rightward = h.kind === "response" ? !fromLeft : fromLeft;
    return { i, from: rightward ? 0 : 1, to: rightward ? 1 : 0, label: headLabel(h), cls: cls(h), sdp: h.sdp, ...timing(m) };
  });
  return { columns: [left ?? "A", "other side"], real, rows };
}
