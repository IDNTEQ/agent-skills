/**
 * Packet-capture reader for the SIP parser: pcap and pcapng files, read in the browser (or a Web
 * Worker), nothing uploaded. Finds SIP in UDP datagrams and TCP streams on any port by its start
 * line, not by port number.
 *
 * - Files: pcap (either byte order, microsecond or nanosecond timestamps) and pcapng (SHB, IDB,
 *   EPB, SPB and the old PB; several sections and interfaces, each interface with its own link type
 *   and timestamp resolution).
 * - Link types: Ethernet (802.1Q / 802.1ad VLAN tags, MPLS), Linux cooked capture (SLL and SLL2),
 *   raw IPv4/IPv6, BSD null/loopback.
 * - IPv4 with fragments reassembled; IPv6 with extension headers skipped (fragments reassembled).
 * - UDP: one SIP message per datagram. TCP: each direction of a connection is put back in sequence
 *   order (retransmissions and overlaps dropped), then split into messages by Content-Length, so a
 *   segment may hold several messages and a message may span several segments.
 *
 * Not read: SIP over TLS (encrypted), WebSocket and SCTP.
 */
import { stripLogPrefix, type TraceMessage } from "./parse";

export interface CaptureStats {
  /** packet records in the file */
  packets: number;
  /** packets that carried (part of) a SIP message */
  sipPackets: number;
  sipMessages: number;
  /** packets - sipPackets */
  other: number;
  /** IP datagrams put back together from fragments */
  reassembled: number;
  /** IP datagrams whose fragments were not all in the capture */
  fragmentsMissing: number;
  /** packets cut short by the capture's snap length */
  truncated: number;
  /** TCP data the capture missed (a gap in the sequence numbers) */
  tcpGaps: number;
  /** SIP messages cut off at the end of the capture or at a TCP gap */
  incomplete: number;
  /** packets on a link type this reader does not decode, by link type */
  unsupported: Record<number, number>;
}

export interface CaptureResult {
  format: "pcap" | "pcapng";
  messages: TraceMessage[];
  stats: CaptureStats;
  /** plain notes on what was skipped or could not be read */
  notes: string[];
}

export class CaptureError extends Error {}

type Progress = (done: number, total: number) => void;

// ---------- small readers ----------

const u16be = (b: Uint8Array, o: number) => (b[o] << 8) | b[o + 1];
const u32be = (b: Uint8Array, o: number) => ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0;
const u32le = (b: Uint8Array, o: number) => (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0;
const u16le = (b: Uint8Array, o: number) => b[o] | (b[o + 1] << 8);

function ipv4Str(b: Uint8Array, o: number): string {
  return `${b[o]}.${b[o + 1]}.${b[o + 2]}.${b[o + 3]}`;
}

/** IPv6 address in RFC 5952 form (lower case, longest run of zero groups as "::"). */
export function ipv6Str(b: Uint8Array, o: number): string {
  const g: number[] = [];
  for (let i = 0; i < 8; i++) g.push(u16be(b, o + i * 2));
  let bestAt = -1, bestLen = 0;
  for (let i = 0; i < 8; ) {
    if (g[i] !== 0) { i++; continue; }
    let j = i;
    while (j < 8 && g[j] === 0) j++;
    if (j - i > bestLen && j - i >= 2) { bestAt = i; bestLen = j - i; }
    i = j;
  }
  const hex = (xs: number[]) => xs.map((x) => x.toString(16)).join(":");
  if (bestAt < 0) return hex(g);
  return `${hex(g.slice(0, bestAt))}::${hex(g.slice(bestAt + bestLen))}`;
}

const endpoint = (ip: string, port: number) => (ip.includes(":") ? `[${ip}]:${port}` : `${ip}:${port}`);

// ---------- SIP detection ----------

const TOKEN = "[-.!%*_+`'~0-9A-Za-z]+";
const REQUEST_LINE = new RegExp(String.raw`^${TOKEN} +[A-Za-z][A-Za-z0-9+.-]*:\S+ +SIP\/2\.0$`);
const STATUS_LINE = /^SIP\/2\.0 +\d{3}( |$)/;

/** The bytes from `o` up to the first line break (at most 2048 bytes) as Latin-1, or null if no line break yet. */
function firstLine(b: Uint8Array, o: number, end: number): string | null {
  const max = Math.min(end, o + 2048);
  for (let i = o; i < max; i++) {
    if (b[i] === 0x0a) {
      const stop = i > o && b[i - 1] === 0x0d ? i - 1 : i;
      let s = "";
      for (let k = o; k < stop; k++) s += String.fromCharCode(b[k]);
      return s;
    }
  }
  return null;
}

/** A SIP request line ("INVITE sip:bob@example.com SIP/2.0") or status line ("SIP/2.0 486 Busy Here"). */
export function isSipStartLine(line: string): boolean {
  return STATUS_LINE.test(line) || REQUEST_LINE.test(line);
}

const utf8 = new TextDecoder("utf-8");

// ---------- the reader ----------

interface FragEntry {
  parts: { off: number; data: Uint8Array }[];
  total: number; // payload length once the last fragment is seen, else -1
  packets: number;
}

/** A growable byte buffer with a read offset (one per TCP direction). */
class ByteBuf {
  buf = new Uint8Array(4096);
  start = 0;
  end = 0;
  get length() { return this.end - this.start; }
  push(data: Uint8Array) {
    if (this.end + data.length > this.buf.length) {
      const len = this.length;
      if (len + data.length <= this.buf.length / 2) {
        this.buf.copyWithin(0, this.start, this.end);
      } else {
        const next = new Uint8Array(Math.max(this.buf.length * 2, len + data.length + 4096));
        next.set(this.buf.subarray(this.start, this.end));
        this.buf = next;
      }
      this.start = 0;
      this.end = len;
    }
    this.buf.set(data, this.end);
    this.end += data.length;
  }
  consume(n: number) {
    this.start += n;
    if (this.start >= this.end) this.start = this.end = 0;
  }
  clear() { this.start = this.end = 0; }
}

interface TcpDir {
  src: string;
  dst: string;
  next: number | null; // next expected sequence number
  ooo: Map<number, { data: Uint8Array; time: number; w: number }>;
  buf: ByteBuf;
  /** packets with data on this direction */
  packets: number;
  /** packets whose data reached a SIP message */
  sipPackets: number;
  /** packets whose data is in the buffer and not yet in a message */
  held: number;
  messages: number;
  /** time of the last segment */
  last: number;
}

const MAX_HEAD = 64 * 1024; // a SIP header block longer than this is not SIP
const MAX_OOO = 2000; // out-of-order segments kept per direction before giving up on the gap

/** signed difference a - b of two 32-bit sequence numbers */
const seqDiff = (a: number, b: number) => (a - b) | 0;

class Reader {
  stats: CaptureStats = {
    packets: 0, sipPackets: 0, sipMessages: 0, other: 0, reassembled: 0, fragmentsMissing: 0,
    truncated: 0, tcpGaps: 0, incomplete: 0, unsupported: {},
  };
  messages: (TraceMessage & { seq: number })[] = [];
  frags = new Map<string, FragEntry>();
  tcp = new Map<string, TcpDir>();
  order = 0;

  packet(link: number, b: Uint8Array, time: number | undefined, wireLen: number) {
    this.stats.packets++;
    if (wireLen > b.length) this.stats.truncated++;
    const t = time ?? NaN;
    switch (link) {
      case 1: return this.ether(b, 12, t); // Ethernet
      case 113: return b.length >= 16 ? this.ethertype(u16be(b, 14), b, 16, t) : undefined; // Linux SLL
      case 276: return b.length >= 20 ? this.ethertype(u16be(b, 0), b, 20, t) : undefined; // Linux SLL2
      case 101: case 12: case 14: return this.rawIp(b, 0, t); // raw IP
      case 228: return this.ipv4(b, 0, t);
      case 229: return this.ipv6(b, 0, t);
      case 0: { // BSD null: address family in the capturing host's byte order
        if (b.length < 4) return;
        const fam = b[0] === 0 && b[1] === 0 ? u32be(b, 0) : u32le(b, 0);
        return this.family(fam, b, t);
      }
      case 108: return b.length >= 4 ? this.family(u32be(b, 0), b, t) : undefined; // OpenBSD loop
      default:
        this.stats.unsupported[link] = (this.stats.unsupported[link] ?? 0) + 1;
    }
  }

  family(fam: number, b: Uint8Array, t: number) {
    if (fam === 2) return this.ipv4(b, 4, t);
    if (fam === 10 || fam === 24 || fam === 28 || fam === 30) return this.ipv6(b, 4, t);
  }

  ether(b: Uint8Array, o: number, t: number) {
    if (b.length < o + 2) return;
    this.ethertype(u16be(b, o), b, o + 2, t);
  }

  ethertype(type: number, b: Uint8Array, o: number, t: number) {
    // VLAN tags (802.1Q, 802.1ad, old QinQ), possibly stacked
    while ((type === 0x8100 || type === 0x88a8 || type === 0x9100) && b.length >= o + 4) {
      type = u16be(b, o + 2);
      o += 4;
    }
    if (type === 0x8847 || type === 0x8848) { // MPLS: skip labels to the bottom of the stack
      while (b.length >= o + 4) {
        const bottom = b[o + 2] & 1;
        o += 4;
        if (bottom) return this.rawIp(b, o, t);
      }
      return;
    }
    if (type === 0x0800) return this.ipv4(b, o, t);
    if (type === 0x86dd) return this.ipv6(b, o, t);
  }

  rawIp(b: Uint8Array, o: number, t: number) {
    if (b.length <= o) return;
    const v = b[o] >> 4;
    if (v === 4) return this.ipv4(b, o, t);
    if (v === 6) return this.ipv6(b, o, t);
  }

  ipv4(b: Uint8Array, o: number, t: number) {
    if (b.length < o + 20 || b[o] >> 4 !== 4) return;
    const ihl = (b[o] & 0x0f) * 4;
    const total = u16be(b, o + 2);
    const end = total >= ihl ? Math.min(b.length, o + total) : b.length; // 0 with TCP segmentation offload
    const fr = u16be(b, o + 6);
    const more = (fr & 0x2000) !== 0;
    const fragOff = (fr & 0x1fff) * 8;
    const proto = b[o + 9];
    const src = ipv4Str(b, o + 12);
    const dst = ipv4Str(b, o + 16);
    const payload = b.subarray(o + ihl, end);
    if (more || fragOff > 0) {
      const key = `4|${src}|${dst}|${proto}|${u16be(b, o + 4)}`;
      const whole = this.fragment(key, fragOff, more, payload);
      if (whole) this.transport(proto, src, dst, whole.data, t, whole.packets);
      return;
    }
    this.transport(proto, src, dst, payload, t, 1);
  }

  ipv6(b: Uint8Array, o: number, t: number) {
    if (b.length < o + 40 || b[o] >> 4 !== 6) return;
    const plen = u16be(b, o + 4);
    let next = b[o + 6];
    const src = ipv6Str(b, o + 8);
    const dst = ipv6Str(b, o + 24);
    const end = plen ? Math.min(b.length, o + 40 + plen) : b.length;
    let p = o + 40;
    let frag: { off: number; more: boolean; id: number } | null = null;
    // extension headers: hop-by-hop, routing, destination options, fragment, authentication
    for (let guard = 0; guard < 16; guard++) {
      if (next === 0 || next === 43 || next === 60) {
        if (end < p + 2) return;
        const nh = b[p];
        p += (b[p + 1] + 1) * 8;
        next = nh;
      } else if (next === 44) {
        if (end < p + 8) return;
        const fr = u16be(b, p + 2);
        frag = { off: fr & 0xfff8, more: (fr & 1) === 1, id: u32be(b, p + 4) };
        next = b[p];
        p += 8;
      } else if (next === 51) {
        if (end < p + 2) return;
        const nh = b[p];
        p += (b[p + 1] + 2) * 4;
        next = nh;
      } else break;
    }
    if (p > end) return;
    const payload = b.subarray(p, end);
    if (frag && (frag.more || frag.off > 0)) {
      const whole = this.fragment(`6|${src}|${dst}|${frag.id}`, frag.off, frag.more, payload);
      if (whole) this.transport(next, src, dst, whole.data, t, whole.packets);
      return;
    }
    this.transport(next, src, dst, payload, t, 1);
  }

  /** Add a fragment; returns the whole payload once every fragment is in. */
  fragment(key: string, off: number, more: boolean, data: Uint8Array): { data: Uint8Array; packets: number } | null {
    let e = this.frags.get(key);
    if (!e) { e = { parts: [], total: -1, packets: 0 }; this.frags.set(key, e); }
    e.packets++;
    e.parts.push({ off, data: data.slice() });
    if (!more) e.total = off + data.length;
    if (e.total < 0) return null;
    e.parts.sort((a, z) => a.off - z.off);
    let have = 0;
    for (const p of e.parts) {
      if (p.off > have) return null;
      have = Math.max(have, p.off + p.data.length);
    }
    if (have < e.total) return null;
    const out = new Uint8Array(e.total);
    for (const p of e.parts) out.set(p.data.subarray(0, Math.max(0, Math.min(p.data.length, e.total - p.off))), p.off);
    this.frags.delete(key);
    this.stats.reassembled++;
    return { data: out, packets: e.packets };
  }

  transport(proto: number, src: string, dst: string, p: Uint8Array, t: number, w: number) {
    if (proto === 17) {
      if (p.length < 8) return;
      const ulen = u16be(p, 4);
      const data = p.subarray(8, ulen >= 8 ? Math.min(p.length, ulen) : p.length);
      this.udp(endpoint(src, u16be(p, 0)), endpoint(dst, u16be(p, 2)), data, t, w);
    } else if (proto === 6) {
      if (p.length < 20) return;
      const off = (p[12] >> 4) * 4;
      if (off < 20 || off > p.length) return;
      this.tcpSegment(endpoint(src, u16be(p, 0)), endpoint(dst, u16be(p, 2)), u32be(p, 4), p[13], p.subarray(off), t, w);
    }
  }

  udp(src: string, dst: string, data: Uint8Array, t: number, w: number) {
    let o = 0;
    while (o < data.length && (data[o] === 0x0d || data[o] === 0x0a)) o++; // keep-alive CRLFs
    if (o >= data.length) return;
    const line = firstLine(data, o, data.length);
    if (line === null || !isSipStartLine(line)) return;
    this.emit(utf8.decode(data.subarray(o)), src, dst, "UDP", t);
    this.stats.sipPackets += w;
  }

  emit(text: string, src: string, dst: string, transport: "UDP" | "TCP", time: number) {
    this.messages.push({ text, src, dst, transport, time: Number.isNaN(time) ? undefined : time, seq: this.order++ });
    this.stats.sipMessages++;
  }

  tcpSegment(src: string, dst: string, seq: number, flags: number, data: Uint8Array, t: number, w: number) {
    const key = `${src}>${dst}`;
    let d = this.tcp.get(key);
    if (!d) {
      d = { src, dst, next: null, ooo: new Map(), buf: new ByteBuf(), packets: 0, sipPackets: 0, held: 0, messages: 0, last: t };
      this.tcp.set(key, d);
    }
    d.last = t;
    const syn = (flags & 0x02) !== 0;
    if (syn) {
      d.next = (seq + 1) >>> 0;
      d.buf.clear();
      d.held = 0;
      d.ooo.clear();
      if (!data.length) return;
      seq = (seq + 1) >>> 0;
    }
    if (!data.length) return;
    d.packets += w;
    if (d.next === null) d.next = seq;
    const diff = seqDiff(seq, d.next);
    if (diff > 0) { // a gap: hold until the missing data arrives
      if (!d.ooo.has(seq)) d.ooo.set(seq, { data: data.slice(), time: t, w });
      if (d.ooo.size > MAX_OOO) this.skipGap(d);
      return;
    }
    if (-diff >= data.length) return; // retransmission of data already taken
    this.take(d, data.subarray(-diff), t, w);
    this.drainOoo(d);
  }

  take(d: TcpDir, data: Uint8Array, t: number, w: number) {
    d.buf.push(data);
    d.next = ((d.next ?? 0) + data.length) >>> 0;
    d.held += w;
    this.parseStream(d, t, false);
  }

  drainOoo(d: TcpDir) {
    for (let moved = true; moved && d.ooo.size; ) {
      moved = false;
      for (const [s, seg] of d.ooo) {
        const diff = seqDiff(s, d.next!);
        if (diff > 0) continue;
        d.ooo.delete(s);
        moved = true;
        if (-diff < seg.data.length) this.take(d, seg.data.subarray(-diff), seg.time, seg.w);
      }
    }
  }

  /** Data is missing: drop the partial message and carry on from the next segment held. */
  skipGap(d: TcpDir) {
    let first: number | null = null;
    for (const s of d.ooo.keys()) if (first === null || seqDiff(s, first) < 0) first = s;
    if (first === null) return;
    this.stats.tcpGaps++;
    if (d.buf.length) this.stats.incomplete++;
    d.buf.clear();
    d.held = 0;
    d.next = first;
    this.drainOoo(d);
  }

  /** Split complete SIP messages off the front of a TCP direction's buffer. */
  parseStream(d: TcpDir, t: number, final: boolean) {
    const buf = d.buf;
    for (;;) {
      const b = buf.buf;
      let o = buf.start;
      while (o < buf.end && (b[o] === 0x0d || b[o] === 0x0a)) o++;
      buf.consume(o - buf.start);
      if (!buf.length) { d.held = 0; return; }
      const s = buf.start, e = buf.end;
      const line = firstLine(b, s, e);
      if (line === null) {
        if (e - s > 2048) this.resync(d); else return;
        continue;
      }
      if (!isSipStartLine(line)) {
        if (!this.resync(d)) return;
        continue;
      }
      // header block end: CRLFCRLF (or LFLF from a sloppy sender)
      let he = -1;
      const lim = Math.min(e, s + MAX_HEAD);
      for (let i = s; i + 1 < lim; i++) {
        if (b[i] === 0x0a) {
          if (b[i + 1] === 0x0a) { he = i + 2; break; }
          if (b[i + 1] === 0x0d && i + 2 < lim && b[i + 2] === 0x0a) { he = i + 3; break; }
        }
      }
      if (he < 0) {
        if (e - s >= MAX_HEAD) { buf.consume(line.length + 1); continue; }
        if (final) { this.stats.incomplete++; buf.clear(); }
        return;
      }
      let head = "";
      for (let i = s; i < he; i++) head += String.fromCharCode(b[i]);
      const cl = head.split(/\r?\n/).map((l) => stripLogPrefix(l).match(/^(?:content-length|l)[ \t]*:[ \t]*(\d+)/i)).find(Boolean);
      const want = he - s + (cl ? parseInt(cl[1], 10) : 0);
      if (e - s < want) {
        if (final) { // cut off at the end of the capture: keep what there is
          this.stats.incomplete++;
          this.emit(utf8.decode(b.subarray(s, e)), d.src, d.dst, "TCP", t);
          d.sipPackets += d.held;
          d.held = 0;
          buf.clear();
        }
        return;
      }
      this.emit(utf8.decode(b.subarray(s, s + want)), d.src, d.dst, "TCP", t);
      d.messages++;
      d.sipPackets += d.held;
      d.held = 0;
      buf.consume(want);
    }
  }

  /**
   * The buffer does not start with a SIP start line (a capture that began mid-message, or not SIP):
   * skip to the next line that is one. Returns false when there is none yet.
   */
  resync(d: TcpDir): boolean {
    const buf = d.buf;
    const b = buf.buf, s = buf.start, e = buf.end;
    // every start line contains "SIP/2.0"
    for (let i = s; i + 7 <= e; i++) {
      if (b[i] !== 0x53 || b[i + 1] !== 0x49 || b[i + 2] !== 0x50 || b[i + 3] !== 0x2f || b[i + 4] !== 0x32 || b[i + 5] !== 0x2e || b[i + 6] !== 0x30) continue;
      let ls = i;
      while (ls > s && b[ls - 1] !== 0x0a) ls--;
      const line = firstLine(b, ls, e);
      if (line === null) { buf.consume(ls - s); return false; }
      if (ls > s && isSipStartLine(line)) { buf.consume(ls - s); return true; }
    }
    // no start line in the complete lines: keep only the last, unfinished line
    let nl = -1;
    for (let i = e - 1; i >= s; i--) if (b[i] === 0x0a) { nl = i; break; }
    if (nl >= 0) buf.consume(nl + 1 - s);
    if (buf.length > 2048) buf.clear();
    return false;
  }

  finish(): void {
    for (const d of this.tcp.values()) {
      while (d.ooo.size) this.skipGap(d);
      this.parseStream(d, d.last, true);
      this.stats.sipPackets += d.sipPackets;
    }
    this.stats.fragmentsMissing = this.frags.size;
    this.stats.other = this.stats.packets - this.stats.sipPackets;
    this.messages.sort((a, z) => (a.time ?? 0) - (z.time ?? 0) || a.seq - z.seq);
  }

}

// ---------- file formats ----------

function readPcap(b: Uint8Array, r: Reader, progress?: Progress): void {
  const magicLe = u32le(b, 0);
  const le = magicLe === 0xa1b2c3d4 || magicLe === 0xa1b23c4d;
  const nano = magicLe === 0xa1b23c4d || magicLe === 0x4d3cb2a1;
  const u32 = le ? u32le : u32be;
  if (b.length < 24) throw new CaptureError("The pcap file header is cut short.");
  const link = u32(b, 20) & 0x0fffffff;
  let o = 24;
  let nextTick = 0;
  while (o + 16 <= b.length) {
    const sec = u32(b, o), frac = u32(b, o + 4), incl = u32(b, o + 8), orig = u32(b, o + 12);
    if (o + 16 + incl > b.length) { r.stats.truncated++; break; }
    const time = sec * 1000 + (nano ? frac / 1e6 : frac / 1e3);
    r.packet(link, b.subarray(o + 16, o + 16 + incl), time, orig);
    o += 16 + incl;
    if (progress && o >= nextTick) { progress(o, b.length); nextTick = o + (1 << 20); }
  }
}

interface Iface { link: number; perSec: number; offsetSec: number }

function readPcapng(b: Uint8Array, r: Reader, notes: string[], progress?: Progress): void {
  let o = 0;
  let le = true;
  let ifaces: Iface[] = [];
  let nextTick = 0;
  const u32 = (x: number) => (le ? u32le(b, x) : u32be(b, x));
  const u16 = (x: number) => (le ? u16le(b, x) : u16be(b, x));
  while (o + 12 <= b.length) {
    let type = u32(o);
    if (type === 0x0a0d0d0a) {
      const bom = u32le(b, o + 8);
      if (bom === 0x1a2b3c4d) le = true;
      else if (bom === 0x4d3c2b1a) le = false;
      else throw new CaptureError("The pcapng section header has an unknown byte-order magic.");
      type = 0x0a0d0d0a;
      ifaces = [];
    }
    const len = u32(o + 4);
    if (len < 12 || len % 4 !== 0 || o + len > b.length) {
      notes.push("The capture ends in the middle of a block; the packets before it are read.");
      break;
    }
    if (type === 1) { // Interface Description Block
      const iface: Iface = { link: u16(o + 8), perSec: 1e6, offsetSec: 0 };
      let p = o + 16;
      while (p + 4 <= o + len - 4) {
        const code = u16(p), olen = u16(p + 2);
        if (code === 0) break;
        if (code === 9 && olen >= 1) {
          const v = b[p + 4];
          iface.perSec = v & 0x80 ? 2 ** (v & 0x7f) : 10 ** v;
        } else if (code === 14 && olen >= 8) {
          const hi = u32(p + 4 + (le ? 4 : 0)), lo = u32(p + 4 + (le ? 0 : 4));
          iface.offsetSec = (hi | 0) * 4294967296 + lo;
        }
        p += 4 + ((olen + 3) & ~3);
      }
      ifaces.push(iface);
    } else if (type === 6 || type === 2) { // Enhanced Packet Block, old Packet Block
      const id = type === 6 ? u32(o + 8) : u16(o + 8);
      const hi = u32(o + 12), lo = u32(o + 16), cap = u32(o + 20), orig = u32(o + 24);
      const iface = ifaces[id];
      if (iface && o + 28 + cap <= o + len) {
        const time = ((hi * 4294967296 + lo) / iface.perSec + iface.offsetSec) * 1000;
        r.packet(iface.link, b.subarray(o + 28, o + 28 + cap), time, orig);
      } else r.stats.packets++;
    } else if (type === 3) { // Simple Packet Block: interface 0, no timestamp
      const orig = u32(o + 8);
      const cap = Math.min(orig, len - 16);
      const iface = ifaces[0];
      if (iface) r.packet(iface.link, b.subarray(o + 12, o + 12 + cap), undefined, orig);
      else r.stats.packets++;
    }
    o += len;
    if (progress && o >= nextTick) { progress(o, b.length); nextTick = o + (1 << 20); }
  }
}

const LINK_NAMES: Record<number, string> = { 105: "802.11", 127: "802.11 radiotap", 9: "PPP", 50: "PPP", 187: "Bluetooth", 147: "user-defined" };

/** Read a pcap or pcapng file and return the SIP messages in it, in capture order. */
export function readCapture(data: Uint8Array, progress?: Progress): CaptureResult {
  if (data.length < 12) throw new CaptureError("The file is too short to be a capture.");
  const r = new Reader();
  const notes: string[] = [];
  const m = u32le(data, 0);
  let format: CaptureResult["format"];
  if (m === 0x0a0d0d0a) {
    format = "pcapng";
    readPcapng(data, r, notes, progress);
  } else if (m === 0xa1b2c3d4 || m === 0xd4c3b2a1 || m === 0xa1b23c4d || m === 0x4d3cb2a1) {
    format = "pcap";
    readPcap(data, r, progress);
  } else {
    throw new CaptureError("This is not a pcap or pcapng file. Save the capture from Wireshark or tcpdump as .pcap or .pcapng.");
  }
  r.finish();
  const s = r.stats;
  for (const [link, n] of Object.entries(s.unsupported)) {
    notes.push(`${n} packet${n === 1 ? "" : "s"} on link type ${link}${LINK_NAMES[+link] ? ` (${LINK_NAMES[+link]})` : ""} not decoded.`);
  }
  if (s.fragmentsMissing) notes.push(`${s.fragmentsMissing} IP datagram${s.fragmentsMissing === 1 ? "" : "s"} with fragments missing from the capture; not read.`);
  if (s.tcpGaps) notes.push(`${s.tcpGaps} gap${s.tcpGaps === 1 ? "" : "s"} in TCP data the capture missed; the message cut by each gap is dropped.`);
  if (s.incomplete) notes.push(`${s.incomplete} SIP message${s.incomplete === 1 ? " was" : "s were"} cut off (end of capture or a TCP gap).`);
  if (s.truncated) notes.push(`${s.truncated} packet${s.truncated === 1 ? " was" : "s were"} cut short by the capture's snap length.`);
  return { format, messages: r.messages.map(({ seq: _seq, ...rest }) => rest), stats: s, notes };
}
