/**
 * SDP parser (RFC 4566) with WebRTC-flavoured attribute typing.
 *
 * Builds each media section's codec list from the payload types on its m=
 * line, in that order: an rtpmap gives the codec, otherwise the static
 * assignment from RFC 3551 is used. Surfaces direction (including the
 * session-level default), ICE candidate types, DTLS fingerprint + setup role,
 * SDES crypto lines, and rejected m-lines (port 0). Usable standalone (paste
 * bare SDP) or from the SIP analyzer.
 */

export interface SdpCodec {
  payload: number;
  encoding?: string;
  clockRate?: number;
  channels?: number;
  fmtp?: string;
  /** True when the codec comes from the RFC 3551 static table, not an rtpmap. */
  static?: boolean;
}

export interface SdpMedia {
  type: string; // audio/video/application
  port: number;
  /** Number of ports from `m=<media> <port>/<count>`, when given. */
  portCount?: number;
  protocol: string;
  formats: string[];
  codecs: SdpCodec[];
  /** Effective direction: the media-level attribute, else the session-level one. */
  direction?: string; // sendrecv/sendonly/recvonly/inactive
  /** True when `direction` was taken from the session level. */
  directionInherited?: boolean;
  connection?: string;
  attributes: { name: string; value: string }[];
  iceCandidates: { type: string; raw: string }[];
  dtlsFingerprint?: string;
  setupRole?: string;
  crypto: string[];
  rejected: boolean;
}

export interface SdpSession {
  version?: string;
  origin?: string;
  sessionName?: string;
  connection?: string;
  bandwidth: string[];
  media: SdpMedia[];
  direction?: string;
  dtlsFingerprint?: string;
  setupRole?: string;
  /** Session-level attributes not given a field of their own. */
  attributes: { name: string; value: string }[];
  errors: string[];
  notes: string[];
}

/**
 * Static RTP payload types, RFC 3551 §6 Tables 4 and 5. Types marked reserved
 * or unassigned there are left out. PT 14 (MPA) lists no channel count.
 */
export const STATIC_PAYLOAD_TYPES: Record<number, { encoding: string; clockRate: number; channels?: number }> = {
  0: { encoding: "PCMU", clockRate: 8000, channels: 1 },
  3: { encoding: "GSM", clockRate: 8000, channels: 1 },
  4: { encoding: "G723", clockRate: 8000, channels: 1 },
  5: { encoding: "DVI4", clockRate: 8000, channels: 1 },
  6: { encoding: "DVI4", clockRate: 16000, channels: 1 },
  7: { encoding: "LPC", clockRate: 8000, channels: 1 },
  8: { encoding: "PCMA", clockRate: 8000, channels: 1 },
  9: { encoding: "G722", clockRate: 8000, channels: 1 },
  10: { encoding: "L16", clockRate: 44100, channels: 2 },
  11: { encoding: "L16", clockRate: 44100, channels: 1 },
  12: { encoding: "QCELP", clockRate: 8000, channels: 1 },
  13: { encoding: "CN", clockRate: 8000, channels: 1 },
  14: { encoding: "MPA", clockRate: 90000 },
  15: { encoding: "G728", clockRate: 8000, channels: 1 },
  16: { encoding: "DVI4", clockRate: 11025, channels: 1 },
  17: { encoding: "DVI4", clockRate: 22050, channels: 1 },
  18: { encoding: "G729", clockRate: 8000, channels: 1 },
  25: { encoding: "CelB", clockRate: 90000 },
  26: { encoding: "JPEG", clockRate: 90000 },
  28: { encoding: "nv", clockRate: 90000 },
  31: { encoding: "H261", clockRate: 90000 },
  32: { encoding: "MPV", clockRate: 90000 },
  33: { encoding: "MP2T", clockRate: 90000 },
  34: { encoding: "H263", clockRate: 90000 },
};

interface MediaScratch {
  rtpmap: Map<number, Partial<SdpCodec>>;
  fmtp: Map<number, string>;
  ownDirection?: string;
}

export function parseSdp(input: string): SdpSession {
  const session: SdpSession = {
    bandwidth: [],
    media: [],
    attributes: [],
    errors: [],
    notes: [],
  };
  const lines = input.replace(/\r\n/g, "\n").replace(/\r/g, "\n").split("\n");
  let current: SdpMedia | null = null;
  const scratch = new Map<SdpMedia, MediaScratch>();

  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line) continue;
    const eq = line.indexOf("=");
    if (eq !== 1) continue; // SDP lines are single-char type + "="
    const type = line[0];
    const val = line.slice(2);

    switch (type) {
      case "v":
        session.version = val;
        break;
      case "o":
        session.origin = val;
        break;
      case "s":
        session.sessionName = val;
        break;
      case "c":
        if (current) current.connection = val;
        else session.connection = val;
        break;
      case "b":
        session.bandwidth.push(val);
        break;
      case "m": {
        // m=<media> <port>[/<number of ports>] <proto> <fmt> ...
        const parts = val.split(/\s+/);
        const [portText, countText] = (parts[1] ?? "").split("/");
        const port = parseInt(portText, 10);
        current = {
          type: parts[0],
          port,
          portCount: countText !== undefined && /^\d+$/.test(countText) ? parseInt(countText, 10) : undefined,
          protocol: parts[2] ?? "",
          formats: parts.slice(3),
          codecs: [],
          attributes: [],
          iceCandidates: [],
          crypto: [],
          rejected: port === 0,
        };
        if (Number.isNaN(port)) session.errors.push(`m=${parts[0]} line has no valid port ("${parts[1] ?? ""}").`);
        scratch.set(current, { rtpmap: new Map(), fmtp: new Map() });
        session.media.push(current);
        break;
      }
      case "a": {
        handleAttribute(val, current, session, current ? scratch.get(current)! : null);
        break;
      }
    }
  }

  for (const m of session.media) {
    const sc = scratch.get(m)!;
    buildCodecs(m, sc, session);

    // Session-level values are the default for every media section.
    m.direction = sc.ownDirection ?? session.direction;
    m.directionInherited = sc.ownDirection === undefined && session.direction !== undefined ? true : undefined;
    m.dtlsFingerprint ??= session.dtlsFingerprint;
    m.setupRole ??= session.setupRole;

    if (m.rejected) session.notes.push(`m=${m.type} line rejected (port 0).`);
    if (m.direction === "sendonly" || m.direction === "inactive") {
      session.notes.push(
        `Media "${m.type}" direction is ${m.direction}${m.directionInherited ? " (session-level)" : ""}: the usual way to put a call on hold (RFC 3264 §8.4), though one-way or paused media can also be intended.`,
      );
    }
    const address = (m.connection ?? session.connection ?? "").trim().split(/\s+/)[2];
    // With ICE (WebRTC), c=0.0.0.0 is only a placeholder, not a hold signal.
    const usesIce =
      m.iceCandidates.length > 0 || [...m.attributes, ...session.attributes].some((a) => a.name.startsWith("ice-"));
    if (address === "0.0.0.0" && !usesIce && !m.rejected) {
      session.notes.push(
        `Media "${m.type}" connection address is 0.0.0.0, the older (RFC 2543) way to signal hold; RFC 3264 recommends a direction attribute instead.`,
      );
    }
  }
  if (session.media.length === 0) session.errors.push("No m= media lines found.");
  return session;
}

/** RTP-based transport: static payload types and rtpmap only apply to these. */
function isRtp(protocol: string): boolean {
  return /(^|\/)RTP\//i.test(protocol);
}

function buildCodecs(m: SdpMedia, sc: MediaScratch, session: SdpSession): void {
  if (!isRtp(m.protocol)) return;
  const listed = new Set<number>();
  for (const fmt of m.formats) {
    if (!/^\d+$/.test(fmt)) continue;
    const payload = parseInt(fmt, 10);
    if (listed.has(payload)) continue;
    listed.add(payload);
    const codec: SdpCodec = { payload };
    const mapped = sc.rtpmap.get(payload);
    const fixed = STATIC_PAYLOAD_TYPES[payload];
    if (mapped) Object.assign(codec, mapped);
    else if (fixed) Object.assign(codec, fixed, { static: true });
    const fmtp = sc.fmtp.get(payload);
    if (fmtp !== undefined) codec.fmtp = fmtp;
    m.codecs.push(codec);
    if (!mapped && !fixed) {
      session.notes.push(
        `Media "${m.type}": payload type ${payload} has no a=rtpmap line and no static assignment in RFC 3551, so its codec is unknown.`,
      );
    }
  }
  const stray = [...new Set([...sc.rtpmap.keys(), ...sc.fmtp.keys()])].filter((pt) => !listed.has(pt));
  for (const pt of stray) {
    const enc = sc.rtpmap.get(pt)?.encoding;
    session.notes.push(
      `Media "${m.type}": payload type ${pt}${enc ? ` (${enc})` : ""} has an rtpmap/fmtp line but is not on the m= line, so it is not offered.`,
    );
  }
}

function handleAttribute(val: string, media: SdpMedia | null, session: SdpSession, sc: MediaScratch | null): void {
  const colon = val.indexOf(":");
  const name = colon >= 0 ? val.slice(0, colon) : val;
  const value = colon >= 0 ? val.slice(colon + 1) : "";

  if (["sendrecv", "sendonly", "recvonly", "inactive"].includes(name)) {
    if (sc) sc.ownDirection = name;
    else session.direction = name;
    return;
  }

  if (!media || !sc) {
    // Session level: fingerprint and setup apply to every media section.
    if (name === "fingerprint") session.dtlsFingerprint = value;
    else if (name === "setup") session.setupRole = value;
    else session.attributes.push({ name, value });
    return;
  }

  switch (name) {
    case "rtpmap": {
      const m = value.match(/^(\d+)\s+([^/\s]+)\/(\d+)(?:\/(\d+))?/);
      if (m) {
        sc.rtpmap.set(parseInt(m[1], 10), {
          encoding: m[2],
          clockRate: parseInt(m[3], 10),
          channels: m[4] ? parseInt(m[4], 10) : undefined,
        });
      }
      break;
    }
    case "fmtp": {
      const m = value.match(/^(\d+)\s+(.*)$/);
      if (m) sc.fmtp.set(parseInt(m[1], 10), m[2]);
      break;
    }
    case "candidate":
      media.iceCandidates.push({ type: candidateType(value), raw: value });
      break;
    case "fingerprint":
      media.dtlsFingerprint = value;
      break;
    case "setup":
      media.setupRole = value;
      break;
    case "crypto":
      media.crypto.push(value);
      break;
    default:
      media.attributes.push({ name, value });
  }
}

function candidateType(value: string): string {
  const m = value.match(/typ\s+(\w+)/);
  return m ? m[1] : "unknown";
}

/** Codec identity for matching: name (case-insensitive), clock rate, channels (default 1). */
export function codecKey(c: SdpCodec): string | null {
  if (!c.encoding || !c.clockRate) return null;
  return `${c.encoding.toLowerCase()}/${c.clockRate}/${c.channels ?? 1}`;
}

/** Answer directions allowed for each offered direction (RFC 3264 §6.1). */
export const ANSWER_DIRECTIONS: Record<string, string[]> = {
  sendrecv: ["sendrecv", "sendonly", "recvonly", "inactive"],
  sendonly: ["recvonly", "inactive"],
  recvonly: ["sendonly", "inactive"],
  inactive: ["inactive"],
};

/**
 * Compare an SDP offer with its answer per RFC 3264 §6: the answer must have
 * the same number of m-lines in the same order and of the same media type, a
 * stream rejected in the offer (port 0) stays rejected, the answered direction
 * must fit the offered one, and each accepted stream needs a codec in common.
 * Codecs match on name, clock rate and channel count, so L16/8000 and
 * L16/16000 differ; static payload types (e.g. 0 = PCMU) count even without an
 * rtpmap line.
 */
export function diffOfferAnswer(offer: SdpSession, answer: SdpSession): string[] {
  const notes: string[] = [];
  if (offer.media.length !== answer.media.length) {
    notes.push(
      `The offer has ${offer.media.length} m-line(s) and the answer ${answer.media.length}. RFC 3264 §6 requires the same number, in the same order.`,
    );
  }
  const n = Math.min(offer.media.length, answer.media.length);
  // Name streams by type, and by position when a type appears more than once.
  const sameType = (t: string) => offer.media.filter((m) => m.type === t).length > 1;
  for (let i = 0; i < n; i++) {
    const o = offer.media[i];
    const a = answer.media[i];
    const name = sameType(o.type) ? `${o.type} stream (m-line ${i + 1})` : `${o.type} stream`;
    if (o.type !== a.type) {
      notes.push(`m-line ${i + 1} is ${o.type} in the offer but ${a.type} in the answer (RFC 3264 §6).`);
      continue;
    }
    if (o.rejected) {
      if (!a.rejected) notes.push(`The offer has the ${name} at port 0, so the answer must also use port 0 (RFC 3264 §6).`);
      continue;
    }
    if (a.rejected) {
      notes.push(`The answer rejects the ${name} (port 0).`);
      continue;
    }
    const od = o.direction ?? "sendrecv";
    const ad = a.direction ?? "sendrecv";
    if (ANSWER_DIRECTIONS[od] && !ANSWER_DIRECTIONS[od].includes(ad)) {
      notes.push(`The offer's ${name} is ${od}, so the answer may only be ${ANSWER_DIRECTIONS[od].join(" or ")}, not ${ad} (RFC 3264 §6.1).`);
    } else if (ad === "inactive" || (od !== ad && od === "sendrecv")) {
      notes.push(`The ${name} is answered ${ad}: media flows ${ad === "inactive" ? "in neither direction" : ad === "sendonly" ? "only from the answerer" : "only from the offerer"}.`);
    }
    const label = new Map<string, string>();
    for (const c of o.codecs) {
      const k = codecKey(c);
      if (k) label.set(k, `${c.encoding}/${c.clockRate}${(c.channels ?? 1) > 1 ? "/" + c.channels : ""}`);
    }
    const aSet = new Set(a.codecs.map(codecKey));
    const common = [...label.keys()].filter((k) => aSet.has(k));
    const kind = sameType(o.type) ? `${o.type} (m-line ${i + 1})` : o.type;
    if (common.length === 0) {
      notes.push(`No common ${kind} codec between offer and answer. Expect 488 Not Acceptable Here.`);
    } else {
      notes.push(`Common ${kind} codecs: ${common.map((k) => label.get(k)).join(", ")}.`);
    }
  }
  return notes;
}
