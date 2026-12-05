/**
 * SDP offer/answer check (RFC 3264 §6), per m-line: accepted or rejected, the codecs in common and
 * their payload-type numbers on each side, what the direction attributes leave flowing each way,
 * the connection addresses, and the mismatches that end in 488 Not Acceptable Here, no media or
 * one-way audio. Built on the SDP parser (sdp.ts); the SIP parser's offer/answer notes
 * (diffOfferAnswer) use the same codec matching and direction rules.
 */
import { parseSdp, codecKey, ANSWER_DIRECTIONS, type SdpCodec, type SdpMedia, type SdpSession } from "./sdp";
import { parseSip, splitSipMessages, getHeader, type SipMessage } from "./parse";
import { PRIVATE_IP } from "./lint";

export type OaLevel = "error" | "warn" | "info";
export interface OaIssue { level: OaLevel; text: string }

export interface OaSide {
  port: number;
  proto: string;
  /** Connection address of the stream (media-level c=, else session-level). */
  address?: string;
  /** IP4 or IP6. */
  addrType?: string;
  direction: string;
  /** Where the direction comes from: the m-line, the session, or the sendrecv default. */
  directionFrom: "media" | "session" | "default";
  codecs: SdpCodec[];
  rejected: boolean;
}

/** One codec both sides list, with its payload type in each. */
export interface PtMap { codec: string; offerPt: number; answerPt: number }

export interface OaLine {
  /** 1-based m-line number. */
  n: number;
  type: string;
  offer: OaSide;
  answer?: OaSide;
  status: "accepted" | "rejected" | "rejected-in-offer" | "no-answer" | "type-mismatch";
  common: PtMap[];
  /** Offered codecs the answer leaves out. */
  offerOnly: string[];
  /** Codecs in the answer that the offer did not list (allowed, but not usable now). */
  answerOnly: string[];
  /** Media each way once the answer applies: offerer to answerer, answerer to offerer. */
  flow?: { toAnswerer: boolean; toOfferer: boolean };
  /** The codec each side sends: the offerer the answer's first common one, the answerer the offer's. */
  sends?: { offerer?: string; answerer?: string };
  issues: OaIssue[];
}

export interface OaResult {
  lines: OaLine[];
  /** Issues that concern the whole exchange (m-line count). */
  issues: OaIssue[];
  summary: { level: "ok" | "warn" | "error"; text: string };
}

/** Codecs that carry no voice or video of their own: never "the" codec of a stream when another is common. */
const AUXILIARY = new Set(["telephone-event", "cn", "red", "ulpfec", "flexfec", "rtx"]);

const codecLabel = (c: SdpCodec) =>
  c.encoding ? `${c.encoding}/${c.clockRate ?? "?"}${(c.channels ?? 1) > 1 ? "/" + c.channels : ""}` : `PT ${c.payload}`;

function side(m: SdpMedia, s: SdpSession): OaSide {
  const c = (m.connection ?? s.connection ?? "").trim().split(/\s+/);
  return {
    port: m.port,
    proto: m.protocol,
    address: c[2]?.split("/")[0],
    addrType: c[1]?.toUpperCase(),
    direction: m.direction ?? "sendrecv",
    directionFrom: m.direction === undefined ? "default" : m.directionInherited ? "session" : "media",
    codecs: m.codecs,
    rejected: m.rejected,
  };
}

const isAux = (codec: string) => AUXILIARY.has(codec.split("/")[0].toLowerCase());

/**
 * An accepted RTP stream carries media when a codec is in common; telephone-event or CN alone only
 * counts when that is all the offer had (a separate DTMF stream, RFC 4317 §2.4).
 */
function usable(l: OaLine, om: SdpMedia): boolean {
  if (!/(^|\/)RTP\//i.test(om.protocol)) return true;
  const offeredMain = om.codecs.some((c) => c.encoding && !isAux(c.encoding));
  return offeredMain ? l.common.some((p) => !isAux(p.codec)) : l.common.length > 0;
}

const sends = (d: string) => d === "sendrecv" || d === "sendonly";
const receives = (d: string) => d === "sendrecv" || d === "recvonly";
const usesIce = (m: SdpMedia, s: SdpSession) =>
  m.iceCandidates.length > 0 || [...m.attributes, ...s.attributes].some((a) => a.name.startsWith("ice-"));

export function checkOfferAnswer(offer: SdpSession, answer: SdpSession): OaResult {
  const issues: OaIssue[] = [];
  if (answer.media.length !== offer.media.length) {
    issues.push({
      level: "error",
      text: `The offer has ${offer.media.length} m-line(s) and the answer ${answer.media.length}. RFC 3264 §6: one m-line in the answer for each in the offer, in the same order.`,
    });
  }
  const lines = offer.media.map((om, i) => checkLine(i, om, offer, answer.media[i], answer));
  return { lines, issues, summary: summarise(lines, issues, offer) };
}

function checkLine(i: number, om: SdpMedia, offer: SdpSession, am: SdpMedia | undefined, answer: SdpSession): OaLine {
  const line: OaLine = {
    n: i + 1, type: om.type, offer: side(om, offer), status: "accepted", common: [], offerOnly: [], answerOnly: [], issues: [],
  };
  const add = (level: OaLevel, text: string) => line.issues.push({ level, text });
  if (!am) {
    line.status = "no-answer";
    add("error", "The answer has no m-line for this stream (RFC 3264 §6).");
    return line;
  }
  line.answer = side(am, answer);
  if (am.type !== om.type) {
    line.status = "type-mismatch";
    add("error", `The answer has m=${am.type} here; the media type must match the offer's (RFC 3264 §6.1).`);
    return line;
  }
  if (om.rejected) {
    line.status = "rejected-in-offer";
    if (!am.rejected) add("error", "The offer has this stream at port 0, so the answer must also use port 0 (RFC 3264 §6).");
    return line;
  }
  if (am.rejected) {
    line.status = "rejected";
    add("info", "The answerer declined this stream (port 0).");
    return line;
  }

  // Codecs in common, matched on name, clock rate and channels.
  const aByKey = new Map<string, SdpCodec>();
  for (const c of am.codecs) { const k = codecKey(c); if (k && !aByKey.has(k)) aByKey.set(k, c); }
  const oKeys = new Set<string>();
  for (const c of om.codecs) {
    const k = codecKey(c);
    if (!k || oKeys.has(k)) continue;
    oKeys.add(k);
    const a = aByKey.get(k);
    if (a) line.common.push({ codec: codecLabel(c), offerPt: c.payload, answerPt: a.payload });
    else line.offerOnly.push(codecLabel(c));
  }
  for (const c of am.codecs) {
    const k = codecKey(c);
    if (!k || !oKeys.has(k)) line.answerOnly.push(codecLabel(c));
    if (!c.encoding) add("warn", `Payload type ${c.payload} in the answer has no a=rtpmap line and no static assignment; the answer must map every dynamic payload type (RFC 3264 §6.1).`);
  }

  if (line.offer.proto.toUpperCase() !== line.answer.proto.toUpperCase()) {
    add("error", `Transport differs: the offer uses ${line.offer.proto}, the answer ${line.answer.proto}. The answer must use the offered transport; expect 488 Not Acceptable Here or no media.`);
  }

  if (!usable(line, om)) {
    const aux = line.common.map((p) => p.codec.split("/")[0]);
    add("error", `No codec in common${aux.length ? ` apart from ${aux.join(" and ")}` : ""}. The answerer should have rejected the stream (port 0), or the whole offer with 488 Not Acceptable Here.`);
  }

  // Direction (RFC 3264 §6.1) and what actually flows.
  const od = line.offer.direction, ad = line.answer.direction;
  const allowed = ANSWER_DIRECTIONS[od];
  if (allowed && !allowed.includes(ad)) {
    add("error", `The offer is ${od}, so the answer may only be ${allowed.join(" or ")}, not ${ad} (RFC 3264 §6.1).`);
  }
  const holeAtAnswerer = line.answer.address === "0.0.0.0" || line.answer.address === "::";
  const holeAtOfferer = line.offer.address === "0.0.0.0" || line.offer.address === "::";
  line.flow = {
    toAnswerer: sends(od) && receives(ad) && !holeAtAnswerer,
    toOfferer: sends(ad) && receives(od) && !holeAtOfferer,
  };
  if (holeAtOfferer && sends(ad) && receives(od)) add("warn", "The offer's address is 0.0.0.0: the answerer has nowhere to send media (the old RFC 2543 hold).");
  if (holeAtAnswerer && sends(od) && receives(ad)) add("warn", "The answer's address is 0.0.0.0: the offerer has nowhere to send media (the old RFC 2543 hold).");

  const pick = (list: PtMap[]) => (list.find((p) => !isAux(p.codec)) ?? list[0])?.codec;
  if (line.common.length) {
    const inAnswerOrder = [...line.common].sort((x, y) => am.codecs.findIndex((c) => c.payload === x.answerPt) - am.codecs.findIndex((c) => c.payload === y.answerPt));
    line.sends = {
      offerer: line.flow.toAnswerer ? pick(inAnswerOrder) : undefined,
      answerer: line.flow.toOfferer ? pick(line.common) : undefined,
    };
  }

  // Payload types renumbered between offer and answer: allowed, but a frequent DTMF failure.
  const renumbered = line.common.filter((p) => p.offerPt !== p.answerPt);
  if (renumbered.length) {
    const dtmf = renumbered.some((p) => /^telephone-event\//i.test(p.codec));
    add("info", `Payload type renumbered: ${renumbered.map((p) => `${p.codec} ${p.offerPt} → ${p.answerPt}`).join(", ")}. Allowed (each side sends with the number the other side listed), though RFC 3264 §6.1 says the answer SHOULD keep the offer's numbers.${dtmf ? " Endpoints that ignore the remapping send DTMF events with the wrong number." : ""}`);
  }
  if (line.offerOnly.some((c) => /^telephone-event\//i.test(c)) && !line.common.some((p) => /^telephone-event\//i.test(p.codec))) {
    add("info", "telephone-event was offered but not answered: no RFC 4733 DTMF events on this stream; DTMF has to go in-band or in SIP INFO.");
  }
  for (const p of line.common) {
    const o = om.codecs.find((c) => c.payload === p.offerPt)?.fmtp;
    const a = am.codecs.find((c) => c.payload === p.answerPt)?.fmtp;
    if (o !== undefined && a !== undefined && o.replace(/\s/g, "") !== a.replace(/\s/g, "")) {
      add("info", `${p.codec} fmtp differs: offer "${o}", answer "${a}". For codecs whose fmtp selects a mode (such as iLBC mode or AMR), both sides must agree.`);
    }
  }

  // Addresses.
  if (line.offer.addrType && line.answer.addrType && line.offer.addrType !== line.answer.addrType && !usesIce(om, offer)) {
    add("warn", `The offer's address is ${line.offer.addrType} and the answer's ${line.answer.addrType}: without ICE or a dual-stack media relay, no media flows.`);
  }
  const priv = [
    PRIVATE_IP.test(line.offer.address ?? "") && !usesIce(om, offer) ? `offer (${line.offer.address})` : "",
    PRIVATE_IP.test(line.answer.address ?? "") && !usesIce(am, answer) ? `answer (${line.answer.address})` : "",
  ].filter(Boolean);
  if (priv.length) {
    add("warn", `Private or CGNAT address in the ${priv.join(" and the ")}, with no ICE. Across NAT this is the usual cause of one-way or no audio, unless an SBC or media relay rewrites it.`);
  }

  // SRTP keys.
  if (/SAVP/i.test(om.protocol)) {
    if (om.crypto.length > 0 && am.crypto.length === 0 && !am.dtlsFingerprint) add("error", "The offer carries SDES keys (a=crypto) and the answer none: SRTP cannot start.");
    if (om.dtlsFingerprint && !am.dtlsFingerprint && am.crypto.length === 0) add("error", "The offer uses DTLS-SRTP (a=fingerprint) and the answer has no fingerprint: SRTP cannot start.");
    if (om.dtlsFingerprint && am.dtlsFingerprint) {
      const o = om.setupRole ?? "actpass", a = am.setupRole;
      if (a === "actpass") add("warn", "The answer has a=setup:actpass; the answerer must pick active or passive (RFC 5763 §5).");
      else if (a && o !== "actpass" && o === a) add("error", `Both sides are a=setup:${a}: nobody starts (or both start) the DTLS handshake.`);
    }
  }
  return line;
}

const flowText = (l: OaLine) => {
  if (!l.flow) return "";
  if (l.flow.toAnswerer && l.flow.toOfferer) return "both ways";
  if (l.flow.toAnswerer) return "offerer to answerer only";
  if (l.flow.toOfferer) return "answerer to offerer only";
  return "no media either way";
};

function summarise(lines: OaLine[], issues: OaIssue[], offer: SdpSession): OaResult["summary"] {
  if (offer.media.length === 0) return { level: "ok", text: "The offer has no m-lines: a session without media (used in third-party call control)." };
  const all = [...issues, ...lines.flatMap((l) => l.issues)];
  const live = lines.filter((l, i) => l.status === "accepted" && usable(l, offer.media[i]));
  if (live.length === 0) return { level: "error", text: "No stream is usable: every m-line is rejected or has no codec in common. The session fails (488 Not Acceptable Here)." };
  const parts = live.map((l) => {
    const codec = l.sends?.answerer ?? l.sends?.offerer ?? l.common[0]?.codec ?? l.offer.proto;
    return `${l.type} ${codec}, ${flowText(l)}`;
  });
  const errors = all.filter((i) => i.level === "error").length;
  const warns = all.filter((i) => i.level === "warn").length;
  if (errors) return { level: "error", text: `${errors} problem${errors > 1 ? "s" : ""} in the answer (RFC 3264). Streams: ${parts.join("; ")}.` };
  if (warns) return { level: "warn", text: `Valid answer, with ${warns} warning${warns > 1 ? "s" : ""}. Streams: ${parts.join("; ")}.` };
  return { level: "ok", text: `Valid answer. Streams: ${parts.join("; ")}.` };
}

// ---------- reading offers and answers from pasted text ----------

const SDP_LINE = /(^|\n)\s*m=/;

/** The SDP in a message body: the body itself, or the application/sdp part of a multipart body. */
export function sdpOfBody(body: string): string | null {
  if (!SDP_LINE.test(body)) return null;
  const start = body.search(/(^|\n)v=0/);
  if (start < 0) return body;
  const from = body.slice(start).replace(/^\n/, "");
  const end = from.search(/\n--\S/);
  return end >= 0 ? from.slice(0, end + 1) : from;
}

export const hasSdp = (m: SipMessage) => sdpOfBody(m.body) !== null;

/**
 * The offer and its answer in a call flow: the first message with SDP is the offer; the next message
 * with SDP in the same call (same Call-ID, when both have one) is the answer. Covers early offer
 * (INVITE / 200) and late offer (200 / ACK).
 */
export function pairOfferAnswer(msgs: SipMessage[]): { offer: number; answer: number } | null {
  const offer = msgs.findIndex(hasSdp);
  if (offer < 0) return null;
  const callId = getHeader(msgs[offer], "Call-ID");
  const answer = msgs.findIndex((m, i) => {
    if (i <= offer || !hasSdp(m)) return false;
    const id = getHeader(m, "Call-ID");
    return !callId || !id || id === callId;
  });
  return answer < 0 ? null : { offer, answer };
}

/** One SDP found in a paste, and where it came from ("INVITE", "200 OK", or "SDP"). */
export interface SdpSource { sdp: string; from: string }

const msgLabel = (m: SipMessage) =>
  m.type === "request" ? m.method ?? "request" : `${m.statusCode} ${m.reasonPhrase ?? ""}`.trim();

function messagesOf(text: string): SipMessage[] {
  return splitSipMessages(text).map((t) => parseSip(t)).filter((m) => m.type !== "unknown");
}

/** Every SDP in a paste: the bodies of whole SIP messages, or the paste itself when it is bare SDP. */
export function sdpsIn(text: string): SdpSource[] {
  const msgs = messagesOf(text);
  if (msgs.length) return msgs.filter(hasSdp).map((m) => ({ sdp: sdpOfBody(m.body)!, from: msgLabel(m) }));
  const t = text.replace(/\r\n?/g, "\n");
  const start = t.search(/(^|\n)\s*v=/);
  if (start < 0 && !SDP_LINE.test(t)) return [];
  return [{ sdp: start >= 0 ? t.slice(start).replace(/^\n/, "") : t, from: "SDP" }];
}

/**
 * The offer and the answer from the two boxes. A call flow pasted in the offer box with the answer
 * box empty is paired as in the SIP parser.
 */
export function readOfferAnswer(offerText: string, answerText: string): { offer?: SdpSource; answer?: SdpSource } {
  if (!answerText.trim()) {
    const msgs = messagesOf(offerText);
    const pair = msgs.length > 1 ? pairOfferAnswer(msgs) : null;
    if (pair) {
      const o = msgs[pair.offer], a = msgs[pair.answer];
      return {
        offer: { sdp: sdpOfBody(o.body)!, from: `${msgLabel(o)} (message ${pair.offer + 1})` },
        answer: { sdp: sdpOfBody(a.body)!, from: `${msgLabel(a)} (message ${pair.answer + 1})` },
      };
    }
  }
  return { offer: sdpsIn(offerText)[0], answer: sdpsIn(answerText)[0] };
}

/** Parse both sides and check them; null until both are there. */
export function checkPastedOfferAnswer(offerText: string, answerText: string) {
  const { offer, answer } = readOfferAnswer(offerText, answerText);
  if (!offer || !answer) return { offer, answer, result: null };
  const o = parseSdp(offer.sdp), a = parseSdp(answer.sdp);
  return { offer, answer, offerSdp: o, answerSdp: a, result: checkOfferAnswer(o, a) };
}
