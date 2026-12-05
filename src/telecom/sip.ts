/** SIP messages and traces, call ladders, pcap/pcapng import, anonymizer, digest, SDP, response codes. */
import { Args, UsageError, type Command } from '../common/cli';
import { parseSip, splitSipTrace, formatTrace, type TraceMessage } from '../../vendor/telcobench/lib/sip/parse';
import { lintSip, explainSip, diagnose } from '../../vendor/telcobench/lib/sip/lint';
import { sipHead, groupCalls, ladder, headLabel, formatClock, formatDelta } from '../../vendor/telcobench/lib/sip/calls';
import { readCapture, CaptureError } from '../../vendor/telcobench/lib/sip/pcap';
import { Anonymizer } from '../../vendor/telcobench/lib/sip/anonymize';
import {
  readDigestPaste,
  pickPair,
  checkDigest,
  computeDigest,
  algorithmOf,
  ALGORITHMS,
  type Algorithm,
} from '../../vendor/telcobench/lib/sip/digest';
import { parseSdp, diffOfferAnswer } from '../../vendor/telcobench/lib/sip/sdp';
import { checkPastedOfferAnswer, sdpsIn, pairOfferAnswer, sdpOfBody } from '../../vendor/telcobench/lib/sip/offer-answer';
import { lookupResponse, parseWarning, SIP_RESPONSES, SIP_WARNING_CODES } from '../../vendor/telcobench/lib/sip/responses';

const PCAP_OPT = { pcap: { desc: 'Read the SIP messages from a pcap or pcapng file at this path (UDP, TCP, IPv4/IPv6, VLAN, SLL) instead of text' } };

interface Loaded {
  messages: TraceMessage[];
  capture?: { format: string; stats: unknown; notes: string[] };
}

/** The messages of a pasted trace (positional 0) or of a capture file (--pcap). */
function loadTrace(a: Args): Loaded {
  const pcap = a.options.pcap;
  if (typeof pcap === 'string') {
    if (a.positional.length) throw new UsageError('give either a text trace or --pcap, not both');
    try {
      const r = readCapture(Args.readBinary(pcap));
      if (r.messages.length === 0) throw new Error(`no SIP messages found in ${pcap} (${r.stats.packets} packets read)`);
      return { messages: r.messages, capture: { format: r.format, stats: r.stats, notes: r.notes } };
    } catch (e) {
      if (e instanceof CaptureError) throw new Error(e.message);
      throw e;
    }
  }
  const text = a.pos(0, 'SIP message or trace (text), or --pcap <file>');
  if (!text.trim()) throw new Error('empty input');
  return { messages: splitSipTrace(text) };
}

function selectCall(a: Args, msgs: TraceMessage[]): { msgs: TraceMessage[]; indices: number[] } {
  const callId = a.str('call');
  const all = msgs.map((_, i) => i);
  if (!callId) return { msgs, indices: all };
  const indices = all.filter((i) => sipHead(msgs[i]!.text).callId === callId);
  if (!indices.length) throw new Error(`no message with Call-ID ${callId}`);
  return { msgs: indices.map((i) => msgs[i]!), indices };
}

const where = (m: TraceMessage) =>
  m.src || m.dst || m.time !== undefined
    ? { src: m.src, dst: m.dst, transport: m.transport, time: m.time === undefined ? undefined : new Date(Math.floor(m.time)).toISOString() }
    : undefined;

const startLine = (m: ReturnType<typeof parseSip>) =>
  m.type === 'request' ? `${m.method} ${m.requestUri} SIP/${m.version ?? '2.0'}` : m.type === 'response' ? `SIP/${m.version ?? '2.0'} ${m.statusCode} ${m.reasonPhrase ?? ''}`.trim() : '(not a SIP start line)';

function stripArticle<T extends { article?: string } | null>(d: T) {
  if (!d) return undefined;
  const { article: _a, ...rest } = d;
  return rest;
}

function analyse(m: TraceMessage, index: number, full: boolean) {
  const msg = parseSip(m.text);
  const warnings = msg.headers.filter((h) => h.name.toLowerCase() === 'warning').flatMap((h) => parseWarning(h.value));
  const base = {
    index: index + 1,
    startLine: startLine(msg),
    seen: where(m),
    summary: explainSip(msg),
    lint: lintSip(msg),
    diagnosis: stripArticle(diagnose(msg)),
    decodedWarnings: warnings.length ? warnings : undefined,
    parseErrors: msg.errors.length ? msg.errors : undefined,
    parseWarnings: msg.warnings.length ? msg.warnings : undefined,
  };
  if (!full) return base;
  const sdp = sdpOfBody(msg.body);
  return {
    ...base,
    type: msg.type,
    method: msg.method,
    requestUri: msg.requestUri,
    statusCode: msg.statusCode,
    reasonPhrase: msg.reasonPhrase,
    headers: msg.headers.map((h) => (h.rawName !== h.name ? { name: h.name, rawName: h.rawName, value: h.value } : { name: h.name, value: h.value })),
    via: msg.via,
    body: msg.body || undefined,
    bodyOctets: msg.bodyOctets,
    sdp: sdp ? parseSdp(sdp) : undefined,
  };
}

function ladderOf(msgs: TraceMessage[], indices: number[]) {
  const heads = msgs.map((m) => sipHead(m.text));
  const lad = ladder(msgs, heads);
  const rows = lad.rows.map((r) => ({
    message: indices[r.i]! + 1,
    from: lad.columns[r.from],
    to: lad.columns[r.to],
    label: r.label,
    kind: r.cls,
    sdp: r.sdp || undefined,
    time: r.time === undefined ? undefined : formatClock(r.time),
    delta: r.delta === undefined ? undefined : formatDelta(r.delta),
  }));
  const text = rows.map(
    (r) => `${String(r.message).padStart(4)}  ${r.time ? r.time + '  ' : ''}${r.from} -> ${r.to}  ${r.label}${r.sdp ? ' (SDP)' : ''}${r.delta ? '  ' + r.delta : ''}`,
  );
  return { columns: lad.columns, realAddresses: lad.real, rows, text };
}

export const sipCommands: Command[] = [
  {
    name: 'sip-parse',
    summary: 'Parse SIP messages (one, a pasted call flow, or a pcap/pcapng): headers, Via, body, SDP, lint findings, failure diagnosis',
    args: '[<trace>]',
    options: { ...PCAP_OPT, call: { desc: 'Only the messages with this Call-ID' } },
    details: `
Text input: one or more SIP messages as copied from a log, sngrep or ngrep (CRLF or LF, log prefixes,
compact header names, folded headers and address lines such as "U 2026/12/02 10:00:00.123 192.0.2.1:5060
-> 198.51.100.2:5060" are accepted). Or --pcap <file>.
Output: messages[] each with startLine, seen (address/time when known), summary (plain-language
reading), lint[] (severity error|warn|info, title, detail), diagnosis (for a 4xx-6xx: summary, causes,
ref), headers, via, body, sdp (parsed), parse errors; offerAnswer (notes when an SDP offer and answer
are both in the trace); capture stats for --pcap.`,
    examples: ['sip-parse @invite.txt', 'sip-parse --pcap call.pcapng --call a84b4c76e66710'],
    run(a) {
      const t = loadTrace(a);
      const { msgs, indices } = selectCall(a, t.messages);
      const parsed = msgs.map((m) => parseSip(m.text));
      const known = parsed.map((m, i) => ({ m, i })).filter((x) => x.m.type !== 'unknown');
      const pair = known.length > 1 ? pairOfferAnswer(known.map((x) => x.m)) : null;
      const offerAnswer = pair
        ? {
            offer: indices[known[pair.offer]!.i]! + 1,
            answer: indices[known[pair.answer]!.i]! + 1,
            notes: diffOfferAnswer(parseSdp(sdpOfBody(known[pair.offer]!.m.body)!), parseSdp(sdpOfBody(known[pair.answer]!.m.body)!)),
          }
        : undefined;
      return { count: msgs.length, capture: t.capture, messages: msgs.map((m, k) => analyse(m, indices[k]!, true)), offerAnswer };
    },
  },
  {
    name: 'sip-lint',
    summary: 'Check SIP messages for errors and interop problems (compact: start line, findings, diagnosis per message)',
    args: '[<trace>]',
    options: { ...PCAP_OPT, call: { desc: 'Only the messages with this Call-ID' } },
    details: 'Same input as sip-parse. Output: messages[] with startLine, summary, lint[], diagnosis, parse errors; and counts of errors/warnings.',
    examples: ['sip-lint @register.txt'],
    run(a) {
      const t = loadTrace(a);
      const { msgs, indices } = selectCall(a, t.messages);
      const messages = msgs.map((m, k) => analyse(m, indices[k]!, false));
      const all = messages.flatMap((m) => m.lint);
      return {
        count: messages.length,
        errors: all.filter((f) => f.severity === 'error').length,
        warnings: all.filter((f) => f.severity === 'warn').length,
        capture: t.capture,
        messages,
      };
    },
  },
  {
    name: 'sip-ladder',
    summary: 'Group a SIP trace or pcap/pcapng into calls by Call-ID and draw each call as a ladder (arrows between endpoints)',
    args: '[<trace>]',
    options: {
      ...PCAP_OPT,
      call: { desc: 'Only the call with this Call-ID' },
      summary: { desc: 'Only the list of calls, no ladders', type: 'flag' },
    },
    details: `
Columns are the real ip:port endpoints when every message has a source and destination (a capture, or
address lines in the paste); otherwise the top Via host of the first request and "other side".
Output: calls[] (callId, method, from, to, final response, failed, messages, start/end/duration) and, per
call, ladder.columns, ladder.rows (message number, from, to, label, kind req|prov|final|fail, sdp, time,
delta) and ladder.text (one readable line per arrow).`,
    examples: ['sip-ladder --pcap capture.pcap', 'sip-ladder @flow.txt', 'sip-ladder --pcap capture.pcap --summary'],
    run(a) {
      const t = loadTrace(a);
      const heads = t.messages.map((m) => sipHead(m.text));
      let calls = groupCalls(heads, t.messages.map((m) => m.time));
      const callId = a.str('call');
      if (callId) {
        calls = calls.filter((c) => c.callId === callId);
        if (!calls.length) throw new Error(`no call with Call-ID ${callId}`);
      }
      return {
        messages: t.messages.length,
        capture: t.capture,
        calls: calls.map((c) => ({
          callId: c.callId,
          method: c.method,
          from: c.from,
          to: c.to,
          final: c.final,
          failed: c.failed,
          messages: c.indices.length,
          start: c.start === undefined ? undefined : new Date(Math.floor(c.start)).toISOString(),
          durationMs: c.start !== undefined && c.end !== undefined ? Math.round(c.end - c.start) : undefined,
          labels: a.flag('summary') ? c.indices.map((i) => headLabel(heads[i]!)) : undefined,
          ladder: a.flag('summary') ? undefined : ladderOf(c.indices.map((i) => t.messages[i]!), c.indices),
        })),
      };
    },
  },
  {
    name: 'sip-anonymize',
    summary: 'Anonymize a SIP trace or pcap: IPs, hosts, numbers, users, names, Call-IDs, tags, branches, auth values, SDP',
    args: '[<trace>]',
    options: PCAP_OPT,
    details: `
Every value is replaced consistently (same input value, same replacement) with documentation ranges
(192.0.2.x, 198.51.100.x for private, 2001:db8::x), hostN.example.net, numbers of the same length starting
999, userN, NameN and random-looking tokens of the same length; Content-Length is adjusted by the
change in body size. The output still parses, lints and draws the same ladder.
Output: text (the anonymized trace; for --pcap in sngrep text layout with address lines) and replaced
(counts per kind). Review the result before sharing it: free-text fields outside SIP/SDP syntax may remain.`,
    examples: ['sip-anonymize @trace.txt', 'sip-anonymize --pcap call.pcap'],
    run(a) {
      const t = loadTrace(a);
      const an = new Anonymizer();
      const text = typeof a.options.pcap === 'string' ? formatTrace(an.trace(t.messages)) : an.text(a.pos(0, 'trace'));
      return { text, replaced: an.summary() };
    },
  },
  {
    name: 'sip-digest',
    summary: 'Check a SIP digest response against its 401/407 challenge: HA1, HA2, response step by step, and what is wrong',
    args: '<paste>',
    options: {
      password: { desc: 'The password to check with (test credentials only)' },
      username: { desc: 'The real user name, when the credentials carry userhash=true' },
      method: { desc: 'Method of the request carrying the credentials, when the paste has only headers', default: 'REGISTER' },
      uri: { desc: 'Request-URI of that request, when the paste has only headers' },
    },
    details: `
Paste: the 401/407 response and the request answering it (whole messages or a longer flow), or just the
WWW-Authenticate / Proxy-Authenticate and Authorization / Proxy-Authorization lines.
Without --password the parameters are still checked (qop, nc, cnonce, realm, nonce, algorithm, quoting).
Algorithms: MD5, MD5-sess, SHA-256(-sess), SHA-512-256(-sess) (RFC 2617, RFC 7616, RFC 3261 §22, RFC 8760).
Output: challenge, credentials, algorithm, given, expected, match (true|false|null), matchedWith (the
common mistake that reproduces the response, e.g. "method INVITE"), steps[] (name, formula, input with the
password masked, value), findings[] (level, text).`,
    examples: ['sip-digest @register-401.txt --password secret'],
    run(a) {
      const paste = readDigestPaste(a.pos(0, 'paste (401/407 and the request, or the auth headers)'));
      const { credentials, challenge } = pickPair(paste);
      if (!credentials) {
        throw new Error(challenge ? 'found a challenge but no Authorization or Proxy-Authorization with Digest credentials' : 'no Digest challenge or credentials found in the input');
      }
      const method = paste.request?.method || a.str('method', 'REGISTER')!;
      const requestUri = paste.request?.uri || a.str('uri') || credentials.digest.params.uri || '';
      const r = checkDigest({
        credentials,
        challenge,
        status: paste.status,
        method,
        requestUri,
        body: paste.request?.body,
        password: a.str('password') ?? '',
        username: a.str('username'),
      });
      return {
        status: paste.status,
        challenge: challenge && { header: challenge.name, params: challenge.digest.params },
        credentials: { header: credentials.name, params: credentials.digest.params },
        request: { method, uri: requestUri },
        passwordGiven: a.str('password') !== undefined,
        ...r,
      };
    },
  },
  {
    name: 'sip-digest-compute',
    summary: 'Compute a SIP/HTTP digest response from explicit values, with each step (HA1, HA2, response)',
    options: {
      username: { desc: 'User name (required)' },
      realm: { desc: 'Realm (required)' },
      password: { desc: 'Password (required; test credentials only)' },
      nonce: { desc: 'Server nonce (required)' },
      method: { desc: 'Request method (required), e.g. REGISTER' },
      uri: { desc: 'digest-uri (required), e.g. sip:example.com' },
      algorithm: { desc: 'Algorithm', choices: ALGORITHMS, default: 'MD5' },
      qop: { desc: 'auth or auth-int (omit for RFC 2069 style)', choices: ['auth', 'auth-int'] },
      nc: { desc: 'Nonce count, 8 hex digits (with qop)', default: '00000001' },
      cnonce: { desc: 'Client nonce (with qop or -sess)' },
      body: { desc: 'Message body for auth-int (line breaks as on the wire)' },
    },
    examples: [
      'sip-digest-compute --username Mufasa --realm testrealm@host.com --password "Circle Of Life" --nonce dcd98b7102dd2f0e8b11d0f600bfb0c093 --method GET --uri /dir/index.html --qop auth --nc 00000001 --cnonce 0a4f113b',
    ],
    run(a) {
      const algorithm = algorithmOf(a.str('algorithm', 'MD5')) as Algorithm;
      const qop = a.str('qop');
      if ((qop || algorithm.endsWith('-sess')) && !a.str('cnonce')) throw new UsageError('--cnonce is needed with --qop or a -sess algorithm');
      const r = computeDigest({
        algorithm,
        username: a.need('username'),
        realm: a.need('realm'),
        password: a.need('password'),
        nonce: a.need('nonce'),
        method: a.need('method'),
        uri: a.need('uri'),
        qop,
        nc: qop ? a.str('nc', '00000001') : undefined,
        cnonce: a.str('cnonce'),
        body: a.str('body'),
      });
      return { algorithm, ...r };
    },
  },
  {
    name: 'sdp-parse',
    summary: 'Parse SDP (bare, or the bodies of pasted SIP messages): media lines, codecs, direction, ICE, DTLS, crypto',
    args: '<sdp-or-sip>',
    details: 'Output: sdps[] with from (where it came from: INVITE, 200 OK, SDP) and the parsed session (media[], codecs with rtpmap/fmtp/static payload types, errors, notes).',
    examples: ['sdp-parse @offer.sdp', 'sdp-parse @invite.txt'],
    run(a) {
      const found = sdpsIn(a.pos(0, 'SDP or SIP message'));
      if (!found.length) throw new Error('no SDP found (expected v=, o=, m= lines, or a SIP message with an SDP body)');
      return { sdps: found.map((s) => ({ from: s.from, session: parseSdp(s.sdp) })) };
    },
  },
  {
    name: 'sdp-check',
    summary: 'Check an SDP answer against its offer (RFC 3264): codecs and payload types per m-line, direction, ports, addresses',
    args: '<offer> [<answer>]',
    details: `
Give the offer and the answer (bare SDP or whole SIP messages), or one call flow as the only argument:
the offer and answer are then paired as in the SIP parser (INVITE/200 OK, 183, UPDATE, PRACK, late offer).
Output: offer.from, answer.from, result.summary (level ok|warn|error, text), result.lines[] per m-line
(status accepted|rejected|..., common codecs with both payload types, offerOnly, answerOnly, flow each
way, the codec each side sends, issues[]), result.issues[].`,
    examples: ['sdp-check @offer.sdp @answer.sdp', 'sdp-check @call-flow.txt'],
    run(a) {
      const offer = a.pos(0, 'offer (or a whole call flow)');
      const answer = a.optPos(1) ?? '';
      const r = checkPastedOfferAnswer(offer, answer);
      if (!r.offer) throw new Error('no SDP offer found in the first argument');
      if (!r.answer) throw new Error(answer ? 'no SDP found in the answer' : 'no answer: give the answer as a second argument, or a call flow holding both');
      return { offer: { from: r.offer.from }, answer: { from: r.answer.from }, result: r.result };
    },
  },
  {
    name: 'sip-response',
    summary: 'Look up a SIP response code (IANA registry: reason, RFC section, meaning, common causes) or decode a Warning header',
    args: '[<code> | <warning-header-value>]',
    options: { all: { desc: 'List every registered response code and warning code', type: 'flag' } },
    examples: ['sip-response 488', 'sip-response \'399 proxy.example.net "Codec not allowed"\'', 'sip-response --all'],
    run(a) {
      if (a.flag('all')) return { responses: SIP_RESPONSES, warnings: SIP_WARNING_CODES };
      const q = a.pos(0, 'response code').trim();
      if (/^\d{3}\s+\S+\s+"/.test(q)) {
        const w = parseWarning(q);
        if (!w.length) throw new Error('not a Warning header value (warn-code SP warn-agent SP "text")');
        return { warnings: w };
      }
      if (!/^\d{3}$/.test(q)) throw new Error(`a SIP response code is 3 digits (100-699), got "${q}"`);
      const code = Number(q);
      if (code < 100 || code > 699) throw new Error(`${code} is outside 100-699`);
      const hit = lookupResponse(code);
      const diag = diagnose({ type: 'response', statusCode: code, reasonPhrase: hit?.reason ?? '', headers: [], via: [], body: '', bodyOctets: 0, errors: [], warnings: [] });
      const cls = ['', 'provisional', 'success', 'redirection', 'client failure', 'server failure', 'global failure'][Math.floor(code / 100)];
      return { code, class: cls, ...(hit ?? { registered: false, note: `Not in the IANA registry; treat as x00 of its class (${Math.floor(code / 100)}00), RFC 3261 §21.` }), diagnosis: stripArticle(diag) };
    },
  },
];
