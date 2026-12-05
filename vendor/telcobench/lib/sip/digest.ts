/**
 * SIP digest authentication (RFC 3261 §22.4 on RFC 2617 / RFC 7616, algorithms per RFC 8760):
 * reads a 401/407 challenge and the request that answers it, recomputes the response from the
 * password and says whether it matches, step by step (HA1, HA2, the response input), with the
 * usual reasons when it does not.
 *
 * Pure and synchronous; the password is an argument and is never part of any output (the A1 step
 * shows it masked).
 */
import { md5, sha256, sha512_256 } from "../hash";
import { parseSip, splitSipMessages, type SipMessage } from "./parse";

export const ALGORITHMS = ["MD5", "MD5-sess", "SHA-256", "SHA-256-sess", "SHA-512-256", "SHA-512-256-sess"] as const;
export type Algorithm = (typeof ALGORITHMS)[number];

/** The algorithm a parameter names (case-insensitive); absent means MD5 (RFC 7616 §3.3). */
export function algorithmOf(value: string | undefined): Algorithm | undefined {
  if (value === undefined || value === "") return "MD5";
  return ALGORITHMS.find((a) => a.toLowerCase() === value.toLowerCase());
}

const HASH: Record<string, (s: string | Uint8Array) => string> = { MD5: md5, "SHA-256": sha256, "SHA-512-256": sha512_256 };

/** The hash function of an algorithm (the -sess variants use the same one). */
export const hashOf = (a: Algorithm) => HASH[a.replace(/-sess$/, "")];
/** Hex length of a response for the algorithm: 32 for MD5, 64 for the SHA-2 ones. */
export const hexLength = (a: Algorithm) => (a.startsWith("MD5") ? 32 : 64);

// ---------- header parsing ----------

export interface DigestParams {
  scheme: string;
  /** Parameter values, names in lower case, quotes removed. */
  params: Record<string, string>;
  /** Names of the parameters that were quoted. */
  quoted: Set<string>;
}

/** Parse `Digest name=value, name="quoted value", ...` (RFC 7616 §3.3, §3.4). */
export function parseDigest(value: string): DigestParams {
  const s = value.trim();
  const sm = s.match(/^([A-Za-z][\w-]*)\s+/);
  const out: DigestParams = { scheme: sm ? sm[1] : "", params: {}, quoted: new Set() };
  let i = sm ? sm[0].length : 0;
  while (i < s.length) {
    while (i < s.length && /[\s,]/.test(s[i])) i++;
    const nm = s.slice(i).match(/^([^\s=,]+)\s*=\s*/);
    if (!nm) break;
    const name = nm[1].toLowerCase();
    i += nm[0].length;
    let v = "";
    if (s[i] === '"') {
      i++;
      while (i < s.length && s[i] !== '"') {
        if (s[i] === "\\" && i + 1 < s.length) i++;
        v += s[i++];
      }
      i++;
      out.quoted.add(name);
    } else {
      const end = s.indexOf(",", i);
      v = (end < 0 ? s.slice(i) : s.slice(i, end)).trim();
      i = end < 0 ? s.length : end;
    }
    if (!(name in out.params)) out.params[name] = v;
  }
  return out;
}

/** username* (RFC 7616 §3.4.4, RFC 5987 encoding: UTF-8''J%C3%A4s%C3%B8n%20Doe). */
function extUsername(v: string): string | undefined {
  const m = v.match(/^([^']*)'[^']*'(.*)$/);
  if (!m) return undefined;
  try { return decodeURIComponent(m[2]); } catch { return undefined; }
}

export type AuthKind = "www" | "proxy";

export interface AuthHeader {
  kind: AuthKind;
  /** The header name as SIP spells it. */
  name: string;
  digest: DigestParams;
}

const CHALLENGE_NAMES: Record<string, AuthKind> = { "www-authenticate": "www", "proxy-authenticate": "proxy" };
const CREDENTIAL_NAMES: Record<string, AuthKind> = { authorization: "www", "proxy-authorization": "proxy" };
const NAME: Record<string, string> = {
  "www-authenticate": "WWW-Authenticate", "proxy-authenticate": "Proxy-Authenticate",
  authorization: "Authorization", "proxy-authorization": "Proxy-Authorization",
};

const isDigest = (v: string) => /^\s*digest\b/i.test(v);

/** What the paste holds: the challenge(s), the credentials and the request that carries them. */
export interface DigestPaste {
  challenges: AuthHeader[];
  /** 401 or 407, when the challenge came in a whole response. */
  status?: number;
  credentials: AuthHeader[];
  /** Method, Request-URI and body (CRLF line breaks) of the request carrying the credentials. */
  request?: { method: string; uri: string; body: string };
}

/** Auth header lines in free text (log lines or the bare headers), folded lines joined. */
function scanHeaders(text: string): { name: string; value: string }[] {
  const out: { name: string; value: string }[] = [];
  let cur: { name: string; value: string } | null = null;
  for (const raw of text.replace(/\r\n?/g, "\n").split("\n")) {
    const m = raw.match(/^\s*(www-authenticate|proxy-authenticate|authorization|proxy-authorization)\s*:\s*(.*)$/i);
    if (m) {
      cur = { name: m[1].toLowerCase(), value: m[2] };
      out.push(cur);
    } else if (cur && /^[ \t]/.test(raw) && raw.trim()) {
      cur.value += " " + raw.trim();
    } else {
      cur = null;
    }
  }
  if (out.length === 0) {
    // Only the values: "Digest realm=..., nonce=..." (credentials when they hold a response).
    const joined = text.replace(/\s+/g, " ");
    for (const v of joined.split(/(?=\bDigest\s)/i).filter(isDigest)) {
      out.push({ name: /\bresponse\s*=/i.test(v) ? "authorization" : "www-authenticate", value: v.trim() });
    }
  }
  return out;
}

const toHeader = (name: string, value: string): AuthHeader | null => {
  const lower = name.toLowerCase();
  const kind = CHALLENGE_NAMES[lower] ?? CREDENTIAL_NAMES[lower];
  return kind && isDigest(value) ? { kind, name: NAME[lower], digest: parseDigest(value) } : null;
};

const headersOf = (m: SipMessage, names: Record<string, AuthKind>) =>
  m.headers.filter((h) => h.name.toLowerCase() in names).map((h) => toHeader(h.name, h.value)).filter((h): h is AuthHeader => h !== null);

/**
 * Read a paste: whole messages (a 401/407 and the request answering it, or a longer flow), or just
 * the header lines. With several requests carrying credentials, the last one is checked, against
 * the last challenge before it.
 */
export function readDigestPaste(text: string): DigestPaste {
  const msgs = splitSipMessages(text).map((t) => parseSip(t)).filter((m) => m.type !== "unknown");
  const out: DigestPaste = { challenges: [], credentials: [] };
  let reqAt = -1;
  msgs.forEach((m, i) => { if (m.type === "request" && headersOf(m, CREDENTIAL_NAMES).length) reqAt = i; });
  if (reqAt < 0) reqAt = msgs.findLastIndex((m) => m.type === "request");
  const req = reqAt >= 0 ? msgs[reqAt] : undefined;
  if (req) {
    out.credentials = headersOf(req, CREDENTIAL_NAMES);
    out.request = { method: req.method ?? "", uri: req.requestUri ?? "", body: req.body.replace(/\n/g, "\r\n") };
  }
  const isChallenge = (m: SipMessage) => m.type === "response" && headersOf(m, CHALLENGE_NAMES).length > 0;
  const before = msgs.slice(0, reqAt < 0 ? msgs.length : reqAt).findLast(isChallenge) ?? msgs.findLast(isChallenge);
  if (before) {
    out.challenges = headersOf(before, CHALLENGE_NAMES);
    out.status = before.statusCode;
  }
  if (!out.challenges.length || !out.credentials.length) {
    const loose = scanHeaders(text).map((h) => toHeader(h.name, h.value)).filter((h): h is AuthHeader => h !== null);
    if (!out.challenges.length) out.challenges = loose.filter((h) => /authenticate/i.test(h.name));
    if (!out.credentials.length) out.credentials = loose.filter((h) => /authorization/i.test(h.name));
  }
  return out;
}

/**
 * The credentials to check and the challenge they answer: the challenge of the same kind with the
 * same realm and algorithm, else the same realm, else the same kind, else the first.
 */
export function pickPair(p: DigestPaste): { credentials?: AuthHeader; challenge?: AuthHeader } {
  const ch = p.challenges;
  const credentials = ch.length
    ? p.credentials.find((c) => ch.some((x) => x.kind === c.kind && x.digest.params.realm === c.digest.params.realm)) ??
      p.credentials.find((c) => ch.some((x) => x.kind === c.kind)) ?? p.credentials[0]
    : p.credentials[0];
  if (!credentials) return { challenge: ch[0] };
  const c = credentials.digest.params;
  const alg = algorithmOf(c.algorithm);
  const same = (x: AuthHeader) => x.digest.params.realm === c.realm;
  const challenge =
    ch.find((x) => x.kind === credentials.kind && same(x) && algorithmOf(x.digest.params.algorithm) === alg) ??
    ch.find((x) => x.kind === credentials.kind && same(x)) ??
    ch.find((x) => x.kind === credentials.kind) ??
    ch[0];
  return { credentials, challenge };
}

// ---------- computing the response ----------

export interface DigestValues {
  algorithm: Algorithm;
  /** The user name that goes into A1 (the real one, also with userhash). */
  username: string;
  realm: string;
  password: string;
  nonce: string;
  cnonce?: string;
  nc?: string;
  /** "auth", "auth-int", or none (RFC 2069 compatibility). */
  qop?: string;
  method: string;
  uri: string;
  /** Message body for auth-int, line breaks as on the wire (CRLF). */
  body?: string;
}

export interface DigestStep {
  /** "HA1", "HA2", "H(body)", "response" */
  name: string;
  /** How it is formed, e.g. "H(A1)", "H(method:uri)". */
  formula: string;
  /** The string that is hashed; the password shows as ‹password›. */
  input: string;
  value: string;
}

export const PASSWORD_MASK = "‹password›";

/** The expected response and each step (RFC 7616 §3.4.1-§3.4.3). */
export function computeDigest(v: DigestValues): { response: string; steps: DigestStep[] } {
  const H = hashOf(v.algorithm);
  const steps: DigestStep[] = [];
  const base = `${v.username}:${v.realm}:`;
  let ha1 = H(base + v.password);
  steps.push({ name: "HA1", formula: "H(username:realm:password)", input: base + PASSWORD_MASK, value: ha1 });
  if (v.algorithm.endsWith("-sess")) {
    const input = `${ha1}:${v.nonce}:${v.cnonce ?? ""}`;
    ha1 = H(input);
    steps.push({ name: "HA1 (-sess)", formula: "H(H(username:realm:password):nonce:cnonce)", input, value: ha1 });
  }
  let a2 = `${v.method}:${v.uri}`;
  let a2Formula = "H(method:uri)";
  if (v.qop === "auth-int") {
    const body = v.body ?? "";
    const hb = H(body);
    steps.push({ name: "H(body)", formula: "H(entity-body)", input: `${new TextEncoder().encode(body).length} octets of body`, value: hb });
    a2 += `:${hb}`;
    a2Formula = "H(method:uri:H(body))";
  }
  const ha2 = H(a2);
  steps.push({ name: "HA2", formula: a2Formula, input: a2, value: ha2 });
  const kd = v.qop ? `${ha1}:${v.nonce}:${v.nc ?? ""}:${v.cnonce ?? ""}:${v.qop}:${ha2}` : `${ha1}:${v.nonce}:${ha2}`;
  const response = H(kd);
  steps.push({
    name: "response",
    formula: v.qop ? "H(HA1:nonce:nc:cnonce:qop:HA2)" : "H(HA1:nonce:HA2)",
    input: kd,
    value: response,
  });
  return { response, steps };
}

/** RFC 7616 §3.4.4: the username sent when userhash=true. */
export const userhashOf = (a: Algorithm, username: string, realm: string) => hashOf(a)(`${username}:${realm}`);

// ---------- the check ----------

export type FindingLevel = "error" | "warn" | "info";
export interface Finding { level: FindingLevel; text: string }

export interface DigestCheck {
  /** null when the response cannot be computed (missing values or an unknown algorithm). */
  algorithm?: Algorithm;
  expected?: string;
  given?: string;
  match: boolean | null;
  steps: DigestStep[];
  /** How the matching value was found when not as sent ("method INVITE"). */
  matchedWith?: string;
  findings: Finding[];
}

export interface CheckInput {
  credentials: AuthHeader;
  challenge?: AuthHeader;
  /** 401 or 407 when known. */
  status?: number;
  method: string;
  /** The Request-URI of the request carrying the credentials. */
  requestUri: string;
  /** The request body (CRLF), for auth-int. */
  body?: string;
  password: string;
  /** The real user name, needed when the credentials carry a userhash. */
  username?: string;
}

const METHODS = ["INVITE", "REGISTER", "ACK", "BYE", "CANCEL", "OPTIONS", "SUBSCRIBE", "NOTIFY", "PUBLISH", "MESSAGE", "REFER", "INFO", "UPDATE", "PRACK"];

export function checkDigest(inp: CheckInput): DigestCheck {
  const c = inp.credentials.digest.params;
  const q = inp.credentials.digest.quoted;
  const ch = inp.challenge?.digest.params;
  const findings: Finding[] = [];
  const add = (level: FindingLevel, text: string) => findings.push({ level, text });
  const result: DigestCheck = { match: null, steps: [], findings, given: c.response?.toLowerCase() };

  // The challenge and the credentials side by side.
  if (inp.challenge && inp.challenge.kind !== inp.credentials.kind) {
    add("error", inp.challenge.kind === "proxy"
      ? "The challenge is Proxy-Authenticate (407), so the answer goes in Proxy-Authorization, not Authorization."
      : "The challenge is WWW-Authenticate (401), so the answer goes in Authorization, not Proxy-Authorization.");
  } else if (inp.status === 401 && inp.challenge?.kind === "proxy") {
    add("warn", "A 401 carries WWW-Authenticate; Proxy-Authenticate belongs in a 407 (RFC 3261 §22.3).");
  }
  if (ch?.stale?.toLowerCase() === "true") {
    add("info", "The challenge says stale=true: the server accepted the previous credentials but the nonce had expired. The client should retry with the new nonce without asking for the password again (RFC 7616 §3.3).");
  }

  const alg = algorithmOf(c.algorithm);
  const chAlg = ch ? algorithmOf(ch.algorithm) : undefined;
  if (!alg) {
    add("error", /^akav/i.test(c.algorithm ?? "")
      ? `algorithm=${c.algorithm} is IMS AKA (RFC 3310): the password is the RES from the SIM, so it cannot be checked with a configured password.`
      : `algorithm=${c.algorithm} is not one of ${ALGORITHMS.join(", ")}.`);
  } else if (ch && chAlg && chAlg !== alg) {
    add("error", `The challenge asks for ${chAlg}${ch.algorithm ? "" : " (no algorithm parameter means MD5)"}, the credentials use ${alg}.`);
  }
  if (ch && c.realm !== undefined && ch.realm !== undefined && ch.realm !== c.realm) {
    add("error", `realm differs: the challenge has "${ch.realm}", the credentials "${c.realm}". The server looks up the password by realm.`);
  }
  if (ch && c.nonce !== undefined && ch.nonce !== undefined && ch.nonce !== c.nonce) {
    add("warn", "nonce is not the one in this challenge: an older challenge, another server, or a nonce the client cached.");
  }
  if (ch?.opaque !== undefined && c.opaque !== ch.opaque) {
    add("warn", c.opaque === undefined
      ? "The challenge has opaque and the credentials do not return it; it must be sent back unchanged (RFC 7616 §3.4)."
      : "opaque differs from the challenge's; it must be sent back unchanged (RFC 7616 §3.4).");
  }

  // qop, nc and cnonce.
  const qop = c.qop;
  const offered = ch?.qop ? ch.qop.split(",").map((x) => x.trim().toLowerCase()).filter(Boolean) : [];
  if (qop !== undefined && qop !== "auth" && qop !== "auth-int") add("error", `qop=${qop} is neither auth nor auth-int.`);
  if (qop && offered.length && !offered.includes(qop.toLowerCase())) add("error", `qop=${qop} was not offered; the challenge offers ${offered.join(", ")}.`);
  if (!qop && offered.length) add("warn", `The challenge offers qop (${offered.join(", ")}) but the credentials have none; RFC 3261 §22.4 (item 8) requires the client to send qop then.`);
  if (qop && ch && !offered.length) add("warn", "The credentials carry qop but the challenge offered none.");
  if (qop) {
    if (c.nc === undefined) add("error", "qop is set but nc is missing.");
    else if (!/^[0-9a-fA-F]{8}$/.test(c.nc)) add("error", `nc=${c.nc} must be exactly 8 hex digits, such as 00000001 (RFC 7616 §3.4).`);
    if (!c.cnonce) add("error", "qop is set but cnonce is missing.");
  } else {
    if (c.nc !== undefined || c.cnonce !== undefined) add("warn", "nc or cnonce is sent without qop; RFC 2617 allows them only with qop.");
    if (alg?.endsWith("-sess")) add("error", `${alg} needs a cnonce, so qop must be sent (RFC 3261 §22.4, item 8).`);
  }
  const badQuotes = ["qop", "nc", "algorithm"].filter((n) => q.has(n));
  if (badQuotes.length) add("warn", `${badQuotes.join(", ")} ${badQuotes.length > 1 ? "are" : "is"} quoted; the grammar has ${badQuotes.length > 1 ? "them" : "it"} unquoted and some servers reject the quotes.`);
  if (c.uri !== undefined && !q.has("uri")) add("warn", "uri is not quoted; RFC 3261 §22.4 (item 2) requires the quotes in SIP.");

  // uri against the Request-URI.
  // (An ACK to a 2xx goes to the Contact but carries the INVITE's credentials, so its uri differs.)
  if (c.uri !== undefined && inp.requestUri && c.uri !== inp.requestUri && inp.method.toUpperCase() !== "ACK") {
    add("warn", `uri "${c.uri}" differs from the Request-URI "${inp.requestUri}". SIP allows this after forwarding (RFC 3261 §22.4, item 6), but many registrars and proxies reject it. The response is computed over uri, as sent.`);
  }

  // Values needed to compute.
  const missing = ["realm", "nonce", "uri", "response"].filter((n) => c[n] === undefined);
  const userhash = c.userhash?.toLowerCase() === "true";
  let user: string | undefined = c.username ?? (c["username*"] !== undefined ? extUsername(c["username*"]) : undefined);
  if (userhash) user = inp.username?.trim() || undefined;
  if (c.username === undefined && c["username*"] === undefined) missing.unshift("username");
  if (missing.length) add("error", `Missing in the credentials: ${missing.join(", ")}.`);
  if (userhash && !user) add("info", "userhash=true: the username sent is a hash. Enter the user name to check it and the response.");
  if (!alg || missing.length || !user) return result;
  result.algorithm = alg;

  if (userhash && c.username !== undefined) {
    const want = userhashOf(alg, user, c.realm);
    if (want !== c.username.toLowerCase()) add("error", `userhash: H(username:realm) for "${user}" is ${want}, not the username sent. Wrong user name, or the hash was taken over another realm or algorithm.`);
  }
  if (c.response && (!/^[0-9a-fA-F]+$/.test(c.response) || c.response.length !== hexLength(alg))) {
    const fits = ALGORITHMS.filter((a) => hexLength(a) === c.response!.length);
    add("error", `response has ${c.response.length} characters; ${alg} gives ${hexLength(alg)} hex digits.${fits.length && !fits.includes(alg) ? ` That length fits ${fits.filter((a) => !a.endsWith("-sess")).join(" or ")}.` : ""}`);
  }
  if (c.response && /[A-F]/.test(c.response)) add("info", "response is in upper-case hex; the RFCs use lower case, and some servers compare case-sensitively.");
  if (!inp.password) return result;

  const values: DigestValues = {
    algorithm: alg, username: user, realm: c.realm, password: inp.password, nonce: c.nonce,
    cnonce: c.cnonce, nc: c.nc, qop: qop?.toLowerCase(), method: inp.method, uri: c.uri, body: inp.body ?? "",
  };
  const primary = computeDigest(values);
  result.expected = primary.response;
  result.steps = primary.steps;
  result.match = result.given === primary.response;
  if (result.match) return result;

  // Not as sent: try what clients commonly get wrong, and say which one matches.
  const given = result.given;
  const tries: { what: string; v: Partial<DigestValues>; ok?: boolean; level: FindingLevel; text: string }[] = [];
  const m = inp.method.toUpperCase();
  if (m === "ACK" || m === "CANCEL") {
    tries.push({
      what: "method INVITE", v: { method: "INVITE" }, ok: true, level: "info",
      text: m === "ACK"
        ? "The ACK carries the INVITE's credentials, copied unchanged as RFC 3261 §22.1 requires; computed with method INVITE it matches."
        : "The CANCEL carries the INVITE's credentials (computed with method INVITE). Servers must not challenge CANCEL (RFC 3261 §22.1).",
    });
  }
  for (const other of METHODS.filter((x) => x !== m && !(x === "INVITE" && (m === "ACK" || m === "CANCEL")))) {
    tries.push({ what: `method ${other}`, v: { method: other }, level: "error", text: `It matches when computed with method ${other}, not ${inp.method}: the client used the wrong method in A2, or the request was changed after it was signed.` });
  }
  if (inp.requestUri && inp.requestUri !== c.uri) {
    tries.push({ what: "the Request-URI", v: { uri: inp.requestUri }, level: "error", text: "It matches when computed over the Request-URI instead of the uri parameter: the client signed one URI and sent another in uri." });
  }
  for (const a of ALGORITHMS.filter((x) => x !== alg)) {
    tries.push({ what: a, v: { algorithm: a }, level: "error", text: `It matches when computed with ${a}, but the credentials say ${alg}.` });
  }
  if (ch?.realm !== undefined && ch.realm !== c.realm) {
    tries.push({ what: "the challenge's realm", v: { realm: ch.realm }, level: "error", text: "It matches with the challenge's realm: the realm parameter was changed after signing." });
  }
  if (qop === "auth-int" && inp.body) {
    tries.push({ what: "an LF-only body", v: { body: inp.body.replace(/\r\n/g, "\n") }, level: "warn", text: "It matches when the body is hashed with LF line breaks: the body as pasted may differ from the one on the wire." });
    tries.push({ what: "an empty body", v: { body: "" }, level: "error", text: "It matches with an empty body: the client hashed no body for auth-int." });
  }
  if (qop) tries.push({ what: "no qop", v: { qop: undefined }, level: "error", text: "It matches when computed without qop (RFC 2069 style), though qop is sent." });
  if (userhash && c.username) tries.push({ what: "the hash as user name", v: { username: c.username }, level: "error", text: "It matches with the hashed user name in A1; A1 takes the real user name (RFC 7616 §3.4.4)." });

  for (const t of tries) {
    const r = computeDigest({ ...values, ...t.v });
    if (r.response === given) {
      result.matchedWith = t.what;
      findings.push({ level: t.level, text: t.text });
      if (t.ok) { result.match = true; result.expected = r.response; result.steps = r.steps; }
      return result;
    }
  }
  add("error", "No common mistake explains it: most likely the password (or the user name) differs from what the client used, or a value was changed in transit.");
  return result;
}
