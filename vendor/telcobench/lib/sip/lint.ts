/**
 * SIP lint (RFC 3261 + BCP checks), plain-English explain, and a failure
 * diagnosis knowledge base keyed on status code. Deterministic and instant —
 * no LLM. The NAT lint is the single most valuable check.
 */

import { getHeader, getHeaders, parseNameAddr, splitCommaOutsideQuotes, uriHost, type SipMessage } from "./parse.js";
import { parseSdp } from "./sdp.js";
import { lookupResponse, parseWarning } from "./responses.js";

export type LintSeverity = "error" | "warn" | "info";

export interface LintFinding {
  severity: LintSeverity;
  title: string;
  detail: string;
}

// RFC 1918 private ranges plus the RFC 6598 shared (CGNAT) range, matched
// against a whole host, never against free text such as a display name.
export const PRIVATE_IP = /^(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3})$/;

/** Requests that can set up a dialog (RFC 3261 §12, RFC 6665, RFC 3515). */
const DIALOG_CREATING = new Set(["INVITE", "SUBSCRIBE", "REFER"]);

/** Headers every request must carry, with the RFC 3261 §8.1.1 subsection. */
const REQUEST_MANDATORY: [string, string][] = [
  ["To", "§8.1.1.2"],
  ["From", "§8.1.1.3"],
  ["Call-ID", "§8.1.1.4"],
  ["CSeq", "§8.1.1.5"],
  ["Max-Forwards", "§8.1.1.6"],
  ["Via", "§8.1.1.7"],
];
/** Headers a response copies from its request (RFC 3261 §8.2.6.2). */
const RESPONSE_MANDATORY: [string, string][] = [
  ["To", "§8.2.6.2"],
  ["From", "§8.2.6.2"],
  ["Call-ID", "§8.2.6.2"],
  ["CSeq", "§8.2.6.2"],
  ["Via", "§8.2.6.2"],
];

/** Method named in the CSeq header, exactly as written. */
function cseqMethod(msg: SipMessage): string | undefined {
  const cseq = getHeader(msg, "CSeq");
  return cseq ? cseq.trim().split(/\s+/)[1] : undefined;
}

export function lintSip(msg: SipMessage): LintFinding[] {
  const findings: LintFinding[] = [];

  // Mandatory headers: RFC 3261 §8.1.1 for requests (To, From, CSeq,
  // Call-ID, Max-Forwards, Via); a response copies To, From, Call-ID, CSeq
  // and Via from the request (§8.2.6.2).
  if (msg.type === "request" || msg.type === "response") {
    for (const [name, section] of msg.type === "request" ? REQUEST_MANDATORY : RESPONSE_MANDATORY) {
      if (getHeader(msg, name) === undefined) {
        findings.push({
          severity: "error",
          title: `Missing ${name}`,
          detail:
            msg.type === "request"
              ? `RFC 3261 ${section} requires ${name} in every request.`
              : `RFC 3261 §8.2.6.2: a response copies ${name} from the request, so it is always present.`,
        });
      }
    }
  }

  // Via branch magic cookie.
  for (const via of msg.via) {
    if (!via.branch) {
      findings.push({ severity: "error", title: "Via missing branch", detail: `Via "${via.raw}" has no branch parameter.` });
    } else if (!via.branch.startsWith("z9hG4bK")) {
      findings.push({
        severity: "warn",
        title: "Via branch missing magic cookie",
        detail: `branch="${via.branch}" does not start with z9hG4bK, so it is not RFC 3261 compliant (possibly a pre-3261 endpoint).`,
      });
    }
  }

  // CSeq method must match the request method; method names are case-sensitive.
  const inCseq = cseqMethod(msg);
  if (inCseq && msg.type === "request" && msg.method && inCseq !== msg.method) {
    findings.push({
      severity: "error",
      title: "CSeq method mismatch",
      detail:
        inCseq.toUpperCase() === msg.method.toUpperCase()
          ? `Request is ${msg.method} but CSeq says ${inCseq}: method names are case-sensitive.`
          : `Request is ${msg.method} but CSeq says ${inCseq}.`,
    });
  }

  // To-tag in non-100 responses.
  if (msg.type === "response" && msg.statusCode && msg.statusCode !== 100) {
    const to = getHeader(msg, "To");
    if (to && !parseNameAddr(to).tag) {
      findings.push({
        severity: "info",
        title: "To-header without tag",
        detail: `A ${msg.statusCode} response normally carries a To-tag (dialog identifier).`,
      });
    }
  }

  // Contact is required in a request that can set up a dialog (RFC 3261
  // §8.1.1.8) and in the 2xx response to one (§12.1.1) — not in every 2xx:
  // a 200 OK to BYE, OPTIONS or MESSAGE needs none.
  const forMethod = msg.type === "request" ? msg.method : cseqMethod(msg);
  const dialogCreating = forMethod !== undefined && DIALOG_CREATING.has(forMethod);
  const is2xx = msg.type === "response" && msg.statusCode !== undefined && msg.statusCode >= 200 && msg.statusCode < 300;
  const needsContact = dialogCreating && (msg.type === "request" || is2xx);
  if (needsContact && getHeader(msg, "Contact") === undefined) {
    findings.push({
      severity: "warn",
      title: "Missing Contact",
      detail:
        msg.type === "request"
          ? `A ${forMethod} request can set up a dialog and needs a Contact for in-dialog routing.`
          : `A 2xx response to ${forMethod} sets up a dialog and needs a Contact for in-dialog routing.`,
    });
  }

  // NAT lint — private/CGNAT address as the host of a Contact URI or in SDP c=.
  const contactHosts = getHeaders(msg, "Contact")
    .flatMap((v) => splitCommaOutsideQuotes(v))
    .map((v) => parseNameAddr(v).uri)
    .map((uri) => (uri ? uriHost(uri) : undefined));
  if (contactHosts.some((h) => h !== undefined && PRIVATE_IP.test(h))) {
    findings.push({
      severity: "warn",
      title: "Private IP in Contact (NAT)",
      detail: "The Contact URI host is an RFC1918/CGNAT address. Mid-dialog requests (ACK, BYE) may be unroutable across NAT unless something on the path rewrites it.",
    });
  }
  if (msg.body && /(^|\n)m=/.test(msg.body)) {
    const sdp = parseSdp(msg.body);
    // c=<nettype> <addrtype> <connection-address>[/ttl[/count]]
    const addresses = [sdp.connection, ...sdp.media.map((m) => m.connection)]
      .filter((c): c is string => Boolean(c))
      .map((c) => (c.trim().split(/\s+/)[2] ?? "").split("/")[0]);
    if (addresses.some((a) => PRIVATE_IP.test(a))) {
      findings.push({
        severity: "warn",
        title: "Private IP in SDP c= (NAT)",
        detail: "The SDP connection address is private. Media may fail or flow one way unless an SBC, ICE or another NAT traversal step replaces the address.",
      });
    }
  }

  // Warning header(s): RFC 3261 §20.43 warn-codes.
  for (const value of getHeaders(msg, "Warning")) {
    const decoded = parseWarning(value);
    if (decoded.length === 0) {
      findings.push({ severity: "warn", title: "Unparsed Warning header", detail: `"${value}" is not in the form warn-code warn-agent "text" (RFC 3261 §20.43).` });
    }
    for (const w of decoded) {
      findings.push({
        severity: "info",
        title: `Warning ${w.code}`,
        detail: w.meaning
          ? `${w.meaning} (${w.ref}). From ${w.agent}: "${w.text}".`
          : `warn-code ${w.code} is not registered with IANA. From ${w.agent}: "${w.text}".`,
      });
    }
  }

  return findings;
}

/** Build a plain-English narrative from parsed facts (template-driven). */
export function explainSip(msg: SipMessage): string {
  if (msg.type === "request") {
    const from = msg.headers.find((h) => h.name === "From");
    const to = msg.headers.find((h) => h.name === "To");
    const fromU = from ? parseNameAddr(from.value).uri : undefined;
    const toU = to ? parseNameAddr(to.value).uri : undefined;
    // A To-tag means the request is inside an existing dialog. Without one,
    // only some methods can start a dialog; REGISTER, OPTIONS, MESSAGE and
    // the rest are plain out-of-dialog requests.
    const hasToTag = Boolean(to && parseNameAddr(to.value).tag);
    const kind = hasToTag
      ? "a mid-dialog "
      : msg.method && DIALOG_CREATING.has(msg.method)
        ? "a dialog-initiating "
        : /^[AEIO]/.test(msg.method ?? "") ? "an " : "a ";
    let extra = "";
    if (msg.method === "INVITE" && msg.body) {
      const sdp = parseSdp(msg.body);
      const audio = sdp.media.find((m) => m.type === "audio");
      if (audio?.direction === "sendonly" || audio?.direction === "inactive") {
        extra = ` The SDP media direction is ${audio.direction}: this is how a call is usually put on hold, though one-way or paused media can also be intended.`;
      } else if (audio) {
        extra = ` It offers ${audio.codecs.map((c) => c.encoding).filter(Boolean).join(", ") || "audio"}.`;
      }
    }
    const parties =
      fromU && toU
        ? ` from ${fromU} to ${toU}`
        : fromU
          ? ` from ${fromU} (the To header is missing)`
          : toU
            ? ` to ${toU} (the From header is missing)`
            : " (the From and To headers are missing)";
    return `This is ${kind}${msg.method} request${parties}.${extra}`;
  }
  if (msg.type === "response") {
    const method = cseqMethod(msg);
    const forMethod = method ?? "a request (the CSeq header is missing, so the method is unknown)";
    const cls = classForStatus(msg.statusCode ?? 0);
    const entry = lookupResponse(msg.statusCode ?? 0);
    const meaning = entry
      ? entry.registered
        ? ` ${entry.meaning} (${entry.ref})`
        : ` ${msg.statusCode} is not a registered code: ${entry.meaning}`
      : "";
    return `This is a ${msg.statusCode} ${msg.reasonPhrase} (${cls}) response to ${forMethod}.${meaning}`;
  }
  return "Message type could not be determined.";
}

function classForStatus(code: number): string {
  if (code >= 100 && code < 200) return "provisional";
  if (code >= 200 && code < 300) return "success";
  if (code >= 300 && code < 400) return "redirection";
  if (code >= 400 && code < 500) return "client error";
  if (code >= 500 && code < 600) return "server error";
  if (code >= 600 && code < 700) return "global failure";
  return "not a valid SIP status code";
}

export interface Diagnosis {
  code: number;
  reason: string;
  summary: string;
  causes: string[];
  article?: string; // link slug for the SEO flywheel
  /** Defining RFC section (from the IANA registry data). */
  ref?: string;
}

/** Failure-diagnosis KB keyed on status code. */
export const DIAGNOSIS_KB: Record<number, Diagnosis> = {
  401: {
    code: 401, reason: "Unauthorized",
    summary: "The server (UAS) is challenging with digest auth via WWW-Authenticate; resend with Authorization.",
    causes: ["Missing/incorrect credentials", "Stale nonce (retry with the new nonce)", "Wrong realm or algorithm"],
    article: "sip-403-forbidden",
  },
  403: {
    code: 403, reason: "Forbidden",
    summary: "The request was understood but refused. Authentication succeeded (or was not the problem).",
    causes: ["From-user / auth-user mismatch", "IP or ACL block", "Fraud / rate-limit block", "Caller not provisioned for the route"],
    article: "sip-403-forbidden",
  },
  404: {
    code: 404, reason: "Not Found",
    summary: "The user or number does not exist at this domain.",
    causes: ["Wrong Request-URI user part", "Dial plan has no matching route", "Registration expired"],
  },
  407: {
    code: 407, reason: "Proxy Authentication Required",
    summary: "A proxy is challenging with Proxy-Authenticate; resend with Proxy-Authorization.",
    causes: ["Missing proxy credentials", "Stale nonce", "Wrong realm"],
    article: "sip-403-forbidden",
  },
  408: {
    code: 408, reason: "Request Timeout",
    summary: "No final response within the transaction timeout.",
    causes: ["Fragmented UDP INVITE exceeding MTU (try TCP)", "Downstream element unreachable", "Firewall dropping SIP"],
  },
  480: { code: 480, reason: "Temporarily Unavailable", summary: "The callee's end system was reached, but the callee is currently unavailable (RFC 3261 §21.4.18). The response does not say whether the user is registered.", causes: ["Do-not-disturb", "Not logged in, or no contact currently reachable", "The device is in a state that prevents taking the call"] },

  486: { code: 486, reason: "Busy Here", summary: "The callee is busy.", causes: ["Line in use", "Max concurrent calls reached"] },
  488: {
    code: 488, reason: "Not Acceptable Here",
    summary: "Media negotiation failed, usually because there is no common codec in the SDP offer/answer.",
    causes: ["Codec set mismatch (offer vs answer)", "Unsupported transport (SAVP vs AVP)", "No compatible media"],
    article: "sip-audio-one-way",
  },
  491: { code: 491, reason: "Request Pending", summary: "Glare: both sides sent a re-INVITE at once.", causes: ["Simultaneous re-INVITE", "Retry after a random backoff per RFC 3261 §14.1"] },
  500: { code: 500, reason: "Server Internal Error", summary: "The server hit an internal error.", causes: ["Bug / misconfiguration", "Overload", "Downstream failure"] },
  503: { code: 503, reason: "Service Unavailable", summary: "The server is overloaded or in maintenance; failover expected.", causes: ["Overload / throttling", "Maintenance", "Retry-After indicates when to retry"] },
  603: { code: 603, reason: "Decline", summary: "The callee explicitly declined globally.", causes: ["User rejected the call", "Global busy across all branches"] },
};

/**
 * Notes for a response's status code: the hand-written causes for the common
 * failures, otherwise the registry meaning. Every code from 100 to 699 gets one.
 */
export function diagnose(msg: SipMessage): Diagnosis | null {
  if (msg.type !== "response" || !msg.statusCode) return null;
  const entry = lookupResponse(msg.statusCode);
  const kb = DIAGNOSIS_KB[msg.statusCode];
  if (kb) return { ...kb, ref: entry?.ref };
  if (!entry) return null;
  return { code: entry.code, reason: entry.registered ? entry.reason : `(unregistered ${entry.reason.toLowerCase()})`, summary: entry.meaning, causes: [], ref: entry.ref };
}
