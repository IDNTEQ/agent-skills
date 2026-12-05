/**
 * Every SIP response code in the IANA "Session Initiation Protocol (SIP)
 * Parameters" Response Codes registry (checked 2026-12-02), with the RFC
 * section that defines it, and the Warning header warn-codes registry.
 *
 * Used by the analyzer (an explanation for any status code, Warning decoding)
 * and by the /reference/sip-response-codes/ page.
 */

export interface SipResponseCode {
  code: number;
  /** Reason phrase as registered (the default; servers may send another). */
  reason: string;
  /** Defining specification and section, e.g. "RFC 3261 §21.4.26". */
  ref: string;
  /** One neutral sentence on what the response means. */
  meaning: string;
}

const r = (code: number, reason: string, ref: string, meaning: string): SipResponseCode => ({ code, reason, ref, meaning });

export const SIP_RESPONSES: SipResponseCode[] = [
  // 1xx provisional
  r(100, "Trying", "RFC 3261 §21.1.1", "The next hop received the request and is working on it; it stops request retransmissions but says nothing about the callee."),
  r(180, "Ringing", "RFC 3261 §21.1.2", "The callee's user agent has the request and is alerting the user."),
  r(181, "Call Is Being Forwarded", "RFC 3261 §21.1.3", "A server is forwarding the call to a different set of destinations."),
  r(182, "Queued", "RFC 3261 §21.1.4", "The callee is temporarily unavailable and the server has queued the call instead of rejecting it."),
  r(183, "Session Progress", "RFC 3261 §21.1.5", "Progress information about the call; often carries SDP for early media such as ringback or announcements."),
  r(199, "Early Dialog Terminated", "RFC 6228 §5–6", "An early dialog created by a forked request has been terminated before a final response for it was sent."),
  // 2xx success
  r(200, "OK", "RFC 3261 §21.2.1", "The request succeeded."),
  r(202, "Accepted (Deprecated)", "RFC 6665 §8.3.1", "The request was accepted for processing; RFC 6665 deprecates it and SUBSCRIBE now gets 200 instead."),
  r(204, "No Notification", "RFC 5839 §8.1", "The subscription was refreshed and the resource has not changed, so no NOTIFY with full state will follow."),
  // 3xx redirection
  r(300, "Multiple Choices", "RFC 3261 §21.3.1", "The address resolved to several locations, listed in Contact; the caller chooses which to try."),
  r(301, "Moved Permanently", "RFC 3261 §21.3.2", "The user is no longer at this address; the new address is in Contact and should be used from now on."),
  r(302, "Moved Temporarily", "RFC 3261 §21.3.3", "Retry the request at the address in Contact; the redirection is not permanent."),
  r(305, "Use Proxy", "RFC 3261 §21.3.4", "The resource must be reached through the proxy given in Contact."),
  r(380, "Alternative Service", "RFC 3261 §21.3.5", "The call failed, but alternative services are possible, described in the message body."),
  // 4xx client error
  r(400, "Bad Request", "RFC 3261 §21.4.1", "The request could not be understood because of malformed syntax; the reason phrase should name the problem."),
  r(401, "Unauthorized", "RFC 3261 §21.4.2", "The request requires user authentication; the challenge is in WWW-Authenticate."),
  r(402, "Payment Required", "RFC 3261 §21.4.3", "Reserved for future use."),
  r(403, "Forbidden", "RFC 3261 §21.4.4", "The server understood the request and refuses to fulfil it; authorization will not help."),
  r(404, "Not Found", "RFC 3261 §21.4.5", "The user does not exist at the domain in the Request-URI."),
  r(405, "Method Not Allowed", "RFC 3261 §21.4.6", "The method is understood but not allowed for this address; the response must carry an Allow header."),
  r(406, "Not Acceptable", "RFC 3261 §21.4.7", "The resource can only produce content not acceptable under the request's Accept header."),
  r(407, "Proxy Authentication Required", "RFC 3261 §21.4.8", "Like 401, but the client must authenticate with a proxy; the challenge is in Proxy-Authenticate."),
  r(408, "Request Timeout", "RFC 3261 §21.4.9", "The server could not produce a response in time, for example because it could not reach the user."),
  r(410, "Gone", "RFC 3261 §21.4.10", "The user existed here but is no longer available and no forwarding address is known."),
  r(412, "Conditional Request Failed", "RFC 3903 §11.2.1", "A PUBLISH carried an entity tag (SIP-If-Match) that does not match the current state."),
  r(413, "Request Entity Too Large", "RFC 3261 §21.4.11", "The request body is larger than the server is willing or able to process."),
  r(414, "Request-URI Too Long", "RFC 3261 §21.4.12", "The Request-URI is longer than the server is willing to interpret."),
  r(415, "Unsupported Media Type", "RFC 3261 §21.4.13", "The body format is not supported; the server lists acceptable types in Accept, Accept-Encoding or Accept-Language."),
  r(416, "Unsupported URI Scheme", "RFC 3261 §21.4.14", "The server does not understand the scheme of the Request-URI."),
  r(417, "Unknown Resource-Priority", "RFC 4412 §4.6.2", "The request required a Resource-Priority namespace or value that the server does not know."),
  r(420, "Bad Extension", "RFC 3261 §21.4.15", "The server does not support an option tag listed in Proxy-Require or Require; the response lists it in Unsupported."),
  r(421, "Extension Required", "RFC 3261 §21.4.16", "The server needs an extension the client did not list in Supported; the response names it in Require."),
  r(422, "Session Interval Too Small", "RFC 4028 §6", "The Session-Expires value is below the server's minimum, which is given in Min-SE."),
  r(423, "Interval Too Brief", "RFC 3261 §21.4.17", "The expiration time of the resource (for example a registration) is too short; Min-Expires gives the minimum."),
  r(424, "Bad Location Information", "RFC 6442 §4.3", "The location information in the request was malformed or not satisfactory for the server."),
  r(425, "Bad Alert Message", "RFC 8876 §5.1", "The alert message in the request (for example a CAP emergency alert) was malformed or not satisfactory."),
  r(428, "Use Identity Header", "RFC 8224 §6.2.2", "The verification service requires an Identity header and the request had none."),
  r(429, "Provide Referrer Identity", "RFC 3892 §5", "The REFER recipient wants a valid Referred-By token before acting on the referral."),
  r(430, "Flow Failed", "RFC 5626 §11.5", "A specific outbound flow to the user agent has failed, although other flows may still work."),
  r(433, "Anonymity Disallowed", "RFC 5079 §5", "The request was rejected because it was anonymous."),
  r(436, "Bad Identity Info", "RFC 8224 §6.2.2", "The verifier could not get or use the certificate referenced by the Identity header's info parameter."),
  r(437, "Unsupported Credential", "RFC 8224 §6.2.2", "The verifier could not validate the credential (certificate) used to sign the Identity header."),
  r(438, "Invalid Identity Header", "RFC 8224 §6.2.2", "The Identity header could not be verified against the request (signature or claims do not match)."),
  r(439, "First Hop Lacks Outbound Support", "RFC 5626 §11.6", "The registrar supports outbound, but the first-hop proxy on the path does not."),
  r(440, "Max-Breadth Exceeded", "RFC 5393 §6.2", "The request could not be forked further because the Max-Breadth limit was reached."),
  r(469, "Bad Info Package", "RFC 6086 §4.2.2", "The INFO request used an Info Package the receiver did not indicate it would accept."),
  r(470, "Consent Needed", "RFC 5360 §5.9.2", "The relay needs the recipient's permission before forwarding to the URI in the request."),
  r(480, "Temporarily Unavailable", "RFC 3261 §21.4.18", "The callee's end system was contacted but the callee is currently unavailable."),
  r(481, "Call/Transaction Does Not Exist", "RFC 3261 §21.4.19", "The request does not match any existing dialog or transaction at the receiver."),
  r(482, "Loop Detected", "RFC 3261 §21.4.20", "The server found the request in a loop (its own Via already on the request with the same routing)."),
  r(483, "Too Many Hops", "RFC 3261 §21.4.21", "The request reached a Max-Forwards value of 0."),
  r(484, "Address Incomplete", "RFC 3261 §21.4.22", "The Request-URI is incomplete; typically overlap dialling with digits still to come."),
  r(485, "Ambiguous", "RFC 3261 §21.4.23", "The Request-URI matched several possible users; the response may list them in Contact."),
  r(486, "Busy Here", "RFC 3261 §21.4.24", "The callee's end system was reached but the callee will not take more calls on it now."),
  r(487, "Request Terminated", "RFC 3261 §21.4.25", "The request was cancelled by a CANCEL (or a BYE) before a final response was sent."),
  r(488, "Not Acceptable Here", "RFC 3261 §21.4.26", "Some aspect of the session description (media, codec, transport) is not acceptable at this endpoint."),
  r(489, "Bad Event", "RFC 6665 §8.3.2", "The SUBSCRIBE or NOTIFY names an event package the server does not understand."),
  r(491, "Request Pending", "RFC 3261 §21.4.27", "Another request is pending within the same dialog (re-INVITE glare)."),
  r(493, "Undecipherable", "RFC 3261 §21.4.28", "The request carried an encrypted S/MIME body for which the receiver has no suitable key."),
  r(494, "Security Agreement Required", "RFC 3329 §6.4", "The server requires a security mechanism agreement first; the options are in Security-Server."),
  // 5xx server error
  r(500, "Server Internal Error", "RFC 3261 §21.5.1", "The server hit an unexpected condition; Retry-After may say when to try again."),
  r(501, "Not Implemented", "RFC 3261 §21.5.2", "The server does not support the functionality needed, for example an unknown method."),
  r(502, "Bad Gateway", "RFC 3261 §21.5.3", "A gateway or proxy received an invalid response from a downstream server."),
  r(503, "Service Unavailable", "RFC 3261 §21.5.4", "The server is temporarily overloaded or in maintenance; Retry-After may say when to try again."),
  r(504, "Server Time-out", "RFC 3261 §21.5.5", "The server did not get a timely response from a server it contacted (for example a location server)."),
  r(505, "Version Not Supported", "RFC 3261 §21.5.6", "The server does not support the SIP protocol version in the request."),
  r(513, "Message Too Large", "RFC 3261 §21.5.7", "The request message is longer than the server can process."),
  r(555, "Push Notification Service Not Supported", "RFC 8599 §8.1", "The proxy does not support the push notification service named in the REGISTER."),
  r(580, "Precondition Failure", "RFC 3312 §8", "The server could not meet the preconditions (for example QoS) required for the session."),
  // 6xx global failure
  r(600, "Busy Everywhere", "RFC 3261 §21.6.1", "The callee is busy and knows no other end system will take the call."),
  r(603, "Decline", "RFC 3261 §21.6.2", "The callee's machine was reached but the user explicitly does not wish to take part."),
  r(604, "Does Not Exist Anywhere", "RFC 3261 §21.6.3", "The server has authoritative information that the user in the Request-URI does not exist anywhere."),
  r(606, "Not Acceptable", "RFC 3261 §21.6.4", "The user was contacted but some aspect of the session description is not acceptable anywhere."),
  r(607, "Unwanted", "RFC 8197 §4", "The called party did not want this call (for example it was judged to be spam)."),
  r(608, "Rejected", "RFC 8688 §3", "An intermediary, such as a call-analytics service, rejected the call on the callee's behalf."),
];

const BY_CODE = new Map(SIP_RESPONSES.map((e) => [e.code, e]));

const CLASS_FALLBACK: Record<number, { reason: string; ref: string; meaning: string }> = {
  1: { reason: "Provisional", ref: "RFC 3261 §21.1", meaning: "An unregistered provisional response; treat it like 183 Session Progress (RFC 3261 §8.1.3.2)." },
  2: { reason: "Success", ref: "RFC 3261 §21.2", meaning: "An unregistered success response; treat it like 200 OK (RFC 3261 §8.1.3.2)." },
  3: { reason: "Redirection", ref: "RFC 3261 §21.3", meaning: "An unregistered redirection response; treat it like 300 Multiple Choices (RFC 3261 §8.1.3.2)." },
  4: { reason: "Client error", ref: "RFC 3261 §21.4", meaning: "An unregistered client-error response; treat it like 400 Bad Request (RFC 3261 §8.1.3.2)." },
  5: { reason: "Server error", ref: "RFC 3261 §21.5", meaning: "An unregistered server-error response; treat it like 500 Server Internal Error (RFC 3261 §8.1.3.2)." },
  6: { reason: "Global failure", ref: "RFC 3261 §21.6", meaning: "An unregistered global-failure response; treat it like 600 Busy Everywhere (RFC 3261 §8.1.3.2)." },
};

/**
 * The registry entry for a status code; an unregistered code in 100–699 gets
 * the class-level entry (`registered: false`), anything else null.
 */
export function lookupResponse(code: number): (SipResponseCode & { registered: boolean }) | null {
  const hit = BY_CODE.get(code);
  if (hit) return { ...hit, registered: true };
  const cls = CLASS_FALLBACK[Math.floor(code / 100)];
  if (!cls || code < 100 || code > 699) return null;
  return { code, ...cls, registered: false };
}

/** Warning header warn-codes (RFC 3261 §20.43 and the IANA warn-codes registry). */
export const SIP_WARNING_CODES: Record<number, { text: string; ref: string }> = {
  300: { text: "Incompatible network protocol: one or more network protocols in the session description are not available.", ref: "RFC 3261 §20.43" },
  301: { text: "Incompatible network address formats: one or more network address formats in the session description are not available.", ref: "RFC 3261 §20.43" },
  302: { text: "Incompatible transport protocol: one or more transport protocols in the session description are not available.", ref: "RFC 3261 §20.43" },
  303: { text: "Incompatible bandwidth units: one or more bandwidth measurement units in the session description were not understood.", ref: "RFC 3261 §20.43" },
  304: { text: "Media type not available: one or more media types in the session description are not available.", ref: "RFC 3261 §20.43" },
  305: { text: "Incompatible media format: one or more media formats (codecs) in the session description are not available.", ref: "RFC 3261 §20.43" },
  306: { text: "Attribute not understood: one or more media attributes in the session description are not supported.", ref: "RFC 3261 §20.43" },
  307: { text: "Session description parameter not understood: a parameter other than those above was not understood.", ref: "RFC 3261 §20.43" },
  308: { text: "Incompatible language specification: the requested languages are not supported.", ref: "RFC 8373 §5.2" },
  330: { text: "Multicast not available: the site where the user is located does not support multicast.", ref: "RFC 3261 §20.43" },
  331: { text: "Unicast not available: the site where the user is located does not support unicast (usually because of a firewall).", ref: "RFC 3261 §20.43" },
  370: { text: "Insufficient bandwidth: the bandwidth in the session description exceeds what is known to be available.", ref: "RFC 3261 §20.43" },
  380: { text: "SIPS Not Allowed: the SIPS scheme is not allowed here (for example no SIPS contacts are registered).", ref: "RFC 5630 §9" },
  381: { text: "SIPS Required: the UAS or proxy requires the SIPS scheme.", ref: "RFC 5630 §9" },
  399: { text: "Miscellaneous warning: free text for a human or a log; a receiver must not take automated action on it.", ref: "RFC 3261 §20.43" },
};

export interface DecodedWarning {
  code: number;
  agent: string;
  text: string;
  /** Registered meaning, or undefined for an unregistered code. */
  meaning?: string;
  ref?: string;
}

/**
 * Parse a Warning header value: `warn-code SP warn-agent SP warn-text`,
 * comma-separated (RFC 3261 §20.43, §25.1). Commas inside the quoted text are kept.
 */
export function parseWarning(value: string): DecodedWarning[] {
  const out: DecodedWarning[] = [];
  const re = /(\d{3})\s+(\S+)\s+"((?:[^"\\]|\\.)*)"/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(value))) {
    const code = parseInt(m[1], 10);
    const reg = SIP_WARNING_CODES[code];
    out.push({ code, agent: m[2], text: m[3].replace(/\\(.)/g, "$1"), meaning: reg?.text, ref: reg?.ref });
  }
  return out;
}
