# TelcoBench site code (vendored)

- Origin: telco-tools-website (telcobench.com), `origin/main` at d052ae5.
- Copied unchanged from `src/lib/`, except the one import noted below:

| File here | Site file |
|---|---|
| `lib/sip/parse.ts` | `src/lib/sip/parse.ts` |
| `lib/sip/sdp.ts` | `src/lib/sip/sdp.ts` |
| `lib/sip/lint.ts` | `src/lib/sip/lint.ts` |
| `lib/sip/responses.ts` | `src/lib/sip/responses.ts` (IANA SIP response and warning codes) |
| `lib/sip/calls.ts` | `src/lib/sip/calls.ts` |
| `lib/sip/anonymize.ts` | `src/lib/sip/anonymize.ts` |
| `lib/sip/digest.ts` | `src/lib/sip/digest.ts` |
| `lib/sip/offer-answer.ts` | `src/lib/sip/offer-answer.ts` |
| `lib/sip/pcap.ts` | `src/lib/sip/pcap.ts` (pure reader; the browser Worker wrapper `pcap.worker.ts` is not used) |
| `lib/hash.ts` | `src/lib/hash.ts` (MD5, SHA-256, SHA-512/256 in plain TypeScript) |
| `lib/ussd/coding.ts` | `src/lib/ussd/coding.ts`; its import `../smpp/gsm7.js` now points at `../../../smpp-pdu/text/gsm7.js` (same functions, from the smpp-pdu library) |

Not taken:
- `src/lib/numbering/countrycodes.ts`, `mccmnc.ts`, `numbers.ts`: built on ITU-derived country-code and MCC/MNC tables, which are reference-only (owner decision 2026-12-05). The skill uses `sim-ids` parsers without data instead.
- The USSD simulator (`ussd/machine.ts`, `signalling.ts`, `examples.ts`): interactive, not a computation.
- `share.ts`, `next-steps.ts`, `next-live.ts`, `tool-search.ts`, examples files: site UI only.
- `src/lib/smpp/*`, `src/lib/sms/segments.ts`, `src/lib/hex.ts`: the @idnteq/smpp-pdu library has the same code.

All of it implements public specifications (RFC 3261, 3264, 4566/8866, 2617, 7616, 8760, 3551, 3966; IANA registries; 3GPP TS 23.038 / 29.002). Nothing from NDA or licensed documents.
