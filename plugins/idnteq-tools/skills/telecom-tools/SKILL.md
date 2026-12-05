---
name: telecom-tools
description: SMPP, SMS, SIP and SDP tools from TelcoBench by IDNTEQ, run locally with Node. Use to decode or encode an SMPP PDU (submit_sm, deliver_sm, bind, enquire_link, *_resp, TLVs) from hex, a hex dump, a captured frame or base64; parse a delivery receipt (DLR); look up an SMPP command_status / ESME error code; count SMS parts and tell GSM 7-bit from UCS-2; encode or decode SMS text, data_coding (DCS) and UDH; split a long SMS into concatenated parts; parse or lint a SIP message or a pasted SIP trace; group a pcap/pcapng capture into SIP calls and draw the call ladder; anonymize a SIP trace before sharing it; check a SIP digest response against its 401/407 challenge (MD5, SHA-256, SHA-512-256); parse SDP or check an SDP answer against its offer (codecs, payload types, direction); look up a SIP response or Warning code; format and check an E.164 phone number; split an IMSI into MCC/MNC/MSIN; code a USSD string.
license: MIT
compatibility: Requires Node.js 18 or later; runs offline.
metadata:
  author: IDNTEQ
  version: "0.1.0"
---

# TelcoBench tools (SMPP, SMS, SIP, SDP, numbers)

One bundled script, `scripts/telecom.mjs`, with no dependencies and no network access. It runs the same code as the browser tools at telcobench.com.

Run it as:

```sh
node <skill-dir>/scripts/telecom.mjs <command> [arguments] [--options]
node <skill-dir>/scripts/telecom.mjs --help              # the command list
node <skill-dir>/scripts/telecom.mjs <command> --help    # inputs, options, output fields, examples
```

`<skill-dir>` is the folder that holds this SKILL.md.

Use test keys and test data only. Digest passwords, message text and numbers given to the script stay on this machine, but traces from production carry personal data: run `sip-anonymize` on a trace before it is shared or pasted anywhere else.

## Inputs and output

- Any argument or option value can be `-` (read stdin) or `@path` (read a text file). Prefer `@path` for multi-line input (SIP messages, traces, SDP, JSON) so the shell does not mangle it.
- Binary captures: `--pcap <path>` (pcap or pcapng; Ethernet, Linux SLL, raw IP, VLAN; IPv4/IPv6; UDP and TCP with reassembly).
- Hex: spaces, `0x` prefixes, colons and line breaks are ignored. Integers: decimal or `0x..`.
- Output is JSON on stdout. On a problem the script writes `error: ...` to stderr and exits 1 (bad input) or 2 (bad usage); stdout is then empty.
- Text commands drop one trailing line break (from a file or `echo`), so a file holding the text counts the same as the text.

## Which command

| Task | Command |
|---|---|
| Decode SMPP PDUs (hex, Wireshark/tcpdump dump, TCP frame, base64); fields with offsets, TLVs, text, concatenation | `smpp-decode <input>` (`--plain` for spec-named objects, `--charset` to override data_coding) |
| Build an SMPP PDU | `smpp-encode <json>` |
| Split long text into submit_sm parts (UDH or sar_* TLVs), optionally encode the PDUs | `sms-split <text> [--dest N --source N]` |
| Count SMS parts, GSM 7-bit vs UCS-2, characters that force UCS-2 | `sms-segments <text>` |
| Text to SMS user data / user data to text | `sms-encode <text>`, `sms-decode <hex> --dcs N [--packed] [--udh]` |
| Meaning of a data_coding value | `dcs <value>` |
| Parse a User Data Header | `udh <hex>` |
| Meaning of esm_class / registered_delivery | `smpp-flags --esm-class N --registered-delivery N` |
| Parse a delivery receipt (`id:... stat:DELIVRD err:...`) | `dlr <text>` |
| SMPP error code (command_status) by value or name | `smpp-status 0x58` / `smpp-status ESME_RTHROTTLED` / `--all` |
| Parse SIP messages or a call flow; lint findings, failure diagnosis, SDP | `sip-parse <trace>` or `sip-parse --pcap <file>` (`--call <Call-ID>`) |
| Only the problems in SIP messages | `sip-lint <trace>` |
| Calls in a trace or capture, and the ladder of each | `sip-ladder <trace>` or `sip-ladder --pcap <file>` (`--summary`, `--call`) |
| Anonymize a SIP trace or capture | `sip-anonymize <trace>` or `--pcap <file>` |
| Why a SIP digest is rejected (401/407) | `sip-digest <paste> --password <test-pw>` |
| Compute a digest response from values | `sip-digest-compute --username .. --realm .. --password .. --nonce .. --method .. --uri .. [--qop auth --cnonce ..]` |
| Parse SDP | `sdp-parse <sdp-or-sip>` |
| Check an SDP answer against its offer | `sdp-check <offer> <answer>`, or `sdp-check <call-flow>` |
| SIP response code or Warning header | `sip-response 488`, `sip-response '399 host "text"'` |
| Check / format an E.164 number | `e164 <number> [--cc 44] [--national]` |
| Split an IMSI; E.214 global-title structure | `imsi <imsi> [--mnc-length 2|3] [--cc N]` |
| USSD string coding (DCS 0x0F packed with the CR rule, or UCS-2) | `ussd-encode <text>`, `ussd-decode <hex> [--dcs 0x48]` |

## smpp-encode JSON

```json
{"command": "submit_sm", "sequence_number": 1,
 "source_addr_ton": 1, "source_addr_npi": 1, "source_addr": "40404",
 "dest_addr_ton": 1, "dest_addr_npi": 1, "destination_addr": "447700900123",
 "registered_delivery": 1, "text": "Hello"}
```

- Field names are the SMPP v3.4 names. Left-out fields are empty strings or 0. command_length and sm_length are computed.
- `"text"` sets short_message and data_coding (GSM 7-bit unpacked when every character allows it, else UCS-2; `"encoding": "gsm7" | "ucs2" | "latin1"` forces one). Or give `"short_message"` as a hex string.
- Bytes anywhere: `{"hex": "..."}`. TLVs: `"tlvs": {"message_payload": {"hex": "..."}, "receipted_message_id": "1a2b", "message_state": 2}`.
- A response with an error status: `{"command": "submit_sm_resp", "command_status": 88, "sequence_number": 5}`.
- Output: `hex`, `length` and `decoded` (the PDU read back).

## Reading the output

- `smpp-decode`: `pdus[]` each with `commandName`, `statusName`, `sequenceNumber`, `fields[]` (`name`, `offset`, `length`, `raw`, `value`, `note`, `spec`, `flag` error/warn/info/ok, `children` for bitfields and TLVs), `decodedText`, `errors[]`, `warnings[]`; `concatGroups[]` reassembles concatenated parts and lists `missing` ones. A malformed PDU is reported in `errors`, not thrown.
- `sip-parse` / `sip-lint`: per message `startLine`, `summary` (one plain sentence), `lint[]` (`severity`, `title`, `detail`), `diagnosis` for 4xx-6xx (`summary`, `causes[]`, `ref`). `offerAnswer` appears when the trace holds an SDP offer and answer.
- `sip-ladder`: `calls[]` (Call-ID, method, from, to, `final`, `failed`) and per call `ladder.rows` (`from`, `to`, `label`, `kind`, `sdp`, `time`, `delta`) and `ladder.text`, one line per arrow, ready to show to the user.
- `sip-digest`: `match` is true, false or null (cannot compute: missing values or no password). `steps[]` show HA1, HA2 and the response with the password masked. When it does not match, `matchedWith` names the common mistake that reproduces the client's response (wrong method, Request-URI instead of uri, other algorithm, empty body...), and `findings[]` explains it.
- `sdp-check`: `result.summary.level` ok / warn / error; per m-line `status`, `common` codecs with both payload types, `offerOnly`, `answerOnly`, `flow` each way, `sends` (the codec each side sends), `issues[]`.
- `e164` and `imsi`: structure only. `valid` means well-formed (digits, no leading 0, at most 15 digits), not assigned or in service.

## Numbering data

No country-code or MCC/MNC tables are bundled. Without `--cc` the 1-3 digit country code is not split off, and without `--mnc-length` both 2- and 3-digit MNC readings of an IMSI are returned. For the country or operator name, use the hosted IDNTEQ API (MCP `https://api.idnteq.net/mcp`, docs `https://api.idnteq.net/`) or the website tools.

## Specifications

- SMPP v3.4 (Issue 1.2): PDUs §4, command_status §5.1.3, fields §5.2, TLVs §5.3, delivery receipt Appendix B. SMPP v5.0: added status codes, TLVs and broadcast PDUs (named and framed; bodies kept as octets).
- 3GPP TS 23.038 (GSM 7-bit alphabet and packing, UCS-2, DCS, USSD padding §6.1.2.3.1); TS 23.040 (UDH, concatenation, ports); TS 29.002 (USSD string, ISDN-AddressString).
- RFC 3261 (SIP), RFC 4566 / RFC 8866 (SDP), RFC 3264 and RFC 4317 (offer/answer), RFC 3551 (static payload types), RFC 2617, RFC 7616, RFC 8760 (digest), RFC 3966 (tel: URI), IANA SIP response and warning code registries.
- ITU-T E.164 (numbers), E.212 (IMSI), E.214 (mobile global title); 3GPP TS 23.003.

## More

- Website: https://telcobench.com/tools/ (TelcoBench by IDNTEQ; the same tools in the browser).
- Hosted MCP server with all IDNTEQ, SimProbe and TelcoBench tools: `https://api.idnteq.net/mcp` (docs: https://api.idnteq.net/). The hosted API receives the data sent to it and does not store it.
