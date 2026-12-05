---
name: sim-tools
description: SIM, USIM and eSIM tools from SimProbe by IDNTEQ (simprobe.com), run locally. Use to parse or validate an ICCID (Luhn), IMSI (MCC/MNC/MSIN, 2- or 3-digit MNC), EID (MOD 97-10 check digits), IMEI/IMEISV or MSISDN; to convert EF_ICCID or EF_IMSI swapped-nibble BCD both ways; to split or build an eSIM activation code (LPA:1$... string from a QR code, SGP.22); to decode or build a SIM/UICC command APDU, explain a status word (6A82, 9864...) or a SELECT FCP response; to look up a SIM file (EF_IMSI, EF_AD, 6F07...) with its access conditions and SELECT commands, or decode EF_AD, EF_SPN, EF_UST and EF_EST content; and to decode SIM OTA hex (SMS-PP ENVELOPE, secured command packet, PoR, SPI/KIc/KID/TAR, RFM/RAM scripts, ETSI TS 102 225/226, 3GPP TS 31.115), with test keys to decipher and check the CC.
license: MIT
compatibility: Requires Node.js 18 or later; runs offline.
metadata:
  author: IDNTEQ
  version: "0.1.0"
---

# SIM tools (SimProbe by IDNTEQ)

One self-contained script, `scripts/sim.mjs`, with the computations of the simprobe.com tools. It needs
Node.js 18+, has no dependencies and makes no network calls.

Run it as `node <skill-dir>/scripts/sim.mjs <command> [arguments] [options]`, where `<skill-dir>` is the
folder that holds this SKILL.md. `node <skill-dir>/scripts/sim.mjs --help` lists the commands;
`<command> --help` gives the options and examples of one command.

Use test keys and test data only. Treat ICCIDs, IMSIs and keys from live cards as sensitive.

## Which command

| Task | Command |
|---|---|
| Not sure what a pasted value is (ICCID, IMSI, EID, activation code; printed or raw EF hex) | `detect <value>` |
| Parse / check an ICCID, printed or raw EF_ICCID | `iccid <iccid> [--raw]` |
| Make a Luhn-valid test ICCID | `iccid-generate --prefix 89.. --length 19 [--fill digits]` |
| ICCID digits to EF_ICCID bytes / back | `iccid-to-bcd <digits>`, `bcd-to-iccid <hex>` |
| Parse an IMSI (both MNC splits), printed or raw EF_IMSI | `imsi <imsi> [--mnc-length 2\|3]` |
| IMSI to EF_IMSI bytes / back | `ef-imsi-encode <imsi>`, `ef-imsi-decode <hex>` |
| Parse / check an EID; complete 30 digits with check digits | `eid <eid>`, `eid-build <30 digits>` |
| Parse an IMEI or IMEISV; build one from TAC + SNR | `imei <imei>`, `imei-build --tac --snr [--svn]` |
| Check an MSISDN against E.164 | `msisdn <number>` |
| Split / check an eSIM activation code; build one | `activation-code <code>`, `activation-code-build --smdp --matching-id [...]` |
| Luhn check of any digit string | `luhn <digits>` |
| Decode a command APDU (+ its status word, + SELECT FCP response) | `apdu-decode <hex> [--sw 9000] [--response <hex>]` |
| Build a command APDU (Lc computed) | `apdu-build --cla 00 --ins A4 --p1 00 --p2 04 --data 3F00 [--le 00]` |
| Explain a status word; list the table | `sw <sw> [--ins <hex>]`, `sw list` |
| Decode an FCP template (SELECT response, tag 62) | `fcp <hex>` |
| SIM file system: list files; look up a file, its access and SELECT APDUs | `fs`, `fs <fid\|name\|text>` |
| Decode EF content | `ef-decode <iccid\|imsi\|spn\|ad\|ust\|est\|FID> <hex>` |
| Explain SIM OTA hex (envelope, TPDU, packet, PoR, script) | `ota-decode <hex-lines> [--kind ...] [--kic <hex>] [--kid <hex>]` |

## Input

- Hex may contain spaces, colons, dashes or `0x` prefixes; case does not matter. Unquoted spaced hex
  (`apdu-decode 00 A4 00 04 02 3F 00`) is joined, so quoting is optional.
- Any value can be `-` (read stdin) or `@path` (read a text file), e.g. `ota-decode @trace.txt`.
- `ota-decode` reads one item per line, in order: a PoR after its command is read with that command's
  SPI, KIc and KID, and the parts of a concatenated SMS are joined. `--kind` forces how each line is read:
  `auto` (default), `envelope`, `tpdu`, `user-data`, `command-packet`, `response-packet`, `script`,
  `script-response`. `--kic`/`--kid` take a key of 8, 16, 24 or 32 bytes.

## Output

JSON on stdout. On a problem the script writes `error: <message>` to stderr and exits 1 (bad input) or
2 (bad usage: unknown command or option, missing argument); stdout is then empty.

- Parsers do not fail on a wrong check digit or an unusual length: they return the fields with
  `warnings` (something is wrong) and `notes` (context). Always read `warnings`.
- `iccid`: `luhnValid`, `computedCheckDigit`, `segments` (MII, issuer/account, check digit) and
  `onCardBcd` (the EF_ICCID bytes).
- `imsi`: `kind` is `plain` or `raw` (EF_IMSI). `interpretations` holds the 2- and 3-digit MNC splits;
  `preferred` is set only when `--mnc-length` is given (byte 4 of EF_AD on the card says which).
- `apdu-decode`: `case` (1 to 4; 0 = inconsistent lengths), `ins.name`, `p1p2Meaning`, `fields`
  (label, hex, meaning per byte group), `le` (`"max"` for 00), `statusWord`, and for a SELECT the
  `file` it reaches.
- `sw`: `category` is `ok`, `warning`, `error` or `info`; `detail` gives the follow-up (e.g. GET
  RESPONSE with Le).
- `fs`: `select` holds the UICC SELECT commands (CLA 00, by AID then path, `7FFF` = current ADF);
  `classicSelect` the classic SIM chain (CLA A0) or null inside an ADF; `efDecoder` the `ef-decode` name.
- `ota-decode`: a tree of `{ name, value, note, tone, children }`. `tone` appears when it means
  something: `Good` (a check passed, e.g. CC matches), `Bad` (wrong), `Warning` (not checked or worth a
  look), `Muted` (not available, e.g. still ciphered). Without keys the ciphered part stays ciphered and
  the CC is not checked.

## Country and operator names

No MCC/MNC or E.164 country tables are bundled (the ITU-derived list on simprobe.com is reference-only).
So the parsers do not split the 1 to 3 digit country code of an ICCID or MSISDN, and do not name
countries or operators. For names, use the hosted API (https://api.idnteq.net/, MCP server
https://api.idnteq.net/mcp) or the list at https://simprobe.com/reference/mcc-mnc/.

## Specifications

- ICCID: ITU-T E.118, ISO/IEC 7812 (MII, Luhn); EF_ICCID: ETSI TS 102 221 §13.2.
- IMSI: ITU-T E.212, 3GPP TS 23.003 §2; EF_IMSI and EF_AD: 3GPP TS 31.102 §4.2.2, §4.2.18.
- MSISDN: ITU-T E.164, 3GPP TS 23.003 §3.3. IMEI/IMEISV: 3GPP TS 23.003 §6.2 and Annex B.
- EID: GSMA SGP.29 (MOD 97-10, ISO/IEC 7064). Activation code: GSMA SGP.22 §4.1 (and SGP.32).
- APDUs and status words: ISO/IEC 7816-4, ETSI TS 102 221 (UICC), 3GPP TS 51.011 (classic SIM),
  TS 31.102 (USIM), GlobalPlatform commands where named.
- OTA: ETSI TS 102 225 (secured packets: SPI, KIc, KID, TAR, CNTR, RC/CC/DS), TS 102 226 (RFM/RAM),
  TS 101 220 annex D (TAR allocations), 3GPP TS 31.115 (SMS-PP).

More detail: [references/identifiers.md](references/identifiers.md) (identifier layouts) and
[references/ota.md](references/ota.md) (OTA packet fields).

## More

- Website, with the same tools in the browser: https://simprobe.com/tools/
- Hosted MCP server with these and the IDNTEQ EMV and TelcoBench tools: https://api.idnteq.net/mcp
  (docs: https://api.idnteq.net/). The skill runs on this machine; the hosted API receives the data
  sent to it and does not store it.
