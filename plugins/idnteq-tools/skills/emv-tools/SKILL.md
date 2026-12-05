---
name: emv-tools
description: EMV chip card and payments tools from IDNTEQ, run locally with Node. Use to decode EMV TLV / BER-TLV (records, FCI, GPO, GENERATE AC, DE 55), PDOL/CDOL, look up EMV tags (TVR, AIP, CID, CVM bits), decode an APDU trace or tracer log, decode the AFL and build the static data for SDA/DDA/CDA, decode DGI / CPS perso data, recover and check EMV issuer/ICC certificates, look up CA public keys, generate or verify an ARQC/ARPC (cryptogram, session keys, Visa CVN 10/18), compute CVV/CVV2/iCVV, build or decode ISO 9564 PIN blocks (formats 0-4), Visa PVV, KCV and key components, DES/TDES/AES encrypt/decrypt, retail MAC / CMAC, SHA hashes, raw RSA, decode/unwrap/build a TR-31 / X9.143 key block, derive DUKPT keys (TDES and AES, IPEK, KSN), and decode, compare or build ISO 8583 messages.
license: MIT
compatibility: Requires Node.js 18 or later; runs offline.
metadata:
  author: IDNTEQ
  version: "0.1.0"
---

# EMV tools

The tools of idnteq.net as one command-line script. Pure computation on the input given: no
network access, no files written, no dependencies beyond Node.js 18+.

Use test keys and test data only. This applies to every key, crypto and card-data command
(ARQC, CVV, PIN block, PVV, KCV, encrypt/decrypt, MAC, TR-31, DUKPT, certificates): never pass
production keys, real PANs with real PINs, or live card data.

## How to run

```
node <skill-dir>/scripts/emv.mjs <command> [arguments] [--options]
node <skill-dir>/scripts/emv.mjs <command> --help
```

`<skill-dir>` is the folder that holds this SKILL.md. Run `--help` on a command before using it
for the first time: it lists the options, defaults, input formats and output fields.

- Hex input: spaces, line breaks, `:` `,` `_` `-` separators and a `0x` prefix are accepted.
  Odd digit counts and non-hex characters are errors, never repaired.
- Any argument or option value can be `-` (read stdin) or `@path` (read a text file). Use
  `@path` for long logs, records and certificates. `cps-decode` and `hex-dump` take a file path
  and read it as binary.
- Output: one JSON document on stdout. Errors: `error: <message>` on stderr, exit code 1 for
  bad input, 2 for a usage error (missing or unknown option).

## Task to command

| Task | Command |
|---|---|
| Decode BER-TLV (record, FCI, GPO, GENERATE AC response, DE 55) | `tlv-decode <hex>` |
| Decode a PDOL / CDOL / DDOL | `dol-decode <hex>` |
| Build TLV from tags and values | `tlv-build 9F02=000000001000 5F2A=0978` or a JSON tree |
| What is tag X; decode a value of it (TVR, AIP, CID, CVM bits) | `tag 95 0000048000` |
| Find a tag by name | `tag-search cryptogram` |
| Decode one APDU or a whole trace / log | `apdu-decode <hex>` or `apdu-decode @trace.txt` |
| Decode the AFL; build the static data to authenticate | `afl <gpo-or-afl> [@records.txt]` |
| Decode CPS / STORE DATA DGIs | `dgi-decode <hex> [--template cps-payment]` |
| Decode a bureau CPS perso file | `cps-decode <file>` |
| Show a binary file as hex | `hex-dump <file> [--offset] [--length]` |
| Check or set DES key parity | `parity <key>` |
| CVV1 / CVV2 / iCVV | `cvv --cvk --pan --expiry --service` (or `--kind cvv2/icvv`) |
| Build a PIN block (ISO 9564 formats 0-4), optionally encrypt | `pin-block-build --format 0 --pin --pan [--key]` |
| Decode a PIN block (clear or encrypted) | `pin-block-decode <block> --pan [--key]` |
| Visa PVV generate / verify | `pvv --pvk --pan --pvki --pin [--verify]` |
| Generate or verify an ARQC / TC / AAC | `arqc --profile visa-cvn18 --key --pan --psn --atc --data [--expected]` |
| ARPC (method 1 or 2) | `arpc --session-key --arqc --method m1 --arc 3030` |
| KCV of a key, or of components and the combined key | `kcv <key> [<component>...]` |
| Encrypt / decrypt (DES, TDES, AES; ECB, CBC; padding) | `encrypt` / `decrypt --key --data [--mode cbc --iv] [--pad]` |
| MAC (retail X9.19, ISO 9797-1 alg 1, AES-CMAC, TDES-CMAC) | `mac --key --data --type retail` |
| SHA-1 / SHA-256 of hex | `hash <hex>` |
| Raw RSA (modular exponentiation) | `rsa --data --exp --mod` |
| Decode / unwrap a TR-31 (X9.143) key block | `tr31-decode <block> [--kbpk]` |
| Build a TR-31 key block | `tr31-build --version D --usage P0 --kbpk --key` |
| DUKPT keys from BDK and KSN (TDES or AES) | `dukpt --bdk --ksn` |
| Recover / check issuer and ICC certificates | `cert-chain --issuer-cert ... --icc-cert ... --static-data ...` |
| CA public keys (Visa, Mastercard, Discover) | `ca-keys [--rid --index]` |
| Decode an ISO 8583 message | `iso8583-decode <hex> --dialect ascii\|asciihex\|bcd [--header]` |
| Compare two ISO 8583 messages | `iso8583-compare <a> <b>` |
| Build an ISO 8583 test message | `iso8583-build --mti 0100 2=... 3=000000` or `--template emv-auth` |

## Reading the output

- TLV nodes: `tag`, `name`, `length`, `value` (hex, primitive tags), `offset`, `decoded` (dates,
  amounts, currency/country names, text), `bitsSet` (the set bits of bitmap tags such as 95, 82,
  9B, 9F27, 9F33, 9F40, 9F66, 9F6C), `details` (AFL, CVM List, CVM Results), `warning` (the
  value breaks the tag's rules), `error` (BER problem), `children`. `clean: false` means the BER
  did not parse completely; the nodes read so far are still returned.
- 9F10 (Issuer Application Data) is shown raw: its layout belongs to the issuer and scheme.
- Crypto commands return the result plus the intermediate values (`trace`, `steps`, KCVs), so
  a mismatch can be located. `arqc --expected` adds `verdict` and `diagnosis` (input variations
  that would match: other padding, session key method, derivation option, ATC byte order).
- `tr31-decode` returns the key only when the MAC verifies (`macOk: true`).
- `dgi-decode` hides the data of encrypted DGIs (first byte 80-8F) unless `--show-encrypted`.
- `iso8583-decode --mask` masks PAN and track data in the output.
- `ca-keys` reports each key's `status` (production / test / unknown) and its public sources;
  `cert-chain` reports `trust` from that status.

## Notes on inputs

- ARQC: `--data` is the transaction data already concatenated in the order the cryptogram
  version (CVN) defines; the tool does not assemble it. Profiles: `visa-cvn10` (Option A, no
  session key, padding method 1), `visa-cvn18` (Option B, EMV common session key, method 2),
  `emv-csk` (Option A, EMV CSK, method 2). Mastercard proprietary session keys (CVN 12/13) are not
  supported.
- ISO 8583: the field layout is ISO 8583:1987; the dialect says how numbers, lengths and the
  bitmap are encoded. Network-specific private fields are decoded as their generic type.
- AFL static data: records from SFI 1-10 contribute their value without the 70 template header;
  SFI 11-30 the whole record; the AIP is appended when 9F4A lists 82 (EMV Book 3 §10.3).

## Specifications

EMV 4.4 Books 1-4 (TLV coding Book 3 Annex B, data dictionary Book 3 Annex A, cryptograms and
session keys Book 2 Annex A1, ARPC Book 2 §8.2, certificates Book 2 §5-6), EMV Card
Personalization Specification v1.0 (DGIs), ISO/IEC 7816-4 (APDUs, status words), ISO 9564-1
(PIN blocks), ISO/IEC 9797-1 and ANSI X9.19 (MACs), NIST SP 800-38B (CMAC), ANSI X9.24-1:2009
and X9.24-3:2017 (DUKPT), ASC X9 TR-31:2018 and ANSI X9.143:2021 (key blocks), ISO 8583:1987
(messages), FIPS 46-3 / SP 800-67 (TDES), FIPS 197 (AES), FIPS 180-4 (SHA).

## More

- Website, with the same tools in the browser: https://idnteq.net/tools/
- Hosted MCP server with all IDNTEQ, SimProbe and TelcoBench tools: https://api.idnteq.net/mcp
  (docs: https://api.idnteq.net/). The hosted API receives the data sent to it and does not
  store it; this skill sends nothing anywhere.
