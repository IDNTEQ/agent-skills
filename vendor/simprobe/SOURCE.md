# simprobe.com site code (vendored)

Source: IDNTEQ gsm-tools-website (simprobe.com), `origin/main` at
e27d65bb9a63f1a80f4a0363b6d1cc2b7ed0aeb1, `src/lib/gsm/`.

| File here | Site file | Changes |
|---|---|---|
| hex.ts | src/lib/gsm/hex.ts | header comment shortened (named an internal planning doc and a desktop product) |
| statusWords.ts | src/lib/gsm/statusWords.ts | none |
| apdu.ts | src/lib/gsm/apdu.ts | none |
| fcp.ts | src/lib/gsm/fcp.ts | none |
| filesystem.ts | src/lib/gsm/filesystem.ts | none |
| efDecoders.ts | src/lib/gsm/efDecoders.ts | none |
| crypto/crypto.ts | src/lib/gsm/crypto/crypto.ts | header comment rewritten (named a personal site and repo) |
| crypto/hex.ts | src/lib/gsm/crypto/hex.ts | header comment rewritten (named a personal package scope) |
| ota/hex.ts, security.ts, commandPacket.ts, responsePacket.ts, knownTars.ts, inspector.ts, otaCrypto.ts, remoteCommands.ts, smsPp.ts | src/lib/gsm/ota/*.ts | "(sim-explorer, MIT)" in the headers became "(IDNTEQ, MIT)"; one comment no longer names the desktop app |

All files: line endings normalised to LF.

The OTA code implements public specifications only: ETSI TS 102 225 (secured packets), TS 102 226
(RFM/RAM command strings), TS 101 220 annex D (TAR allocations, `knownTars.ts`) and 3GPP TS 31.115
(SMS-PP). It holds no keys: keys come from the caller (test keys only).

Not taken: `mccmnc.ts` and `data/e212.json`, `data/e164.json` (the ITU-derived numbering dataset is
reference-only on the site; no data tables are bundled), the identifier modules (taken from @idnteq/sim-ids
instead), `ota/card.ts`, `ota/usimFs.ts`, `ota/trace.ts`, `ota/scp81.ts`, `ota/smsReturn.ts` (the
simulated card and walkthrough helpers of the site's OTA journey, not a tool), `cat/`, `tls/`,
`crypto/sha256.ts`, `smpp.ts`, and the tests.
