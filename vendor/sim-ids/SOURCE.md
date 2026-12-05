# sim-ids (vendored)

Source: IDNTEQ/sim-ids (source repo of the `@idnteq/sim-ids` npm package, MIT), commit
35ee9a3343143b8c21d596bf3c81bad6ad6f0ec5, `src/`.

Files: activationCode.ts, detect.ts, eid.ts, hex.ts, iccid.ts, imei.ts, imsi.ts, index.ts, luhn.ts,
msisdn.ts, numbering.ts. Unchanged apart from line endings (LF).

Left out: `tables.ts` (`createNumberingData`), because the skill bundles no numbering data. The
library ships no MCC/MNC or E.164 tables either: the ITU-derived dataset on simprobe.com is
reference-only (decided 2026-12-05).
