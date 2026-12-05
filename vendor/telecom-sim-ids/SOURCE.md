# @idnteq/sim-ids (vendored for telecom-tools)

- Origin: IDNTEQ/sim-ids, npm package `@idnteq/sim-ids` (private staging repo, MIT, © 2026 IDNTEQ), commit 0930a20, `src/` copied unchanged.
- Used by the `telecom-tools` skill only for `parseMsisdn` (E.164) and `parseImsi` (E.212), without numbering data.
- Kept separate from any `vendor/sim-ids/` copy so the SIM and telecom skills can be updated independently.
- No MCC/MNC or E.164 country-code tables: the ITU-derived datasets are reference-only (owner decision 2026-12-05).
