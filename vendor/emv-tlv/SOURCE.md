# vendor/emv-tlv

Copied from the `@idnteq/emv-tlv` library (repository IDNTEQ/emv-tlv), commit
`ec178642b12474e8161338daea96e0cc12bad9f7`, folder `src/`, unchanged:
`index.ts`, `tlv.ts`, `hex.ts`, `errors.ts`, `tags/index.ts`, `tags/data.ts`, `tags/codes.ts`,
`decoders/index.ts`.

The library is the cleaned, zero-dependency version of the idnteq.net TLV parser. Its notes list
what was left out of the site code; in short: no scheme Issuer Application Data (9F10) decoder
(9F10 is shown raw), no share-link helpers, no tag entries or bit names traceable only to
scheme documents. The EMV tool bundle uses this library for all TLV parsing, including the
TLV inside APDUs, DGIs, the AFL and ISO 8583 DE 55 (see `vendor/idnteq/tlv.ts`).

Licence: MIT, (c) IDNTEQ.
