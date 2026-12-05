# vendor/idnteq

Copied from the idnteq.net site (repository IDNTEQ/idnteq-website), `origin/main` at commit
`8461f18776532f9030db67ab383f37c35e1e3541`.

| File here | Site file | Changes |
|---|---|---|
| `hex.ts` | `src/lib/emv/hex.ts` | header line naming a former package scope replaced |
| `crypto.ts` | `src/lib/emv/crypto.ts` | header line naming a personal web address replaced |
| `errors.ts`, `codes.ts`, `sha1.ts`, `hash.ts`, `cmac.ts` | `src/lib/emv/` | none |
| `apdu.ts`, `afl.ts`, `dgi.ts`, `cps.ts`, `hexedit.ts` | `src/lib/emv/` | none |
| `cvv.ts`, `pinblock.ts`, `pvv.ts`, `arqc.ts` | `src/lib/emv/` | none |
| `tr31.ts`, `dukpt.ts`, `rsa.ts`, `certs.ts` | `src/lib/emv/` | none |
| `iso8583-decode.ts`, `iso8583-build.ts`, `iso8583-fields.ts` | `src/lib/emv/` | none |
| `ca_public_keys.json` | `src/data/ca_public_keys.json` | none |
| `tlv.ts` | (new) | stands in for the site's `src/lib/emv/tlv.ts`: same names, backed by `vendor/emv-tlv` |

The TR-31 code meanings in `src/emv/tr31-names.ts` come from the site's
`src/components/tools/strings/tr31.ts` (English strings only).

## Left out

- The site's `tlv.ts` and `src/data/emv-tags.ts`: replaced by `@idnteq/emv-tlv` (see
  `vendor/emv-tlv/SOURCE.md`), so the scheme Issuer Application Data (9F10) decoder and the
  share-link helpers are not bundled.
- Walkthrough and simulator code (`journey*.ts`, `contactless.ts`, `examples.ts`, `handoff.ts`,
  `sm.ts`, `offline-pin.ts`, `vectors.ts`): not tools, not needed.
- No content from licensed scheme documents was found in the files above. Scheme-specific DGIs
  are not named (`dgi.ts` names only the EMV CPS v1.0 Annex A DGIs). The ARQC presets cite public
  sources (AWS Payment Cryptography guide, pyemv); there is no Mastercard preset.
- `ca_public_keys.json`: every key carries its public sources (Worldpay EMV network key lists,
  EFTlab, a terminal configuration file) and a verification date; it is the list the site
  publishes at /tools/ca-keys/.

Licence: the site code is IDNTEQ's; it is published here under the repository's MIT licence.
