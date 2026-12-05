# Identifier layouts

Short reference for the values `sim.mjs` parses. Digits only unless stated.

## ICCID (ITU-T E.118, ISO/IEC 7812)

`89` (MII, telecom) + country code (1 to 3 digits, E.164) + issuer identifier + account number +
Luhn check digit. 18 to 20 digits in total (19 or 20 in practice).

EF_ICCID (FID 2FE2, ETSI TS 102 221 §13.2) holds it as 10 bytes of swapped-nibble BCD, padded with F:
`8955010012832773428` is stored as `98 55 10 00 21 38 72 37 24 F8`.

## IMSI (ITU-T E.212, 3GPP TS 23.003 §2)

MCC (3 digits) + MNC (2 or 3 digits) + MSIN; at most 15 digits. The MNC length depends on the MCC and
the operator; on the card it is byte 4 of EF_AD (TS 31.102 §4.2.18).

EF_IMSI (6F07, TS 31.102 §4.2.2), 9 bytes: a length byte (number of bytes that follow), then the
digits as swapped-nibble BCD. The low nibble of the first data byte is the identity type (IMSI) plus the
parity bit (`9` = odd number of digits, `1` = even); the first digit is its high nibble. Padded with F.
`310150123456789` is
`08 39 01 51 10 32 54 76 98`.

## EID (GSMA SGP.29)

32 digits: `89` + country code (3 digits) + EUM identifier + EUM-specific digits + 2 check digits.
The check digits make the whole number ≡ 1 (mod 97) (ISO/IEC 7064 MOD 97-10).

## IMEI and IMEISV (3GPP TS 23.003 §6.2, Annex B)

IMEI: TAC (8) + SNR (6) + check digit (Luhn over the 14 digits) = 15 digits.
IMEISV: TAC (8) + SNR (6) + SVN (2) = 16 digits, no check digit.
Annex B example: TAC 26053179, SNR 311383 → check digit 7.

## MSISDN (ITU-T E.164, TS 23.003 §3.3)

Country code (1 to 3 digits) + national significant number, at most 15 digits, written `+<digits>`.

## eSIM activation code (GSMA SGP.22 §4.1)

`LPA:` + `1$<SM-DP+ address>$<Matching ID>[$<SM-DP+ OID>][$<1 = confirmation code required>][$<CI public key indicator>]`.
The `LPA:` prefix is in the QR code; manual entry leaves it out. The Matching ID may be empty.
