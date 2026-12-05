# SIM OTA packet fields

What `sim.mjs ota-decode` explains. Specs: ETSI TS 102 225 (secured packets), TS 102 226 (remote
APDU format), TS 101 220 annex D (TAR values), 3GPP TS 31.115 (SMS-PP transport).

## Layers, outside in

1. ENVELOPE (SMS-PP DOWNLOAD), `80 C2 ...` with BER-TLV tag D1: what the handset sends to the card.
2. SMS-DELIVER TPDU (or SMS-SUBMIT for a PoR sent back by SMS), TP-PID 7F (SIM data download),
   TP-DCS F6 (8-bit, class 2).
3. User data with a user data header: IEI `70` marks a command packet (CPI), `71` a response packet
   (RPI). Concatenated messages carry IEI `00`/`08` with the CPI in the first part only.
4. Command packet: CPL (2) | CHL (1) | SPI (2) | KIc (1) | KID (1) | TAR (3) | CNTR (5) | PCNTR (1) |
   RC/CC/DS | secured data | padding. Ciphering, when on, covers CNTR to the end.
5. Response packet (PoR): RPL (2) | RHL (1) | TAR (3) | CNTR (5) | PCNTR (1) | status code (1) |
   RC/CC/DS | additional response data.
6. Secured data: RFM/RAM commands in compact format (plain C-APDUs) or expanded format (BER-TLV
   templates `AA`/`AE`, definite or indefinite length).

## Security header

- SPI1: integrity (none, RC, CC, DS), ciphering on/off, counter handling.
- SPI2: PoR required or not, its integrity and ciphering, and whether it goes back in the
  SMS-DELIVER-REPORT or as an SMS-SUBMIT.
- KIc: ciphering algorithm (DES, 3DES 2 or 3 keys, AES) in b4..b1, key version in b8..b5.
- KID: RC/CC algorithm (CRC, DES/3DES CBC MAC, AES CMAC) in b4..b1, key version in b8..b5.
- TAR: the receiving application, e.g. `B00000`..`B0000F` RFM UICC file system, `B00010`..`B0001F`
  RFM SIM file system, `000000` Issuer Security Domain (RAM); see TS 101 220 annex D.

## PoR status codes (TS 102 225 table 5, TS 31.115 §7)

`00` PoR OK, `01` RC/CC/DS failed, `02` CNTR low, `03` CNTR high, `04` CNTR blocked, `05` ciphering
error, `06` unidentified security error, `07` insufficient memory, `08` more time needed, `09` TAR
unknown, `0A` insufficient security level, `0B` response data to be sent using SMS-SUBMIT, `0C`
response data to be sent using Send USSD; `C0`..`FE` proprietary; the rest reserved.

Use test keys and test data only.
