/**
 * EMV data element dictionary. Every entry cites the public EMVCo book that
 * defines the tag in `source`: EMV 4.4 Books 1–4, or the EMV Contactless
 * Books (A and C-x) for the contactless qualifiers. Payment-system-specific
 * layouts are not included.
 *
 * Bit maps for AIP (82), AUC (9F07), TVR (95), TSI (9B) and CID (9F27) follow
 * EMV 4.4 Book 3 (Annex C1, C2, C5, C6 and Table 15); Terminal Capabilities
 * (9F33) and Additional Terminal Capabilities (9F40) follow EMV 4.4 Book 4
 * Annex A2/A3. Those maps live in `emv-tlv/decoders`. Bits that Book 3
 * reserves for the EMV Contactless Specifications are labelled as
 * kernel-dependent.
 *
 * Each tag has exactly one definition (checked by a test).
 *
 * `format`: b=binary, n=numeric(BCD), an=alphanumeric, ans=alphanumeric special,
 * cn=compressed numeric.
 */
import {
  AIP_BITS, AUC_BITS, TVR_BITS, TSI_BITS, CID_MAP, TERMINAL_CAPABILITIES_BITS, ADDITIONAL_TERMINAL_CAPABILITIES_BITS,
  type BitDef, type EnumDef,
} from '../decoders/index.js';

export interface TagDef {
  tag: string;
  name: string;
  format?: 'b' | 'n' | 'an' | 'ans' | 'cn' | 'var';
  /** Value length in bytes: exact ("2", "1 or 3"), a range ("5-16"), "up to N" or "var". */
  length?: string;
  /** The public EMVCo book that defines the tag. */
  source?: string;
  /** The template the tag appears in, when the book names one. */
  template?: string;
  description?: string;
  /** For bitmap tags: declarative bit meanings. */
  bits?: BitDef[];
  /** For bitmap tags: multi-bit enumerated fields (e.g. CID b8-b7). */
  enums?: EnumDef[];
  /** Decoding hint used by `emvDictionary`. */
  render?: 'date_yymmdd' | 'time_hhmmss' | 'amount' | 'country_n' | 'currency_n' | 'ascii' | 'numeric'
    /** structured decoders in `emv-tlv/decoders` */
    | 'afl' | 'cvm_list' | 'cvm_results';
}

export const EMV_TAGS: TagDef[] = [
  { tag: '4F', name: 'Application Dedicated File (ADF) Name / AID', format: 'b', length: '5-16', source: 'Book 1', description: 'Identifies the application as described in ISO/IEC 7816-5 (the AID).' },
  { tag: '50', name: 'Application Label', format: 'ans', length: '1-16', source: 'Book 1', render: 'ascii', description: 'Mnemonic associated with the AID, shown to the cardholder during selection.' },
  { tag: '57', name: 'Track 2 Equivalent Data', format: 'b', length: 'var', source: 'Book 3', description: 'Magnetic-stripe track-2 equivalent: PAN, separator (D), expiry, service code, discretionary data.' },
  { tag: '5A', name: 'Application Primary Account Number (PAN)', format: 'cn', length: 'var', source: 'Book 3', render: 'numeric', description: 'The card PAN, compressed numeric, right-padded with F.' },
  { tag: '5F20', name: 'Cardholder Name', format: 'ans', length: '2-26', source: 'Book 3', render: 'ascii' },
  { tag: '5F24', name: 'Application Expiration Date', format: 'n', length: '3', source: 'Book 3', render: 'date_yymmdd', description: 'YYMMDD after which the application expires.' },
  { tag: '5F25', name: 'Application Effective Date', format: 'n', length: '3', source: 'Book 3', render: 'date_yymmdd' },
  { tag: '5F28', name: 'Issuer Country Code', format: 'n', length: '2', source: 'Book 3', render: 'country_n' },
  { tag: '5F2A', name: 'Transaction Currency Code', format: 'n', length: '2', source: 'Book 4', render: 'currency_n' },
  { tag: '5F2D', name: 'Language Preference', format: 'an', length: '2-8', source: 'Book 3', render: 'ascii' },
  { tag: '5F30', name: 'Service Code', format: 'n', length: '2', source: 'Book 3', render: 'numeric' },
  { tag: '5F34', name: 'Application PAN Sequence Number (PSN)', format: 'n', length: '1', source: 'Book 3', render: 'numeric' },
  // Issuer response data: EMV 4.4 Book 3 Annex A1 (Table 37: tag, format, length, template), §10.9 and §10.10 (online processing, issuer-to-card script processing); Book 2 §8.2 (ARPC).
  { tag: '71', name: 'Issuer Script Template 1', format: 'b', length: 'var', source: 'Book 3', description: 'Constructed template holding issuer script commands (86) and optionally the script identifier (9F18). The terminal sends the commands to the card before the second GENERATE AC.' },
  { tag: '72', name: 'Issuer Script Template 2', format: 'b', length: 'var', source: 'Book 3', description: 'Constructed template holding issuer script commands (86) and optionally the script identifier (9F18). The terminal sends the commands to the card after the second GENERATE AC.' },
  { tag: '82', name: 'Application Interchange Profile (AIP)', format: 'b', length: '2', source: 'Book 3', description: 'Indicates the capabilities of the card to support specific functions. Bit meanings per EMV 4.4 Book 3 Annex C1; several bits are reserved for the contactless kernels and mean different things per kernel.', bits: AIP_BITS },
  { tag: '84', name: 'Dedicated File (DF) Name', format: 'b', length: '5-16', source: 'Book 1', description: 'Returned in the FCI; identifies the selected application.' },
  { tag: '86', name: 'Issuer Script Command', format: 'b', length: 'up to 261', source: 'Book 3', template: '71 or 72', description: 'One command APDU of an issuer script, sent by the terminal to the card as it is (for example PUT DATA, PIN CHANGE/UNBLOCK or APPLICATION BLOCK with secure messaging).' },
  { tag: '87', name: 'Application Priority Indicator', format: 'b', length: '1', source: 'Book 3' },
  { tag: '88', name: 'Short File Identifier (SFI)', format: 'b', length: '1', source: 'Book 3' },
  { tag: '8A', name: 'Authorisation Response Code (ARC)', format: 'an', length: '2', source: 'Book 3', render: 'ascii', description: 'Disposition of the authorisation, from the issuer, or generated by the terminal when it could not go online (Y1, Z1, Y3, Z3; EMV 4.4 Book 4). CDOL2 usually requests it, so the terminal passes it to the card in the second GENERATE AC.' },
  { tag: '8C', name: 'Card Risk Management Data Object List 1 (CDOL1)', format: 'b', length: 'var', source: 'Book 3', description: 'DOL of tags+lengths the terminal supplies to the first GENERATE AC.' },
  { tag: '8D', name: 'Card Risk Management Data Object List 2 (CDOL2)', format: 'b', length: 'var', source: 'Book 3', description: 'DOL for the second GENERATE AC.' },
  // EMV 4.4 Book 3 §10.5 and Annex C3 (Tables 43, 44).
  { tag: '8E', name: 'Cardholder Verification Method (CVM) List', format: 'b', length: 'var', source: 'Book 3', render: 'cvm_list', description: 'Amount X (4 bytes) and amount Y (4 bytes) in the application currency, then CV Rules of 2 bytes each: the CVM code (with bit 7 "apply the next rule if this one is unsuccessful") and the condition under which the rule applies. The decoder lists every rule.' },
  { tag: '8F', name: 'Certification Authority Public Key Index (CA PKI)', format: 'b', length: '1', source: 'Book 3', description: 'Identifies the CA public key (with the RID) used in offline data authentication.' },
  { tag: '90', name: 'Issuer Public Key Certificate', format: 'b', length: 'var', source: 'Book 2' },
  { tag: '91', name: 'Issuer Authentication Data', format: 'b', length: '8-16', source: 'Book 3', description: 'Data from the issuer for online issuer authentication (EMV 4.4 Book 2 §8.2). ARPC method 1: the 8-byte ARPC followed by the 2-byte Authorisation Response Code. ARPC method 2: the 4-byte ARPC, the 4-byte Card Status Update and up to 8 bytes of proprietary authentication data.' },
  { tag: '92', name: 'Issuer Public Key Remainder', format: 'b', length: 'var', source: 'Book 2' },
  { tag: '93', name: 'Signed Static Application Data (SSAD)', format: 'b', length: 'var', source: 'Book 2' },
  // EMV 4.4 Book 3 §10.2.
  { tag: '94', name: 'Application File Locator (AFL)', format: 'b', length: 'var', source: 'Book 3', render: 'afl', description: 'List of SFI + record ranges the terminal reads, 4 bytes per entry: SFI (1–30), first record, last record, and how many of those records are used for offline data authentication. The decoder checks each entry.' },
  { tag: '95', name: 'Terminal Verification Results (TVR)', format: 'b', length: '5', source: 'Book 3', description: 'Status of the different functions as seen from the terminal.', bits: TVR_BITS },
  { tag: '97', name: 'Transaction Certificate Data Object List (TDOL)', format: 'b', length: 'var', source: 'Book 3' },
  { tag: '9A', name: 'Transaction Date', format: 'n', length: '3', source: 'Book 4', render: 'date_yymmdd' },
  { tag: '9B', name: 'Transaction Status Information (TSI)', format: 'b', length: '2', source: 'Book 3', bits: TSI_BITS },
  { tag: '9C', name: 'Transaction Type', format: 'n', length: '1', source: 'Book 4', render: 'numeric', description: '00=purchase, 01=cash, 09=purchase w/ cashback, 20=refund.' },
  { tag: '9F02', name: 'Amount, Authorised (Numeric)', format: 'n', length: '6', source: 'Book 4', render: 'amount' },
  { tag: '9F03', name: 'Amount, Other (Numeric)', format: 'n', length: '6', source: 'Book 4', render: 'amount' },
  { tag: '9F05', name: 'Application Discretionary Data', format: 'b', length: '1-32', source: 'Book 3' },
  { tag: '9F06', name: 'Application Identifier (AID) — terminal', format: 'b', length: '5-16', source: 'Book 3' },
  { tag: '9F07', name: 'Application Usage Control (AUC)', format: 'b', length: '2', source: 'Book 3', bits: AUC_BITS },
  { tag: '9F08', name: 'Application Version Number (ICC)', format: 'b', length: '2', source: 'Book 3' },
  { tag: '9F09', name: 'Application Version Number (Terminal)', format: 'b', length: '2', source: 'Book 3' },
  { tag: '9F0D', name: 'Issuer Action Code — Default', format: 'b', length: '5', source: 'Book 3' },
  { tag: '9F0E', name: 'Issuer Action Code — Denial', format: 'b', length: '5', source: 'Book 3' },
  { tag: '9F0F', name: 'Issuer Action Code — Online', format: 'b', length: '5', source: 'Book 3' },
  // Length var. up to 32 per EMV 4.4 Book 3 Annex A. Its contents are proprietary, so no layout is decoded.
  { tag: '9F10', name: 'Issuer Application Data (IAD)', format: 'b', length: '1-32', source: 'Book 3', description: 'Proprietary application data for transmission to the issuer in an online transaction, returned by the card in the GENERATE AC response. Its layout is set by the payment system and the issuer, so this package shows the value raw.' },
  { tag: '9F11', name: 'Issuer Code Table Index', format: 'n', length: '1', source: 'Book 3' },
  { tag: '9F12', name: 'Application Preferred Name', format: 'ans', length: '1-16', source: 'Book 3', render: 'ascii' },
  // Counters and offline limits: EMV 4.4 Book 3 Annex A1 (Table 33: name, format, length, template), §10.6.3 (velocity checking: 9F13, 9F14, 9F23 with 9F36) and §6.5.7 / §10.5.1 (GET DATA of 9F17 for offline PIN); cross-checked against OpenEMV emv-utils src/emv_tags.h.
  { tag: '9F13', name: 'Last Online Application Transaction Counter (ATC) Register', format: 'b', length: '2', source: 'Book 3', description: 'The ATC value of the last transaction that went online. The terminal reads it with GET DATA during terminal risk management: velocity checking compares it with the current ATC (9F36), and a value of zero sets the TVR bit "New card".' },
  { tag: '9F14', name: 'Lower Consecutive Offline Limit', format: 'b', length: '1', source: 'Book 3', template: '70 or 77', description: 'Issuer-specified preference for the maximum number of consecutive offline transactions for this application in a terminal with online capability. In velocity checking, when ATC (9F36) minus the last online ATC (9F13) exceeds it, the terminal sets the TVR bit "Lower consecutive offline limit exceeded".' },
  { tag: '9F17', name: 'Personal Identification Number (PIN) Try Counter', format: 'b', length: '1', source: 'Book 3', description: 'Number of PIN tries remaining. The terminal can read it with GET DATA before offline PIN verification; when it is zero the PIN is blocked and the terminal sets the TVR bit "PIN Try Limit exceeded". The value is binary: 03 means three tries left.' },
  { tag: '9F23', name: 'Upper Consecutive Offline Limit', format: 'b', length: '1', source: 'Book 3', template: '70 or 77', description: 'Issuer-specified preference for the maximum number of consecutive offline transactions for this application in a terminal without online capability. In velocity checking, when ATC (9F36) minus the last online ATC (9F13) exceeds it, the terminal sets the TVR bit "Upper consecutive offline limit exceeded".' },
  { tag: '9F18', name: 'Issuer Script Identifier', format: 'b', length: '4', source: 'Book 3', template: '71 or 72', description: 'Identifies an issuer script. The terminal reports the outcome of each script under this identifier in the Issuer Script Results (9F5B).' },
  { tag: '9F1A', name: 'Terminal Country Code', format: 'n', length: '2', source: 'Book 4', render: 'country_n' },
  { tag: '9F1E', name: 'Interface Device (IFD) Serial Number', format: 'an', length: '8', source: 'Book 4', render: 'ascii' },
  { tag: '9F1F', name: 'Track 1 Discretionary Data', format: 'ans', length: 'var', source: 'Book 3', render: 'ascii' },
  { tag: '9F21', name: 'Transaction Time', format: 'n', length: '3', source: 'Book 4', render: 'time_hhmmss', description: 'Local time of the transaction, HHMMSS.' },
  { tag: '9F26', name: 'Application Cryptogram (ARQC/TC/AAC)', format: 'b', length: '8', source: 'Book 3', description: 'The cryptogram generated by the card in GENERATE AC. Type is indicated by the CID (tag 9F27).' },
  { tag: '9F27', name: 'Cryptogram Information Data (CID)', format: 'b', length: '1', source: 'Book 3', description: 'Type of cryptogram returned by GENERATE AC and the actions the terminal is to take. Coding per EMV 4.4 Book 3 Table 15: b8-b7 cryptogram type, b6-b5 payment-system-specific, b4 advice required, b3-b1 reason/advice code.', enums: CID_MAP.enums, bits: CID_MAP.bits },
  { tag: '9F32', name: 'Issuer Public Key Exponent', format: 'b', length: '1 or 3', source: 'Book 2' },
  // EMV 4.4 Book 4 Annex A2, Tables 25–27. Byte 2 bits 3, 2, 1 and byte 3 bit 3 are new in EMV 4.4 (RFU before).
  { tag: '9F33', name: 'Terminal Capabilities', format: 'b', length: '3', source: 'Book 4', description: 'Card data input, CVM and security capabilities of the terminal (EMV 4.4 Book 4 Annex A2).', bits: TERMINAL_CAPABILITIES_BITS },
  // EMV 4.4 Book 4 Annex A4, Table 33; codes from Book 3 Annex C3 Tables 43 and 44.
  { tag: '9F34', name: 'Cardholder Verification Method (CVM) Results', format: 'b', length: '3', source: 'Book 4', render: 'cvm_results', description: 'Byte 1: the CVM performed (the CVM code of the rule, or 3F when no CVM was performed); byte 2: the condition of that rule; byte 3: the result as known to the terminal (00 unknown, 01 failed, 02 successful).' },
  { tag: '9F35', name: 'Terminal Type', format: 'n', length: '1', source: 'Book 4' },
  { tag: '9F36', name: 'Application Transaction Counter (ATC)', format: 'b', length: '2', source: 'Book 3', description: 'Card transaction counter, incremented each transaction. Key input to session-key derivation.' },
  { tag: '9F37', name: 'Unpredictable Number (UN)', format: 'b', length: '4', source: 'Book 3', description: 'Terminal-supplied random challenge, mixed into the cryptogram.' },
  { tag: '9F38', name: 'Processing Options Data Object List (PDOL)', format: 'b', length: 'var', source: 'Book 3' },
  { tag: '9F39', name: 'Point-of-Service (POS) Entry Mode', format: 'n', length: '1', source: 'Book 4' },
  // EMV 4.4 Book 4 Annex A3, Tables 28–32.
  { tag: '9F40', name: 'Additional Terminal Capabilities', format: 'b', length: '5', source: 'Book 4', description: 'Transaction types the terminal supports, its data input and output capabilities, and the ISO/IEC 8859 code tables it can display (EMV 4.4 Book 4 Annex A3).', bits: ADDITIONAL_TERMINAL_CAPABILITIES_BITS },
  { tag: '9F41', name: 'Transaction Sequence Counter', format: 'n', length: '2-4', source: 'Book 4' },
  { tag: '9F42', name: 'Application Currency Code', format: 'n', length: '2', source: 'Book 3', render: 'currency_n' },
  { tag: '9F45', name: 'Data Authentication Code', format: 'b', length: '2', source: 'Book 3' },
  { tag: '9F46', name: 'ICC Public Key Certificate', format: 'b', length: 'var', source: 'Book 2' },
  { tag: '9F47', name: 'ICC Public Key Exponent', format: 'b', length: '1 or 3', source: 'Book 2' },
  { tag: '9F48', name: 'ICC Public Key Remainder', format: 'b', length: 'var', source: 'Book 2' },
  { tag: '9F4A', name: 'Static Data Authentication Tag List', format: 'b', length: 'var', source: 'Book 3' },
  { tag: '9F4B', name: 'Signed Dynamic Application Data (SDAD)', format: 'b', length: 'var', source: 'Book 2', template: '77 or 80', description: 'Digital signature by the card on critical application parameters, for DDA (response to INTERNAL AUTHENTICATE) or CDA (response to GENERATE AC). Its length is the length of the ICC public key modulus; the terminal recovers it with the ICC public key (EMV 4.4 Book 2 §6.5 and §6.6; listed in Book 3 Annex A1).' },
  { tag: '9F4C', name: 'ICC Dynamic Number', format: 'b', length: '2-8', source: 'Book 3' },
  { tag: '9F4D', name: 'Log Entry', format: 'b', length: '2', source: 'Book 3' },
  // EMV Contactless Book A (Architecture and General Requirements) §5.7 Table 5-4, also listed in
  // Book C-3 Annex A.2. Bytes 1 and 2 only.
  { tag: '9F66', name: 'Terminal Transaction Qualifiers (TTQ)', format: 'b', length: '4', source: 'Book A (contactless)', description: 'Reader capabilities and requirements sent to a contactless card. Only the byte 1 and byte 2 flags listed here are named; set bits in bytes 3 and 4 are reported but not named.', bits: [
    { byte: 1, bit: 8, meaning: 'Mag-stripe mode supported' },
    { byte: 1, bit: 6, meaning: 'EMV mode supported' },
    { byte: 1, bit: 5, meaning: 'EMV contact chip supported' },
    { byte: 1, bit: 4, meaning: 'Offline-only reader' },
    { byte: 1, bit: 3, meaning: 'Online PIN supported' },
    { byte: 1, bit: 2, meaning: 'Signature supported' },
    { byte: 1, bit: 1, meaning: 'Offline Data Authentication for Online Authorizations supported' },
    { byte: 2, bit: 8, meaning: 'Online cryptogram required' },
    { byte: 2, bit: 7, meaning: 'CVM required' },
    { byte: 2, bit: 6, meaning: '(Contact chip) Offline PIN supported' },
  ] },
  // EMV Contactless Book C-3 (Kernel 3) Annex A.2 and Book C-7 (Kernel 7) Annex A. Byte 1 bit 1 is not named: its meaning was not traced to a public book.
  { tag: '9F6C', name: 'Card Transaction Qualifiers (CTQ)', format: 'b', length: '2', source: 'Book C-3 (contactless)', description: 'Card requirements returned to a contactless reader. Bit meanings as defined for Kernel 3 (Book C-3) and Kernel 7 (Book C-7); other kernels and schemes do not use this tag the same way.', bits: [
    { byte: 1, bit: 8, meaning: 'Online PIN required (Book C-3 / C-7)' },
    { byte: 1, bit: 7, meaning: 'Signature required (Book C-3 / C-7)' },
    { byte: 1, bit: 6, meaning: 'Go online if offline data authentication fails and the reader is online capable (Book C-3 / C-7)' },
    { byte: 1, bit: 5, meaning: 'Switch interface if offline data authentication fails and the reader supports contact chip (Book C-3 / C-7)' },
    { byte: 1, bit: 4, meaning: 'Go online if the application has expired (Book C-3 / C-7)' },
    { byte: 1, bit: 3, meaning: 'Switch interface for cash transactions (Book C-3 / C-7)' },
    { byte: 1, bit: 2, meaning: 'Switch interface for cashback transactions (Book C-3 / C-7)' },
    { byte: 2, bit: 8, meaning: 'Consumer device CVM performed (Book C-3 / C-7)' },
    { byte: 2, bit: 7, meaning: 'Card supports issuer update processing at the POS (Book C-3 / C-7)' },
  ] },
  { tag: 'A5', name: 'File Control Information (FCI) Proprietary Template', format: 'b', length: 'var', source: 'Book 1', template: '6F' },
  { tag: '6F', name: 'File Control Information (FCI) Template', format: 'b', length: 'var', source: 'Book 1' },
  { tag: '70', name: 'READ RECORD Response Message Template', format: 'b', length: 'var', source: 'Book 3' },
  { tag: '77', name: 'Response Message Template Format 2', format: 'b', length: 'var', source: 'Book 3' },
  { tag: '80', name: 'Response Message Template Format 1', format: 'b', length: 'var', source: 'Book 3', description: 'Primitive data object: the value is the concatenation of the response data elements without tags or lengths (for GET PROCESSING OPTIONS: AIP then AFL), so it cannot be parsed as TLV.' },
  { tag: '83', name: 'Command Template', format: 'b', length: 'var', source: 'Book 3', description: 'Primitive data object: the value is the concatenated PDOL-related data without tags or lengths, so it cannot be parsed as TLV.' },
  { tag: '61', name: 'Application Template', format: 'b', length: 'var', source: 'Book 1' },
  { tag: 'BF0C', name: 'FCI Issuer Discretionary Data', format: 'b', length: 'var', source: 'Book 1', template: 'A5' },
  { tag: '9F4F', name: 'Log Format', format: 'b', length: 'var', source: 'Book 3' },
  { tag: '9F5B', name: 'Issuer Script Results', format: 'b', length: 'var', source: 'Book 3' },
];

/**
 * Known template tags whose value is itself BER-TLV. All of them have the
 * constructed bit (b6 of the first tag byte) set; the parser decides on that
 * bit alone. Tags 80 and 83 are primitive and must not be listed here.
 */
export const CONSTRUCTED_TAGS = new Set([
  '6F', '70', '77', '61', 'A5', 'BF0C', '73', 'E0', 'E1', 'E2',
]);

const _byTag = new Map<string, TagDef>();
for (const t of EMV_TAGS) {
  // First definition wins (the dataset lists the canonical one first).
  if (!_byTag.has(t.tag)) _byTag.set(t.tag, t);
}

/** The dictionary entry for a tag (any case), or undefined. */
export function lookupTag(tag: string): TagDef | undefined {
  return _byTag.get(tag.toUpperCase());
}

/** One entry per tag, sorted by tag. */
export const UNIQUE_TAGS: TagDef[] = Array.from(_byTag.values()).sort((a, b) => a.tag.localeCompare(b.tag));
