/**
 * sim.mjs: the SimProbe (by IDNTEQ) SIM and eSIM tools on the command line.
 *
 * Identifiers come from the sim-ids library (vendor/sim-ids); APDUs, status words, FCP, the SIM
 * file system, the EF decoders and the OTA inspector from the simprobe.com site code
 * (vendor/simprobe). No numbering data (MCC/MNC, E.164 country codes) is bundled.
 */
import { runCli, UsageError, type Args, type Command } from '../common/cli';
import {
  parseIccid,
  generateIccid,
  iccidToEfBcd,
  efBcdToIccid,
  parseImsiInput,
  encodeEfImsi,
  decodeEfImsi,
  parseEid,
  buildEid,
  eidCheckDigits,
  parseImei,
  buildImei,
  imeiToImeisv,
  parseMsisdn,
  parseActivationCode,
  buildActivationCode,
  detectIdentifier,
  luhnCheckDigit,
  luhnValidate,
} from '../../vendor/sim-ids/index';
import { parseApdu, buildApdu } from '../../vendor/simprobe/apdu';
import { decodeStatusWord, statusWordTable } from '../../vendor/simprobe/statusWords';
import { decodeFcp, looksLikeFcp } from '../../vendor/simprobe/fcp';
import {
  SIM_FILES,
  fileByFid,
  searchFiles,
  selectSteps,
  classicSelectSteps,
  fileForSelect,
  type SimFile,
} from '../../vendor/simprobe/filesystem';
import { decodeEfAd, decodeEfSpn, decodeServiceTable } from '../../vendor/simprobe/efDecoders';
import { inspect, InputKind, type Field } from '../../vendor/simprobe/ota/inspector';
import { NoKeys, otaKeys } from '../../vendor/simprobe/ota/security';
import { parseHex } from '../../vendor/simprobe/ota/hex';

const NUMBERING_NOTE =
  'No MCC/MNC or E.164 country tables are bundled. For operator and country names use the hosted API (https://api.idnteq.net/) or https://simprobe.com/reference/mcc-mnc/.';

// ---------------------------------------------------------------- helpers

/** The libraries' notes name their JS options; say what the command line offers instead. */
function cliNotes<T>(value: T): T {
  return JSON.parse(
    JSON.stringify(value, (_k, v) =>
      typeof v === 'string'
        ? v
            .replace(' Pass { data } for that.', ' For country and operator names use the hosted API (https://api.idnteq.net/) or https://simprobe.com/reference/mcc-mnc/.')
            .replace('pass it as { mncLength }.', 'pass it with --mnc-length.')
        : v,
    ),
  ) as T;
}

const digitsOnly = (s: string) => s.replace(/[\s\-.]/g, '');

/** Positional arguments from `i` on, joined with spaces: unquoted spaced hex arrives as several arguments. */
function joined(a: Args, i: number, what: string): string {
  const v = a.rest(i).join(' ');
  if (!v.trim()) throw new UsageError(`missing ${what}`);
  return v;
}

function fileSummary(f: SimFile) {
  return {
    fid: f.fidLabel ?? f.fid,
    name: f.name,
    structure: f.structure,
    path: pathOf(f),
  };
}

function pathOf(f: SimFile): string {
  const chain: SimFile[] = [f];
  let cur = f;
  while (cur.parentFid) {
    const p = fileByFid(cur.parentFid);
    if (!p) break;
    chain.unshift(p);
    cur = p;
  }
  return chain.map((x) => (x.structure === 'ADF' ? `${x.name}` : x.fid)).join('/');
}

function fileDetail(f: SimFile) {
  return {
    ...fileSummary(f),
    ...(f.aid ? { aid: f.aid } : {}),
    ...(f.size ? { size: f.size } : {}),
    access: { read: f.read ?? null, update: f.update ?? null },
    spec: f.spec,
    description: f.description,
    select: selectSteps(f),
    classicSelect: classicSelectSteps(f) ?? null,
    efDecoder: f.decoder ? EF_DECODER_NAME[f.decoder] : null,
  };
}

/** Site decoder keys → the ef-decode argument. */
const EF_DECODER_NAME: Record<string, string> = { iccid: 'iccid', efimsi: 'imsi', spn: 'spn', efad: 'ad', ust: 'ust', est: 'est' };

const EF_ALIASES: Record<string, string> = {
  iccid: 'iccid', ef_iccid: 'iccid', '2fe2': 'iccid',
  imsi: 'imsi', ef_imsi: 'imsi', '6f07': 'imsi',
  spn: 'spn', ef_spn: 'spn', '6f46': 'spn',
  ad: 'ad', ef_ad: 'ad', '6fad': 'ad',
  ust: 'ust', ef_ust: 'ust', '6f38': 'ust',
  est: 'est', ef_est: 'est', '6f56': 'est',
};

function fieldJson(f: Field): unknown {
  const o: Record<string, unknown> = { name: f.name };
  if (f.value) o.value = f.value;
  if (f.note !== null) o.note = f.note;
  if (f.tone !== 'Normal') o.tone = f.tone;
  if (f.children.length) o.children = f.children.map(fieldJson);
  return o;
}

const KIND_CHOICES: Record<string, InputKind> = {
  auto: InputKind.Auto,
  envelope: InputKind.Envelope,
  tpdu: InputKind.Tpdu,
  'user-data': InputKind.UserData,
  'command-packet': InputKind.CommandPacket,
  'response-packet': InputKind.ResponsePacket,
  script: InputKind.Script,
  'script-response': InputKind.ScriptResponse,
};

function keyOpt(a: Args, name: string): Uint8Array | null {
  const v = a.str(name);
  if (v === undefined) return null;
  const k = parseHex(v);
  if (![8, 16, 24, 32].includes(k.length)) throw new UsageError(`--${name} must be 8, 16, 24 or 32 bytes of hex, got ${k.length}`);
  return k;
}

function mncLength(a: Args): 2 | 3 | undefined {
  const v = a.str('mnc-length');
  if (v === undefined) return undefined;
  if (v !== '2' && v !== '3') throw new UsageError('--mnc-length must be 2 or 3');
  return Number(v) as 2 | 3;
}

// ---------------------------------------------------------------- commands

const commands: Command[] = [
  {
    name: 'detect',
    summary: 'Identify a pasted value (ICCID, IMSI, EID, activation code; printed or raw EF hex) and parse it',
    args: '<value>',
    details: 'IMEIs are not detected (a 15-digit IMEI and a 15-digit IMSI look the same); use "imei".',
    examples: ['detect "98 10 14 30 12 11 81 15 70 02"', 'detect 89049032123451234512345678901235'],
    run: (a) => cliNotes(detectIdentifier(joined(a, 0, 'value')) ?? { kind: 'unknown', reason: 'empty input' }),
  },
  {
    name: 'iccid',
    summary: 'Parse and check an ICCID (ITU-T E.118): MII, issuer/account, Luhn; printed digits or raw EF_ICCID hex',
    args: '<iccid>',
    options: { raw: { desc: 'Read the input as raw EF_ICCID bytes (swapped-nibble BCD) whatever it looks like', type: 'flag' } },
    details: `Printed ICCIDs have 18 to 20 digits starting with 89. Raw EF_ICCID is 10 bytes of swapped-nibble BCD
padded with F; it is recognised by hex letters or a leading 98, or forced with --raw.
Without numbering data the country code is not split off (see "notes" in the output).`,
    examples: ['iccid 8955010012832773428', 'iccid "98 10 14 30 12 11 81 15 70 02"', 'iccid 98101430121181157002 --raw'],
    run: (a) => cliNotes(parseIccid(joined(a, 0, 'iccid'), { forceRaw: a.flag('raw') })),
  },
  {
    name: 'iccid-generate',
    summary: 'Generate a Luhn-valid test ICCID from a prefix (89...) and a length, with its EF_ICCID bytes',
    options: {
      prefix: { desc: 'Leading digits, starting with 89 (e.g. 8944)' },
      length: { desc: 'Total length including the check digit (18 to 20)', default: '19' },
      fill: { desc: 'Fixed digits after the prefix; random digits fill the rest' },
    },
    examples: ['iccid-generate --prefix 8955 --length 19 --fill 01001283277342', 'iccid-generate --prefix 8944 --length 20'],
    run: (a) => generateIccid({ prefix: a.need('prefix'), length: a.int('length', 19)!, fill: a.str('fill') }),
  },
  {
    name: 'iccid-to-bcd',
    summary: 'Encode ICCID digits as EF_ICCID content (10 bytes swapped-nibble BCD, F padded)',
    args: '<iccid>',
    examples: ['iccid-to-bcd 89014103211118510720'],
    run: (a) => {
      const iccid = digitsOnly(joined(a, 0, 'iccid'));
      return { iccid, efIccid: iccidToEfBcd(iccid) };
    },
  },
  {
    name: 'bcd-to-iccid',
    summary: 'Decode EF_ICCID content (swapped-nibble BCD) to the printed ICCID digits',
    args: '<hex>',
    examples: ['bcd-to-iccid "98 55 10 00 21 38 72 37 24 F8"'],
    run: (a) => {
      const iccid = efBcdToIccid(joined(a, 0, 'hex'));
      return { iccid, luhnValid: luhnValidate(iccid) };
    },
  },
  {
    name: 'imsi',
    summary: 'Parse an IMSI (E.212, TS 23.003): MCC, MNC and MSIN for both MNC lengths; printed or raw EF_IMSI hex',
    args: '<imsi>',
    options: { 'mnc-length': { desc: 'The MNC length when known (byte 4 of EF_AD); marks that split as preferred', choices: ['2', '3'] } },
    details: `The MNC length (2 or 3 digits) cannot be read from the IMSI alone, so both splits are returned under
"interpretations". Raw EF_IMSI (9 bytes: length, parity nibble, swapped-nibble BCD) is detected automatically.
${NUMBERING_NOTE}`,
    examples: ['imsi 310150123456789 --mnc-length 3', 'imsi "08 39 01 51 10 32 54 76 98"'],
    run: (a) => cliNotes({ ...parseImsiInput(joined(a, 0, 'imsi'), { mncLength: mncLength(a) }), numbering: NUMBERING_NOTE }),
  },
  {
    name: 'ef-imsi-encode',
    summary: 'Encode an IMSI as EF_IMSI content (TS 31.102 §4.2.2: length byte, parity, swapped-nibble BCD, 9 bytes)',
    args: '<imsi>',
    examples: ['ef-imsi-encode 310150123456789'],
    run: (a) => {
      const imsi = digitsOnly(joined(a, 0, 'imsi'));
      return { imsi, efImsi: encodeEfImsi(imsi) };
    },
  },
  {
    name: 'ef-imsi-decode',
    summary: 'Decode EF_IMSI content to the IMSI, with parity and length byte checks',
    args: '<hex>',
    examples: ['ef-imsi-decode "08 39 01 51 10 32 54 76 98"'],
    run: (a) => decodeEfImsi(joined(a, 0, 'hex')),
  },
  {
    name: 'eid',
    summary: 'Parse a 32-digit eUICC EID (GSMA SGP.29) and check its MOD 97-10 check digits',
    args: '<eid>',
    examples: ['eid 89049032123451234512345678901235'],
    run: (a) => parseEid(joined(a, 0, 'eid')),
  },
  {
    name: 'eid-build',
    summary: 'Complete the first 30 digits of an EID with its two MOD 97-10 check digits',
    args: '<first-30-digits>',
    examples: ['eid-build 890490321234512345123456789012'],
    run: (a) => {
      const first30 = digitsOnly(joined(a, 0, 'first 30 digits'));
      return { eid: buildEid(first30), checkDigits: eidCheckDigits(first30) };
    },
  },
  {
    name: 'imei',
    summary: 'Parse an IMEI (15 digits, Luhn) or IMEISV (16 digits) per 3GPP TS 23.003 §6.2',
    args: '<imei>',
    examples: ['imei 260531793113837', 'imei 2605317931138301'],
    run: (a) => parseImei(joined(a, 0, 'imei')),
  },
  {
    name: 'imei-build',
    summary: 'Build an IMEI from TAC + SNR (adds the Luhn check digit); with --svn also the IMEISV',
    options: {
      tac: { desc: 'Type Allocation Code, 8 digits' },
      snr: { desc: 'Serial number, 6 digits' },
      svn: { desc: 'Software version number, 2 digits (gives the IMEISV too)' },
    },
    examples: ['imei-build --tac 26053179 --snr 311383', 'imei-build --tac 26053179 --snr 311383 --svn 01'],
    run: (a) => {
      const imei = buildImei(a.need('tac'), a.need('snr'));
      const svn = a.str('svn');
      return svn === undefined ? { imei } : { imei, imeisv: imeiToImeisv(imei, svn) };
    },
  },
  {
    name: 'msisdn',
    summary: 'Check an MSISDN against the E.164 structure (at most 15 digits) and give the +E.164 form',
    args: '<number>',
    details: `Without numbering data the country code is not split off. ${NUMBERING_NOTE}`,
    examples: ['msisdn "+44 7700 900123"'],
    run: (a) => cliNotes(parseMsisdn(joined(a, 0, 'number'))),
  },
  {
    name: 'activation-code',
    summary: 'Split and check an eSIM activation code (GSMA SGP.22 §4.1; the LPA:1$... string in a QR code)',
    args: '<code>',
    examples: ['activation-code "LPA:1$SMDP.GSMA.COM$04386-AGYFT-A74Y8-3F815$$1"'],
    run: (a) => parseActivationCode(a.pos(0, 'activation code')),
  },
  {
    name: 'activation-code-build',
    summary: 'Build an SGP.22 activation code string from its fields',
    options: {
      smdp: { desc: 'SM-DP+ address (FQDN)' },
      'matching-id': { desc: 'Matching ID (may be empty)' },
      oid: { desc: 'SM-DP+ OID' },
      'confirmation-code': { desc: 'Set the confirmation-code-required flag ($1)', type: 'flag' },
      'ci-pki': { desc: 'CI public key indicator (SGP.22 v3)' },
      'no-prefix': { desc: 'Leave out "LPA:" (manual-entry form)', type: 'flag' },
    },
    examples: ['activation-code-build --smdp smdp.example.com --matching-id 04386-AGYFT-A74Y8-3F815'],
    run: (a) => {
      const code = buildActivationCode(
        {
          smdpAddress: a.need('smdp'),
          matchingId: a.str('matching-id', ''),
          smdpOid: a.str('oid'),
          confirmationCodeRequired: a.flag('confirmation-code'),
          ciPublicKeyIndicator: a.str('ci-pki'),
        },
        { lpaPrefix: !a.flag('no-prefix') },
      );
      return { activationCode: code, check: parseActivationCode(code) };
    },
  },
  {
    name: 'luhn',
    summary: 'Luhn (ISO/IEC 7812-1) check of a digit string, and the check digit it should end with',
    args: '<digits>',
    examples: ['luhn 8955010012832773428'],
    run: (a) => {
      const d = digitsOnly(joined(a, 0, 'digits'));
      if (!/^\d{2,}$/.test(d)) throw new Error('Luhn needs at least two digits and digits only.');
      return { digits: d, valid: luhnValidate(d), expectedLastDigit: String(luhnCheckDigit(d.slice(0, -1))), checkDigitIfAppended: String(luhnCheckDigit(d)) };
    },
  },
  {
    name: 'apdu-decode',
    summary: 'Decode a command APDU (ISO/IEC 7816-4, ETSI TS 102 221, classic SIM A0): case, CLA, INS, P1/P2, data, Le',
    args: '<command-hex>',
    options: {
      sw: { desc: 'Status word returned for this command (decoded with the INS as context)' },
      response: { desc: 'Response data; an FCP template (tag 62, from SELECT with P2=04) is decoded' },
    },
    details: 'For a SELECT, "file" names the file it reaches in the SIM file system reference ("fs").',
    examples: ['apdu-decode 00A40004023F00 --sw 9000', 'apdu-decode 00B0000000', 'apdu-decode 00A4040007A0000000871002'],
    run: (a) => {
      const cmd = joined(a, 0, 'command APDU hex');
      const sw = a.str('sw');
      const out: Record<string, unknown> = { ...parseApdu(cmd, sw) };
      const f = fileForSelect(cmd);
      if (f) out.file = fileSummary(f);
      const rsp = a.str('response');
      if (rsp !== undefined) {
        out.response = looksLikeFcp(rsp)
          ? { fcp: decodeFcp(rsp) }
          : { note: 'Only FCP templates (response data starting with tag 62, from SELECT with P2 = 04) are decoded.' };
      }
      return out;
    },
  },
  {
    name: 'apdu-build',
    summary: 'Build a short-length command APDU from CLA, INS, P1, P2, data and Le (Lc computed)',
    options: {
      cla: { desc: 'CLA byte (hex)', default: '00' },
      ins: { desc: 'INS byte (hex)' },
      p1: { desc: 'P1 byte (hex)', default: '00' },
      p2: { desc: 'P2 byte (hex)', default: '00' },
      data: { desc: 'Command data (hex), at most 255 bytes' },
      le: { desc: 'Le byte (hex); 00 = up to 256' },
    },
    examples: ['apdu-build --ins A4 --p2 04 --data 3F00', 'apdu-build --ins B0 --le 10'],
    run: (a) => {
      const built = buildApdu({
        cla: a.str('cla', '00')!,
        ins: a.need('ins'),
        p1: a.str('p1', '00')!,
        p2: a.str('p2', '00')!,
        data: a.str('data'),
        le: a.str('le'),
      });
      return { hex: built.hex.replace(/ /g, ''), spaced: built.hex, case: built.case, decoded: parseApdu(built.hex) };
    },
  },
  {
    name: 'sw',
    summary: 'Explain a status word SW1 SW2 (ISO/IEC 7816-4, ETSI TS 102 221, TS 51.011); "sw list" prints the table',
    args: '<sw | list>',
    options: { ins: { desc: 'INS of the command it answers (hex), for INS-specific meanings' } },
    examples: ['sw 6A82', 'sw 9864 --ins 88', 'sw list'],
    run: (a) => {
      const v = joined(a, 0, 'status word');
      if (v.trim().toLowerCase() === 'list') return statusWordTable();
      const ins = a.str('ins');
      let ctx = {};
      if (ins !== undefined) {
        if (!/^[0-9a-f]{2}$/i.test(ins.trim())) throw new UsageError('--ins must be one byte of hex');
        ctx = { ins: parseInt(ins.trim(), 16) };
      }
      return decodeStatusWord(v, ctx);
    },
  },
  {
    name: 'fcp',
    summary: 'Decode an FCP template (tag 62, the SELECT response, ETSI TS 102 221 §11.1.1.3)',
    args: '<hex>',
    examples: ['fcp 621182054221001C0A83026F3A8A01048801009000'],
    run: (a) => decodeFcp(joined(a, 0, 'FCP hex')),
  },
  {
    name: 'fs',
    summary: 'SIM/USIM file system reference: list the files, or look one up by FID, name or text (access, SELECT APDUs)',
    args: '[<fid | name | text>]',
    details: `Without an argument: every file (FID, name, structure, path).
With an argument: exact FID (e.g. 6F07) or name (EF_IMSI, IMSI) first, otherwise a text search.
Each match gives the access conditions, the UICC SELECT commands (CLA 00, TS 102 221 §11.1.1),
the classic SIM chain (CLA A0, TS 51.011) where one exists, and the "ef-decode" name for its content.`,
    examples: ['fs', 'fs 6F07', 'fs EF_AD', 'fs "forbidden"'],
    run: (a) => {
      const q = a.optPos(0)?.trim();
      if (!q) return SIM_FILES.map(fileSummary);
      const up = q.toUpperCase();
      const exact =
        fileByFid(up) ??
        SIM_FILES.find((f) => f.name.toUpperCase() === up || f.name.toUpperCase() === `EF_${up}` || f.name.toUpperCase() === `DF_${up}` || f.name.toUpperCase() === `ADF_${up}`);
      const matches = exact ? [exact] : searchFiles(q);
      if (!matches.length) throw new Error(`No file in the reference matches "${q}". Run "fs" for the list.`);
      return matches.map(fileDetail);
    },
  },
  {
    name: 'ef-decode',
    summary: 'Decode raw EF content: iccid (2FE2), imsi (6F07), spn (6F46), ad (6FAD), ust (6F38), est (6F56)',
    args: '<ef> <hex>',
    details: `<ef> is a name (iccid, imsi, spn, ad, ust, est), EF_ name or FID.
ust/est list the service numbers whose bit is set (EF_UST "available", EF_EST "enabled").`,
    examples: ['ef-decode ad 00000002', 'ef-decode spn 0153494DFFFFFFFFFFFFFFFFFFFFFFFF', 'ef-decode 6F38 8001'],
    run: (a) => {
      const which = EF_ALIASES[a.pos(0, 'EF name').trim().toLowerCase()];
      if (!which) throw new UsageError(`unknown EF "${a.positional[0]}"; use one of: iccid, imsi, spn, ad, ust, est`);
      const hex = joined(a, 1, 'EF content hex');
      switch (which) {
        case 'iccid': {
          const r = parseIccid(hex, { forceRaw: true });
          return { ef: 'EF_ICCID', iccid: r.iccid, luhnValid: r.luhnValid, warnings: r.warnings };
        }
        case 'imsi':
          return { ef: 'EF_IMSI', ...decodeEfImsi(hex) };
        case 'spn':
          return { ef: 'EF_SPN', fields: decodeEfSpn(hex) };
        case 'ad':
          return { ef: 'EF_AD', fields: decodeEfAd(hex) };
        default: {
          const r = decodeServiceTable(hex);
          return which === 'ust' ? { ef: 'EF_UST', availableServices: r.services, bytes: r.bytes } : { ef: 'EF_EST', enabledServices: r.services, bytes: r.bytes };
        }
      }
    },
  },
  {
    name: 'ota-decode',
    summary: 'Explain SIM OTA hex field by field: ENVELOPE (SMS-PP DOWNLOAD), TPDU, command packet, PoR, RFM/RAM script',
    args: '<hex-lines>',
    options: {
      kind: { desc: 'What each line is', choices: Object.keys(KIND_CHOICES), default: 'auto' },
      kic: { desc: 'Test KIc key (hex) to decipher' },
      kid: { desc: 'Test KID key (hex) to verify the cryptographic checksum' },
    },
    details: `One item per line; lines are read in order, so a PoR after its command is read with that command's
SPI, KIc and KID, and parts of a concatenated SMS are joined. Without keys, ciphered data stays ciphered
and the checksum is not verified. Specs: ETSI TS 102 225, TS 102 226, TS 101 220 annex D (TARs), 3GPP TS 31.115.
Output: a tree of {name, value, note, tone, children}; tone is Good/Bad/Warning/Muted when it says something.
Use test keys and test data only.`,
    examples: [
      'ota-decode 02700000201506193535B00011AE733256918D050B87C94FBFE12E4DC402F262C41CF67F2F --kind user-data --kic 300102030405060708090A0B0C0D0E0F --kid 301102030405060708090A0B0C0D0E0F',
      'ota-decode @trace.txt',
    ],
    run: (a) => {
      const kic = keyOpt(a, 'kic');
      const kid = keyOpt(a, 'kid');
      const keys = kic || kid ? otaKeys(kic, kid) : NoKeys;
      const kind = KIND_CHOICES[a.str('kind', 'auto')!]!;
      const text = a.rest(0).join('\n');
      if (!text.trim()) throw new UsageError('missing hex');
      const fields = inspect(text, { keys, kind });
      const only = fields.length === 1 ? fields[0]! : undefined;
      if (only && only.name === 'Input' && only.tone === 'Bad' && !only.children.length) throw new Error(only.note ?? 'input not readable');
      return fields.map(fieldJson);
    },
  },
];

await runCli({
  script: 'sim.mjs',
  title: 'SimProbe by IDNTEQ: SIM, USIM and eSIM tools (simprobe.com), run locally.',
  about: [
    'Identifiers (ICCID, IMSI, EID, IMEI, MSISDN, eSIM activation codes), APDUs and status words,',
    'the SIM file system and EF decoders, and SIM OTA packets. Use test keys and test data only.',
  ],
  commands,
});
