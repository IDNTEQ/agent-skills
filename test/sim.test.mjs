// sim-tools: known vectors from the simprobe.com site tests and the sim-ids library tests
// (TS 23.003 Annex B IMEI, SGP.22 activation codes, TS 102 221 SELECT chains, the pySim OTA vector).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { SCRIPTS, ok, fails, run } from './helpers.mjs';

const S = SCRIPTS.sim;
const sim = (...args) => ok(S, args);

/** Every field of an OTA field tree, depth first. */
const flat = (fields) => fields.flatMap((f) => [f, ...flat(f.children ?? [])]);
const field = (fields, name) => flat(fields).find((f) => f.name === name);

test('iccid: printed, raw EF_ICCID, wrong check digit', () => {
  const r = sim('iccid', '8955010012832773428');
  assert.equal(r.luhnValid, true);
  assert.equal(r.onCardBcd, '985510002138723724F8');
  assert.equal(r.segments.mii, '89');
  assert.match(r.notes.join(' '), /api\.idnteq\.net/);

  const raw = sim('iccid', '98 10 14 30 12 11 81 15 70 02');
  assert.equal(raw.iccid, '89014103211118510720');
  assert.equal(raw.fromBcd, true);
  assert.equal(raw.luhnValid, true);

  // Unquoted spaced hex arrives as several arguments.
  assert.equal(sim('iccid', '98', '10', '14', '30', '12', '11', '81', '15', '70', '02').iccid, '89014103211118510720');
  assert.equal(sim('iccid', '98101430121181157002', '--raw').iccid, '89014103211118510720');

  const bad = sim('iccid', '8955010012832773420');
  assert.equal(bad.luhnValid, false);
  assert.equal(bad.computedCheckDigit, '8');
});

test('iccid-generate, iccid-to-bcd, bcd-to-iccid', () => {
  const g = sim('iccid-generate', '--prefix', '8955', '--length', '19', '--fill', '01001283277342');
  assert.equal(g.iccid, '8955010012832773428');
  assert.equal(g.onCardBcd, '985510002138723724F8');
  const rnd = sim('iccid-generate', '--prefix', '8944', '--length', '20');
  assert.match(rnd.iccid, /^8944\d{16}$/);
  assert.equal(sim('luhn', rnd.iccid).valid, true);

  assert.equal(sim('iccid-to-bcd', '89014103211118510720').efIccid, '98101430121181157002');
  assert.equal(sim('iccid-to-bcd', '895501001283277346').efIccid, '985510002138723764FF');
  const back = sim('bcd-to-iccid', '98 55 10 00 21 38 72 37 24 F8');
  assert.equal(back.iccid, '8955010012832773428');
  assert.equal(back.luhnValid, true);
});

test('imsi: both MNC splits, --mnc-length, raw EF_IMSI', () => {
  const r = sim('imsi', '310150123456789');
  assert.equal(r.kind, 'plain');
  assert.equal(r.imsi.mcc, '310');
  assert.deepEqual(r.imsi.interpretations.map((i) => i.mnc), ['15', '150']);
  assert.match(r.numbering, /No MCC\/MNC/);

  const three = sim('imsi', '310150123456789', '--mnc-length', '3');
  const pref = three.imsi.interpretations.find((i) => i.preferred);
  assert.equal(pref.mnc, '150');
  assert.equal(pref.msin, '123456789');

  const raw = sim('imsi', '08 39 01 51 10 32 54 76 98');
  assert.equal(raw.kind, 'raw');
  assert.equal(raw.ef.imsi, '310150123456789');
});

test('ef-imsi-encode / ef-imsi-decode', () => {
  assert.equal(sim('ef-imsi-encode', '310150123456789').efImsi, '083901511032547698');
  assert.equal(sim('ef-imsi-encode', '26201123456').efImsi, '06292610214365FFFF');
  const d = sim('ef-imsi-decode', '08 39 01 51 10 32 54 76 98');
  assert.equal(d.imsi, '310150123456789');
  assert.equal(d.parity, 'odd');
});

test('eid and eid-build (MOD 97-10)', () => {
  const r = sim('eid', '89049032123451234512345678901235');
  assert.equal(r.checkValid, true);
  assert.deepEqual(r.segments, { mii: '89', countryCode: '049', eumId: '032', eumSpecific: '1234512345123456789012', checkDigits: '35' });
  assert.equal(sim('eid', '89049032123451234512345678901236').checkValid, false);
  const b = sim('eid-build', '890490321234512345123456789012');
  assert.equal(b.eid, '89049032123451234512345678901235');
  assert.equal(b.checkDigits, '35');
});

test('imei and imei-build (3GPP TS 23.003 Annex B worked example)', () => {
  const b = sim('imei-build', '--tac', '26053179', '--snr', '311383');
  assert.equal(b.imei, '260531793113837');
  assert.equal(sim('imei-build', '--tac', '26053179', '--snr', '311383', '--svn', '01').imeisv, '2605317931138301');
  const r = sim('imei', '26-053179-311383-7');
  assert.equal(r.kind, 'imei');
  assert.equal(r.checkValid, true);
  const sv = sim('imei', '2605317931138301');
  assert.equal(sv.kind, 'imeisv');
  assert.equal(sv.svn, '01');
  assert.equal(sv.imei, '260531793113837');
});

test('msisdn', () => {
  const r = sim('msisdn', '+44 7700 900123');
  assert.equal(r.e164, '+447700900123');
  assert.equal(r.countryCode, '');
});

test('activation-code and activation-code-build (SGP.22 §4.1)', () => {
  const r = sim('activation-code', 'LPA:1$SMDP.GSMA.COM$04386-AGYFT-A74Y8-3F815$$1');
  assert.equal(r.smdpAddress, 'SMDP.GSMA.COM');
  assert.equal(r.matchingId, '04386-AGYFT-A74Y8-3F815');
  assert.equal(r.confirmationCodeRequired, true);
  assert.deepEqual(r.warnings, []);
  const b = sim('activation-code-build', '--smdp', 'smdp.example.com', '--matching-id', '04386-AGYFT-A74Y8-3F815');
  assert.equal(b.activationCode, 'LPA:1$smdp.example.com$04386-AGYFT-A74Y8-3F815');
  assert.equal(b.check.smdpAddress, 'smdp.example.com');
  const c = sim('activation-code-build', '--smdp', 'smdp.example.com', '--matching-id', 'X', '--confirmation-code', '--no-prefix');
  assert.equal(c.activationCode, '1$smdp.example.com$X$$1');
});

test('detect', () => {
  assert.equal(sim('detect', '8904 9032 1234 5123 4512 3456 7890 1235').kind, 'eid');
  assert.equal(sim('detect', '98 10 14 30 12 11 81 15 70 02').kind, 'iccid');
  assert.equal(sim('detect', '08 39 01 51 10 32 54 76 98').kind, 'imsi');
  assert.equal(sim('detect', 'LPA:1$smdp.example.com$04386-AGYFT-A74Y8-3F815').kind, 'activation-code');
});

test('luhn', () => {
  const r = sim('luhn', '8955010012832773428');
  assert.equal(r.valid, true);
  assert.equal(r.expectedLastDigit, '8');
  assert.equal(sim('luhn', '8955010012832773420').valid, false);
});

test('apdu-decode: cases, names, file reached, status word, FCP response', () => {
  const sel = sim('apdu-decode', '00A40004023F00', '--sw', '9000');
  assert.equal(sel.case, 3);
  assert.equal(sel.ins.name, 'SELECT');
  assert.equal(sel.file.name, 'MF');
  assert.equal(sel.statusWord.category, 'ok');

  assert.equal(sim('apdu-decode', '00B0000000').le, 'max');
  assert.equal(sim('apdu-decode', '80F2000016').ins.name, 'STATUS');
  assert.equal(sim('apdu-decode', '00E2000003AABBCC').ins.name, 'APPEND RECORD');
  assert.match(sim('apdu-decode', '80E2910003BF2D00').p1p2Meaning, /GetProfilesInfo/);
  assert.match(sim('apdu-decode', '00A4040008A000000151000000').p1p2Meaning, /Issuer Security Domain/);
  assert.equal(sim('apdu-decode', '00A4040007A0000000871002').file.name, 'ADF_USIM');
  const pin = sim('apdu-decode', '002000010831323334FFFFFFFF');
  assert.match(pin.fields.find((f) => f.label === 'P2').meaning, /0x01 → PIN Appl 1/);

  const withFcp = sim('apdu-decode', '00A40004026F3A', '--response', '621182054221001C0A83026F3A8A0104880100');
  assert.match(withFcp.response.fcp.rows.find((r) => r.tag === '82').meaning, /linear fixed; shareable/);
  assert.match(sim('apdu-decode', '00B0000010', '--response', '9000').response.note, /Only FCP templates/);
});

test('apdu-build', () => {
  const r = sim('apdu-build', '--ins', 'A4', '--p2', '04', '--data', '3F00');
  assert.equal(r.hex, '00A40004023F00');
  assert.equal(r.case, 3);
  assert.equal(sim('apdu-build', '--cla', '80', '--ins', 'F2').case, 1);
  const le = sim('apdu-build', '--ins', 'B0', '--le', '10');
  assert.equal(le.hex, '00B0000010');
  assert.equal(le.case, 2);
  assert.equal(sim('apdu-build', '--ins', 'A4', '--p1', '04', '--p2', '04', '--data', 'A0 00 00 00 87 10 02', '--le', '00').case, 4);
  assert.match(fails(S, ['apdu-build', '--ins', 'B0', '--p1', '1Z']), /P1 must be one byte/);
  assert.match(fails(S, ['apdu-build', '--ins', 'D6', '--data', 'AA'.repeat(256)]), /at most 255/);
});

test('sw: meanings, INS context, table', () => {
  assert.equal(sim('sw', '9000').category, 'ok');
  assert.match(sim('sw', '6A82').meaning, /not found/i);
  assert.match(sim('sw', '6120').detail, /GET RESPONSE with Le = 32 \(0x20\)/);
  assert.match(sim('sw', '6CFF').detail, /Le = 255/);
  assert.equal(sim('sw', '9864', '--ins', '76').meaning, 'Minimum UICC suspension time is too long.');
  assert.match(sim('sw', '98', '64', '--ins', '88').meaning, /security context not supported/);
  const table = sim('sw', 'list');
  assert.ok(Array.isArray(table) && table.length > 50);
  assert.match(fails(S, ['sw', '90']), /4 hex digits/);
});

test('fcp', () => {
  const r = sim('fcp', '6211' + '82054221001C0A' + '83026F3A' + '8A0104' + '880100' + '9000');
  assert.equal(r.rows.find((x) => x.tag === '82').meaning, 'working EF; linear fixed; shareable; data coding byte 21; record length 28; 10 record(s)');
  assert.equal(r.rows.find((x) => x.tag === '8A').meaning, 'operational state: deactivated');
  assert.match(r.warnings.join(' '), /9000.*status word/);
  const adf = sim('fcp', '622D82027821' + '83027FFF' + '8407A0000000871002' + 'A507810100830200FF' + '8A0105' + '8B036F0601' + 'C609900180830101830181');
  assert.deepEqual(adf.rows.filter((x) => x.tag === 'C6/83').map((x) => x.meaning), ['PIN Appl 1: enabled', 'Second PIN Appl 1: disabled']);
  assert.match(fails(S, ['fcp', '6F0A']), /tag 62/);
});

test('fs: list, lookup by FID and name, SELECT chains (TS 102 221 §11.1.1, TS 51.011)', () => {
  const all = sim('fs');
  assert.ok(all.length >= 20);
  assert.ok(all.some((f) => f.name === 'EF_IMSI'));

  const [imsi] = sim('fs', '6F07');
  assert.equal(imsi.name, 'EF_IMSI');
  assert.deepEqual(imsi.select.map((s) => s.apdu), ['00A40404 07 A0000000871002', '00A40804 04 7FFF6F07']);
  assert.equal(imsi.classicSelect, null);
  assert.equal(imsi.efDecoder, 'imsi');

  const [adn] = sim('fs', 'EF_ADN');
  assert.deepEqual(adn.select.map((s) => s.apdu), ['00A40804 04 7F106F3A']);
  assert.deepEqual(adn.classicSelect.map((s) => s.apdu), ['A0A40000 02 3F00', 'A0A40000 02 7F10', 'A0A40000 02 6F3A']);
  assert.equal(sim('fs', 'ad')[0].name, 'EF_AD');
  assert.deepEqual(sim('fs', '2FE2')[0].select.map((s) => s.apdu), ['00A40804 02 2FE2']);
  assert.match(fails(S, ['fs', 'no-such-file-xyz']), /No file in the reference/);
});

test('ef-decode: AD, SPN, UST, EST, ICCID, IMSI', () => {
  const mnc = (hex) => sim('ef-decode', 'ad', hex).fields.find((f) => /MNC/.test(f.label)).value;
  assert.equal(mnc('00000002'), '2 digits');
  assert.equal(mnc('00000003'), '3 digits');
  assert.match(mnc('000000FF'), /reserved/);
  assert.match(sim('ef-decode', '6FAD', '80000002').fields.find((f) => /operation mode/.test(f.label)).value, /type approval operations/);
  assert.equal(sim('ef-decode', 'spn', '0153494DFFFFFFFFFFFFFFFFFFFFFFFF').fields.find((f) => /^Service provider name/.test(f.label)).value, 'SIM');
  assert.deepEqual(sim('ef-decode', 'ust', '8001').availableServices, [8, 9]);
  assert.deepEqual(sim('ef-decode', 'EF_EST', '02').enabledServices, [2]);
  assert.equal(sim('ef-decode', 'iccid', '98 10 14 30 12 11 81 15 70 02').iccid, '89014103211118510720');
  assert.equal(sim('ef-decode', '6F07', '083901511032547698').imsi, '310150123456789');
  assert.equal(run(S, ['ef-decode', 'nope', '00']).code, 2);
});

// The pySim SPI 06 19 vector (osmocom pySim tests/unittests/test_ota.py, sample 3DES keys published
// there) behind an SMS user data header, as on the simprobe.com home page.
const OTA_UD = '027000' + '00201506193535B00011AE733256918D050B87C94FBFE12E4DC402F262C41CF67F2F';
const SAMPLE_KIC = '300102030405060708090A0B0C0D0E0F';
const SAMPLE_KID = '301102030405060708090A0B0C0D0E0F';

test('ota-decode: pySim vector deciphered and CC verified with the sample test keys', () => {
  const r = sim('ota-decode', OTA_UD, '--kind', 'user-data', '--kic', SAMPLE_KIC, '--kid', SAMPLE_KID);
  assert.equal(field(r, 'SPI').value, '0619');
  assert.equal(field(r, 'TAR').value, 'B00011');
  assert.equal(field(r, 'CC').tone, 'Good');
  assert.equal(field(r, 'Secured data').value, '00A40004023F00');
  assert.equal(field(r, 'Command 1').note, 'SELECT 3F00');

  const noKeys = sim('ota-decode', OTA_UD, '--kind', 'user-data');
  assert.equal(field(noKeys, 'CC').tone, 'Warning');
  assert.equal(field(noKeys, 'Secured data'), undefined);

  const wrongKid = sim('ota-decode', OTA_UD, '--kind', 'user-data', '--kic', SAMPLE_KIC, '--kid', SAMPLE_KIC);
  assert.equal(field(wrongKid, 'CC').tone, 'Bad');

  // RFM script lines (TS 102 226 compact format), auto-detected.
  const script = sim('ota-decode', '00A4000C023F0000A4000C022FE200B000000A', '--kind', 'script');
  assert.deepEqual(flat(script).filter((f) => /^Command \d/.test(f.name)).map((f) => f.note), ['SELECT 3F00', 'SELECT 2FE2', 'READ BINARY']);

  assert.match(fails(S, ['ota-decode', 'zz']), /not hex/);
  assert.equal(run(S, ['ota-decode', OTA_UD, '--kic', '0102']).code, 2);
});

test('errors: bad input exits 1, usage errors exit 2, nothing on stdout', () => {
  assert.match(fails(S, ['iccid', 'XYZ']), /not digits or hex/);
  assert.match(fails(S, ['eid', '8904ABC']), /decimal digits only/);
  assert.match(fails(S, ['apdu-decode', '00A400']), /4-byte header/);
  assert.match(fails(S, ['apdu-decode', '00A40004023F0']), /odd number/);
  assert.match(fails(S, ['iccid-generate', '--prefix', '1234', '--length', '19']), /89/);
  assert.match(fails(S, ['ef-imsi-decode', '08']), /EF_IMSI/);
  for (const args of [['iccid'], ['iccid', '89', '--bogus'], ['imsi', '310150123456789', '--mnc-length', '4'], ['imei-build', '--tac', '26053179']]) {
    const r = run(S, args);
    assert.equal(r.code, 2, `${args.join(' ')}: ${r.stderr}`);
    assert.match(r.stderr, /^error: /);
    assert.equal(r.stdout, '');
  }
});

test('stdin and @file inputs', () => {
  assert.equal(ok(S, ['iccid', '-'], { input: '8955010012832773428\n' }).luhnValid, true);
});

test('@file input (one OTA item per line)', async () => {
  const { mkdtempSync, writeFileSync, rmSync } = await import('node:fs');
  const { tmpdir } = await import('node:os');
  const { join } = await import('node:path');
  const dir = mkdtempSync(join(tmpdir(), 'sim-test-'));
  try {
    const f = join(dir, 'trace.txt');
    writeFileSync(f, `${OTA_UD}\n`);
    const r = ok(S, ['ota-decode', `@${f}`, '--kind', 'user-data', '--kic', SAMPLE_KIC, '--kid', SAMPLE_KID]);
    assert.equal(field(r, 'CC').tone, 'Good');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
