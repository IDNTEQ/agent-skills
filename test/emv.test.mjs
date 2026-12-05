// emv-tools: every command against known vectors from the idnteq.net and emv-tlv test suites
// (EMV books, AWS Payment Cryptography and pyemv ARQC examples, EFTlab and psec PIN blocks and
// PVVs, TR-31:2018 / X9.143:2021 key blocks, X9.24 DUKPT vectors, FIPS and NIST vectors).
// The script runs with network access blocked (see helpers.mjs).
import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { createCipheriv, createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { SCRIPTS, ok, fails, run, root } from './helpers.mjs';

const S = SCRIPTS.emv;
const emv = (...args) => ok(S, args);
const TEST_KEY = '0123456789ABCDEFFEDCBA9876543210';
/** Reference TDES-ECB (2-key) of one block, via node:crypto. */
const tdes = (key, block) => {
  const k = Buffer.from(key + key.slice(0, 16), 'hex');
  const c = createCipheriv('des-ede3-ecb', k, null);
  c.setAutoPadding(false);
  return Buffer.concat([c.update(Buffer.from(block, 'hex')), c.final()]).toString('hex').toUpperCase();
};
const sha1 = (hex) => createHash('sha1').update(Buffer.from(hex, 'hex')).digest('hex').toUpperCase();

/** Made-up CA -> issuer -> ICC chain from the idnteq.net certificate tests (fixtures/test-pki.json). */
const PKI = {"ca":{"modulus":"98D83E76D204F2E702F85E0F9104B5AC73E154F6F3A95645CA2C0B61AE6AD5586EEAD4DE0D585CBC11304F3B576875A3390C79BE0590C597EF88011709D22135F2DF29A29AA9BBD0E7CC0BB0EA44A0F039C730D1E1645BE46F9D0A2C0AE974E6089876D96392931DC59879D6404820DB7419607B013AADFD86575ACE57102935","exponent":"03"},"issuer":{"cert":"3559BAC7F18C8F9EFD4C26EF438A7C3CAE4C40BC77E7C2AF39D85550715DFCE5E4D303D78B568ADA4C0A677FA755776EAD440A3C763B9BFB68B8F39084DD0940C85C4A0635CBF9CA05B0F11328AB0656DD33DC642138C39A9C3928AC139F98C0B02E0F4186B3BD34B7517B46196B2F803385717A5B0D0AA8876499068E406F35","remainder":"1192FCF36E7369A28157DF8600DDC50938CBD602369A62248FDD5E8F81F40A682E758A19","modulus":"CA13B39001E5F39FAF4D53C072DEB536B66E14557C867A98A9695B728BE173A68FAFE66702BB5CB82682C09B4B4348E06684090BED7CA9377B22D124DC403511B5E80F06E6F8D307F061A8DF85836734701210648DCDDA697D24D02E1192FCF36E7369A28157DF8600DDC50938CBD602369A62248FDD5E8F81F40A682E758A19"},"icc":{"cert":"A34A4174B971C7861FC9ABDA22BC20DCCD5FF59AFF74BC5AB03C76876B521A13262C5606B7A43DD63556BB1A6300C4403F99EB7432885CD8F690972AC25D90719BA34BDBA16EE0384127CD2F19108B78CB3320D4639F75DD6533E022CDF22DF72C4098DEBB8D789EBDFA8CAA5C70CBC03E09C6EE53DA3CE0A3521C4C617CFA96","remainder":"EAC512206D58AD52296B","modulus":"C8D3639DDCC810D01B6C1150BB77CEA23C994F1C44697262B4A83BF12F70E3814C790E42FA6E5B921E70CBA4E5202C9645877FD3DE685171317C6799C22469707F190B0279DE44408962C107E961CDFE257F13192715EAC512206D58AD52296B","staticData":"5A0899990000000000015F24032812315F25032401019F0702FF00"}};

describe('TLV and tags', () => {
  test('tlv-decode: the FCI sample, nested templates and decoded text', () => {
    const r = emv('tlv-decode', '6F1A840E315041592E5359532E4444463031A5088801025F2D02656E');
    assert.equal(r.clean, true);
    const fci = r.nodes[0];
    assert.equal(fci.tag, '6F');
    assert.equal(fci.children[0].tag, '84');
    assert.equal(fci.children[0].value, '315041592E5359532E4444463031');
    assert.equal(fci.children[1].children[1].decoded, 'en');
  });
  test('tlv-decode: TVR bits, CID enum; --text', () => {
    const r = emv('tlv-decode', '95 05 0000048000 9F27 01 80 9F02 06 000000001000', '--text');
    assert.deepEqual(r.nodes[0].bitsSet, ['b3 bit3: Online CVM captured (called Online PIN entered before EMV 4.4)', 'b4 bit8: Transaction exceeds floor limit']);
    assert.ok(r.nodes[1].bitsSet.includes('b1 Cryptogram type (b8-b7): ARQC'));
    assert.match(r.text, /9F02/);
  });
  test('tlv-decode: 9F10 stays raw (no scheme IAD decoder)', () => {
    const r = emv('tlv-decode', '9F100706011203A00000');
    assert.equal(r.nodes[0].value, '06011203A00000');
    assert.equal(r.nodes[0].details, undefined);
  });
  test('tlv-decode: truncated input is not clean and has an error', () => {
    const r = emv('tlv-decode', '6F1A8407A0000000031010');
    assert.equal(r.clean, false);
    assert.ok(r.error);
  });
  test('tlv-decode: bad hex exits 1 with an error', () => {
    assert.match(fails(S, ['tlv-decode', '9F0G']), /hex/i);
  });
  test('dol-decode: a PDOL needs 33 bytes', () => {
    const r = emv('dol-decode', '9F66049F02069F03069F1A0295055F2A029A039C019F3704');
    assert.equal(r.totalLength, 33);
    assert.deepEqual(r.entries.map((e) => e.tag), ['9F66', '9F02', '9F03', '9F1A', '95', '5F2A', '9A', '9C', '9F37']);
  });
  test('tlv-build: pairs and a JSON tree', () => {
    assert.equal(emv('tlv-build', '9F02=000000001000', '5F2A=0978').hex, '9F02060000000010005F2A020978');
    const r = emv('tlv-build', '[{"tag":"70","children":[{"tag":"5A","value":"4000000000000002"},{"tag":"5F34","value":"01"}]}]');
    assert.equal(r.hex, '700E5A0840000000000000025F340101');
    assert.equal(r.nodes[0].children[0].tag, '5A');
  });
  test('tlv-build: a long value gets a two-byte length (81 xx)', () => {
    const v = 'AB'.repeat(200);
    assert.equal(emv('tlv-build', `DF01=${v}`).hex, 'DF0181C8' + v);
  });
  test('tag: dictionary entry and a decoded value', () => {
    const r = emv('tag', '9F27', '80');
    assert.equal(r.found, true);
    assert.equal(r.name, 'Cryptogram Information Data (CID)');
    assert.ok(r.decodedValue.bitsSet.includes('b1 Cryptogram type (b8-b7): ARQC'));
    assert.equal(emv('tag', 'DF7F').found, false);
    assert.ok(emv('tag', '95').bits.length > 30);
  });
  test('tag-search', () => {
    const r = emv('tag-search', 'application', 'cryptogram');
    assert.ok(r.tags.some((t) => t.tag === '9F26'));
  });
});

describe('APDU, AFL, DGI, CPS, hex', () => {
  test('apdu-decode: SELECT PPSE command', () => {
    const l = emv('apdu-decode', '00A404000E325041592E5359532E444446303100').lines[0];
    assert.equal(l.insName, 'SELECT');
    assert.equal(l.lc, 14);
    assert.equal(l.data, '325041592E5359532E4444463031');
  });
  test('apdu-decode: a log pairs responses with commands and decodes TLV data', () => {
    const log = '>> 00A404000E325041592E5359532E444446303100\n<< 6F1A840E315041592E5359532E4444463031A5088801025F2D02656E 9000\n>> 80A8000002830000\n<< 6A82';
    const r = emv('apdu-decode', log);
    assert.equal(r.lines.length, 4);
    assert.equal(r.lines[1].kind, 'response');
    assert.equal(r.lines[1].sw, '9000');
    assert.equal(r.lines[1].dataTlv.nodes[0].tag, '6F');
    assert.match(r.lines[2].insName, /GET PROCESSING OPTIONS/);
    assert.ok(r.lines[3].swMeaning);
  });
  test('apdu-decode --response --ins', () => {
    const l = emv('apdu-decode', '6A82', '--response', '--ins', 'A4').lines[0];
    assert.equal(l.sw, '6A82');
    assert.equal(l.kind, 'response');
  });
  test('afl: the AFL alone and the static data from the sample records', () => {
    const gpo = '800E3C00080101001001020158010101 9000';
    const a = emv('afl', gpo);
    assert.deepEqual(a.entries.map((e) => [e.sfi, e.first, e.last, e.odaCount]), [[1, 1, 1, 0], [2, 1, 2, 1], [11, 1, 1, 1]]);
    const records = [
      '>> 00B2010C00', '<< 702157134761739001010010D28122011234567800000F5F200953494C56412F414E41 9000',
      '>> 00B2011400', '<< 703F5A0847617390010100105F24032812315F25032401015F280200765F3401018C159F02069F03069F1A0295055F2A029A039C019F37049F0702FF009F4A0182 9000',
      '>> 00B2021400', '<< 70288E0E000000000000000042031E031F009F0D05DC4000A8009F0E0500100000009F0F05DC4004F800 9000',
      '>> 00B2015C00', '<< 70118F01929F3201039F4701039F49039F3704 9000',
    ].join('\n');
    const r = emv('afl', gpo, records);
    const R21 = '5A0847617390010100105F24032812315F25032401015F280200765F3401018C159F02069F03069F1A0295055F2A029A039C019F37049F0702FF009F4A0182';
    const R111 = '70118F01929F3201039F4701039F49039F3704';
    assert.equal(r.staticDataHex, R21 + R111 + '3C00');
    assert.equal(r.sha1, sha1(R21 + R111 + '3C00'));
    assert.deepEqual(r.errors, []);
  });
  test('dgi-decode: the sample with the CPS payment checklist, encrypted DGI hidden', () => {
    const r = emv('dgi-decode', '0101 10 70 0E 5A 08 4000 0000 0000 0002 5F34 01 00  9102 0C A5 0A 50 08 5445535420415050  9104 0A 82 02 5C00 94 04 08010100  8000 10 00112233445566778899AABBCCDDEEFF  9000 03 08D7B4', '--template', 'cps-payment');
    assert.deepEqual(r.entries.map((e) => e.dgi), ['0101', '9102', '9104', '8000', '9000']);
    assert.equal(r.entries[0].tlv.nodes[0].tag, '70');
    const enc = r.entries[3];
    assert.equal(enc.masked, true);
    assert.ok(!JSON.stringify(enc).includes('00112233445566778899AABBCCDDEEFF'));
    assert.equal(r.checklist.present, r.checklist.total);
    assert.deepEqual(r.checklist.missing, []);
    const shown = emv('dgi-decode', '8000 10 00112233445566778899AABBCCDDEEFF', '--show-encrypted');
    assert.equal(shown.entries[0].dataHex, '00112233445566778899AABBCCDDEEFF');
  });
  test('dgi-decode: 8802-marked framing is detected', () => {
    const r = emv('dgi-decode', '8802 0101 04 70021234 8802 8000 02 AABB');
    assert.equal(r.framing, 'marked');
    assert.deepEqual(r.entries.map((e) => e.dgi), ['0101', '8000']);
  });
  test('cps-decode and hex-dump read binary files', () => {
    const appData = '8407A0000000041010' + '8802010110700E5A0840000000000000025F340100' + '8802800010' + '00112233445566778899AABBCCDDEEFF' + '880290000308D7B4' + 'C0FFEE' + 'EE'.repeat(12);
    const bin = Buffer.from('0102030405060708090A' + '1112131415161718' + (appData.length / 2).toString(16).padStart(4, '0') + appData, 'hex');
    const file = Buffer.concat([Buffer.from('BUREAU HEADER #SMC#1[' + String(bin.length).padStart(6, '0'), 'latin1'), bin, Buffer.from('#END# tail', 'latin1')]);
    const dir = mkdtempSync(join(tmpdir(), 'emv-test-'));
    try {
      const p = join(dir, 'perso.bin');
      writeFileSync(p, file);
      const r = emv('cps-decode', p);
      assert.equal(r.offset, 'BUREAU HEADER #SMC#1['.length + 6);
      assert.equal(r.apps.length, 1);
      assert.equal(r.apps[0].aidHex, 'A0000000041010');
      assert.deepEqual(r.apps[0].dgis.entries.map((e) => e.dgi), ['0101', '8000', '9000']);
      assert.equal(r.apps[0].dgis.entries[1].masked, true);
      const h = emv('hex-dump', p, '--offset', '0x0', '--length', '6', '--spaced');
      assert.equal(h.hex, '42 55 52 45 41 55');
      assert.equal(h.size, file.length);
      assert.match(fails(S, ['cps-decode', join(dir, 'missing.bin')]), /cannot read/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
  test('parity', () => {
    const r = emv('parity', '0000000000000000');
    assert.equal(r.allOdd, false);
    assert.equal(r.withOddParity, '0101010101010101');
    assert.equal(emv('parity', '0001', '--set', 'even').withEvenParity, '0000');
  });
});

describe('Card security values', () => {
  test('cvv: published vector and the CVV2 / iCVV service codes', () => {
    assert.equal(emv('cvv', '--cvk', TEST_KEY, '--pan', '4123456789012345', '--expiry', '8701', '--service', '101').cvv, '561');
    const cvv2 = emv('cvv', '--cvk', TEST_KEY, '--pan', '4000000000000002', '--expiry', '2512', '--kind', 'cvv2');
    assert.equal(cvv2.steps[0].value, '40000000000000022512000000000000');
    assert.equal(emv('cvv', '--cvk', TEST_KEY, '--pan', '4000000000000002', '--expiry', '2512', '--kind', 'icvv').steps[0].value, '40000000000000022512999000000000');
  });
  test('pin-block-build: EFTlab formats 0-4', () => {
    const PAN = '43219876543210987';
    assert.equal(emv('pin-block-build', '--format', '0', '--pin', '1234', '--pan', PAN).clearBlock, '0412AC89ABCDEF67');
    assert.equal(emv('pin-block-build', '--format', '1', '--pin', '1234', '--fill', 'CE8C767872').clearBlock, '141234CE8C767872');
    assert.equal(emv('pin-block-build', '--format', '2', '--pin', '1234').clearBlock, '241234FFFFFFFFFF');
    assert.equal(emv('pin-block-build', '--format', '3', '--pin', '1234', '--pan', PAN, '--fill', 'BFEDBECFDB').clearBlock, '3412ACC9B98CDF43');
    const f4 = emv('pin-block-build', '--format', '4', '--pin', '1234', '--pan', '432198765432109870', '--fill', '911B9B36BC7CE94E');
    assert.equal(f4.pinField, '441234AAAAAAAAAA911B9B36BC7CE94E');
    assert.equal(f4.panField, '64321987654321098700000000000000');
  });
  test('pin-block-build --key encrypts with TDES; pin-block-decode reverses it', () => {
    const r = emv('pin-block-build', '--format', '0', '--pin', '1234', '--pan', '43219876543210987', '--key', TEST_KEY);
    assert.equal(r.encrypted, tdes(TEST_KEY, '0412AC89ABCDEF67'));
    const d = emv('pin-block-decode', r.encrypted, '--pan', '43219876543210987', '--key', TEST_KEY);
    assert.equal(d.pin, '1234');
    assert.deepEqual(d.problems, []);
    assert.equal(emv('pin-block-decode', '0412AC89ABCDEF67', '--pan', '43219876543210987').pin, '1234');
    assert.ok(emv('pin-block-decode', '0412AC89ABCDEF67', '--pan', '5555555555555555').problems.length > 0);
  });
  test('pvv: psec vectors and verify', () => {
    assert.equal(emv('pvv', '--pvk', TEST_KEY, '--pan', '1122334455667788', '--pvki', '1', '--pin', '4524').pvv, '8523');
    assert.equal(emv('pvv', '--pvk', TEST_KEY, '--pan', '1122334455667788', '--pvki', '2', '--pin', '1912').pvv, '3244');
    assert.equal(emv('pvv', '--pvk', TEST_KEY, '--pan', '1122334455667718', '--pvki', '1', '--pin', '0570').pvv, '3144');
    assert.equal(emv('pvv', '--pvk', TEST_KEY, '--pan', '1122334455667788', '--pvki', '3', '--pin', '4524', '--verify', '4021').match, true);
    assert.equal(emv('pvv', '--pvk', TEST_KEY, '--pan', '1122334455667788', '--pvki', '3', '--pin', '4524', '--verify', '4022').match, false);
    assert.match(fails(S, ['pvv', '--pvk', '0123456789ABCDEF', '--pan', '1122334455667788', '--pin', '1234']), /PVK/);
  });
  const CARD = ['--key', TEST_KEY, '--pan', '9137631040001422', '--psn', '01', '--atc', '000B'];
  test('arqc: AWS Visa CVN 10 example D791093C8A921769', () => {
    const r = emv('arqc', '--profile', 'visa-cvn10', ...CARD, '--data', '00000000170000000000000008400080008000084016051700000000093800000B03011203000000');
    assert.equal(r.arqc, 'D791093C8A921769');
    assert.ok(r.trace.length >= 3);
  });
  test('arqc: AWS Visa CVN 18 example 61EDCC708B4C97B4, verify, data already padded, diagnosis', () => {
    const padded = '00000000170000000000000008400080008000084016051700000000093800000B1F2201030000000000000000000000000000000000000000000000000000008000000000000000';
    assert.equal(emv('arqc', '--profile', 'visa-cvn18', ...CARD, '--data', padded.slice(0, -16), '--expected', '61EDCC708B4C97B4').verdict, 'match');
    assert.equal(emv('arqc', '--profile', 'visa-cvn18', ...CARD, '--data', padded, '--padded').arqc, '61EDCC708B4C97B4');
    const wrong = emv('arqc', '--profile', 'visa-cvn18', ...CARD, '--data', '00000000170000000000000008400080008000084016051700000000093800000B03011203000000', '--expected', 'D791093C8A921769');
    assert.equal(wrong.verdict, 'mismatch');
    assert.ok(wrong.diagnosis.length > 0);
  });
  test('arqc + arpc: pyemv VisaCVN18 example, ARQC 769577B5ABE9FE62, ARPC method 2 76503F48', () => {
    const data = '000000009999' + '000000000000' + '0840' + '8000048000' + '0840' + '991231' + '01' + '52BF4585' + '1800' + '0FFF' + '06011203A0B800';
    const r = emv('arqc', '--key', 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA', '--pan', '1234567890123456', '--psn', '00', '--derivation', 'B', '--atc', '0FFF', '--data', data, '--session', 'emv-csk', '--padding', 'm2');
    assert.equal(r.arqc, '769577B5ABE9FE62');
    const a = emv('arpc', '--session-key', r.sessionKey, '--arqc', r.arqc, '--method', 'm2', '--csu', '00000000');
    assert.equal(a.arpc, '76503F48');
    assert.equal(a.issuerAuthData, '76503F4800000000');
  });
  test('arqc --arc: ARPC method 1 = TDES(SK, ARQC xor ARC||00..)', () => {
    const r = emv('arqc', '--key', TEST_KEY, '--pan', '4000000000000002', '--psn', '00', '--atc', '0001', '--data', '0000000000000000', '--arc', '3030');
    assert.equal(r.arqc, '0EC6A35756E26F6D');
    const x = Buffer.from(r.arqc, 'hex');
    x[0] ^= 0x30;
    x[1] ^= 0x30;
    assert.equal(r.arpc, tdes(r.sessionKey, x.toString('hex')));
    assert.equal(emv('arpc', '--session-key', r.sessionKey, '--arqc', r.arqc, '--arc', '3030').arpc, r.arpc);
  });
  test('arqc: missing ATC is a usage error (exit 2)', () => {
    const res = run(S, ['arqc', '--key', TEST_KEY, '--pan', '4000000000000002', '--data', '00']);
    assert.equal(res.code, 2);
    assert.match(res.stderr, /--atc/);
    assert.equal(res.stdout, '');
  });
});

describe('Keys and crypto', () => {
  test('kcv: DES/TDES and AES (both KCV methods), components', () => {
    assert.equal(emv('kcv', TEST_KEY).kcv, '08D7B4');
    assert.equal(emv('kcv', '0123456789ABCDEF').kcv, 'D5D44F');
    const aes = emv('kcv', '00'.repeat(16), '--algo', 'aes');
    assert.equal(aes.kcv, 'E14D5D');
    assert.match(aes.kcvCmac, /^[0-9A-F]{6}$/);
    assert.equal(emv('kcv', '00'.repeat(32)).kcv, '7BC302');
    const c = emv('kcv', '0101010101010101', '0202020202020202', '0404040404040404');
    assert.equal(c.combined.key, '0707070707070707');
    assert.equal(c.components.length, 3);
    assert.match(fails(S, ['kcv', '0101010101010101', '02'.repeat(16)]), /same length/);
  });
  test('encrypt / decrypt: TDES ECB against node:crypto, padding round trip, AES FIPS-197', () => {
    assert.equal(emv('encrypt', '--key', TEST_KEY, '--data', '0000000000000000').result, tdes(TEST_KEY, '0000000000000000'));
    const enc = emv('encrypt', '--key', TEST_KEY, '--data', '112233', '--pad', 'm1');
    assert.equal(emv('decrypt', '--key', TEST_KEY, '--data', enc.result, '--pad', 'm1').result, '1122330000000000');
    const a = emv('encrypt', '--key', '000102030405060708090A0B0C0D0E0F', '--algo', 'aes', '--data', '00112233445566778899AABBCCDDEEFF');
    assert.equal(a.result, '69C4E0D86A7B0430D8CDB78070B4C55A');
    assert.equal(emv('decrypt', '--key', '000102030405060708090A0B0C0D0E0F', '--algo', 'aes', '--data', a.result).result, '00112233445566778899AABBCCDDEEFF');
    assert.match(fails(S, ['encrypt', '--key', TEST_KEY, '--data', '1122']), /multiple of 8/);
  });
  test('mac: AES-CMAC (NIST SP 800-38B), retail MAC, TDES-CMAC', () => {
    assert.equal(emv('mac', '--type', 'aes-cmac', '--key', '2B7E151628AED2A6ABF7158809CF4F3C', '--data', '').mac, 'BB1D6929E95937287FA37D129B756746');
    assert.equal(emv('mac', '--type', 'aes-cmac', '--key', '2B7E151628AED2A6ABF7158809CF4F3C', '--data', '6BC1BEE22E409F96E93D7E117393172A').mac, '070A16B46B4D4144F79BDD9DD04A287C');
    // Retail MAC of a single block = TDES of that block.
    assert.equal(emv('mac', '--key', TEST_KEY, '--data', 'AA', '--pad', 'm1').mac, tdes(TEST_KEY, 'AA00000000000000'));
    assert.equal(emv('mac', '--key', TEST_KEY, '--data', 'AA', '--pad', 'm2').mac, tdes(TEST_KEY, 'AA80000000000000'));
    assert.match(emv('mac', '--type', 'tdes-cmac', '--key', TEST_KEY, '--data', '00').mac, /^[0-9A-F]{16}$/);
    assert.match(fails(S, ['mac', '--key', TEST_KEY, '--data', 'AA', '--pad', 'none']), /multiple of 8 bytes/);
  });
  test('hash: FIPS 180 "abc" and the empty message', () => {
    const r = emv('hash', '616263');
    assert.equal(r.sha1, 'A9993E364706816ABA3E25717850C26C9CD0D89D');
    assert.equal(r.sha256, 'BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD');
    assert.deepEqual(emv('hash', '', '--alg', 'sha1'), { sha1: 'DA39A3EE5E6B4B0D3255BFEF95601890AFD80709' });
  });
  test('rsa: textbook values', () => {
    assert.equal(parseInt(emv('rsa', '--data', '02', '--exp', '0A', '--mod', '03E8').result, 16), 24);
    assert.equal(parseInt(emv('rsa', '--data', '41', '--exp', '11', '--mod', '0CA1').result, 16), 2790);
    assert.match(fails(S, ['rsa', '--data', 'FF', '--mod', '0F']), /smaller than the modulus/);
  });
  test('tr31-decode: TR-31:2018 A.7.2.1 (A) and A.7.4 (D) unwrap to the published keys', () => {
    const a = emv('tr31-decode', 'A0072P0TE00E0000F5161ED902807AF26F1D62263644BD24192FDB3193C730301CEE8701', '--kbpk', '89E88CF7931444F334BD7547FC3F380C');
    assert.equal(a.macOk, true);
    assert.equal(a.key, 'F039121BEC83D26B169BDCD5B22AAF8F');
    assert.equal(a.keyKcv.cmac ?? a.keyKcv.legacy, 'CB9DEA');
    assert.equal(a.header.usage.meaning, 'PIN encryption key');
    const d = emv('tr31-decode', 'D0112P0AE00E0000B82679114F470F540165EDFBF7E250FCEA43F810D215F8D207E2E417C07156A27E8E31DA05F7425509593D03A457DC34', '--kbpk', '88E1AB2A2E3DD38C1FA039A536500CC8A87AB9D62DC92C01058FA79F44657DE6');
    assert.equal(d.key, '3F419E1CB7079442AA37474C2EFBF8B8');
    assert.equal(d.keyKcv.cmac ?? d.keyKcv.legacy, '08793E');
  });
  test('tr31-decode: header only, KS block named; a wrong KBPK shows no key', () => {
    const block = 'C0096B0TX12S0100KS1800604B120F9292800000BFB9B689CB567E66FC3FEE5AD5F52161FC6545B9D60989015D02155C';
    const h = emv('tr31-decode', block);
    assert.equal(h.header.usage.meaning, 'Base derivation key (BDK)');
    assert.equal(h.header.optionalBlocks[0].id, 'KS');
    assert.equal(h.header.optionalBlocks[0].data, '00604B120F9292800000');
    const bad = emv('tr31-decode', block, '--kbpk', '00'.repeat(16));
    assert.equal(bad.macOk, false);
    assert.equal(bad.key, undefined);
  });
  test('tr31-build rebuilds the published version B block; a D block round-trips', () => {
    const block = 'B0080P0TE00E000094B420079CC80BA3461F86FE26EFC4A3B8E4FA4C5F5341176EED7B727B8A248E';
    const kbpk = 'DD7515F2BFC17F85CE48F3CA25CB21F6';
    const u = emv('tr31-decode', block, '--kbpk', kbpk);
    const b = emv('tr31-build', '--version', 'B', '--usage', 'P0', '--algorithm', 'T', '--mode', 'E', '--key-version', '00', '--exportability', 'E', '--kbpk', kbpk, '--key', u.key, '--padding', u.padding);
    assert.equal(b.block, block);
    const KBPK_D = '88E1AB2A2E3DD38C1FA039A536500CC8A87AB9D62DC92C01058FA79F44657DE6';
    const ks = emv('tr31-build', '--version', 'D', '--usage', 'B1', '--algorithm', 'A', '--mode', 'X', '--kbpk', KBPK_D, '--key', '3F419E1CB7079442AA37474C2EFBF8B8', '--blocks', 'KS=00604B120F9292800000');
    const back = emv('tr31-decode', ks.block, '--kbpk', KBPK_D);
    assert.equal(back.macOk, true);
    assert.equal(back.key, '3F419E1CB7079442AA37474C2EFBF8B8');
    assert.equal(back.header.optionalBlocks[0].id, 'KS');
  });
  test('dukpt: X9.24-1:2009 A.4 TDES vectors', () => {
    const BDK = '0123456789ABCDEFFEDCBA9876543210';
    assert.equal(emv('dukpt', '--bdk', BDK, '--ksn', 'FFFF9876543210E00000').ipek.key, '6AC292FAA1315B4D858AB3A3D7D5933A');
    assert.equal(emv('dukpt', '--bdk', BDK, '--ksn', 'FFFF9876543210EFF800').transactionKey.key, 'F9CDFEBF4F5B1D9EB3EC12454527E176');
    assert.equal(emv('dukpt', '--bdk', BDK, '--ksn', 'FFFF9876543210EFF808').transactionKey.key, '12C380FCB72ED3C26FC6079AF63F4787');
    assert.match(fails(S, ['dukpt', '--bdk', BDK, '--ksn', '1234']), /KSN/);
  });
  test('dukpt: X9.24-3:2017 AES vectors', () => {
    const r = emv('dukpt', '--bdk', 'FEDCBA9876543210F1F1F1F1F1F1F1F1', '--ksn', '123456789012345600000001');
    assert.equal(r.initialKey.key, '1273671EA26AC29AFA4D1084127652A1');
    assert.equal(r.derivationKey.key, '4F21B565BAD9835E112B6465635EAE44');
    assert.equal(r.working.pin.key, 'AF8CB133A78F8DC2D1359F18527593FB');
    assert.equal(r.working.macGenerate.key, 'A2DC23DE6FDE0824A2BC321E08E4B8B7');
    assert.equal(r.working.dataEncrypt.key, 'A35C412EFD41FDB98B69797C02DCD08F');
    const r256 = emv('dukpt', '--bdk', 'FEDCBA9876543210F1F1F1F1F1F1F1F1'.repeat(2), '--ksn', '123456789012345600000001');
    assert.equal(r256.initialKey.key, 'CE9CE0C101D1138F97FB6CAD4DF045A7083D4EAE2D35A31789D01CCF0949550F');
  });
});

describe('Certificates and CA keys', () => {
  test('cert-chain: made-up CA -> issuer -> ICC chain with the CA modulus given', () => {
    const r = emv('cert-chain',
      '--ca-modulus', PKI.ca.modulus, '--ca-exponent', '03',
      '--issuer-cert', PKI.issuer.cert, '--issuer-remainder', PKI.issuer.remainder, '--issuer-exponent', '03',
      '--icc-cert', PKI.icc.cert, '--icc-remainder', PKI.icc.remainder, '--icc-exponent', '03', '--static-data', PKI.icc.staticData,
      '--date', '2026-01-01');
    assert.equal(r.issuerError, undefined);
    assert.equal(r.iccError, undefined);
    assert.equal(r.issuer.hash.match, true);
    assert.equal(r.issuer.publicKey.modulusHex, PKI.issuer.modulus);
    assert.equal(r.icc.hash.match, true);
    assert.equal(r.icc.publicKey.modulusHex, PKI.icc.modulus);
    assert.equal(r.chainValid, true);
    assert.equal(r.trust.trusted, false); // the CA key was entered by hand
  });
  test('cert-chain: auto-detect finds no bundled key for a made-up CA, and says so', () => {
    const r = emv('cert-chain', '--issuer-cert', PKI.issuer.cert, '--issuer-remainder', PKI.issuer.remainder);
    assert.match(r.issuerError, /CA key/);
    assert.equal(r.chainValid, false);
  });
  test('ca-keys: list, sources, lookup with checksum = SHA-1(RID || index || modulus || exponent)', () => {
    const all = emv('ca-keys');
    assert.ok(all.count >= 10);
    assert.ok(all.keys.every((k) => k.sources && k.sources.length > 0));
    assert.equal(all.keys[0].modulus, undefined);
    const k = emv('ca-keys', '--rid', 'A000000004', '--index', '06').keys[0];
    assert.equal(k.network, 'Mastercard');
    assert.equal(k.checksum, sha1(k.rid + k.index + k.modulus + k.exponent));
    assert.match(fails(S, ['ca-keys', '--rid', 'A000000004', '--index', '77']), /No CA key/);
  });
  test('rsa recovers the issuer certificate with the CA key (6A ... BC)', () => {
    const r = emv('rsa', '--data', PKI.issuer.cert, '--exp', '03', '--mod', PKI.ca.modulus);
    assert.match(r.result, /^6A02/);
    assert.match(r.result, /BC$/);
  });
});

describe('ISO 8583', () => {
  const src = readFileSync(join(root, 'vendor', 'idnteq', 'iso8583-decode.ts'), 'utf8');
  const REQ = src.match(/ISO_SAMPLE_REQUEST = '([^']+)'/)[1];
  const RESP = src.match(/ISO_SAMPLE_RESPONSE = '([^']+)'/)[1];
  test('iso8583-decode: the sample authorisation request, DE 55 decoded, --mask', () => {
    const r = emv('iso8583-decode', REQ, '--dialect', 'ascii');
    assert.equal(r.error, undefined);
    assert.deepEqual(r.bits, [2, 3, 4, 7, 11, 14, 22, 23, 25, 35, 41, 42, 49, 52, 55]);
    assert.equal(r.mti.value, '0100');
    assert.equal(r.fields.find((f) => f.de === 22).explain, 'PAN entry 05: chip (contact ICC); PIN entry 1: terminal can accept PINs');
    assert.ok(r.fields.find((f) => f.de === 55).tlv.nodes.some((n) => n.tag === '9F26'));
    const m = emv('iso8583-decode', REQ, '--mask');
    const pan = m.fields.find((f) => f.de === 2).value;
    assert.notEqual(pan, r.fields.find((f) => f.de === 2).value);
    assert.equal(pan.slice(0, 6), r.fields.find((f) => f.de === 2).value.slice(0, 6));
  });
  test('iso8583-decode: a wrong dialect reports where decoding stopped', () => {
    assert.ok(emv('iso8583-decode', REQ, '--dialect', 'bcd').error);
  });
  test('iso8583-compare: request vs response', () => {
    const c = emv('iso8583-compare', REQ, RESP);
    assert.equal(c.mti.note, '0110 is the response MTI for 0100');
    assert.equal(c.rows.find((x) => x.de === 2).status, 'same');
    assert.ok(c.counts.same > 0);
  });
  test('iso8583-build: network management message in BCD, round trip through decode', () => {
    const b = emv('iso8583-build', '--mti', '0800', '7=1130143015', '11=000001', '70=301', '--dialect', 'bcd');
    assert.deepEqual(b.bits, [1, 7, 11, 70]);
    const d = emv('iso8583-decode', b.hex, '--dialect', 'bcd');
    assert.deepEqual(d.bits, [7, 11, 70]);
    assert.deepEqual(d.fields.map((f) => f.value), ['1130143015', '000001', '301']);
  });
  test('iso8583-build: BCD PAN and track 2 nibble padding', () => {
    const b = emv('iso8583-build', '--mti', '0100', '2=123456789012345', '35=4761739001010010=2812201', '--dialect', 'bcd');
    const de2 = b.parts.find((p) => p.de === 2);
    const de35 = b.parts.find((p) => p.de === 35);
    assert.deepEqual([de2.prefixHex, de2.contentHex], ['15', '1234567890123450']);
    assert.deepEqual([de35.prefixHex, de35.contentHex], ['24', '4761739001010010D2812201']);
  });
  test('iso8583-build: a template, and field problems as an error', () => {
    const t = emv('iso8583-build', '--template', 'emv-auth');
    assert.equal(t.mti, '0100');
    assert.ok(t.bits.includes(55));
    assert.match(fails(S, ['iso8583-build', '--mti', '0100', '3=12AB']), /DE 3/);
  });
});

describe('Input conventions', () => {
  test('values from stdin ("-") and from a file ("@path")', () => {
    assert.equal(ok(S, ['hash', '-', '--alg', 'sha1'], { input: '616263\n' }).sha1, 'A9993E364706816ABA3E25717850C26C9CD0D89D');
    const dir = mkdtempSync(join(tmpdir(), 'emv-test-'));
    try {
      const p = join(dir, 'tlv.txt');
      writeFileSync(p, '9F02 06\n000000001000\n');
      assert.equal(emv('tlv-decode', `@${p}`).nodes[0].tag, '9F02');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
  test('unknown option is a usage error', () => {
    const r = run(S, ['kcv', TEST_KEY, '--nope']);
    assert.equal(r.code, 2);
    assert.match(r.stderr, /unknown option --nope/);
  });
});
