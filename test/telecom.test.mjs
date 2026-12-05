// telecom.mjs against known vectors: smpp-pdu's README and tests, the TelcoBench site tests,
// RFC 2617 / RFC 7616 digest examples, RFC 4317 offer/answer examples. Network access is blocked.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { SCRIPTS, ok, fails, run } from './helpers.mjs';

const S = SCRIPTS.telecom;
const tmp = mkdtempSync(join(tmpdir(), 'telecom-test-'));
const file = (name, content) => {
  const p = join(tmp, name);
  writeFileSync(p, content);
  return p;
};
const crlf = (...l) => l.join('\r\n');

// ---------- SMPP ----------

const SUBMIT_HEX = '00000032000000040000000000000001000101343034303400010135353531323334000000000000010000000548656C6C6F';

test('smpp-encode: README submit_sm vector, from short_message hex and from text', () => {
  const base = { command: 'submit_sm', sequence_number: 1, source_addr_ton: 1, source_addr_npi: 1, source_addr: '40404', dest_addr_ton: 1, dest_addr_npi: 1, destination_addr: '5551234', registered_delivery: 1 };
  const a = ok(S, ['smpp-encode', JSON.stringify({ ...base, short_message: '48656C6C6F' })]);
  assert.equal(a.hex, SUBMIT_HEX);
  assert.equal(a.length, 50);
  assert.equal(a.decoded.destination_addr, '5551234');
  const b = ok(S, ['smpp-encode', JSON.stringify({ ...base, text: 'Hello' })]);
  assert.equal(b.hex, SUBMIT_HEX);
  const c = ok(S, ['smpp-encode', '-'], { input: JSON.stringify({ ...base, short_message: { hex: '48656C6C6F' } }) });
  assert.equal(c.hex, SUBMIT_HEX);
});

test('smpp-encode: generic_nack header only (README)', () => {
  const r = ok(S, ['smpp-encode', '{"command":"generic_nack","command_status":3,"sequence_number":42}']);
  assert.equal(r.hex, '0000001080000000000000030000002A');
});

test('smpp-encode: deliver_sm receipt with TLVs round-trips (README)', () => {
  const r = ok(S, ['smpp-encode', JSON.stringify({ command: 'deliver_sm', sequence_number: 2, esm_class: 4, tlvs: { receipted_message_id: '1a2b3c', message_state: 2, network_error_code: { hex: '030000' } } })]);
  assert.deepEqual(r.decoded.tlvs[0], { tag: 0x001e, name: 'receipted_message_id', value: '1a2b3c' });
  assert.equal(r.decoded.tlvs[1].value, 2);
  assert.equal(r.decoded.tlvs[2].value, '030000');
});

test('smpp-decode: annotated submit_sm, throttled response, plain codec form', () => {
  const r = ok(S, ['smpp-decode', SUBMIT_HEX]);
  assert.equal(r.pdus.length, 1);
  assert.equal(r.pdus[0].commandName, 'submit_sm');
  assert.equal(r.pdus[0].destAddr, '5551234');
  assert.equal(r.pdus[0].decodedText, 'Hello');
  const resp = ok(S, ['smpp-decode', '0x00000010 0x80000004 0x00000058 0x00000005']);
  assert.equal(resp.pdus[0].commandName, 'submit_sm_resp');
  assert.equal(resp.pdus[0].statusName, 'ESME_RTHROTTLED');
  assert.deepEqual(resp.pdus[0].fields.map((f) => [f.name, f.offset, f.length]), [['command_length', 0, 4], ['command_id', 4, 4], ['command_status', 8, 4], ['sequence_number', 12, 4], ['body', 16, 0]]);
  const plain = ok(S, ['smpp-decode', SUBMIT_HEX + '0000', '--plain']);
  assert.equal(plain.pdus[0].command, 'submit_sm');
  assert.equal(plain.pdus[0].registered_delivery, 1);
  assert.equal(plain.pdus[0].short_message, '48656C6C6F');
  assert.equal(plain.rest, '0000');
});

test('smpp-decode: a truncated PDU is reported, not thrown; --plain fails on it', () => {
  const r = ok(S, ['smpp-decode', SUBMIT_HEX.slice(0, 60)]);
  assert.ok(r.pdus[0].truncated || r.errors.length || r.pdus[0].errors.length);
  fails(S, ['smpp-decode', SUBMIT_HEX.slice(0, 20), '--plain']);
});

test('sms-split: 200 GSM characters in two parts behind a 6-octet UDH (README), PDUs encoded', () => {
  const r = ok(S, ['sms-split', 'a'.repeat(200), '--ref', '66', '--dest', '447700900123']);
  assert.equal(r.parts, 2);
  assert.equal(r.items[0].esm_class, 0x40);
  assert.ok(r.items[0].short_message.startsWith('050003420201'));
  assert.deepEqual(r.items[1].udh.concat, { ref: 0x42, total: 2, seq: 2, ref16: false });
  assert.equal(r.pdus.length, 2);
  const back = ok(S, ['smpp-decode', r.pdus.join('')]);
  assert.equal(back.concatGroups[0].reassembled, 'a'.repeat(200));
  assert.equal(back.concatGroups[0].complete, true);
});

test('sms-segments: GSM 7-bit, extension characters, UCS-2, part limits', () => {
  const euro = ok(S, ['sms-segments', 'Price: 10€']);
  assert.equal(euro.encoding, 'GSM-7');
  assert.equal(euro.totalUnits, 11);
  assert.deepEqual(euro.extension, ['€']);
  const ola = ok(S, ['sms-segments', 'Olá']);
  assert.equal(ola.encoding, 'UCS-2');
  assert.deepEqual(ola.forcing, ['á']);
  assert.equal(ok(S, ['sms-segments', 'a'.repeat(160)]).parts.length, 1);
  const two = ok(S, ['sms-segments', 'a'.repeat(161)]);
  assert.equal(two.parts.length, 2);
  assert.equal(two.perPart, 153);
  assert.equal(ok(S, ['sms-segments', 'x'.repeat(71)]).parts.length, 1);
  assert.equal(ok(S, ['sms-segments', 'ж'.repeat(71)]).parts.length, 2);
  // a trailing newline from a file is not counted
  assert.equal(ok(S, ['sms-segments', `@${file('msg.txt', 'a'.repeat(160) + '\n')}`]).parts.length, 1);
  fails(S, ['sms-segments', 'Olá', '--encoding', 'GSM-7']);
});

test('sms-encode / sms-decode: UCS-2 and packed GSM 7-bit (TS 23.038)', () => {
  const u = ok(S, ['sms-encode', 'Olá']);
  assert.equal(u.hex, '004F006C00E1');
  assert.equal(u.data_coding, 8);
  assert.equal(ok(S, ['sms-decode', '004F006C00E1', '--dcs', '8']).text, 'Olá');
  // "hello" packed: the classic 7-bit example E8329BFD06
  assert.equal(ok(S, ['sms-encode', 'hello', '--packed']).hex, 'E8329BFD06');
  assert.equal(ok(S, ['sms-decode', 'E8329BFD06', '--packed']).text, 'hello');
  const withUdh = ok(S, ['sms-decode', '05000342020148656C6C6F', '--udh']);
  assert.equal(withUdh.text, 'Hello');
  assert.deepEqual(withUdh.udh.concat, { ref: 0x42, total: 2, seq: 1, ref16: false });
  fails(S, ['sms-decode', '0G']);
});

test('udh, dcs, smpp-flags', () => {
  const u = ok(S, ['udh', '0C05040B8423F0080412340301']);
  assert.deepEqual(u.concat, { ref: 0x1234, total: 3, seq: 1, ref16: true });
  assert.deepEqual(u.ports, { destination: 2948, originator: 9200 });
  fails(S, ['udh', '0500034202']);
  assert.equal(ok(S, ['dcs', '0x08']).charset, 'UCS-2');
  assert.equal(ok(S, ['dcs', '0']).charset, 'SMSC default');
  assert.equal(ok(S, ['dcs', '0xF0']).messageClass, 0);
  fails(S, ['dcs', '300']);
  const f = ok(S, ['smpp-flags', '--esm-class', '0x40', '--registered-delivery', '1']);
  assert.ok(f.esm_class.meaning.some((m) => /UDH/i.test(m)));
  assert.ok(f.registered_delivery.meaning.length > 0);
  const u2 = run(S, ['smpp-flags']);
  assert.equal(u2.code, 2);
});

test('dlr: delivery receipt fields (v3.4 Appendix B)', () => {
  const r = ok(S, ['dlr', 'id:1a2b3c sub:001 dlvrd:001 submit date:2612021000 done date:2612021001 stat:DELIVRD err:000 text:Hello']);
  const stat = r.fields.find((f) => f.name === 'stat');
  assert.match(JSON.stringify(stat), /DELIVRD/);
  assert.ok(r.fields.some((f) => f.name === 'id'));
  fails(S, ['dlr', 'just some text']);
});

test('smpp-status: by value, hex and name; vendor range; list', () => {
  const a = ok(S, ['smpp-status', '0x58']);
  assert.equal(a.name, 'ESME_RTHROTTLED');
  assert.equal(a.hex, '0x00000058');
  assert.equal(ok(S, ['smpp-status', '88']).name, 'ESME_RTHROTTLED');
  assert.equal(ok(S, ['smpp-status', 'ESME_RTHROTTLED']).code, 88);
  assert.equal(ok(S, ['smpp-status', '0x0000000B']).name, 'ESME_RINVDSTADR');
  assert.equal(ok(S, ['smpp-status', '0x400']).name, 'Vendor-specific');
  assert.ok(ok(S, ['smpp-status', '--all']).length > 50);
  fails(S, ['smpp-status', 'ESME_NOPE']);
});

test('ussd-encode / ussd-decode: GSM 7-bit packing with the <CR> rule (TS 23.038 §6.1.2.3.1)', () => {
  const r = ok(S, ['ussd-encode', '*100#']);
  assert.equal(r.hex, 'AA180C3602');
  assert.equal(r.dcs, 0x0f);
  assert.equal(ok(S, ['ussd-decode', 'AA180C3602']).text, '*100#');
  const seven = ok(S, ['ussd-encode', 'ABCDEFG']);
  assert.equal(seven.padding, 'CR');
  assert.equal(seven.octets, 7);
  assert.equal(ok(S, ['ussd-decode', seven.hex]).text, 'ABCDEFG');
  const ucs = ok(S, ['ussd-encode', '漢']);
  assert.equal(ucs.dcs, 0x48);
  assert.equal(ok(S, ['ussd-decode', ucs.hex, '--dcs', '0x48']).text, '漢');
});

// ---------- SIP ----------

const SDP = crlf('v=0', 'o=alice 2890844526 2890844526 IN IP4 192.0.2.10', 's=-', 'c=IN IP4 192.0.2.10', 't=0 0', 'm=audio 49170 RTP/AVP 0 8 101', 'a=rtpmap:0 PCMU/8000', 'a=rtpmap:8 PCMA/8000', 'a=rtpmap:101 telephone-event/8000', '');
const SDP_ANS = crlf('v=0', 'o=bob 2808844564 2808844564 IN IP4 198.51.100.20', 's=-', 'c=IN IP4 198.51.100.20', 't=0 0', 'm=audio 3456 RTP/AVP 8 101', 'a=rtpmap:8 PCMA/8000', 'a=rtpmap:101 telephone-event/8000', '');
const INVITE = crlf(
  'INVITE sip:bob@biloxi.example.com SIP/2.0',
  'Via: SIP/2.0/UDP pc33.atlanta.example.com:5060;branch=z9hG4bK776asdhds',
  'Max-Forwards: 70',
  'To: Bob <sip:bob@biloxi.example.com>',
  'From: Alice <sip:alice@atlanta.example.com>;tag=1928301774',
  'Call-ID: a84b4c76e66710@pc33.atlanta.example.com',
  'CSeq: 314159 INVITE',
  'Contact: <sip:alice@pc33.atlanta.example.com>',
  'Content-Type: application/sdp',
  `Content-Length: ${Buffer.byteLength(SDP)}`,
  '',
  SDP,
);
const OK200 = crlf(
  'SIP/2.0 200 OK',
  'Via: SIP/2.0/UDP pc33.atlanta.example.com:5060;branch=z9hG4bK776asdhds',
  'To: Bob <sip:bob@biloxi.example.com>;tag=a6c85cf',
  'From: Alice <sip:alice@atlanta.example.com>;tag=1928301774',
  'Call-ID: a84b4c76e66710@pc33.atlanta.example.com',
  'CSeq: 314159 INVITE',
  'Contact: <sip:bob@192.0.2.4>',
  'Content-Type: application/sdp',
  `Content-Length: ${Buffer.byteLength(SDP_ANS)}`,
  '',
  SDP_ANS,
);
const BUSY = crlf(
  'SIP/2.0 486 Busy Here',
  'Via: SIP/2.0/UDP pc33.atlanta.example.com:5060;branch=z9hG4bK776asdhds',
  'To: Bob <sip:bob@biloxi.example.com>;tag=a6c85cf',
  'From: Alice <sip:alice@atlanta.example.com>;tag=1928301774',
  'Call-ID: a84b4c76e66710@pc33.atlanta.example.com',
  'CSeq: 314159 INVITE',
  'Warning: 399 biloxi.example.com "All lines in use"',
  'Content-Length: 0',
  '',
  '',
);

test('sip-parse: INVITE and 200 OK with SDP, offer/answer notes, headers and summary', () => {
  const r = ok(S, ['sip-parse', `@${file('flow.txt', INVITE + OK200)}`]);
  assert.equal(r.count, 2);
  assert.equal(r.messages[0].method, 'INVITE');
  assert.equal(r.messages[0].startLine, 'INVITE sip:bob@biloxi.example.com SIP/2.0');
  assert.equal(r.messages[1].statusCode, 200);
  assert.equal(r.messages[0].sdp.media[0].codecs.length, 3);
  assert.ok(r.messages[0].headers.some((h) => h.name === 'Call-ID'));
  assert.equal(typeof r.messages[0].summary, 'string');
  assert.deepEqual([r.offerAnswer.offer, r.offerAnswer.answer], [1, 2]);
});

test('sip-parse / sip-lint: compact headers, a 486 diagnosis and its Warning header, a missing header', () => {
  const lint = ok(S, ['sip-lint', BUSY]);
  assert.equal(lint.messages[0].diagnosis.code, 486);
  assert.ok(lint.messages[0].diagnosis.causes.length > 0);
  assert.equal(lint.messages[0].diagnosis.article, undefined);
  assert.deepEqual(lint.messages[0].decodedWarnings[0].code, 399);
  const noCallId = INVITE.replace(/Call-ID: [^\r]+\r\n/, '');
  const bad = ok(S, ['sip-lint', noCallId]);
  assert.ok(bad.errors > 0, JSON.stringify(bad.messages[0].lint));
  const compact = ok(S, ['sip-parse', INVITE.replace('Call-ID:', 'i:').replace('Content-Type:', 'c:')]);
  assert.ok(compact.messages[0].headers.some((h) => h.name === 'Call-ID' && h.rawName === 'i'));
  fails(S, ['sip-parse', '   ']);
});

// A minimal pcap: Ethernet / IPv4 / UDP, one INVITE and its 200 OK.
function pcap(packets) {
  const parts = [];
  const g = Buffer.alloc(24);
  g.writeUInt32LE(0xa1b2c3d4, 0);
  g.writeUInt16LE(2, 4);
  g.writeUInt16LE(4, 6);
  g.writeUInt32LE(65535, 16);
  g.writeUInt32LE(1, 20); // Ethernet
  parts.push(g);
  packets.forEach(({ src, dst, sport, dport, payload }, i) => {
    const data = Buffer.from(payload, 'utf8');
    const udp = Buffer.alloc(8);
    udp.writeUInt16BE(sport, 0);
    udp.writeUInt16BE(dport, 2);
    udp.writeUInt16BE(8 + data.length, 4);
    const ip = Buffer.alloc(20);
    ip[0] = 0x45;
    ip.writeUInt16BE(20 + 8 + data.length, 2);
    ip[8] = 64;
    ip[9] = 17;
    Buffer.from(src.split('.').map(Number)).copy(ip, 12);
    Buffer.from(dst.split('.').map(Number)).copy(ip, 16);
    const eth = Buffer.alloc(14);
    eth.writeUInt16BE(0x0800, 12);
    const frame = Buffer.concat([eth, ip, udp, data]);
    const rec = Buffer.alloc(16);
    rec.writeUInt32LE(1796205600 + i, 0); // 2026-12-02 UTC
    rec.writeUInt32LE(120000 * i, 4);
    rec.writeUInt32LE(frame.length, 8);
    rec.writeUInt32LE(frame.length, 12);
    parts.push(rec, frame);
  });
  return Buffer.concat(parts);
}
const PCAP = file('call.pcap', pcap([
  { src: '192.0.2.10', dst: '198.51.100.20', sport: 5060, dport: 5060, payload: INVITE },
  { src: '198.51.100.20', dst: '192.0.2.10', sport: 5060, dport: 5060, payload: OK200 },
]));

test('sip-ladder: pcap import, calls by Call-ID, arrows between real endpoints', () => {
  const r = ok(S, ['sip-ladder', '--pcap', PCAP]);
  assert.equal(r.capture.format, 'pcap');
  assert.equal(r.messages, 2);
  assert.equal(r.calls.length, 1);
  const c = r.calls[0];
  assert.equal(c.callId, 'a84b4c76e66710@pc33.atlanta.example.com');
  assert.equal(c.method, 'INVITE');
  assert.deepEqual(c.final, { code: 200, reason: 'OK' });
  assert.equal(c.failed, false);
  assert.deepEqual(c.ladder.columns, ['192.0.2.10:5060', '198.51.100.20:5060']);
  assert.deepEqual(c.ladder.rows.map((x) => [x.from, x.to, x.label, x.sdp]), [
    ['192.0.2.10:5060', '198.51.100.20:5060', 'INVITE', true],
    ['198.51.100.20:5060', '192.0.2.10:5060', '200 OK', true],
  ]);
  assert.equal(c.ladder.rows[1].delta, '+1.120 s');
  assert.equal(c.ladder.text.length, 2);
  // the same trace pasted as text: two columns from the Via host
  const t = ok(S, ['sip-ladder', INVITE + BUSY]);
  assert.equal(t.calls[0].failed, true);
  assert.deepEqual(t.calls[0].ladder.columns, ['pc33.atlanta.example.com', 'other side']);
  assert.equal(ok(S, ['sip-parse', '--pcap', PCAP]).messages[0].seen.src, '192.0.2.10:5060');
  fails(S, ['sip-ladder', '--pcap', file('not.pcap', 'hello, not a capture')]);
  fails(S, ['sip-ladder', '--pcap', join(tmp, 'missing.pcap')]);
  fails(S, ['sip-ladder', INVITE, '--call', 'nope']);
});

test('sip-anonymize: every identifying value replaced, consistent, deterministic, Content-Length kept right', () => {
  const trace = INVITE + crlf('', '') + OK200;
  const a = ok(S, ['sip-anonymize', trace]);
  for (const secret of ['atlanta.example.com', 'biloxi.example.com', 'alice', '1928301774', 'a84b4c76e66710', '776asdhds', '192.0.2.4', 'a6c85cf']) {
    assert.ok(!a.text.includes(secret), `${secret} still in the output`);
  }
  assert.ok(a.replaced.hosts > 0 && a.replaced.users > 0 && a.replaced.ids > 0);
  assert.equal(ok(S, ['sip-anonymize', trace]).text, a.text, 'deterministic');
  const lint = ok(S, ['sip-lint', a.text]);
  assert.equal(lint.count, 2);
  assert.ok(!lint.messages.some((m) => m.lint.some((f) => /Content-Length/i.test(f.title) && f.severity === 'error')));
  const p = ok(S, ['sip-anonymize', '--pcap', PCAP]);
  assert.ok(!p.text.includes('a84b4c76e66710'));
  assert.match(p.text, /^U 2026\/12\/02 /);
});

const RFC2617 = `Authorization: Digest username="Mufasa",
        realm="testrealm@host.com",
        nonce="dcd98b7102dd2f0e8b11d0f600bfb0c093",
        uri="/dir/index.html",
        qop=auth,
        nc=00000001,
        cnonce="0a4f113b",
        response="6629fae49393a05397450978507c4ef1",
        opaque="5ccc069c403ebaf9f0171e9517f40e41"`;

test('sip-digest: RFC 2617 §3.5 example matches, wrong password does not, password never printed', () => {
  const r = ok(S, ['sip-digest', RFC2617, '--password', 'Circle Of Life', '--method', 'GET', '--uri', '/dir/index.html']);
  assert.equal(r.algorithm, 'MD5');
  assert.equal(r.expected, '6629fae49393a05397450978507c4ef1');
  assert.equal(r.match, true);
  assert.deepEqual(r.steps.map((s) => s.name), ['HA1', 'HA2', 'response']);
  assert.ok(!JSON.stringify(r).includes('Circle Of Life'));
  const w = ok(S, ['sip-digest', RFC2617, '--password', 'Circle of Life', '--method', 'GET', '--uri', '/dir/index.html']);
  assert.equal(w.match, false);
  assert.match(w.findings.at(-1).text, /password/);
  const noPw = ok(S, ['sip-digest', RFC2617]);
  assert.equal(noPw.match, null);
  fails(S, ['sip-digest', 'INVITE sip:x SIP/2.0']);
});

test('sip-digest: RFC 7616 §3.9.1 SHA-256 with both challenges offered', () => {
  const ch = (alg) => `WWW-Authenticate: Digest
    realm="http-auth@example.org",
    qop="auth, auth-int",
    algorithm=${alg},
    nonce="7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v",
    opaque="FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS"`;
  const cred = `Authorization: Digest username="Mufasa",
    realm="http-auth@example.org",
    uri="/dir/index.html",
    algorithm=SHA-256,
    nonce="7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v",
    nc=00000001,
    cnonce="f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ",
    qop=auth,
    response="753927fa0e85d155564e2e272a28d1802ca10daf4496794697cf8db5856cb6c1",
    opaque="FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS"`;
  const r = ok(S, ['sip-digest', `@${file('7616.txt', `${ch('SHA-256')}\n${ch('MD5')}\n${cred}`)}`, '--password', 'Circle of Life', '--method', 'GET']);
  assert.equal(r.match, true);
  assert.equal(r.challenge.params.algorithm, 'SHA-256');
});

test('sip-digest: a whole 401 + REGISTER flow; the same credentials on another method are traced to the method', () => {
  const resp = (u) => createHash('md5').update(u).digest('hex');
  const ha1 = resp('1001:pbx.example.net:test-pw');
  const ha2 = resp('REGISTER:sip:pbx.example.net');
  const response = resp(`${ha1}:abc123:00000001:c0ffee:auth:${ha2}`);
  const flow = crlf(
    'SIP/2.0 401 Unauthorized', 'Via: SIP/2.0/UDP 192.0.2.5;branch=z9hG4bK1', 'From: <sip:1001@pbx.example.net>;tag=1', 'To: <sip:1001@pbx.example.net>;tag=2',
    'Call-ID: reg1', 'CSeq: 1 REGISTER', 'WWW-Authenticate: Digest realm="pbx.example.net", nonce="abc123", qop="auth"', 'Content-Length: 0', '', '',
    'REGISTER sip:pbx.example.net SIP/2.0', 'Via: SIP/2.0/UDP 192.0.2.5;branch=z9hG4bK2', 'Max-Forwards: 70', 'From: <sip:1001@pbx.example.net>;tag=1', 'To: <sip:1001@pbx.example.net>',
    'Call-ID: reg1', 'CSeq: 2 REGISTER', 'Contact: <sip:1001@192.0.2.5>',
    `Authorization: Digest username="1001", realm="pbx.example.net", nonce="abc123", uri="sip:pbx.example.net", qop=auth, nc=00000001, cnonce="c0ffee", response="${response}"`,
    'Content-Length: 0', '', '',
  );
  const r = ok(S, ['sip-digest', flow, '--password', 'test-pw']);
  assert.equal(r.status, 401);
  assert.deepEqual(r.request, { method: 'REGISTER', uri: 'sip:pbx.example.net' });
  assert.equal(r.match, true);
  const asInvite = ok(S, ['sip-digest', flow.replace('REGISTER sip:', 'INVITE sip:'), '--password', 'test-pw']);
  assert.equal(asInvite.match, false);
  assert.equal(asInvite.matchedWith, 'method REGISTER');
});

test('sip-digest-compute: RFC 2617 and RFC 7616 values, every step', () => {
  const r = ok(S, ['sip-digest-compute', '--username', 'Mufasa', '--realm', 'testrealm@host.com', '--password', 'Circle Of Life', '--nonce', 'dcd98b7102dd2f0e8b11d0f600bfb0c093', '--method', 'GET', '--uri', '/dir/index.html', '--qop', 'auth', '--nc', '00000001', '--cnonce', '0a4f113b']);
  assert.equal(r.response, '6629fae49393a05397450978507c4ef1');
  assert.equal(r.steps.length, 3);
  const s = ok(S, ['sip-digest-compute', '--algorithm', 'SHA-256', '--username', 'Mufasa', '--realm', 'http-auth@example.org', '--password', 'Circle of Life', '--nonce', '7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v', '--method', 'GET', '--uri', '/dir/index.html', '--qop', 'auth', '--cnonce', 'f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ']);
  assert.equal(s.response, '753927fa0e85d155564e2e272a28d1802ca10daf4496794697cf8db5856cb6c1');
  const missing = run(S, ['sip-digest-compute', '--username', 'x']);
  assert.equal(missing.code, 2);
  assert.equal(run(S, ['sip-digest-compute', '--algorithm', 'SHA-1']).code, 2);
});

// RFC 4317 §2.1
const head = (who) => `v=0\no=${who === 'alice' ? 'alice 2890844526 2890844526 IN IP4 host.atlanta.example.com' : 'bob 2808844564 2808844564 IN IP4 host.biloxi.example.com'}\ns= \nc=IN IP4 ${who === 'alice' ? 'host.atlanta.example.com' : 'host.biloxi.example.com'}\nt=0 0\n`;
const AV_OFFER = head('alice') + 'm=audio 49170 RTP/AVP 0 8 97\na=rtpmap:0 PCMU/8000\na=rtpmap:8 PCMA/8000\na=rtpmap:97 iLBC/8000\nm=video 51372 RTP/AVP 31 32\na=rtpmap:31 H261/90000\na=rtpmap:32 MPV/90000\n';
const AV_ANSWER = head('bob') + 'm=audio 49174 RTP/AVP 0\na=rtpmap:0 PCMU/8000\nm=video 49170 RTP/AVP 32\na=rtpmap:32 MPV/90000\n';

test('sdp-check: RFC 4317 §2.1 offer/answer; a call flow paired automatically', () => {
  const r = ok(S, ['sdp-check', `@${file('offer.sdp', AV_OFFER)}`, `@${file('answer.sdp', AV_ANSWER)}`]);
  assert.equal(r.result.summary.level, 'ok');
  assert.deepEqual(r.result.lines.map((l) => l.status), ['accepted', 'accepted']);
  assert.deepEqual(r.result.lines[0].common, [{ codec: 'PCMU/8000', offerPt: 0, answerPt: 0 }]);
  assert.deepEqual(r.result.lines[0].offerOnly, ['PCMA/8000', 'iLBC/8000']);
  const flow = ok(S, ['sdp-check', INVITE + OK200]);
  assert.match(flow.offer.from, /INVITE/);
  assert.match(flow.answer.from, /200 OK/);
  assert.deepEqual(flow.result.lines[0].common.map((c) => c.codec), ['PCMA/8000', 'telephone-event/8000']);
  fails(S, ['sdp-check', AV_OFFER]);
  fails(S, ['sdp-check', 'nothing here']);
});

test('sdp-parse: bare SDP and SDP inside a SIP message', () => {
  const r = ok(S, ['sdp-parse', AV_OFFER]);
  assert.equal(r.sdps[0].from, 'SDP');
  assert.deepEqual(r.sdps[0].session.media.map((m) => m.type), ['audio', 'video']);
  const s = ok(S, ['sdp-parse', INVITE]);
  assert.equal(s.sdps[0].from, 'INVITE');
  assert.equal(s.sdps[0].session.media[0].codecs[2].encoding, 'telephone-event');
});

test('sip-response: registered codes, an unregistered code, a Warning header, the list', () => {
  const r = ok(S, ['sip-response', '486']);
  assert.equal(r.reason, 'Busy Here');
  assert.equal(r.registered, true);
  assert.match(r.ref, /RFC 3261/);
  assert.equal(r.class, 'client failure');
  const u = ok(S, ['sip-response', '499']);
  assert.equal(u.registered, false);
  const w = ok(S, ['sip-response', '399 biloxi.example.com "All lines in use"']);
  assert.equal(w.warnings[0].agent, 'biloxi.example.com');
  assert.ok(ok(S, ['sip-response', '--all']).responses.length > 60);
  fails(S, ['sip-response', '999']);
  fails(S, ['sip-response', 'abc']);
});

// ---------- numbers ----------

test('e164: international forms, "(0)", tel: URI, national with --cc, MAP AddressString', () => {
  const a = ok(S, ['e164', '+44 (0)20 7946 0018', '--cc', '44']);
  assert.equal(a.e164, '+442079460018');
  assert.equal(a.nationalNumber, '2079460018');
  assert.equal(a.valid, true);
  assert.equal(a.mapIsdnAddress, '91440297640081');
  assert.equal(ok(S, ['e164', '0044 20 7946 0018']).e164, '+442079460018');
  assert.equal(ok(S, ['e164', '011 1 201 555 0123']).e164, '+12015550123');
  const t = ok(S, ['e164', 'tel:+1-201-555-0123;ext=42']);
  assert.equal(t.e164, '+12015550123');
  assert.equal(t.extension, '42');
  assert.equal(ok(S, ['e164', '020 7946 0018', '--national', '--cc', '44']).e164, '+442079460018');
  assert.equal(ok(S, ['e164', '06 1234 5678', '--national', '--cc', '39']).e164, '+390612345678');
  assert.equal(ok(S, ['e164', '+1234567890123456']).valid, false);
  assert.ok(ok(S, ['e164', '+44 20']).notes.some((n) => /api\.idnteq\.net/.test(n)));
  fails(S, ['e164', '020 7946 0018']);
  fails(S, ['e164', '+44 20 ABC']);
  assert.equal(run(S, ['e164', '020', '--national']).code, 2);
});

test('imsi: both MNC readings without data, --mnc-length, E.214 structure', () => {
  const r = ok(S, ['imsi', '310150123456789']);
  assert.equal(r.mcc, '310');
  assert.deepEqual(r.interpretations.map((i) => [i.mnc, i.msin]), [['15', '0123456789'], ['150', '123456789']]);
  const k = ok(S, ['imsi', '310150123456789', '--mnc-length', '3', '--cc', '1']);
  assert.equal(k.interpretations.find((i) => i.preferred).mnc, '150');
  assert.equal(k.e214.pattern, '1 NC 123456789');
  assert.ok(k.notes.every((n) => !/\{/.test(n)));
  fails(S, ['imsi', '31015A']);
});
