/** EMV offline data authentication: certificate recovery and the CA public key list. */
import type { Command } from '../common/cli';
import { UsageError } from '../common/cli';
import { validateChain, certFields, caKeyStatus, type CaKey, type CaChoice } from '../../vendor/idnteq/certs';
import { normalizeHex } from '../../vendor/idnteq/hex';
import caKeysJson from '../../vendor/idnteq/ca_public_keys.json';
import { clean } from './util';

const CA_KEYS = caKeysJson as unknown as CaKey[];

const findKey = (rid: string, index: string) => CA_KEYS.find((k) => k.rid === rid.toUpperCase() && k.index === index.toUpperCase());

function keySummary(k: CaKey, full: boolean) {
  const base: Record<string, unknown> = {
    network: k.network,
    rid: k.rid,
    index: k.index,
    size: k.size,
    exponent: k.exponent,
    status: caKeyStatus(k),
    expiry: k.expiry,
    checksum: k.sha1,
    quarantine: k.quarantine,
    sources: k.sources,
    lastVerified: k.lastVerified,
  };
  if (full) base.modulus = k.modulus;
  return clean(base);
}

export const certCommands: Command[] = [
  {
    name: 'cert-chain',
    summary: 'Recover and check EMV issuer and ICC public key certificates (tags 90, 9F46): fields, hash, structure, CA key',
    options: {
      'issuer-cert': { desc: 'Issuer public key certificate (tag 90), hex' },
      'issuer-remainder': { desc: 'Issuer public key remainder (tag 92), hex', default: 'none' },
      'issuer-exponent': { desc: 'Issuer public key exponent (tag 9F32), hex', default: '03' },
      'ca-rid': { desc: 'CA RID (e.g. A000000004) with --ca-index: use that key from the bundled list' },
      'ca-index': { desc: 'CA public key index (tag 8F), hex' },
      'ca-modulus': { desc: 'CA public key modulus, hex (instead of the bundled list)' },
      'ca-exponent': { desc: 'CA public key exponent with --ca-modulus', default: '03' },
      'icc-cert': { desc: 'ICC public key certificate (tag 9F46), hex' },
      'icc-remainder': { desc: 'ICC public key remainder (tag 9F48), hex', default: 'none' },
      'icc-exponent': { desc: 'ICC public key exponent (tag 9F47), hex', default: '03' },
      'static-data': { desc: 'Static data to be authenticated for the ICC certificate hash (records listed by the AFL, plus the AIP when 9F4A lists it), hex; see the afl command' },
      recovered: { desc: 'The certificates are given already recovered (6A ... BC): no RSA step', type: 'flag' },
      date: { desc: 'Reference date for the expiry checks, YYYY-MM-DD', default: 'today' },
    },
    details: `
EMV Book 2 §5-6. The issuer certificate is recovered with the CA key (by --ca-rid/--ca-index,
--ca-modulus, or tried against every bundled CA key of the right size), then the ICC certificate
with the rebuilt issuer key. For each certificate the output gives the recovered bytes, fields
(format, issuer ID / PAN, expiry MMYY, serial, algorithms, key lengths), the rebuilt public key
modulus, the hash check (calculated vs. in certificate), structure problems, expiry against the
reference date, and chainValid. "trust" says whether the CA key is a production or test key
in the bundled list (see ca-keys).`,
    examples: ['cert-chain --issuer-cert @90.hex --issuer-remainder @92.hex --icc-cert @9F46.hex --static-data @sda.hex'],
    async run(a) {
      const issuerCert = a.str('issuer-cert');
      const iccCert = a.str('icc-cert');
      if (!issuerCert && !iccCert) throw new UsageError('give --issuer-cert and/or --icc-cert');
      const mode = a.flag('recovered') ? 'recovered' : 'signed';
      let ca: CaChoice = { mode: 'auto' };
      const rid = a.str('ca-rid');
      const index = a.str('ca-index');
      const mod = a.str('ca-modulus');
      if (mod) ca = { mode: 'manual', modulusHex: mod, exponentHex: a.str('ca-exponent', '03')! };
      else if (rid || index) {
        if (!rid || !index) throw new UsageError('--ca-rid and --ca-index go together');
        const k = findKey(normalizeHex(rid), normalizeHex(index));
        if (!k) throw new Error(`No CA key with RID ${rid} and index ${index} in the bundled list; pass --ca-modulus instead (see "ca-keys").`);
        ca = { mode: 'key', key: k };
      }
      const r = await validateChain(
        {
          issuer: issuerCert ? { mode, certHex: issuerCert, remainderHex: a.str('issuer-remainder', '')!, exponentHex: a.str('issuer-exponent', '03')!, ca } : undefined,
          icc: iccCert ? { mode, certHex: iccCert, remainderHex: a.str('icc-remainder', '')!, exponentHex: a.str('icc-exponent', '03')!, staticDataHex: a.str('static-data', '')! } : undefined,
          referenceDate: a.str('date'),
        },
        CA_KEYS,
      );
      const side = (s: (typeof r)['issuer']) =>
        s && {
          valid: s.valid,
          recoveredWith: s.recoveredWith,
          caKey: s.caKey ? `${s.caKey.network} RID ${s.caKey.rid} index ${s.caKey.index} (${caKeyStatus(s.caKey)})` : undefined,
          fields: certFields(s.cert),
          recoveredHex: s.cert.recoveredHex,
          publicKey: s.key,
          hash: s.hash,
          structure: s.structure,
          dates: s.dates,
        };
      return clean({
        chainValid: r.chainValid,
        trust: r.trust,
        referenceDate: r.referenceDate,
        issuer: side(r.issuer),
        issuerError: r.issuerError,
        icc: side(r.icc),
        iccError: r.iccError,
      });
    },
  },
  {
    name: 'ca-keys',
    summary: 'List or look up the bundled EMV CA public keys (Visa, Mastercard, Discover) by RID and index',
    options: {
      rid: { desc: 'RID, e.g. A000000003 (Visa), A000000004 (Mastercard), A000000152 (Discover)' },
      index: { desc: 'Key index (tag 8F), hex' },
      network: { desc: 'Network name filter (case-insensitive)' },
      full: { desc: 'Include the moduli', type: 'flag' },
    },
    details: `
The list is the one on idnteq.net/tools/ca-keys/: each key with its status (production / test /
unknown), expiry, SHA-1 checksum over RID || index || modulus || exponent, and the public sources
it was compared with. A single key (--rid and --index) always includes its modulus.`,
    examples: ['ca-keys', 'ca-keys --rid A000000004 --index 06'],
    run(a) {
      const rid = a.str('rid')?.toUpperCase();
      const index = a.str('index')?.toUpperCase();
      const net = a.str('network')?.toLowerCase();
      const keys = CA_KEYS.filter((k) => (!rid || k.rid === rid) && (!index || k.index === index) && (!net || k.network.toLowerCase().includes(net)));
      if (rid && index && keys.length === 0) throw new Error(`No CA key with RID ${rid} and index ${index} in the bundled list.`);
      const full = a.flag('full') || (!!rid && !!index);
      return { count: keys.length, keys: keys.map((k) => keySummary(k, full)) };
    },
  },
];
