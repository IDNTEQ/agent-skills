/**
 * E.164 numbers and E.212 IMSIs without bundled numbering tables: the structure is checked and split
 * from what the caller gives (--cc, --mnc-length); country and operator names come from the hosted
 * API (https://api.idnteq.net/) or the websites.
 */
import { UsageError, type Command } from '../common/cli';
import { parseMsisdn } from '../../vendor/telecom-sim-ids/msisdn';
import { parseImsi } from '../../vendor/telecom-sim-ids/imsi';
import { isdnAddress } from '../../vendor/telcobench/lib/ussd/coding';

const NO_DATA_NOTE =
  'No country-code or operator tables are bundled. For the country or operator name use the hosted API (https://api.idnteq.net/, MCP https://api.idnteq.net/mcp) or https://telcobench.com/tools/e164-number-tools/.';

/** Codes whose national numbers keep a leading 0 in international form (Italy, San Marino, Vatican). */
const KEEPS_ZERO = new Set(['39', '378', '379']);

function telUri(text: string): { number: string; ext?: string; context?: string } {
  const [num, ...rest] = text.replace(/^tel:/i, '').split(';');
  const params: Record<string, string> = {};
  for (const p of rest) {
    const eq = p.indexOf('=');
    const k = (eq < 0 ? p : p.slice(0, eq)).trim().toLowerCase();
    if (k) params[k] = eq < 0 ? '' : decodeURIComponent(p.slice(eq + 1).trim());
  }
  return { number: num!.trim(), ext: params.ext, context: params['phone-context'] };
}

export const numberCommands: Command[] = [
  {
    name: 'e164',
    summary: 'Check and format a phone number as E.164 (+CC NSN): prefixes, tel: URI, length, MAP ISDN-AddressString',
    args: '<number>',
    options: {
      cc: { desc: 'Country code (1-3 digits) to split off, or to add to a national number with --national' },
      national: { desc: 'The number is in national format: remove the trunk prefix and add --cc', type: 'flag' },
      'trunk-prefix': { desc: 'Trunk prefix removed from a national number', default: '0' },
    },
    details: `
Accepts +CC..., 00CC..., 011CC..., a tel: URI (RFC 3966; ;ext= and ;phone-context= handled) and, with
--national --cc <cc>, a national number. "(0)" written after the country code is dropped (kept for 39,
378, 379 where the 0 belongs to the number). Spaces, dots, dashes and brackets are ignored.
Without --cc the 1-3 digit country code is not split off (no tables are bundled).
Output: e164, digits, length, valid (digits only, not starting with 0, at most 15 digits; says nothing
about the number being assigned or in service), countryCode/nationalNumber (with --cc), mapIsdnAddress
(TS 29.002 AddressString: 0x91 + TBCD), warnings, notes.`,
    examples: ['e164 "+44 (0)20 7946 0018"', 'e164 "020 7946 0018" --national --cc 44', 'e164 "tel:+1-201-555-0123;ext=42" --cc 1'],
    run(a) {
      const notes: string[] = [];
      let text = a.pos(0, 'number').trim();
      let ext: string | undefined;
      if (/^tel:/i.test(text)) {
        const t = telUri(text);
        notes.push('Read as a tel: URI (RFC 3966).');
        if (t.ext) {
          ext = t.ext;
          notes.push(`Extension ${ext} (;ext=) is not part of the E.164 number and was left out.`);
        }
        if (t.number.startsWith('+')) text = t.number;
        else if (t.context && /^\+[\d\-.()]+$/.test(t.context)) {
          text = t.context + t.number;
          notes.push(`Local number with phone-context ${t.context}: the context digits are used as the prefix.`);
        } else {
          throw new Error(t.context ? `local number with phone-context "${t.context}" (a domain name) has no E.164 form` : 'a tel: URI without a leading + needs a phone-context parameter (RFC 3966 §5.1.5)');
        }
      }
      const cc = a.str('cc');
      if (cc !== undefined && !/^[1-9]\d{0,2}$/.test(cc)) throw new UsageError('--cc must be 1-3 digits, not starting with 0');
      if (/[^\d\s().+\-/]/.test(text)) throw new Error(`a phone number holds digits and separators only; unexpected "${text.match(/[^\d\s().+\-/]/)![0]}"`);
      let digits: string;
      if (a.flag('national')) {
        if (!cc) throw new UsageError('--national needs --cc');
        const trunk = a.str('trunk-prefix', '0')!;
        let nsn = text.replace(/\D/g, '');
        if (trunk && nsn.startsWith(trunk) && !KEEPS_ZERO.has(cc)) {
          nsn = nsn.slice(trunk.length);
          notes.push(`Trunk prefix ${trunk} removed.`);
        }
        digits = cc + nsn;
      } else {
        const keepZero = cc !== undefined && KEEPS_ZERO.has(cc);
        if (/\(0\)/.test(text) && !keepZero) {
          text = text.replace(/\(0\)/, '');
          notes.push('"(0)" is the trunk prefix written for national callers; dropped.');
        }
        const compact = text.replace(/[\s().\-/]/g, '');
        if (compact.startsWith('+')) digits = compact.slice(1);
        else if (compact.startsWith('00')) {
          digits = compact.slice(2);
          notes.push('International prefix 00 read as "+".');
        } else if (compact.startsWith('011')) {
          digits = compact.slice(3);
          notes.push('International prefix 011 (North America) read as "+".');
        } else {
          throw new Error('not in international form (+, 00 or 011 prefix). For a national number add --national --cc <country code>.');
        }
        if (/\+/.test(digits)) throw new Error('"+" is only allowed at the start');
      }
      const r = parseMsisdn(digits);
      const out: Record<string, unknown> = {
        input: a.positional[0],
        e164: r.e164,
        digits: r.digits,
        length: r.length,
        valid: /^[1-9]\d{0,14}$/.test(r.digits),
      };
      if (cc) {
        if (r.digits.startsWith(cc)) {
          out.countryCode = cc;
          out.nationalNumber = r.digits.slice(cc.length);
          out.formatted = `+${cc} ${r.digits.slice(cc.length)}`;
        } else r.warnings.push(`The number does not start with country code ${cc}.`);
      }
      if (ext) out.extension = ext;
      out.mapIsdnAddress = isdnAddress(r.digits).hex.replace(/ /g, '');
      out.warnings = r.warnings;
      out.notes = [...notes, ...r.notes.filter((n) => !/Pass \{ data \}/.test(n)), ...(cc ? [] : ['Country code not split off: give --cc to split it.']), NO_DATA_NOTE];
      return out;
    },
  },
  {
    name: 'imsi',
    summary: 'Split an IMSI (E.212) into MCC, MNC (2- and 3-digit readings) and MSIN; optional E.214 global-title structure',
    args: '<imsi>',
    options: {
      'mnc-length': { desc: 'The MNC length when known (e.g. from EF_AD byte 4)', choices: ['2', '3'] },
      cc: { desc: 'E.164 country code of the MCC: also show the E.214 Mobile Global Title structure "CC NC MSIN"' },
    },
    details: `
Without data the MNC length cannot be told from the MCC, so both readings are returned unless
--mnc-length is given. The E.214 network code (NC) is the operator's own and is shown as "NC".
Output: imsi, mcc, interpretations[] (mncLength, mnc, msin, preferred), e214 (with --cc and a known MNC
length), warnings, notes.`,
    examples: ['imsi 310150123456789', 'imsi 234150999999999 --mnc-length 2 --cc 44'],
    run(a) {
      const ml = a.str('mnc-length');
      const r = parseImsi(a.pos(0, 'IMSI'), { mncLength: ml ? (Number(ml) as 2 | 3) : undefined });
      const cc = a.str('cc');
      if (cc !== undefined && !/^[1-9]\d{0,2}$/.test(cc)) throw new UsageError('--cc must be 1-3 digits, not starting with 0');
      let e214: unknown;
      if (cc) {
        const pick = r.interpretations.find((i) => i.preferred);
        e214 = pick
          ? {
              pattern: `${cc} NC ${pick.msin}`,
              note: 'The MCC is replaced by the country code and the MNC by the operator network code (NC), which is operator data and cannot be derived from the MNC.',
            }
          : { note: 'Give --mnc-length to separate the MSIN.' };
      }
      const notes = r.notes
        .map((n) => n.replace('pass it as { mncLength }', 'pass it as --mnc-length'))
        .filter((n) => !/\{ ?data ?\}/.test(n));
      return { ...r, e214, notes: [...notes, NO_DATA_NOTE] };
    },
  },
];
