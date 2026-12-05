/**
 * Numbering data: what the parsers need to name countries and operators.
 *
 * sim-ids ships no country or operator tables. The identifiers' structure,
 * check digits and on-card encodings need none, but three things do:
 *
 * - the country code of an ICCID or MSISDN: ITU-T E.164 country codes are 1 to
 *   3 digits long, so where one ends cannot be computed without the list;
 * - the country and operator of an IMSI (ITU-T E.212 MCC and MNC lists);
 * - which MNC length (2 or 3 digits) an MCC uses: 3GPP TS 23.003 §2.2 says it
 *   "depends on the value of the MCC" and does not list them.
 *
 * Pass a `NumberingData` object to the parsers (`{ data }`) to get those. Build
 * one from your own tables with `createNumberingData` from `sim-ids/numbering`,
 * or implement the interface over whatever store you already have.
 */

export interface MccInfo {
  country: string;
  /** ISO 3166-1 alpha-2 code, if known. */
  iso: string;
}

export interface MncRow {
  mcc: string;
  mnc: string;
  network: string;
  country?: string;
  /** Id of the `DataSource` this row comes from, when it is not the main list. */
  source?: string;
  /** Set when a newer allocation replaced the ITU list's row: the network as the ITU list has it. */
  itu?: string;
}

export interface DataSource {
  id?: string;
  name: string;
  url: string;
  edition?: string;
  terms?: string;
}

export interface NumberingData {
  /** Edition date of the data, quoted in messages. */
  asOf?: string;
  /** Country for an MCC (ITU-T E.212). */
  lookupMcc(mcc: string): MccInfo | undefined;
  /** The MNC row for an MCC and MNC (ITU-T E.212). */
  lookupMnc(mcc: string, mnc: string): MncRow | undefined;
  /** Where an MNC row comes from when it is not the main list. Optional. */
  lookupMncSource?(mcc: string, mnc: string): DataSource | undefined;
  /** The MNC lengths assigned under an MCC: [2], [3], [2, 3] or [] when none. */
  mncLengths(mcc: string): readonly number[];
  /** Country for an E.164 country code, e.g. "55" → "Brazil". */
  lookupDialingCode(code: string): string | undefined;
}

/** The operator name for an MCC and MNC, if the data has one. */
export function lookupOperator(mcc: string, mnc: string, data?: NumberingData): string | undefined {
  return data?.lookupMnc(mcc, mnc)?.network;
}

/** True when every MNC the data assigns under this MCC has 3 digits. */
export function usesThreeDigitMnc(mcc: string, data?: NumberingData): boolean {
  const l = data?.mncLengths(mcc) ?? [];
  return l.includes(3) && !l.includes(2);
}

/** True when the MCC has both 2-digit and 3-digit MNC assignments. */
export function hasMixedMncLength(mcc: string, data?: NumberingData): boolean {
  const l = data?.mncLengths(mcc) ?? [];
  return l.includes(2) && l.includes(3);
}

/**
 * Longest-prefix match of a digit string against the E.164 country codes in the
 * data (3, then 2, then 1 digits). Undefined without data or without a match.
 */
export function matchDialingCode(
  digits: string,
  data?: NumberingData
): { code: string; country: string } | undefined {
  if (!data) return undefined;
  for (const len of [3, 2, 1]) {
    if (digits.length < len) continue;
    const code = digits.slice(0, len);
    const country = data.lookupDialingCode(code);
    if (country) return { code, country };
  }
  return undefined;
}
