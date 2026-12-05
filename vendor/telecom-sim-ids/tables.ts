/**
 * `sim-ids/numbering`: build a `NumberingData` object from plain tables.
 *
 * The tables are yours: sim-ids ships none (see the README). The shapes match
 * the common JSON layout of an E.212 list (`mcc`, `mnc`) and an E.164 list
 * (`codes`), so a file like `{ asOf, sources, mcc: [...], mnc: [...] }` can be
 * passed in as it is. Lookup maps are built once, here.
 */

import type { DataSource, MccInfo, MncRow, NumberingData } from "./numbering.js";

export type { DataSource, MccInfo, MncRow, NumberingData } from "./numbering.js";

export interface NumberingTables {
  /** Edition date, quoted in messages. */
  asOf?: string;
  /** MCC → country (ITU-T E.212). */
  mcc?: readonly ({ mcc: string } & MccInfo)[];
  /** MCC + MNC → network (ITU-T E.212). */
  mnc?: readonly MncRow[];
  /** E.164 country codes. */
  codes?: readonly { code: string; country: string }[];
  /** Sources that `MncRow.source` ids refer to. */
  sources?: readonly DataSource[];
}

export function createNumberingData(tables: NumberingTables): NumberingData {
  const mccs = new Map<string, MccInfo>();
  for (const m of tables.mcc ?? []) mccs.set(m.mcc, { country: m.country, iso: m.iso });

  const ops = new Map<string, MncRow>();
  const lens = new Map<string, number[]>();
  for (const r of tables.mnc ?? []) {
    ops.set(`${r.mcc}-${r.mnc}`, r);
    const l = lens.get(r.mcc) ?? [];
    if (!l.includes(r.mnc.length)) l.push(r.mnc.length);
    lens.set(r.mcc, l);
  }

  const ccs = new Map<string, string>();
  for (const c of tables.codes ?? []) ccs.set(c.code, c.country);

  const sources = tables.sources ?? [];

  return {
    asOf: tables.asOf,
    lookupMcc: (mcc) => mccs.get(mcc),
    lookupMnc: (mcc, mnc) => ops.get(`${mcc}-${mnc}`),
    lookupMncSource: (mcc, mnc) => {
      const id = ops.get(`${mcc}-${mnc}`)?.source;
      return id ? sources.find((s) => s.id === id) : undefined;
    },
    mncLengths: (mcc) => lens.get(mcc) ?? [],
    lookupDialingCode: (code) => ccs.get(code),
  };
}
