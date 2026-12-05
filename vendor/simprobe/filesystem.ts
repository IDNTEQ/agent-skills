/**
 * UICC / USIM / SIM file-system reference tree.
 *
 * MF (3F00) → DFs → EFs, each node carrying FID, structure, typical size,
 * access conditions, spec reference and a short description. Per 3GPP
 * TS 31.102 (USIM), TS 51.011 (classic SIM) and ETSI TS 102 221. The SELECT
 * commands that reach each file are derived from the tree (`selectSteps`).
 */

export type FileStructure =
  | "MF"
  | "DF"
  | "ADF"
  | "transparent"
  | "linear-fixed"
  | "cyclic";

export type AccessCondition = "ALW" | "PIN" | "PIN2" | "ADM" | "NEVER";

export interface SimFile {
  /**
   * File identifier, also the unique key of the entry. For ADF_ISIM there is
   * no standard FID (an ADF is selected by AID), so the entry carries an
   * internal key and sets `fidLabel` to what should be displayed instead.
   */
  fid: string;
  /** Text to show in place of `fid` when the key is not a real file ID. */
  fidLabel?: string;
  name: string;
  structure: FileStructure;
  parentFid?: string;
  size?: string;
  read?: AccessCondition;
  update?: AccessCondition;
  spec: string;
  description: string;
  aid?: string;
  /** Key of the interactive decoder for this EF, if any (see FileSystemBrowser). */
  decoder?: string;
}

export const SIM_FILES: SimFile[] = [
  {
    fid: "3F00",
    name: "MF",
    structure: "MF",
    spec: "ETSI TS 102 221",
    description:
      "Master File: the root of the UICC file system. Every path starts here.",
  },
  // ---- Files directly under the MF ----
  {
    fid: "2FE2",
    name: "EF_ICCID",
    structure: "transparent",
    parentFid: "3F00",
    size: "10 bytes",
    read: "ALW",
    update: "NEVER",
    spec: "ETSI TS 102 221 §13.2",
    description:
      "Integrated Circuit Card Identifier, stored as swapped-nibble BCD (ITU-T E.118). Readable without a PIN.",
    decoder: "iccid",
  },
  {
    fid: "2F00",
    name: "EF_DIR",
    structure: "linear-fixed",
    parentFid: "3F00",
    size: "n × X bytes (record size is card-specific)",
    read: "ALW",
    update: "ADM",
    spec: "ETSI TS 102 221 §13.1",
    description:
      "Application directory: lists the AIDs of applications (ADF_USIM, ADF_ISIM…) present on the card.",
  },
  {
    fid: "2F05",
    name: "EF_PL",
    structure: "transparent",
    parentFid: "3F00",
    size: "2n bytes",
    read: "ALW",
    update: "PIN",
    spec: "ETSI TS 102 221 §13.3",
    description: "Preferred languages (list of ISO 639 language codes).",
  },
  // ---- DF_TELECOM ----
  {
    fid: "7F10",
    name: "DF_TELECOM",
    structure: "DF",
    parentFid: "3F00",
    spec: "3GPP TS 51.011",
    description:
      "Telecom services dedicated file: phonebook, SMS and service-related EFs shared across applications.",
  },
  {
    fid: "6F3A",
    name: "EF_ADN",
    structure: "linear-fixed",
    parentFid: "7F10",
    size: "n × X bytes",
    read: "PIN",
    update: "PIN",
    spec: "3GPP TS 51.011 §10.5.1",
    description: "Abbreviated dialling numbers (the phonebook).",
  },
  {
    fid: "6F40",
    name: "EF_MSISDN",
    structure: "linear-fixed",
    parentFid: "7F10",
    size: "n × X bytes",
    read: "PIN",
    update: "PIN",
    spec: "3GPP TS 51.011 (classic SIM, DF_TELECOM); on a USIM the file is under ADF_USIM, 3GPP TS 31.102 §4.2.26",
    description:
      "Subscriber's own dialling number(s), BCD-encoded (the MSISDN is not otherwise stored on the SIM). Shown here in its classic-SIM location; a USIM has its own EF_MSISDN under ADF_USIM.",
  },
  {
    fid: "6F3C",
    name: "EF_SMS",
    structure: "linear-fixed",
    parentFid: "7F10",
    size: "n × 176 bytes",
    read: "PIN",
    update: "PIN",
    spec: "3GPP TS 51.011 (classic SIM, DF_TELECOM); on a USIM the file is under ADF_USIM, 3GPP TS 31.102 §4.2.25",
    description:
      "Short messages (status byte + TPDU) stored on the card. Shown here in its classic-SIM location; a USIM has its own EF_SMS under ADF_USIM.",
  },
  // ---- ADF_USIM ----
  {
    fid: "7FFF",
    name: "ADF_USIM",
    structure: "ADF",
    parentFid: "3F00",
    aid: "A0000000871002",
    spec: "3GPP TS 31.102",
    description:
      "USIM application dedicated file: selected by AID from EF_DIR. Holds the 3G/4G/5G subscriber identity and security context. 7FFF is not specific to the USIM: it is the reserved FID for the ADF of whichever application is currently active on the logical channel (ETSI TS 102 221 §8.3).",
  },
  {
    fid: "6F07",
    name: "EF_IMSI",
    structure: "transparent",
    parentFid: "7FFF",
    size: "9 bytes",
    read: "PIN",
    update: "ADM",
    spec: "3GPP TS 31.102 §4.2.2",
    description:
      "International Mobile Subscriber Identity: length byte + parity nibble + swapped-nibble BCD digits.",
    decoder: "efimsi",
  },
  {
    fid: "6F46",
    name: "EF_SPN",
    structure: "transparent",
    parentFid: "7FFF",
    size: "17 bytes",
    read: "ALW",
    update: "ADM",
    spec: "3GPP TS 31.102 §4.2.12",
    description:
      "Service Provider Name: display-condition byte + the operator name string shown on the handset (GSM 7-bit default alphabet or UCS2).",
    decoder: "spn",
  },
  {
    fid: "6FAD",
    name: "EF_AD",
    structure: "transparent",
    parentFid: "7FFF",
    size: "≥4 bytes",
    read: "ALW",
    update: "ADM",
    spec: "3GPP TS 31.102 §4.2.18",
    description:
      "Administrative Data: MS operation mode, additional info, and the length of the MNC in the IMSI.",
    decoder: "efad",
  },
  {
    fid: "6F38",
    name: "EF_UST",
    structure: "transparent",
    parentFid: "7FFF",
    size: "n bytes",
    read: "PIN",
    update: "ADM",
    spec: "3GPP TS 31.102 §4.2.8",
    description:
      "USIM Service Table: a bit map of which optional services are available (bit numbering is 1-based).",
    decoder: "ust",
  },
  {
    fid: "6F7E",
    name: "EF_LOCI",
    structure: "transparent",
    parentFid: "7FFF",
    size: "11 bytes",
    read: "PIN",
    update: "PIN",
    spec: "3GPP TS 31.102 §4.2.17",
    description:
      "Location Information: TMSI, LAI, RFU, location update status. Updated by the network.",
  },
  {
    fid: "6FE3",
    name: "EF_EPSLOCI",
    structure: "transparent",
    parentFid: "7FFF",
    size: "18 bytes",
    read: "PIN",
    update: "PIN",
    spec: "3GPP TS 31.102 §4.2.91",
    description: "EPS location information: GUTI, last visited TAI, EPS update status (LTE).",
  },
  {
    fid: "6F7B",
    name: "EF_FPLMN",
    structure: "transparent",
    parentFid: "7FFF",
    size: "≥12 bytes",
    read: "PIN",
    update: "PIN",
    spec: "3GPP TS 31.102 §4.2.16",
    description:
      "Forbidden PLMNs: networks the UE must not automatically re-select (each PLMN is 3 bytes, BCD).",
  },
  {
    fid: "6F31",
    name: "EF_HPPLMN",
    structure: "transparent",
    parentFid: "7FFF",
    size: "1 byte",
    read: "PIN",
    update: "ADM",
    spec: "3GPP TS 31.102 §4.2.6",
    description: "Higher-priority PLMN search period (in minutes / n×6).",
  },
  {
    fid: "6F60",
    name: "EF_PLMNwAcT",
    structure: "transparent",
    parentFid: "7FFF",
    size: "n × 5 bytes",
    read: "PIN",
    update: "PIN",
    spec: "3GPP TS 31.102 §4.2.5",
    description: "User-controlled PLMN selector with access technology (2G/3G/4G/5G bits).",
  },
  {
    fid: "6F08",
    name: "EF_KEYS",
    structure: "transparent",
    parentFid: "7FFF",
    size: "33 bytes",
    read: "PIN",
    update: "PIN",
    spec: "3GPP TS 31.102 §4.2.3",
    description: "Ciphering and integrity keys (CK/IK) plus the key-set identifier KSI.",
  },
  {
    fid: "6F56",
    name: "EF_EST",
    structure: "transparent",
    parentFid: "7FFF",
    size: "n bytes",
    read: "PIN",
    update: "PIN2",
    spec: "3GPP TS 31.102 §4.2.47",
    description:
      "Enabled Services Table: enable/disable flags for FDN, BDN, APN control and similar services.",
    decoder: "est",
  },
  // ---- ADF_ISIM ----
  {
    // Internal key only — there is no standard FID for ADF_ISIM.
    fid: "ADF_ISIM",
    fidLabel: "by AID",
    name: "ADF_ISIM",
    structure: "ADF",
    parentFid: "3F00",
    aid: "A0000000871004",
    spec: "3GPP TS 31.103",
    description:
      "ISIM application: IMS identities (IMPI/IMPU), home network domain and keys. It has no file ID of its own: select it by AID (once selected, it is reachable as the current ADF, 7FFF).",
  },
];

export function fileByFid(fid: string): SimFile | undefined {
  const f = fid.toUpperCase();
  return SIM_FILES.find((x) => x.fid === f);
}

export function childrenOf(parentFid?: string): SimFile[] {
  return SIM_FILES.filter((x) => x.parentFid === parentFid);
}

export function searchFiles(query: string): SimFile[] {
  const q = query.trim().toLowerCase();
  if (!q) return SIM_FILES;
  return SIM_FILES.filter(
    (x) =>
      (!x.fidLabel && x.fid.toLowerCase().includes(q)) ||
      x.name.toLowerCase().includes(q) ||
      x.description.toLowerCase().includes(q)
  );
}

/** One SELECT command on the way to a file. `apdu` is spaced as header, Lc, data. */
export interface SelectStep {
  apdu: string;
  note: string;
}

/** The chain of files from the MF down to `file` (inclusive). */
function pathTo(file: SimFile): SimFile[] {
  const chain: SimFile[] = [file];
  let cur = file;
  while (cur.parentFid) {
    const parent = fileByFid(cur.parentFid);
    if (!parent) break;
    chain.unshift(parent);
    cur = parent;
  }
  return chain;
}

const lc = (hex: string) => (hex.length / 2).toString(16).toUpperCase().padStart(2, "0");

/**
 * The UICC SELECT commands (CLA 00, P2 = 04: return the FCP template) that
 * reach a file, per ETSI TS 102 221 §11.1.1:
 * - the MF by its file ID;
 * - an ADF by its AID (P1 = 04);
 * - any other file by path from the MF (P1 = 08), where '7FFF' in the path
 *   stands for the ADF selected before (§8.3: the reserved FID of the current ADF).
 */
export function selectSteps(file: SimFile): SelectStep[] {
  if (file.structure === "MF") return [{ apdu: "00A40004 02 3F00", note: "SELECT the MF by file ID" }];
  if (file.structure === "ADF" && file.aid) {
    return [{ apdu: `00A40404 ${lc(file.aid)} ${file.aid}`, note: `SELECT ${file.name} by AID` }];
  }
  const chain = pathTo(file).slice(1); // drop the MF
  const steps: SelectStep[] = [];
  const adf = chain.find((x) => x.structure === "ADF");
  if (adf?.aid) steps.push({ apdu: `00A40404 ${lc(adf.aid)} ${adf.aid}`, note: `SELECT ${adf.name} by AID first` });
  const path = chain.map((x) => (x.structure === "ADF" ? "7FFF" : x.fid)).join("");
  steps.push({
    apdu: `00A40804 ${lc(path)} ${path}`,
    note: `SELECT by path from the MF: ${chain.map((x) => (x.structure === "ADF" ? "7FFF (" + x.name + ")" : x.fid)).join(" / ")}`,
  });
  return steps;
}

/**
 * The same file on a classic GSM SIM (CLA A0, 3GPP TS 51.011 §9.2.1): one
 * SELECT by file ID per level from the MF. Only for files outside an ADF; a
 * classic SIM has no ADF and keeps its GSM files under DF_GSM (7F20).
 */
export function classicSelectSteps(file: SimFile): SelectStep[] | undefined {
  const chain = pathTo(file);
  if (chain.some((x) => x.structure === "ADF")) return undefined;
  return chain.map((x) => ({ apdu: `A0A40000 02 ${x.fid}`, note: `SELECT ${x.name}` }));
}

/** The URL fragment that opens a file in the browser, e.g. "#6F07" or "#ADF_ISIM". */
export function fileAnchor(file: SimFile): string {
  return "#" + file.fid;
}

/**
 * The file of this reference a SELECT command reaches: by file ID or by path (the last FID of the
 * path) or, for SELECT by AID, the ADF with that AID. Undefined for other commands, for 7FFF (the
 * current ADF, whichever it is) and for files not in the reference.
 */
export function fileForSelect(command: string): SimFile | undefined {
  const h = command.replace(/0x/gi, "").replace(/[^0-9a-f]/gi, "").toUpperCase();
  if (h.length < 10 || h.slice(2, 4) !== "A4") return undefined;
  const lc = parseInt(h.slice(8, 10), 16);
  const data = h.slice(10, 10 + lc * 2);
  if (!lc || data.length !== lc * 2) return undefined;
  if (h.slice(4, 6) === "04") return SIM_FILES.find((f) => f.aid && data.startsWith(f.aid));
  if (data.length % 4) return undefined;
  const fid = data.slice(-4);
  return fid === "7FFF" ? undefined : fileByFid(fid);
}
