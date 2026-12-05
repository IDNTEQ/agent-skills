/**
 * SGP.22 eSIM activation-code (LPA string) decoder.
 *
 * Format (GSMA SGP.22 v3.1 §4.1, Table 8; the v2 line, latest v2.7, has the
 * same first five fields):
 *   LPA:1$<SM-DP+ address>$<AC_Token / matching ID>[$<SM-DP+ OID>][$<CC required>]
 *        [$<CI public key indicator>][$<Delete Notification for Device Change>]
 * The last two fields are defined from v3.0 on; a device ignores any field
 * beyond those it knows. The `LPA:` scheme prefix is what a QR code carries;
 * the fields are `$`-joined.
 */

export interface ActivationCodeResult {
  raw: string;
  hadLpaPrefix: boolean;
  formatVersion: string;
  smdpAddress: string;
  matchingId: string;
  smdpOid?: string;
  confirmationCodeRequired: boolean;
  /** SGP.22 v3 §4.1.2: eSIM CA RootCA public key indicator (hex, possibly truncated). */
  ciPublicKeyIndicator?: string;
  /** SGP.22 v3 §4.1.3: present only when moving a profile in a Device Change. */
  deleteNotification?: string;
  fields: { label: string; value: string; note: string }[];
  warnings: string[];
  notes: string[];
}

const FQDN_RE = /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;
/** Dotted-decimal object identifier, e.g. 1.3.6.1.4.1.31746. */
const OID_RE = /^\d+(\.\d+)+$/;
/**
 * SGP.22 §4.1: 255 characters at most, except (v3) when the code carries a
 * Delete Notification for Device Change.
 */
const MAX_AC_LENGTH = 255;

export interface ActivationCodeFields {
  smdpAddress: string;
  /** May be empty: the field is mandatory but can be zero-length (SGP.22 §4.1.1). */
  matchingId?: string;
  smdpOid?: string;
  confirmationCodeRequired?: boolean;
  /** SGP.22 v3 §4.1.2. */
  ciPublicKeyIndicator?: string;
}

/**
 * Build the activation code string a QR code carries (SGP.22 §4.1):
 * `LPA:1$<SM-DP+ address>$<matching ID>[$<OID>][$1][$<CI public key indicator>]`.
 * Empty optional fields are written only when a later field needs their `$`.
 * Pass `{ lpaPrefix: false }` for the manual-entry form without `LPA:`.
 */
export function buildActivationCode(f: ActivationCodeFields, opts: { lpaPrefix?: boolean } = {}): string {
  if (!f.smdpAddress) throw new Error("An activation code needs an SM-DP+ address.");
  if (/\$/.test(f.smdpAddress + (f.matchingId ?? "") + (f.smdpOid ?? "") + (f.ciPublicKeyIndicator ?? ""))) {
    throw new Error("Activation code fields cannot contain the $ delimiter.");
  }
  const parts = [
    "1",
    f.smdpAddress,
    f.matchingId ?? "",
    f.smdpOid ?? "",
    f.confirmationCodeRequired ? "1" : "",
    f.ciPublicKeyIndicator ?? "",
  ];
  while (parts.length > 3 && parts[parts.length - 1] === "") parts.pop();
  return (opts.lpaPrefix === false ? "" : "LPA:") + parts.join("$");
}

export function parseActivationCode(raw: string): ActivationCodeResult {
  const warnings: string[] = [];
  const notes: string[] = [];
  let s = raw.trim();

  const hadLpaPrefix = /^LPA:/i.test(s);
  if (hadLpaPrefix) s = s.replace(/^LPA:/i, "");

  const parts = s.split("$");
  const ciPublicKeyIndicator = parts[5] ? parts[5] : undefined;
  const deleteNotification = parts[6] ? parts[6] : undefined;

  if (s.length > MAX_AC_LENGTH && !deleteNotification) {
    warnings.push(
      `Activation code is ${s.length} characters; SGP.22 §4.1 sets a maximum of ${MAX_AC_LENGTH} unless it carries a Delete Notification.`
    );
  }

  // Expected: [version, smdp, matchingId, (oid), (ccFlag)]
  const formatVersion = parts[0] ?? "";
  const smdpAddress = parts[1] ?? "";
  const matchingId = parts[2] ?? "";
  const smdpOid = parts[3] ? parts[3] : undefined;
  const ccFlagRaw = parts[4];
  const confirmationCodeRequired = ccFlagRaw === "1";

  if (formatVersion !== "1") {
    warnings.push(
      `AC format version is "${formatVersion}"; SGP.22 currently defines version "1".`
    );
  }
  if (!smdpAddress) {
    warnings.push("No SM-DP+ address found.");
  } else if (!FQDN_RE.test(smdpAddress)) {
    warnings.push(`SM-DP+ address "${smdpAddress}" does not look like a valid FQDN.`);
  }
  if (parts.length < 3) {
    warnings.push(
      "The matching ID field is missing; SGP.22 requires it even when empty."
    );
  } else if (!matchingId) {
    notes.push(
      "The matching ID is empty, which SGP.22 §4.1.1 allows."
    );
  } else if (!/^[A-Z0-9-]+$/.test(matchingId)) {
    warnings.push("The matching ID contains characters outside A-Z, 0-9 and hyphen (SGP.22 §4.1.1).");
  }
  if (smdpOid !== undefined && !OID_RE.test(smdpOid)) {
    warnings.push(
      `SM-DP+ OID "${smdpOid}" is not a dotted-decimal object identifier.`
    );
  }
  if (ccFlagRaw !== undefined && ccFlagRaw !== "" && ccFlagRaw !== "1") {
    warnings.push(
      `Confirmation Code Required Flag is "${ccFlagRaw}"; SGP.22 §4.1 allows only "1" or absent.`
    );
  }
  if (ciPublicKeyIndicator !== undefined) {
    const h = ciPublicKeyIndicator.replace(/-/g, "");
    if (!/^[0-9A-F]+$/.test(h) || h.length % 2 !== 0) {
      warnings.push(
        `CI public key indicator "${ciPublicKeyIndicator}" is not an even number of upper-case hex characters (SGP.22 v3.1 §4.1.2).`
      );
    }
  }
  if (ciPublicKeyIndicator !== undefined || deleteNotification !== undefined) {
    notes.push(
      "Fields 6 and 7 are defined from SGP.22 v3.0; a v2.x device ignores them."
    );
  }
  if (parts.length > 7) {
    notes.push("Extension fields after field 7 are ignored (SGP.22 v3.1 §4.1).");
  }

  const fields = [
    {
      label: "AC format version",
      value: formatVersion,
      note: '"1" is the only defined version.',
    },
    {
      label: "SM-DP+ address",
      value: smdpAddress,
      note: "FQDN the LPA connects to (ES9+).",
    },
    {
      label: "Matching ID (AC_Token)",
      value: matchingId || "(empty)",
      note: "Selects the pending profile on the SM-DP+. May be empty.",
    },
    {
      label: "SM-DP+ OID",
      value: smdpOid ?? "(none)",
      note: "Object identifier from the SM-DP+ certificate (CERT.DPauth.ECDSA).",
    },
    {
      label: "Confirmation code required",
      value: confirmationCodeRequired ? "yes (1)" : ccFlagRaw ? `invalid (${ccFlagRaw})` : "(not set)",
      note: "1: the user must enter a confirmation code.",
    },
    ...(ciPublicKeyIndicator !== undefined
      ? [{
          label: "CI public key indicator",
          value: ciPublicKeyIndicator,
          note: "SGP.22 v3: eSIM CA RootCA public key identifier (may be truncated).",
        }]
      : []),
    ...(deleteNotification !== undefined
      ? [{
          label: "Delete Notification for Device Change",
          value: deleteNotification.length > 48 ? `${deleteNotification.slice(0, 48)}… (${deleteNotification.length} characters)` : deleteNotification,
          note: "SGP.22 v3 §4.1.3: only in a Device Change. Not decoded.",
        }]
      : []),
  ];

  return {
    raw,
    hadLpaPrefix,
    formatVersion,
    smdpAddress,
    matchingId,
    smdpOid,
    confirmationCodeRequired,
    ciPublicKeyIndicator,
    deleteNotification,
    fields,
    warnings,
    notes,
  };
}
