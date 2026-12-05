/**
 * Labels for TARs, from ETSI TS 101 220 annex D and the SGP.22/SGP.32 values its note 4 lists.
 * Ported from SimProbe.Ota/KnownTars.cs (IDNTEQ, MIT).
 */
import { hexOf } from "./hex.ts";
import { RemoteFormat } from "./remoteCommands.ts";

/** A TAR value or range allocated in ETSI TS 101 220 annex D (table D.1). */
export class KnownTar {
  constructor(
    readonly first: number,
    readonly last: number,
    readonly name: string,
    /** The data format the allocation is for, when it names one. */
    readonly format: RemoteFormat | null = null,
    readonly expandedOrAuto = false,
  ) {}

  get tarText(): string {
    return hexOf(this.first, 6);
  }

  contains(tar: number): boolean {
    return tar >= this.first && tar <= this.last;
  }
}

const compact = RemoteFormat.Compact;

/** Most specific first, so the first match is the best label. */
export const ALL_TARS: readonly KnownTar[] = [
  new KnownTar(0x000000, 0x000000, "Issuer Security Domain (RAM), compact format", compact),
  new KnownTar(0xb20100, 0xb20100, "Issuer Security Domain (RAM), expanded format", null, true),
  new KnownTar(0xb00000, 0xb00000, "RFM, UICC shared file system, compact format", compact),
  new KnownTar(0xb00001, 0xb00001, "RFM, an ADF such as the USIM (TS 31.116), compact format", compact),
  new KnownTar(0xb00002, 0xb0000f, "RFM, UICC shared file system, compact format", compact),
  new KnownTar(0xb00010, 0xb0001f, "RFM, SIM file system (TS 31.116), compact format", compact),
  new KnownTar(0xb00020, 0xb0011f, "RFM, an ADF (TS 31.116), compact format", compact),
  new KnownTar(0xb00120, 0xb0012f, "RFM, UICC shared file system, expanded format", null, true),
  new KnownTar(0xb00130, 0xb0013f, "RFM, SIM file system (TS 31.116), expanded format", null, true),
  new KnownTar(0xb00140, 0xb001ff, "RFM, an ADF (TS 31.116), expanded format", null, true),
  new KnownTar(0xb10000, 0xb10005, "Visa Mobile Payment Toolkit Application"),
  new KnownTar(0xb20000, 0xb200ff, "USAT Interpreter (TS 31.114)"),
  new KnownTar(0xb20101, 0xb20101, "Smart Card Web Server"),
  new KnownTar(0xb20102, 0xb20102, "Smart Card Web Server administrative agent"),
  new KnownTar(0xb20200, 0xb20200, "Multiplexing Application"),
  new KnownTar(0xb20201, 0xb20201, "Controlling Authority Security Domain"),
  new KnownTar(0xb20202, 0xb20202, "OMA BCAST Smartcard-Centric Audience Measurement"),
  new KnownTar(0xb20203, 0xb20203, "OMA LWM2M UICC application"),
  new KnownTar(0xb20210, 0xb2021f, "Security domain with Authorized Management (EMVCo)"),
  new KnownTar(0xb20220, 0xb2022f, "Security domain with Delegated Management (EMVCo)"),
  new KnownTar(0xbfff00, 0xbfffff, "Proprietary toolkit application"),
  new KnownTar(0x000001, 0x000001, "ISD-R (eUICC, SGP.22/SGP.32)"),
  new KnownTar(0x000002, 0x000002, "ECASD (eUICC, SGP.22/SGP.32)"),
  new KnownTar(0x00000d, 0x00ffff, "ISD-P (eUICC, SGP.22/SGP.32)"),
  new KnownTar(0x000003, 0xafffff, "Allocated by the card issuer"),
  new KnownTar(0xc00000, 0xffffff, "Allocated by the card issuer"),
  new KnownTar(0xb00200, 0xbfffff, "Reserved by ETSI (RFU)"),
];

/** A TAR's allocation, from its 3 bytes or its value. Null for anything but 3 bytes. */
export function findTar(tar: ArrayLike<number> | number): KnownTar | null {
  if (typeof tar !== "number") return tar.length === 3 ? findTar((tar[0]! << 16) | (tar[1]! << 8) | tar[2]!) : null;
  return ALL_TARS.find((t) => t.contains(tar)) ?? null;
}

/** The ones worth offering in a picker. */
export const COMMON_TARS: readonly KnownTar[] = [0xb00000, 0xb00001, 0xb00010, 0xb00120, 0xb00140, 0xb00130, 0x000000, 0xb20100].map(
  (t) => findTar(t)!,
);

/** A note when the TAR's allocation is for the other data format than the secured data uses. */
export function formatMismatch(tar: ArrayLike<number>, format: RemoteFormat): string | null {
  const known = findTar(tar);
  if (known === null) return null;
  if (known.format === RemoteFormat.Compact && format !== RemoteFormat.Compact)
    return `TAR ${known.tarText} is allocated to the compact format (TS 101 220 annex D).`;
  if (known.expandedOrAuto && format === RemoteFormat.Compact)
    return `TAR ${known.tarText} is allocated to the expanded format or automatic detection (TS 101 220 annex D); compact data works only with automatic detection.`;
  return null;
}
