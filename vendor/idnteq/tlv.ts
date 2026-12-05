/**
 * Stand-in for the site's src/lib/emv/tlv.ts: the same names the vendored site modules import
 * (parseTlv, tlvIsClean, encodeLength, TlvNode, TlvResult), backed by the emv-tlv library and its
 * EMV dictionary. The site's own tlv.ts is not bundled: emv-tlv leaves out the scheme-specific
 * IAD (9F10) decoder and the share-link helpers.
 */
import {
  parseTlv as libParseTlv,
  tlvIsClean,
  encodeLength,
  serializeTlv,
  tlvToText,
  type TlvNode as LibTlvNode,
  type TlvResult as LibTlvResult,
} from '../emv-tlv/index';
import { emvDictionary, type TagDef } from '../emv-tlv/tags/index';

export type TlvNode = LibTlvNode<TagDef>;
export type TlvResult = LibTlvResult<TagDef>;

/** Parse BER-TLV (or a DOL with `dol`) with tag names and value decoding from the EMV dictionary. */
export function parseTlv(input: string, opts: { dol?: boolean } = {}): TlvResult {
  return libParseTlv(input, { dol: opts.dol, dictionary: emvDictionary });
}

export { tlvIsClean, encodeLength, serializeTlv, tlvToText };
