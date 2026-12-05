/**
 * emv.mjs: the IDNTEQ EMV and payments tools (idnteq.net/tools/) on the command line.
 * Every command is pure computation on the input given: no network, no files written.
 */
import { runCli } from '../common/cli';
import { tlvCommands } from './cmd-tlv';
import { cardCommands } from './cmd-card';
import { cardSecCommands } from './cmd-cardsec';
import { keyCommands } from './cmd-keys';
import { certCommands } from './cmd-certs';
import { isoCommands } from './cmd-iso';

await runCli({
  script: 'emv.mjs',
  title: 'emv.mjs: EMV and payments tools from IDNTEQ (idnteq.net/tools/)',
  about: [
    'TLV, tags, APDUs, AFL, DGI/CPS, ARQC/ARPC, CVV, PIN blocks, PVV, KCV, DES/TDES/AES, MAC, hash,',
    'TR-31 key blocks, DUKPT, EMV certificates, CA keys, ISO 8583. Runs offline.',
    'Use test keys and test data only.',
  ],
  commands: [...tlvCommands, ...cardCommands, ...cardSecCommands, ...keyCommands, ...certCommands, ...isoCommands],
});
