/**
 * telecom.mjs: the TelcoBench tools (SMPP, SMS text, SIP, SDP, USSD coding, E.164 / E.212 numbers)
 * on the command line. Pure computation, offline. JSON on stdout.
 */
import { runCli, type Command } from '../common/cli';
import { smppCommands } from './smpp';
import { sipCommands } from './sip';
import { numberCommands } from './numbers';

const commands: Command[] = [...smppCommands, ...sipCommands, ...numberCommands];

await runCli({
  script: 'telecom.mjs',
  title: 'telecom.mjs: TelcoBench by IDNTEQ, SMPP / SMS / SIP / SDP / USSD / number tools (offline)',
  about: [
    'Same logic as the tools at https://telcobench.com/tools/. Runs locally; nothing is sent anywhere.',
    'Use test credentials and test data only.',
  ],
  commands,
});

