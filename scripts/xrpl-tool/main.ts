// Entry point: connects the command line in cli.ts to the terminal and to xrpl.js.
// See docs/eddsa-scalar-keys.md for where and how to run this tool.
import { Client } from 'xrpl';
import readlineSync from 'readline-sync';
import { type Io, run, type XrplNode } from './cli.js';

/** Connects to the node the user named with --rpc-url. */
async function connect(url: URL): Promise<XrplNode> {
  const client = new Client(url.toString());
  await client.connect();
  return {
    autofill: client.autofill.bind(client),
    getBalanceDrops: async address => {
      const info = await client.request({ command: 'account_info', account: address, ledger_index: 'validated' });
      return info.result.account_data.Balance;
    },
    submit: async txBlob => {
      const { result } = await client.request({ command: 'submit', tx_blob: txBlob });
      return { engineResult: result.engine_result, engineResultMessage: result.engine_result_message };
    },
    disconnect: () => client.disconnect(),
  };
}

const io: Io = {
  interactive: Boolean(process.stdin.isTTY),
  log: line => console.log(line),
  error: line => console.error(line),
  prompt: question => readlineSync.question(question),
  promptSecret: question => readlineSync.question(question, { hideEchoBack: true }),
  confirm: question => readlineSync.keyInYNStrict(question),
};

process.on('SIGINT', () => {
  console.log('\nStopped (Ctrl-C).');
  process.exit(130);
});

run(process.argv.slice(2), { io, connect }).then(
  code => process.exit(code),
  error => {
    console.error('Error:', error instanceof Error ? error.message : error);
    process.exit(1);
  },
);
