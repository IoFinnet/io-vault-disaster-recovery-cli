// Entry point: connects the command line in cli.ts to the terminal and to @solana/web3.js.
// See docs/eddsa-scalar-keys.md for where and how to run this tool.
import { Connection } from '@solana/web3.js';
import readlineSync from 'readline-sync';
import { Io, run, SolanaNode } from './cli';

/** A client for the node the user named with --rpc-url. Nothing is sent until a method is called. */
function connect(url: URL): SolanaNode {
  const connection = new Connection(url.toString(), 'confirmed');
  return {
    getLatestBlockhash: () => connection.getLatestBlockhash('confirmed'),
    getBalance: address => connection.getBalance(address),
    sendRawTransaction: rawTransaction =>
      connection.sendRawTransaction(rawTransaction, { skipPreflight: false, preflightCommitment: 'confirmed' }),
    confirmTransaction: async (signature, blockhash, lastValidBlockHeight) =>
      (await connection.confirmTransaction({ signature, blockhash, lastValidBlockHeight }, 'confirmed')).value,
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
