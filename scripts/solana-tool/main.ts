// Entry point: connects the command line in cli.ts to the terminal and to the node client in node.ts.
// See docs/eddsa-scalar-keys.md for where and how to run this tool.
import readlineSync from 'readline-sync';
import { Io, run } from './cli';
import { connect } from './node';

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
