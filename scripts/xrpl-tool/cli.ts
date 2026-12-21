// The command line of the XRP tool: option parsing and the sign / broadcast flow. Prompts, output
// and the XRPL node come in through `Deps`, so the tests can run the whole flow with a stub node and
// no network (see test/cli.test.ts). main.ts wires in the terminal and xrpl.js.
import * as fs from 'fs';
import { dropsToXrp, isValidClassicAddress, type Client, type Transaction, xrpToDrops } from 'xrpl';
import {
  buildOfflinePayment,
  prepareOnlinePayment,
  signTransaction,
  signWithScalar,
  walletFromKeys,
} from './sign.js';
import { displayRpcUrl, parseRpcUrl, RpcUrlError } from './rpc-url.js';

/** A command line the tool refuses. Exit code 2. */
export class UsageError extends Error {}

/** The user typed the exit keyword at a prompt. Exit code 0. */
class ExitRequested extends Error {}

const EXIT_KEYWORD = '.exit';

/** Used when the transaction is signed without --rpc-url and --fee is not given. */
export const DEFAULT_FEE_DROPS = '12';

/** What the tool needs from an XRPL node. main.ts implements it with xrpl.js over WebSocket. */
export interface XrplNode extends Pick<Client, 'autofill'> {
  /** The validated balance of an account, in drops. */
  getBalanceDrops(address: string): Promise<string>;
  /** Submits a signed blob. */
  submit(txBlob: string): Promise<{ engineResult: string; engineResultMessage: string }>;
  disconnect(): Promise<void>;
}

/** The terminal. */
export interface Io {
  /** True when a person can answer prompts. */
  interactive: boolean;
  log(line: string): void;
  error(line: string): void;
  prompt(question: string): string;
  /** A prompt that does not echo what is typed. Used only for the private key. */
  promptSecret(question: string): string;
  confirm(question: string): boolean;
}

export interface Deps {
  io: Io;
  /** Connects to the user's node. Called only when --rpc-url is given. */
  connect(url: URL): Promise<XrplNode>;
}

export interface Options {
  publicKey?: string;
  privateKeyFile?: string;
  address?: string;
  destination?: string;
  amount?: string;
  rpcUrl?: URL;
  sequence?: number;
  fee?: string;
  lastLedgerSequence?: number;
  out?: string;
  checkBalance: boolean;
  broadcast: boolean;
  yes: boolean;
  help: boolean;
}

export const HELP = `
Usage: npm --silent start -- [options]

Signs an XRP payment with the EdDSA key pair from the io.finnet recovery tool. By default it only
signs and prints the signed transaction; it sends nothing unless you add --broadcast. The tool has no
built-in endpoints: anything that talks to the network needs --rpc-url with your own node.

Options:
  -k, --public-key <hex>         EdDSA public key (64 hex chars) from the recovery tool.
  -F, --private-key-file <path>  File holding the private key (64 hex chars), mode 600. Without it,
                                 the tool asks for the key at a hidden prompt.
  -d, --destination <address>    Destination XRP address (r...).
  -m, --amount <XRP>             Amount of XRP to send, at most 6 decimal places.
      --rpc-url <url>            Your XRPL node's WebSocket URL, e.g. wss://your-node.example
                                 (ws only for localhost). Used to fill in Sequence, Fee and
                                 LastLedgerSequence, check the balance and broadcast.
  -s, --sequence <n>             Account Sequence, for signing without --rpc-url.
  -l, --last-ledger-sequence <n> LastLedgerSequence: the last ledger the payment may be included in,
                                 for signing without --rpc-url.
  -f, --fee <drops>              Fee in drops. Without --rpc-url the default is ${DEFAULT_FEE_DROPS}.
      --out <file>               Also write the signed blob (hex) to this new file, mode 600. An
                                 existing file is never overwritten.
  -b, --broadcast                Submit the signed blob through --rpc-url. Asks for confirmation.
  -y, --yes                      With --broadcast: do not ask for confirmation.
  -c, --check-balance            Show the balance (needs --rpc-url). With --address, no key is needed.
  -a, --address <address>        Address for --check-balance.
  -h, --help                     Show this help.

Values given with --sequence, --fee or --last-ledger-sequence are used as given, also with --rpc-url.

Sign only:           npm --silent start -- --rpc-url <url> -k <pubkey> -d <address> -m <XRP>
Sign and broadcast:  npm --silent start -- --rpc-url <url> -k <pubkey> -d <address> -m <XRP> --broadcast
Sign offline:        npm --silent start -- -k <pubkey> -d <address> -m <XRP> -s <n> -l <n> --out tx.hex

See docs/eddsa-scalar-keys.md for every option and where to get each value.
`;

const REMOVED: Record<string, string> = {
  '--network': '--network was removed: the tool has no built-in endpoints. Pass your own node with --rpc-url.',
  '-n': '-n (--network) was removed: the tool has no built-in endpoints. Pass your own node with --rpc-url.',
  '--offline': '--offline was removed: without --rpc-url the tool does not connect anywhere. Pass --sequence and --last-ledger-sequence.',
  '-o': '-o (--offline) was removed: without --rpc-url the tool does not connect anywhere. Pass --sequence and --last-ledger-sequence.',
  '--confirm': '--confirm was removed. Use --broadcast to send, and --yes to skip the confirmation.',
};

/** XRPL ledger and account sequence numbers are 32-bit unsigned integers. */
function parseUInt32(name: string, s: string): number {
  if (!/^\d{1,10}$/.test(s) || Number(s) < 1 || Number(s) > 0xffffffff) {
    throw new UsageError(`${name} must be a whole number from 1 to 4294967295.`);
  }
  return Number(s);
}

function parseFee(s: string): string {
  if (!/^\d{1,12}$/.test(s) || Number(s) < 1) {
    throw new UsageError('--fee must be a whole number of drops, at least 1.');
  }
  return s;
}

/** Parses the command line. Throws UsageError; never echoes a value back. */
export function parseArgs(argv: string[]): Options {
  const opts: Options = { checkBalance: false, broadcast: false, yes: false, help: false };
  for (let i = 0; i < argv.length; i++) {
    // Only the option name goes into error messages, never what follows an "=".
    const arg = argv[i];
    const name = arg.split('=')[0];
    const value = (): string => {
      if (arg.includes('=')) {
        throw new UsageError(`Write ${name} <value>, not ${name}=<value>.`);
      }
      const v = argv[++i];
      if (v === undefined || v === '') {
        throw new UsageError(`${name} needs a value.`);
      }
      return v;
    };
    // A switch takes no value: "--broadcast=false" must not turn broadcasting on.
    const flag = (): true => {
      if (arg.includes('=')) {
        throw new UsageError(`${name} takes no value: write it on its own.`);
      }
      return true;
    };
    switch (name) {
      case '--private-key':
      case '-p':
        throw new UsageError(
          '--private-key is not accepted, because a key on the command line ends up in shell history and ' +
          'the process list. Use --private-key-file <path> (a file with mode 600), or leave it out and ' +
          'paste the key at the hidden prompt.',
        );
      case '--private-key-file':
      case '-F':
        opts.privateKeyFile = value();
        break;
      case '--public-key':
      case '-k':
        opts.publicKey = value();
        break;
      case '--address':
      case '-a':
        opts.address = value();
        break;
      case '--destination':
      case '-d':
        opts.destination = value();
        break;
      case '--amount':
      case '-m':
        opts.amount = value();
        break;
      case '--rpc-url':
        try {
          opts.rpcUrl = parseRpcUrl(value(), { secure: 'wss', insecure: 'ws' });
        } catch (e) {
          if (e instanceof RpcUrlError) throw new UsageError(e.message);
          throw e;
        }
        break;
      case '--sequence':
      case '-s':
        opts.sequence = parseUInt32('--sequence', value());
        break;
      case '--last-ledger-sequence':
      case '-l':
        opts.lastLedgerSequence = parseUInt32('--last-ledger-sequence', value());
        break;
      case '--fee':
      case '-f':
        opts.fee = parseFee(value());
        break;
      case '--out':
        opts.out = value();
        break;
      case '--check-balance':
      case '-c':
        opts.checkBalance = flag();
        break;
      case '--broadcast':
      case '-b':
        opts.broadcast = flag();
        break;
      case '--yes':
      case '-y':
        opts.yes = flag();
        break;
      case '--help':
      case '-h':
        opts.help = flag();
        break;
      default:
        if (REMOVED[name]) throw new UsageError(REMOVED[name]);
        // Echo only what looks like an option name: a stray argument may be a pasted key.
        if (/^--?[A-Za-z][A-Za-z-]*$/.test(name)) {
          throw new UsageError(`Unknown option ${name}. Run with --help for the options.`);
        }
        throw new UsageError(`Unexpected argument #${i + 1}. Options start with - or --; run with --help for the options.`);
    }
  }
  return opts;
}

/** Refuses combinations that cannot work, before any key is read or anything is fetched. */
export function checkOptions(opts: Options, interactive: boolean): void {
  if (opts.broadcast && !opts.rpcUrl) {
    throw new UsageError('--broadcast needs --rpc-url <your node>. The tool has no built-in endpoints.');
  }
  if (opts.checkBalance && !opts.rpcUrl) {
    throw new UsageError('--check-balance needs --rpc-url <your node>. The tool has no built-in endpoints.');
  }
  if (opts.checkBalance && (opts.broadcast || opts.out !== undefined)) {
    throw new UsageError('--check-balance only reads the balance; leave out --broadcast and --out.');
  }
  if (opts.broadcast && !opts.yes && !interactive) {
    throw new UsageError('--broadcast without a terminal to confirm in needs --yes.');
  }
  if (opts.out !== undefined && fs.existsSync(opts.out)) {
    throw new UsageError(`${opts.out} already exists. Choose a new file for --out; the tool never overwrites one.`);
  }
  if (!interactive && !opts.checkBalance && !opts.rpcUrl &&
      (opts.sequence === undefined || opts.lastLedgerSequence === undefined)) {
    throw new UsageError('Without --rpc-url, pass --sequence and --last-ledger-sequence.');
  }
}

/**
 * Reads the private key from a file the user created, so the key never appears on a command line,
 * in shell history or in the process list. On POSIX systems the file must not be readable by group
 * or others (chmod 600).
 */
export function readPrivateKeyFile(path: string): string {
  const stat = fs.statSync(path);
  if (!stat.isFile()) {
    throw new UsageError(`${path} is not a regular file.`);
  }
  if (process.platform !== 'win32' && (stat.mode & 0o077) !== 0) {
    throw new UsageError(`${path} is readable by other users. Run: chmod 600 ${path}`);
  }
  return fs.readFileSync(path, 'utf8').trim().replace(/^0x/i, '');
}

/** Writes the signed transaction to a new file with mode 600; fails if the file exists. */
export function writeNewFile(path: string, data: string): void {
  fs.writeFileSync(path, data, { mode: 0o600, flag: 'wx' });
}

function isHexKey(key: string): boolean {
  return /^[0-9a-fA-F]{64}$/.test(key);
}

function isAmount(amount: string): boolean {
  try {
    const drops = BigInt(xrpToDrops(amount));
    return drops > 0n && drops <= 100_000_000_000n * 1_000_000n;
  } catch {
    return false;
  }
}

function isUInt32(s: string): boolean {
  try {
    parseUInt32('', s);
    return true;
  } catch {
    return false;
  }
}

function promptPrivateKey(io: Io): string {
  if (!io.interactive) {
    throw new UsageError('No terminal for the hidden key prompt. Pass --private-key-file <path>.');
  }
  for (;;) {
    const key = io.promptSecret('Private key (64 hex chars, not shown): ').trim().replace(/^0x/i, '');
    if (key === EXIT_KEYWORD) throw new ExitRequested();
    if (isHexKey(key)) return key;
    io.error('Invalid private key format. It must be 64 hexadecimal characters.');
  }
}

/** Returns the option's value, or asks for it when a person is there to answer. */
function valueOrAsk(
  io: Io,
  given: string | undefined,
  option: string,
  question: string,
  valid: (s: string) => boolean,
  invalid: string,
): string {
  if (given !== undefined) {
    if (!valid(given)) throw new UsageError(`${option}: ${invalid}`);
    return given;
  }
  if (!io.interactive) throw new UsageError(`Missing ${option}.`);
  for (;;) {
    const answer = io.prompt(question).trim();
    if (answer === EXIT_KEYWORD) throw new ExitRequested();
    if (valid(answer)) return answer;
    io.error(invalid);
  }
}

async function showBalance(io: Io, node: XrplNode, address: string): Promise<void> {
  const drops = await node.getBalanceDrops(address);
  io.log(`Balance of ${address}: ${dropsToXrp(drops)} XRP`);
}

/** Submit results that mean the transaction was accepted or queued; anything else is a failure. */
const ACCEPTED = new Set(['tesSUCCESS', 'terQUEUED']);

/** Runs the tool. Returns the exit code: 0 done, 1 failed, 2 refused the command line. */
export async function run(argv: string[], deps: Deps): Promise<number> {
  const { io } = deps;
  let node: XrplNode | undefined;
  try {
    const opts = parseArgs(argv);
    if (opts.help) {
      io.log(HELP);
      return 0;
    }
    checkOptions(opts, io.interactive);

    if (opts.rpcUrl) {
      io.log(`XRPL node: ${displayRpcUrl(opts.rpcUrl)}`);
      node = await deps.connect(opts.rpcUrl);
    } else {
      io.log('No --rpc-url: signing offline. Nothing will be sent.');
    }

    if (node && opts.checkBalance && opts.address !== undefined) {
      const address = valueOrAsk(io, opts.address, '--address', '', isValidClassicAddress, 'Invalid XRP address.');
      await showBalance(io, node, address);
      return 0;
    }

    if (io.interactive) io.log(`Type '${EXIT_KEYWORD}' at any prompt to exit.`);
    const publicKey = valueOrAsk(io, opts.publicKey, '--public-key', 'EdDSA public key (64 hex chars): ',
      isHexKey, 'Invalid public key format. It must be 64 hexadecimal characters.').toLowerCase();
    const privateKey = opts.privateKeyFile !== undefined ? readPrivateKeyFile(opts.privateKeyFile) : promptPrivateKey(io);
    if (!isHexKey(privateKey)) {
      throw new UsageError('Invalid private key format. It must be 64 hexadecimal characters.');
    }
    if ((await signWithScalar('00', privateKey)).publicKey !== publicKey) {
      throw new UsageError('The private key does not belong to --public-key. Check both against the recovery tool output.');
    }
    const wallet = walletFromKeys(publicKey, privateKey);
    io.log(`Wallet address: ${wallet.address}`);
    io.log('Check that this is exactly the XRP address the recovery tool printed.');

    if (node && opts.checkBalance) {
      await showBalance(io, node, wallet.address);
      return 0;
    }

    const destination = valueOrAsk(io, opts.destination, '--destination', 'Destination address: ',
      isValidClassicAddress, 'Invalid XRP address.');
    const amount = valueOrAsk(io, opts.amount, '--amount', 'Amount of XRP to send: ',
      isAmount, 'Invalid amount: a positive number of XRP with at most 6 decimal places.');

    let tx: Transaction;
    if (node) {
      tx = await prepareOnlinePayment(node, {
        account: wallet.address,
        destination,
        amount,
        signingPubKey: wallet.publicKey,
        sequence: opts.sequence,
        fee: opts.fee,
        lastLedgerSequence: opts.lastLedgerSequence,
      });
    } else {
      const sequence = Number(valueOrAsk(io, opts.sequence?.toString(), '--sequence',
        'Account Sequence: ', isUInt32, 'Invalid Sequence: a whole number from 1 to 4294967295.'));
      const lastLedgerSequence = Number(valueOrAsk(io, opts.lastLedgerSequence?.toString(), '--last-ledger-sequence',
        'LastLedgerSequence (last ledger index the payment may be included in): ', isUInt32,
        'Invalid LastLedgerSequence: a whole number from 1 to 4294967295.'));
      tx = buildOfflinePayment({
        account: wallet.address,
        destination,
        amount,
        fee: opts.fee ?? DEFAULT_FEE_DROPS,
        signingPubKey: wallet.publicKey,
        sequence,
        lastLedgerSequence,
      });
    }

    io.log('');
    io.log('Transaction:');
    io.log(`  From:               ${wallet.address}`);
    io.log(`  To:                 ${destination}`);
    io.log(`  Amount:             ${amount} XRP (${xrpToDrops(amount)} drops)`);
    io.log(`  Fee:                ${tx.Fee} drops`);
    io.log(`  Sequence:           ${tx.Sequence}`);
    io.log(`  LastLedgerSequence: ${tx.LastLedgerSequence}`);

    // signTransaction throws if the signature does not verify against the public key.
    const { txBlob, hash } = await signTransaction(tx, privateKey);

    io.log('');
    io.log('Signed transaction blob (hex):');
    io.log(txBlob);
    io.log(`Transaction hash: ${hash}`);

    if (opts.out !== undefined) {
      writeNewFile(opts.out, txBlob + '\n');
      io.log(`Written to ${opts.out} (mode 600).`);
    }

    if (!opts.broadcast) {
      io.log('');
      io.log('Not broadcast: the tool only signs unless you add --broadcast and --rpc-url.');
      io.log('The blob is valid until the ledger passes LastLedgerSequence.');
      return 0;
    }

    if (!node) {
      // checkOptions makes this unreachable; kept so a future change cannot broadcast without a node.
      throw new UsageError('--broadcast needs --rpc-url.');
    }
    if (!opts.yes && !io.confirm(`Submit this transaction through ${displayRpcUrl(opts.rpcUrl!)}?`)) {
      io.log('Not broadcast.');
      return 0;
    }

    io.log('Submitting...');
    const { engineResult, engineResultMessage } = await node.submit(txBlob);
    io.log(`Result: ${engineResult} (${engineResultMessage})`);
    if (!ACCEPTED.has(engineResult)) {
      io.error('The node did not accept the transaction.');
      return 1;
    }
    io.log(`Submitted. Check that transaction ${hash} is validated before relying on it.`);
    return 0;
  } catch (e) {
    if (e instanceof ExitRequested) {
      io.log('Exiting.');
      return 0;
    }
    if (e instanceof UsageError) {
      io.error(`Error: ${e.message}`);
      return 2;
    }
    const err = e as { data?: { error_exception?: string }; message?: string };
    io.error(`Error: ${err?.data?.error_exception ?? err?.message ?? String(e)}`);
    return 1;
  } finally {
    await node?.disconnect().catch(() => undefined);
  }
}
