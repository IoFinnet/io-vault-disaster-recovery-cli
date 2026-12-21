// The command line of the Solana tool: option parsing and the sign / broadcast flow. Prompts, output
// and the RPC node come in through `Deps`, so the tests can run the whole flow with a stub node and
// no network (see test/cli.test.ts). main.ts wires in the terminal, node.ts @solana/web3.js.
import { PublicKey } from '@solana/web3.js';
import * as fs from 'fs';
import { base58Encode, buildSignedTransfer, createKeypairFromPrivateKey, lamportsToSol, solToLamports } from './sign';
import { displayRpcUrl, parseRpcUrl, RpcUrlError } from './rpc-url';

/** A command line the tool refuses. Exit code 2. */
export class UsageError extends Error {}

/** The user typed the exit keyword at a prompt. Exit code 0. */
class ExitRequested extends Error {}

const EXIT_KEYWORD = '.exit';

/** What a node reports for one transaction signature. */
export interface SignatureStatus {
  confirmationStatus?: 'processed' | 'confirmed' | 'finalized';
  /** The transaction error, or null when it succeeded. */
  err: unknown;
}

/**
 * What the tool needs from a Solana JSON-RPC node. node.ts implements it with @solana/web3.js. Every
 * method is a plain HTTP request: many providers offer no WebSocket, so nothing may depend on one.
 */
export interface SolanaNode {
  getLatestBlockhash(): Promise<{ blockhash: string; lastValidBlockHeight: number }>;
  getBalance(address: PublicKey): Promise<number>;
  sendRawTransaction(rawTransaction: Buffer): Promise<string>;
  /** The status of the signature, searching the node's history; null when the node does not know it. */
  getSignatureStatus(signature: string): Promise<SignatureStatus | null>;
  /** The current block height at 'confirmed' commitment. */
  getBlockHeight(): Promise<number>;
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
  /** Creates a client for the user's node. Called only when --rpc-url is given. */
  connect(url: URL): SolanaNode;
  /** Waits between confirmation polls. Tests pass one that returns at once. */
  sleep?(ms: number): Promise<void>;
}

/** How often the tool asks the node whether a sent transaction is confirmed. */
export const CONFIRM_POLL_MS = 2_000;
/**
 * The most polls before giving up: 5 minutes. A blockhash is valid for 150 blocks, about a minute,
 * so this is reached only when the node stops answering or its block height stops moving.
 */
export const CONFIRM_MAX_POLLS = 150;

type Confirmation =
  | { outcome: 'confirmed'; err: unknown }
  | { outcome: 'expired' }
  | { outcome: 'timeout' };

function isConfirmed(status: SignatureStatus | null): status is SignatureStatus {
  return status?.confirmationStatus === 'confirmed' || status?.confirmationStatus === 'finalized';
}

/**
 * Polls the node over HTTP until the transaction is confirmed, or its blockhash has expired and the
 * node still does not know the signature. A status is checked once more after the block height has
 * passed lastValidBlockHeight, so a transaction that landed in the last valid block is not
 * reported as expired.
 */
async function waitForConfirmation(
  node: SolanaNode,
  signature: string,
  lastValidBlockHeight: number,
  sleep: (ms: number) => Promise<void>,
): Promise<Confirmation> {
  for (let poll = 0; poll < CONFIRM_MAX_POLLS; poll++) {
    if (poll > 0) await sleep(CONFIRM_POLL_MS);
    const status = await node.getSignatureStatus(signature);
    if (isConfirmed(status)) return { outcome: 'confirmed', err: status.err };
    if (await node.getBlockHeight() > lastValidBlockHeight) {
      const last = await node.getSignatureStatus(signature);
      if (isConfirmed(last)) return { outcome: 'confirmed', err: last.err };
      // A transaction the node has seen in a block may still be confirmed: keep polling.
      if (last === null) return { outcome: 'expired' };
    }
  }
  return { outcome: 'timeout' };
}

const realSleep = (ms: number): Promise<void> => new Promise(resolve => setTimeout(resolve, ms));

export interface Options {
  privateKeyFile?: string;
  address?: string;
  destination?: string;
  amount?: string;
  rpcUrl?: URL;
  blockhash?: string;
  out?: string;
  checkBalance: boolean;
  broadcast: boolean;
  yes: boolean;
  help: boolean;
}

export const HELP = `
Usage: npm --silent start -- [options]

Signs a SOL transfer with the EdDSA key from the io.finnet recovery tool. By default it only signs and
prints the signed transaction; it sends nothing unless you add --broadcast. The tool has no built-in
RPC endpoints: anything that talks to the network needs --rpc-url with your own node.

Options:
  -F, --private-key-file <path>  File holding the private key (64 hex chars), mode 600. Without it,
                                 the tool asks for the key at a hidden prompt.
  -d, --destination <address>    Destination Solana address.
  -m, --amount <SOL>             Amount of SOL to send, at most 9 decimal places.
      --rpc-url <url>            Your Solana JSON-RPC node, e.g. https://your-node.example
                                 (http only for localhost). Used to fetch a recent blockhash, check
                                 the balance and broadcast.
      --blockhash <hash>         Recent blockhash, for signing without --rpc-url. It expires after
                                 about a minute, so fetch it right before signing.
      --out <file>               Also write the signed transaction (base64) to this new file, mode 600.
                                 An existing file is never overwritten.
  -b, --broadcast                Send the signed transaction through --rpc-url. Asks for confirmation.
  -y, --yes                      With --broadcast: do not ask for confirmation.
  -c, --check-balance            Show the balance (needs --rpc-url). With --address, no key is needed.
  -a, --address <address>        Address for --check-balance.
  -h, --help                     Show this help.

Sign only:           npm --silent start -- --rpc-url <url> -d <address> -m <SOL>
Sign and broadcast:  npm --silent start -- --rpc-url <url> -d <address> -m <SOL> --broadcast
Sign offline:        npm --silent start -- --blockhash <hash> -d <address> -m <SOL> --out tx.b64

See docs/eddsa-scalar-keys.md for every option and where to get each value.
`;

const REMOVED: Record<string, string> = {
  '--network': '--network was removed: the tool has no built-in endpoints. Pass your own node with --rpc-url.',
  '-n': '-n (--network) was removed: the tool has no built-in endpoints. Pass your own node with --rpc-url.',
  '--offline': '--offline was removed: without --rpc-url the tool does not connect anywhere. Pass --blockhash.',
  '-o': '-o (--offline) was removed: without --rpc-url the tool does not connect anywhere. Pass --blockhash.',
  '--confirm': '--confirm was removed. Use --broadcast to send, and --yes to skip the confirmation.',
  '--last-valid-block-height': '--last-valid-block-height was removed: it is not part of the signed transaction.',
};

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
          opts.rpcUrl = parseRpcUrl(value(), { secure: 'https', insecure: 'http' });
        } catch (e) {
          if (e instanceof RpcUrlError) throw new UsageError(e.message);
          throw e;
        }
        break;
      case '--blockhash':
        opts.blockhash = value();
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
  if (opts.broadcast && opts.blockhash !== undefined) {
    throw new UsageError('With --broadcast the blockhash is fetched from --rpc-url right before signing; leave out --blockhash.');
  }
  if (opts.broadcast && !opts.yes && !interactive) {
    throw new UsageError('--broadcast without a terminal to confirm in needs --yes.');
  }
  if (opts.out !== undefined && fs.existsSync(opts.out)) {
    throw new UsageError(`${opts.out} already exists. Choose a new file for --out; the tool never overwrites one.`);
  }
  if (!interactive && !opts.checkBalance && !opts.rpcUrl && opts.blockhash === undefined) {
    throw new UsageError('Without --rpc-url, pass --blockhash.');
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

function isSolanaAddress(address: string): boolean {
  try {
    new PublicKey(address);
    return true;
  } catch {
    return false;
  }
}

/** A blockhash is a base58 string of 32 bytes, the same form as an address. */
const isBlockhash = isSolanaAddress;

function isAmount(amount: string): boolean {
  try {
    solToLamports(amount);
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

async function showBalance(io: Io, node: SolanaNode, address: PublicKey): Promise<void> {
  const lamports = await node.getBalance(address);
  io.log(`Balance of ${address.toBase58()}: ${lamportsToSol(lamports)} SOL`);
}

/** Runs the tool. Returns the exit code: 0 done, 1 failed, 2 refused the command line. */
export async function run(argv: string[], deps: Deps): Promise<number> {
  const { io } = deps;
  try {
    const opts = parseArgs(argv);
    if (opts.help) {
      io.log(HELP);
      return 0;
    }
    checkOptions(opts, io.interactive);

    const node = opts.rpcUrl ? deps.connect(opts.rpcUrl) : undefined;
    if (opts.rpcUrl) {
      io.log(`RPC node: ${displayRpcUrl(opts.rpcUrl)}`);
    } else {
      io.log('No --rpc-url: signing offline. Nothing will be sent.');
    }

    if (node && opts.checkBalance && opts.address !== undefined) {
      const address = valueOrAsk(io, opts.address, '--address', '', isSolanaAddress, 'Invalid Solana address.');
      await showBalance(io, node, new PublicKey(address));
      return 0;
    }

    if (io.interactive) io.log(`Type '${EXIT_KEYWORD}' at any prompt to exit.`);
    const privateKey = opts.privateKeyFile !== undefined ? readPrivateKeyFile(opts.privateKeyFile) : promptPrivateKey(io);
    if (!isHexKey(privateKey)) {
      throw new UsageError('Invalid private key format. It must be 64 hexadecimal characters.');
    }
    const wallet = createKeypairFromPrivateKey(privateKey);
    io.log(`Derived Solana address: ${wallet.address}`);
    io.log('Check that this is exactly the Solana address the recovery tool printed.');

    if (node && opts.checkBalance) {
      await showBalance(io, node, wallet.publicKey);
      return 0;
    }

    const destination = valueOrAsk(io, opts.destination, '--destination', 'Destination address: ',
      isSolanaAddress, 'Invalid Solana address.');
    const amount = valueOrAsk(io, opts.amount, '--amount', 'Amount of SOL to send: ',
      isAmount, 'Invalid amount: a positive number of SOL with at most 9 decimal places.');
    const lamports = solToLamports(amount);

    let blockhash: string;
    let lastValidBlockHeight: number | undefined;
    if (opts.blockhash !== undefined || !node) {
      blockhash = valueOrAsk(io, opts.blockhash, '--blockhash', 'Recent blockhash: ',
        isBlockhash, 'Invalid blockhash: a base58 string of 32 bytes.');
    } else {
      ({ blockhash, lastValidBlockHeight } = await node.getLatestBlockhash());
    }

    io.log('');
    io.log('Transaction:');
    io.log(`  From:      ${wallet.address}`);
    io.log(`  To:        ${destination}`);
    io.log(`  Amount:    ${amount} SOL (${lamports} lamports)`);
    io.log(`  Blockhash: ${blockhash}`);

    const signed = await buildSignedTransfer({
      privateKeyHex: privateKey,
      destination,
      lamports,
      recentBlockhash: blockhash,
      lastValidBlockHeight,
    });
    const wireBase64 = signed.rawTransaction.toString('base64');
    const signature = base58Encode(signed.signature);

    io.log('');
    io.log('Signed transaction (base64, wire format):');
    io.log(wireBase64);
    io.log(`Transaction signature: ${signature}`);

    if (opts.out !== undefined) {
      writeNewFile(opts.out, wireBase64 + '\n');
      io.log(`Written to ${opts.out} (mode 600).`);
    }

    if (!opts.broadcast) {
      io.log('');
      io.log('Not broadcast: the tool only signs unless you add --broadcast and --rpc-url.');
      io.log('The blockhash expires after about a minute; after that the signed transaction is rejected.');
      return 0;
    }

    if (!node || lastValidBlockHeight === undefined) {
      // checkOptions makes this unreachable; kept so a future change cannot broadcast without a node.
      throw new UsageError('--broadcast needs --rpc-url.');
    }
    if (!opts.yes && !io.confirm(`Broadcast this transaction through ${displayRpcUrl(opts.rpcUrl!)}?`)) {
      io.log('Not broadcast.');
      return 0;
    }

    io.log('Broadcasting...');
    const txid = await node.sendRawTransaction(signed.rawTransaction);
    io.log(`Sent. Transaction signature: ${txid}`);
    io.log('Waiting for confirmation...');
    const checkFirst = `Check signature ${txid} on a Solana explorer before you sign and send again, ` +
      'so the same amount is not sent twice.';
    let result: Confirmation;
    try {
      result = await waitForConfirmation(node, txid, lastValidBlockHeight, deps.sleep ?? realSleep);
    } catch (e) {
      io.error(`Error while waiting for confirmation: ${e instanceof Error ? e.message : String(e)}`);
      io.error(`The transaction was sent and may still be confirmed. ${checkFirst}`);
      return 1;
    }
    if (result.outcome === 'expired') {
      io.error('The blockhash expired and the node does not know the transaction, so it was most likely not included.');
      io.error(checkFirst);
      return 1;
    }
    if (result.outcome === 'timeout') {
      io.error('The node did not report the transaction as confirmed in time.');
      io.error(`It may still be confirmed. ${checkFirst}`);
      return 1;
    }
    if (result.err) {
      io.error(`Transaction failed: ${JSON.stringify(result.err)}`);
      return 1;
    }
    io.log('Transaction confirmed.');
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
    io.error(`Error: ${e instanceof Error ? e.message : String(e)}`);
    return 1;
  }
}
