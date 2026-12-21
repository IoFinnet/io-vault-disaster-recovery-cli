# Solana Transfer Tool

Sends SOL from an address held by the EdDSA key that the io.finnet recovery tool recovered. The key is a raw Ed25519 scalar, which wallets cannot import (they show a different, empty address). This tool signs with the scalar directly.

Read the guide first: [docs/eddsa-scalar-keys.md](../../docs/eddsa-scalar-keys.md).

## Where to run it

Run it on a separate machine, not on the air-gapped machine you used for recovery. It needs network access only to reach your node with `--rpc-url`. The recovery tool itself never connects to a network.

## Install

Node.js 22 or later and npm are required.

```bash
cd scripts/solana-tool
npm ci --ignore-scripts --loglevel=warn
```

`npm ci` installs the exact versions pinned in `package-lock.json`. `--ignore-scripts` stops dependencies from running install scripts. `.npmrc` turns npm's own messages off so that `npm start` does not print your command line, `--rpc-url` included; `--loglevel=warn` brings them back for the install, so you see why it fails if it does. Each dependency and the reason for it is listed in [DEPENDENCIES.md](../DEPENDENCIES.md).

## Your node

The tool has no built-in network endpoints. Anything that talks to a network goes to the node you name with `--rpc-url`: run your own, or pick a provider you trust. It must be a Solana JSON-RPC URL, `https://…`. Plain `http://` is accepted only for a node on this machine (`localhost`, `127.0.0.1`, `[::1]`).

By default the tool **only signs**: it prints the signed transaction and sends nothing. Add `--broadcast` (with `--rpc-url`) to send it; the tool asks for confirmation first unless you add `--yes`. Without `--rpc-url` it connects to nothing and you give the network values yourself.

## Options

| Option | Required | What it is | Where to get it |
| --- | --- | --- | --- |
| `--rpc-url <url>` | For `--broadcast`, `--check-balance`, and to fetch the blockhash | Your Solana JSON-RPC node, `https://…` | Your own node, or a provider you trust |
| `--private-key-file <path>`, `-F` | No | File with the EdDSA private key, mode 600. Without it the tool asks at a hidden prompt | The recovery tool output, `privatekey` |
| `--destination <address>`, `-d` | Yes (asked if missing) | Solana address to send to | The recipient |
| `--amount <SOL>`, `-m` | Yes (asked if missing) | Amount in SOL, at most 9 decimal places | You |
| `--blockhash <hash>` | Without `--rpc-url` | A recent blockhash. It expires after about a minute. Not with `--broadcast`, which always fetches a fresh one | `getLatestBlockhash` on a node, right before signing |
| `--out <file>` | No | Also write the signed transaction (base64) to this new file | You |
| `--broadcast`, `-b` | No | Send the signed transaction through `--rpc-url` | |
| `--yes`, `-y` | No | With `--broadcast`, do not ask for confirmation | |
| `--check-balance`, `-c` | No | Show the balance instead of signing. Needs `--rpc-url` | |
| `--address <address>`, `-a` | No | Address for `--check-balance`; no key needed then | The recovery tool output |

The full guide, with where to find each value: [docs/eddsa-scalar-keys.md](../../docs/eddsa-scalar-keys.md). `npm --silent start -- --help` lists the options.

## Examples

### Sign only

```bash
npm --silent start -- --rpc-url https://your-node.example \
  --destination <destination address> --amount 0.5 --out sol-tx.b64
```

1. Paste the EdDSA private key at the hidden prompt.
2. The tool prints `Derived Solana address: …`. **Check that it is exactly the Solana address the recovery tool printed.** If it is not, stop with Ctrl-C: the key is wrong (for example the ECDSA key or the public key was pasted).
3. It fetches a recent blockhash from your node, signs, and prints the signed transaction (base64) and its signature. Nothing is sent.

### Sign and broadcast

```bash
npm --silent start -- --rpc-url https://your-node.example \
  --destination <destination address> --amount 0.5 --broadcast
```

After step 3 above, the tool asks `Broadcast this transaction through https://your-node.example?`. Answer yes to send it. It prints the transaction signature and waits until the node reports it confirmed.

Leave some SOL for the network fee. To check the balance first: `npm --silent start -- --rpc-url https://your-node.example --check-balance --address <Solana address>`.

## Entering the private key

- **Hidden prompt (recommended):** leave the key out of the command and paste it when asked. It is not echoed.
- **File:** `--private-key-file <path>`. On macOS and Linux the file must have mode 600, or the tool refuses it. Create a new one outside the clone with `KEYFILE="$(mktemp)"`, then `cat > "$KEYFILE"`, paste the key, press Enter and Ctrl-D, and pass `--private-key-file "$KEYFILE"`. Delete it when you are done: `shred -u "$KEYFILE"` on Linux, `rm "$KEYFILE"` on macOS. See [the guide](../../docs/eddsa-scalar-keys.md#how-the-tools-take-the-private-key).
- **Never on the command line:** `--private-key` is rejected, because a key in a command ends up in shell history and the process list.

## Tests

```bash
npm ci --ignore-scripts --loglevel=warn
npm run typecheck
npm test
```

The tests sign a transfer with the synthetic, public test keys in [`scripts/testdata`](../testdata) and check the result against independent Ed25519 implementations and committed known answers. Further tests run the whole command line against a stub node: by default nothing is sent, `--broadcast` needs `--rpc-url` and a confirmation, and `--rpc-url` only takes the URLs described above. They need no network and send nothing.

## Security notes

- Never paste the key into a website, a wallet or a chat.
- Send a small test amount first.
- The key is not stored or sent anywhere by this tool. Only the signed transaction is sent, and only with `--broadcast`, to the node you named.
