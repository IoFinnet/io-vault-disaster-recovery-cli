# XRP Transfer Tool

Sends XRP from an address held by the EdDSA key that the io.finnet recovery tool recovered. The key is a raw Ed25519 scalar, which wallets cannot import (they show a different, empty address, and Trust Wallet supports XRP only on secp256k1). This tool signs with the scalar directly.

Read the guide first: [docs/eddsa-scalar-keys.md](../../docs/eddsa-scalar-keys.md).

## Where to run it

Run it on a separate machine, not on the air-gapped machine you used for recovery. It needs network access only to reach your node with `--rpc-url`. The recovery tool itself never connects to a network.

## Install

Node.js 22 or later and npm are required.

```bash
cd scripts/xrpl-tool
npm ci --ignore-scripts --loglevel=warn
```

`npm ci` installs the exact versions pinned in `package-lock.json`. `--ignore-scripts` stops dependencies from running install scripts. `.npmrc` turns npm's own messages off so that `npm start` does not print your command line, `--rpc-url` included; `--loglevel=warn` brings them back for the install, so you see why it fails if it does. Each dependency and the reason for it is listed in [DEPENDENCIES.md](../DEPENDENCIES.md).

## Your node

The tool has no built-in network endpoints. Anything that talks to a network goes to the node you name with `--rpc-url`: run your own, or pick a provider you trust. It must be the node's WebSocket URL, `wss://…`. Plain `ws://` is accepted only for a node on this machine (`localhost`, `127.0.0.1`, `[::1]`).

By default the tool **only signs**: it prints the signed transaction and sends nothing. Add `--broadcast` (with `--rpc-url`) to send it; the tool asks for confirmation first unless you add `--yes`. Without `--rpc-url` it connects to nothing and you give the network values yourself.

## Options

| Option | Required | What it is | Where to get it |
| --- | --- | --- | --- |
| `--rpc-url <url>` | For `--broadcast`, `--check-balance`, and to fill in Sequence, Fee and LastLedgerSequence | Your XRPL node's WebSocket URL, `wss://…` | Your own `rippled` (its WebSocket port), or a provider you trust |
| `--public-key <hex>`, `-k` | Yes (asked if missing) | The EdDSA public key, 64 hex characters | The recovery tool output, `publickey` |
| `--private-key-file <path>`, `-F` | No | File with the EdDSA private key, mode 600. Without it the tool asks at a hidden prompt | The recovery tool output, `privatekey` |
| `--destination <address>`, `-d` | Yes (asked if missing) | XRP address to send to (`r…`) | The recipient |
| `--amount <XRP>`, `-m` | Yes (asked if missing) | Amount in XRP, at most 6 decimal places | You |
| `--sequence <n>`, `-s` | Without `--rpc-url` | The account's next Sequence | `account_info` on a node: `account_data.Sequence` |
| `--last-ledger-sequence <n>`, `-l` | Without `--rpc-url` | The last ledger the payment may be included in; after it the blob is void | `ledger_current_index` from a node, plus a margin (for example +1000, about an hour) |
| `--fee <drops>`, `-f` | No | Fee in drops. Default 12 without `--rpc-url`; filled in by the node with it | `fee` on a node: `drops.open_ledger_fee` |
| `--out <file>` | No | Also write the signed blob (hex) to this new file | You |
| `--broadcast`, `-b` | No | Submit the signed blob through `--rpc-url` | |
| `--yes`, `-y` | No | With `--broadcast`, do not ask for confirmation | |
| `--check-balance`, `-c` | No | Show the balance instead of signing. Needs `--rpc-url` | |
| `--address <address>`, `-a` | No | Address for `--check-balance`; no key needed then | The recovery tool output |

The full guide, with where to find each value: [docs/eddsa-scalar-keys.md](../../docs/eddsa-scalar-keys.md). `npm --silent start -- --help` lists the options.

## Examples

### Sign only

```bash
npm --silent start -- --rpc-url wss://your-node.example --public-key <EdDSA public key> \
  --destination <destination address> --amount 25 --out xrp-tx.hex
```

1. Paste the EdDSA private key at the hidden prompt. The tool checks that it belongs to the public key.
2. The tool prints `Wallet address: r…`. **Check that it is exactly the XRP address the recovery tool printed.** If it is not, stop with Ctrl-C and check the public key.
3. It fills in Sequence, Fee and LastLedgerSequence from your node, signs, and prints the signed blob and its hash. Nothing is sent. LastLedgerSequence is set about 3,600 ledgers ahead, so the blob can be submitted for roughly 3 to 5 hours.

To sign without a node, leave out `--rpc-url` and give `--sequence` and `--last-ledger-sequence` (and `--fee` if 12 drops is too low). Submit the blob later with your node's `submit` method (`tx_blob`), before the ledger passes LastLedgerSequence.

### Sign and broadcast

```bash
npm --silent start -- --rpc-url wss://your-node.example --public-key <EdDSA public key> \
  --destination <destination address> --amount 25 --broadcast
```

After step 3 above, the tool asks `Submit this transaction through wss://your-node.example?`. Answer yes to send it. It prints the node's result (`tesSUCCESS` when accepted). Look the hash up on your node or an explorer you trust to see that it is validated.

The tool checks that the private key belongs to the public key, and verifies the signature before printing it, so a wrong private key stops with an error and nothing is signed or sent.

The XRP Ledger keeps a reserve in every account, so you cannot send the whole balance. A payment to an address that does not exist yet must be at least the reserve, or it fails.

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
- Use testnet or a small test amount first.
- The key is not stored or sent anywhere by this tool. Only the signed transaction is sent, and only with `--broadcast`, to the node you named.
