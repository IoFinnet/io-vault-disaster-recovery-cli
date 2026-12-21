# Moving SOL and XRP with a recovered EdDSA key

The recovery tool ends at showing your keys and addresses. It never connects to a network. This guide covers the next step for Solana (SOL) and the XRP Ledger (XRP): signing a transfer with the recovered EdDSA key, using the two tools in [`scripts/`](../scripts), on a separate machine that is online.

ECDSA assets (Ethereum, Bitcoin, Tron and similar) are not affected. Import those keys into a wallet as described in the [README](../README.md#key-recovery).

## What the EdDSA key is

The recovery tool prints the EdDSA private key as 64 hex characters. It is the raw Ed25519 secret scalar, big-endian as printed. The public key is this scalar times the curve's base point.

Vault keys are created by threshold signing (MPC), so they never had the 32-byte seed that RFC 8032 and wallets start from. The scalar is all there is.

## Why a wallet shows the wrong address

Wallets such as Phantom, Solflare, Trust Wallet and Xaman import a 32-byte seed. They hash it with SHA-512 to get the scalar. Give them the recovered scalar and they treat it as a seed: they derive a different key and show a different, empty address, with no error. Do not send anything to that address.

- **XRP in Trust Wallet:** Trust Wallet supports XRP only with secp256k1 keys. An ed25519 XRP account, which is what a vault holds, cannot be imported there at all.
- **No conversion:** a seed cannot be computed from the scalar, because SHA-512 is one-way. No tool can turn the recovered key into something a seed-based wallet accepts.

The tools in `scripts/solana-tool` and `scripts/xrpl-tool` sign with the scalar directly.

## Before you start

You need:

- From the recovery tool: the EdDSA private key, the EdDSA public key, and the Solana address or XRP address it printed. For HD addresses, see [HD-derived keys](#hd-derived-keys).
- A Solana or XRPL node to talk to: your own, or a provider you trust (see [Your own node](#your-own-node---rpc-url)).
- A separate machine with internet access, Node.js 22 or later, npm and git. Do not connect the machine you used for recovery. A freshly installed or disposable machine (or VM) is best.

Install the tool you need on that machine:

```bash
git clone https://github.com/IoFinnet/io-vault-disaster-recovery-cli.git
cd io-vault-disaster-recovery-cli/scripts/solana-tool   # or scripts/xrpl-tool
npm ci --ignore-scripts --loglevel=warn
```

`npm ci` installs the exact versions pinned in `package-lock.json`. `--ignore-scripts` stops dependencies from running install scripts. Both tools work without them. Each tool's `.npmrc` turns npm's own messages off, so that `npm start` does not print your command line, `--rpc-url` included; `--loglevel=warn` brings them back for the install, so you see why it fails if it does. The dependencies, their pinned versions and how updates are reviewed are listed in [scripts/DEPENDENCIES.md](../scripts/DEPENDENCIES.md).

## How the tools take the private key

- **Hidden prompt (recommended).** Leave the key out of the command. The tool asks for it and does not echo what you paste.
- **File.** Pass `--private-key-file <path>`. On macOS and Linux the file must not be readable by other users, or the tool refuses it. Create a new file for it with `mktemp`, outside the clone, so it starts empty and readable only by you (mode 600), and the key never reaches your shell history:

  ```bash
  KEYFILE="$(mktemp)"
  cat > "$KEYFILE"    # paste the key, press Enter, then Ctrl-D
  npm --silent start -- --private-key-file "$KEYFILE" …
  shred -u "$KEYFILE"    # Linux. On macOS, which has no shred: rm "$KEYFILE"
  ```

  Do not reuse a file you made earlier, such as a `key.txt` in the clone: a file that already exists keeps its old permissions, so it may be readable by others before the tool refuses it. On Windows, use the hidden prompt.

- **Never on the command line.** `--private-key` is rejected: a key in a command ends up in shell history and is visible to other processes.

## Your own node: `--rpc-url`

The tools have no built-in network endpoints. They never pick a node for you. Anything that talks to a network (fetching the values a transaction needs, checking a balance, broadcasting) goes to the node you name with `--rpc-url`, and nowhere else.

- **Run your own node, or pick a provider you trust.** The node sees your address, the transaction and your IP address, and it decides what blockhash, Sequence or fee you sign with. A node you do not trust can mislead you or drop the transaction.
- **Solana:** a JSON-RPC URL, `https://…`. **XRP Ledger:** a WebSocket URL, `wss://…`.
- Plain `http://` or `ws://` is accepted only for a node on the same machine (`localhost`, `127.0.0.1`, `[::1]`). URLs with a user name or password (`user:pass@host`) are refused.
- If your provider puts an API key in the URL, the tools print only the scheme and host. The URL is still in your shell history and visible to other processes while the tool runs, so use a key you can revoke.

## Sign only, or sign and broadcast

By default the tools **only sign**. They print the signed transaction and send nothing:

- Solana: the transaction in base64 (wire format) and its signature.
- XRP: the signed transaction blob in hex and its hash.

`--out <file>` also writes the signed transaction to a new file with mode 600. An existing file is never overwritten.

To send it, add `--broadcast` (and `--rpc-url`). The tool shows the transaction and asks for confirmation before sending. `--yes` skips that question; without a terminal (for example in a script), `--broadcast` needs `--yes`. `--broadcast` without `--rpc-url` is refused before the key is read.

Without `--rpc-url` the tools connect to nothing. You then give the network values yourself (see the tables), which is how you sign on a machine with no network.

## Send SOL

### Options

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

A Solana blockhash expires after about a minute, so a transaction signed with `--blockhash` must be submitted within that time, for example with your node's `sendTransaction` method and `"encoding": "base64"`. In practice, let the tool fetch the blockhash with `--rpc-url` right before signing.

### Sign only

```bash
cd scripts/solana-tool
npm --silent start -- --rpc-url https://your-node.example \
  --destination <destination address> --amount 0.5 --out sol-tx.b64
```

1. Paste the EdDSA private key at the hidden prompt.
2. The tool prints `Derived Solana address: …`. **Check that it is exactly the Solana address the recovery tool printed.** If it is not, stop with Ctrl-C: the key is wrong (for example the ECDSA key or the public key was pasted).
3. It fetches a recent blockhash from your node, signs, and prints the signed transaction (base64) and its signature. Nothing is sent.

### Sign and broadcast

```bash
cd scripts/solana-tool
npm --silent start -- --rpc-url https://your-node.example \
  --destination <destination address> --amount 0.5 --broadcast
```

After step 3 above, the tool asks `Broadcast this transaction through https://your-node.example?`. Answer yes to send it. It prints the transaction signature and waits until the node reports it confirmed.

Leave some SOL for the network fee. To check the balance first: `npm --silent start -- --rpc-url https://your-node.example --check-balance --address <Solana address>`.

## Send XRP

### Options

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

With `--rpc-url`, values you give with `--sequence`, `--fee` or `--last-ledger-sequence` are used as given and the node fills in only the rest.

### Sign only

```bash
cd scripts/xrpl-tool
npm --silent start -- --rpc-url wss://your-node.example --public-key <EdDSA public key> \
  --destination <destination address> --amount 25 --out xrp-tx.hex
```

1. Paste the EdDSA private key at the hidden prompt. The tool checks that it belongs to the public key.
2. The tool prints `Wallet address: r…`. **Check that it is exactly the XRP address the recovery tool printed.** If it is not, stop with Ctrl-C and check the public key.
3. It fills in Sequence, Fee and LastLedgerSequence from your node, signs, and prints the signed blob and its hash. Nothing is sent. LastLedgerSequence is set about 3,600 ledgers ahead, so the blob can be submitted for roughly 3 to 5 hours.

To sign without a node, leave out `--rpc-url` and give `--sequence` and `--last-ledger-sequence` (and `--fee` if 12 drops is too low). Submit the blob later with your node's `submit` method (`tx_blob`), before the ledger passes LastLedgerSequence.

### Sign and broadcast

```bash
cd scripts/xrpl-tool
npm --silent start -- --rpc-url wss://your-node.example --public-key <EdDSA public key> \
  --destination <destination address> --amount 25 --broadcast
```

After step 3 above, the tool asks `Submit this transaction through wss://your-node.example?`. Answer yes to send it. It prints the node's result (`tesSUCCESS` when accepted). Look the hash up on your node or an explorer you trust to see that it is validated.

The tool checks that the private key belongs to the public key, and verifies the signature before printing it, so a wrong private key stops with an error and nothing is signed or sent.

The XRP Ledger keeps a reserve in every account, so you cannot send the whole balance. A payment to an address that does not exist yet must be at least the reserve, or it fails.

## HD-derived keys

If you recovered HD addresses with `-addresses-csv`, the `*_recovered.csv` file has a row per address. For an EdDSA row, `privatekey` is a raw scalar in the same format and works the same way:

- Use the row's `privatekey` at the prompt.
- For XRP, pass the row's `publickey` as `--public-key`.
- Check the address the tool prints against the row's `address` column before sending.

A new XRP HD address must first receive at least the reserve before it can send.

## Safety notes

- Run the tools on a separate machine, not the air-gapped one you recovered on.
- Never paste the key into a website, a wallet, a chat or an online "converter".
- Send a small test amount first, then the rest.
- When done, delete the key file (`shred -u "$KEYFILE"` on Linux, `rm "$KEYFILE"` on macOS), clear your clipboard and close the terminal. On SSDs neither is guaranteed to erase the data, which is one more reason to treat the key as exposed (next point).
- Treat a key that has been on an online machine as exposed: move all funds to a wallet you control.
