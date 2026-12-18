# XRP Transfer Tool

Sends XRP from an address held by the EdDSA key that the io.finnet recovery tool recovered. The key is a raw Ed25519 scalar, which wallets cannot import (they show a different, empty address, and Trust Wallet supports XRP only on secp256k1). This tool signs with the scalar directly.

Read the guide first: [docs/eddsa-scalar-keys.md](../../docs/eddsa-scalar-keys.md).

## Where to run it

Run it on a separate machine that is online, not on the air-gapped machine you used for recovery. The recovery tool itself never connects to a network.

## Install

Node.js 22 or later and npm are required.

```bash
cd scripts/xrpl-tool
npm ci --ignore-scripts
```

`npm ci` installs the exact versions pinned in `package-lock.json`. `--ignore-scripts` stops dependencies from running install scripts. Each dependency and the reason for it is listed in [DEPENDENCIES.md](../DEPENDENCIES.md).

## Use

```bash
npm start -- --network mainnet --public-key <EdDSA public key>
```

1. Paste the EdDSA private key at the hidden prompt.
2. Check that `Wallet address` is exactly the XRP address the recovery tool printed. If not, stop with Ctrl-C.
3. Optionally check the balance, then enter the destination and amount, review and confirm.
4. Answer yes to broadcast.

The tool verifies the signature against the public key before broadcasting, so a wrong private key stops with `Signature verification failed`. The account must keep the XRP Ledger reserve, and a payment to a new address must be at least the reserve.

Run `npm start -- --help` for all options.

## Entering the private key

- **Hidden prompt (recommended):** leave the key out of the command and paste it when asked. It is not echoed.
- **File:** `--private-key-file <path>`. On macOS and Linux the file must have mode 600 (`chmod 600 <path>`), or the tool refuses it. Delete the file when you are done.
- **Never on the command line:** `--private-key` is rejected, because a key in a command ends up in shell history and the process list.

## Tests

```bash
npm ci --ignore-scripts
npm run typecheck
npm test
```

The tests sign a transfer with the synthetic, public test keys in [`scripts/testdata`](../testdata) and check the result against independent Ed25519 implementations and committed known answers. They need no network and send nothing.

## Security notes

- Never paste the key into a website, a wallet or a chat.
- Use testnet or a small test amount first.
- The key is not stored or sent anywhere by this tool; only the signed transaction is sent to the network.
