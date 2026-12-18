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
- A separate machine with internet access, Node.js 22 or later, npm and git. Do not connect the machine you used for recovery. A freshly installed or disposable machine (or VM) is best.

Install the tool you need on that machine:

```bash
git clone https://github.com/IoFinnet/io-vault-disaster-recovery-cli.git
cd io-vault-disaster-recovery-cli/scripts/solana-tool   # or scripts/xrpl-tool
npm ci --ignore-scripts
```

`npm ci` installs the exact versions pinned in `package-lock.json`. `--ignore-scripts` stops dependencies from running install scripts. Both tools work without them. The dependencies, their pinned versions and how updates are reviewed are listed in [scripts/DEPENDENCIES.md](../scripts/DEPENDENCIES.md).

## How the tools take the private key

- **Hidden prompt (recommended).** Leave the key out of the command. The tool asks for it and does not echo what you paste.
- **File.** Pass `--private-key-file <path>`. On macOS and Linux the file must not be readable by other users, or the tool refuses it. One way to create it without the key reaching your shell history:

  ```bash
  umask 077 && cat > key.txt    # paste the key, press Enter, then Ctrl-D
  ```

- **Never on the command line.** `--private-key` is rejected: a key in a command ends up in shell history and is visible to other processes.

## Send SOL

```bash
cd scripts/solana-tool
npm start -- --network mainnet
```

1. Paste the EdDSA private key at the hidden prompt.
2. The tool prints `Derived Solana Address: …`. **Check that it is exactly the Solana address the recovery tool printed.** If it is not, stop with Ctrl-C: the key is wrong (for example the ECDSA key or the public key was pasted).
3. Optionally check the balance.
4. Enter the destination address and the amount, review the details and confirm.
5. Answer yes to broadcast. The tool prints the transaction signature and an explorer link.

Leave some SOL for the network fee.

## Send XRP

```bash
cd scripts/xrpl-tool
npm start -- --network mainnet --public-key <EdDSA public key>
```

1. Paste the EdDSA private key at the hidden prompt.
2. The tool prints `Wallet address: r…`. **Check that it is exactly the XRP address the recovery tool printed.** If it is not, stop with Ctrl-C and check the public key.
3. Optionally check the balance.
4. Enter the destination address and the amount, review the details and confirm.
5. Answer yes to broadcast.

The address comes from the public key. Before broadcasting, the tool checks the signature against that public key, so a wrong private key stops with `Signature verification failed` and nothing is sent.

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
- When done, delete the key file (`rm key.txt`), clear your clipboard and close the terminal.
- Treat a key that has been on an online machine as exposed: move all funds to a wallet you control.
