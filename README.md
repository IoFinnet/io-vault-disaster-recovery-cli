# io.finnet Key Recovery Tool for io.vault
[![AGPL-3.0 License][1]][2] [![Go Report Card][5]][6]

![Screenshot](https://github.com/user-attachments/assets/d1ab307a-6059-44d1-828a-be27d0fb9944)

[1]: https://img.shields.io/github/license/iofinnet/io-vault-disaster-recovery-cli
[2]: LICENSE
[5]: https://goreportcard.com/badge/github.com/iofinnet/io-vault-disaster-recovery-cli
[6]: https://goreportcard.com/report/github.com/iofinnet/io-vault-disaster-recovery-cli

This offline terminal app recovers the private keys of vaults by combining the shares of each io.finnet app backup file.

It exports a WIF for Bitcoin key import to Electrum and will also create a wallet V3 file for importing to MetaMask, Phantom and other Ethereum wallets.

For other coins and wallets, please see the specific recovery information below or on our [guides page](https://docs.iofinnet.com/docs/disaster-recovery).
You may be required to run another script located in the [scripts](./scripts) area of this repository.

> [!IMPORTANT]
> This app does not do ANY communication with any external host or service in the classical ECDSA/EdDSA recovery modes. Offline PQ mode additionally requires an operator-provided noncopyable authority client. That client may be local hardware or a separately administered service; the recovery tool itself still makes no chain RPC calls.
>
> It is recommended that you run it on a non internet connected ("air gapped") device such as a laptop not connected to any network.
>
> The browser UI and transaction tools are designed with a security-first approach:
> - All processing happens locally in your browser or terminal
> - Command-line scripts run transaction operations offline
> - Balance checking can be done using only public addresses
> - Two-step transaction process allows you to disconnect from the internet before executing transactions

## Documentation

- [Customer PRAWNS recovery guide](docs/pq-e16-t07-customer-recovery.md)
  - [Material to retain](docs/pq-e16-t07-customer-recovery.md#material-to-retain-before-an-incident)
  - [Customer checklist](docs/pq-e16-t07-customer-recovery.md#customer-checklist)
  - [Mandatory stops](docs/pq-e16-t07-customer-recovery.md#when-recovery-must-stop)
  - [Troubleshooting](docs/pq-e16-t07-customer-recovery.md#troubleshooting)
  - [Exact re-export and unknown broadcast results](docs/pq-e16-t07-customer-recovery.md#exact-re-export-and-unknown-broadcast-results)
- [Controlled devnet-0 qualification runbook](docs/pq-e16-t06-devnet-0-runbook.md)
- [PRAWNS frame source and provenance](internal/prawnsframe/SOURCE.md)

## Build from Source (authorized contributors)

> [!IMPORTANT]
> Source builds and tests depend on the private Go module
> `github.com/iofinnet/tss-lib/v4`. No public v4 mirror exists. Building or
> testing this repository therefore requires authorized read access to
> `IoFinnet/tss-lib`; cloning this public repository alone is not sufficient.
> Public users without that access can use the
> [released prebuilt binaries](#download-a-binary).

Authorized contributors must configure GitHub authentication for an account that
can read `IoFinnet/tss-lib`, install the latest [Go](https://go.dev), and mark the
module as private before downloading dependencies:

```bash
export GOPRIVATE=github.com/iofinnet/tss-lib
go mod download
```

Compile all supported binaries:

```bash
make
```

Run the source test suite:

```bash
make test
```

Compile individually for Windows, Mac (Apple Silicon), Linux (x86-64 or ARM64), or FreeBSD (x86-64 or ARM64):
```bash
make build-win
make build-mac
make build-linux-amd64    # for x86-64 Linux
make build-linux-arm64    # for ARM64 Linux
make build-linux          # builds both Linux variants
make build-freebsd-amd64  # for x86-64 FreeBSD
make build-freebsd-arm64  # for ARM64 FreeBSD
make build-freebsd        # builds both FreeBSD variants
```

The resulting executable(s) will be in the `bin/` folder. Windows may display a security warning when running the executable.

### CI authentication for the private module

Maintainers must configure an Actions secret named `TSS_LIB_READ_TOKEN`. Its
value must be a dedicated fine-grained GitHub token with access limited to the
single `IoFinnet/tss-lib` repository and repository permission **Contents:
read**. No write permission or access to other repositories is required.

The workflows pass this secret to a repository-local action. That action sets
`GOPRIVATE` only for the module download, provides the credential through an
ephemeral helper scoped to the exact `IoFinnet/tss-lib` HTTPS path, and removes
the helper afterward. It does not persist the credential in Git configuration.
An empty or unavailable token causes the action to stop before downloading any
modules, so CI jobs that need the private module fail closed.

Caching is deliberately disabled on every `actions/setup-go` step because its
built-in cache includes `GOMODCACHE`. Maintainers must purge all existing Go
Actions caches created before this change; disabling caching does not delete old
entries, which may still contain private `tss-lib/v4` source. Do not add another
cache action that saves or restores `GOMODCACHE`. GitHub allows fork pull-request
runs to restore caches from the base branch, so those runs must not receive the
private source through a cache when GitHub correctly withholds the read token.

For ordinary pull requests whose head branch is in this repository, GitHub makes
the configured secret available and the module-dependent checks can run. GitHub
does not provide Actions secrets to pull requests from forks, so those checks
fail closed at the private-module download. The workflows intentionally keep the
`pull_request` trigger and do not use `pull_request_target`, which would risk
exposing the read token to untrusted pull-request code.

## Download a Binary

If you prefer the convenience of downloading a pre-built binary for your platform, head to the [Releases area](https://github.com/IoFinnet/io-vault-disaster-recovery-cli/releases). We have pre-built binaries for:

- **Linux**: x86-64 (amd64) and ARM64 (aarch64)
- **FreeBSD**: x86-64 (amd64) and ARM64 (aarch64)
- **Windows**: x86-64 (amd64)
- **Mac**: ARM64 (Apple Silicon)

All binaries are compressed in versioned `.tar.gz` archives with maximum compression to reduce download size (approximately 50% smaller). The binaries in these archives already have executable permissions set, so no additional `chmod` commands are needed after extraction.

After downloading, extract the binary with:
```bash
tar -xzf recovery-tool-*.tar.gz
```
> [!NOTE]
> On Windows, you should run tar from Command Prompt.

### Security Popups

There are some extra steps to acknowledge security warnings depending on your platform:

#### macOS

Run the following command before you run the tool to remove quarantine attributes:
```bash
xattr -dr com.apple.quarantine recovery-tool*
```

#### Windows

Windows may display a security warning too. Just select "Run anyway" to run it when you see this popup at the next step.

![image](https://github.com/user-attachments/assets/cf010a48-6a2e-462e-99fc-bf916371356d)

You could also do this another way by:

1. Right-clicking the file
2. Selecting Properties
3. At the bottom of the General tab, looking for a "Security" section with "This file came from another computer" message
4. Checking "Unblock" and clicking OK

Alternatively, you may run this command in PowerShell to unblock the file.
```powershell
Unblock-File -Path "recovery-tool.exe"
```

## Usage

Run the recovery tool with your backup JSON files, .dr files or ZIP archives containing JSON files or .dr files.
``` bash
./recovery-tool-mac sandbox/file1.json sandbox/file2.json
```

.dr files are files created by Virtual Signers. When referencing .dr files with the recovery tool, provide the path to the private key used by the Virtual Signer for Disaster Recovery files. This is the private part of the public/private ML-KEM-768 key pair
created as the initial step of the Disaster Recovery process.

This project ships sample scripts that call `openssl` to generate that key pair:

| Platform | Script |
| --- | --- |
| macOS / Linux | [`scripts/posix/gen_mlkem768.sh`](scripts/posix/gen_mlkem768.sh) ([docs](scripts/posix/README.md)) |
| Windows | [`scripts/windows/gen_mlkem768.ps1`](scripts/windows/gen_mlkem768.ps1) ([docs](scripts/windows/README.md)) |

Both produce identical output, so a key pair generated on one platform works on the others.

> [!IMPORTANT]
> Key generation requires **OpenSSL 3.5.0 or later** — ML-KEM support was added in OpenSSL 3.5.
> Check with `openssl version`. Both scripts probe for ML-KEM-768 support before generating and
> stop with a clear message if the build is too old. On Windows in particular, the `openssl`
> bundled with Git for Windows is frequently older than 3.5. This requirement applies only to
> generating keys; the recovery tool itself has no OpenSSL dependency.

The private key decrypts every `.dr` file the paired Virtual Signer has ever written — keep it
offline and backed up. `*.pem` is gitignored in this repo so a key cannot be committed by accident.

``` bash
./recovery-tool-mac -private-key sandbox/mlkem768_priv.pem sandbox/file1.json sandbox/019f2838-e9ab-7e0c-8a45-cf8a3ae18e8e.ecdsa.secp256k1.dr sandbox/019f2838-e9ab-7e0c-8a45-cf8a3ae18e8e.eddsa.ed25519.dr
```

You can also use ZIP archives that contain multiple JSON/dr files:
```bash
./recovery-tool-mac sandbox/backup.zip
```

> [!NOTE]
> When using ZIP files, ensure they contain only a flat hierarchy of JSON or .dr files with no nested directories.
> Each ZIP file will be treated as a batch of JSON or .dr files. All JSON must use the same mnemonic phrase and the .dr files must belong to the same vault.

You can also provide the vault ID you want to recover, which will skip the step of choosing a vault:
```bash
./recovery-tool-mac -vault-id "019f2838-e9ab-7e0c-8a45-cf89a63d9169"  -private-key sandbox/mlkem768_priv.pem sandbox/file1.json sandbox/019f2838-e9ab-7e0c-8a45-cf8a3ae18e8e.ecdsa.secp256k1.dr sandbox/019f2838-e9ab-7e0c-8a45-cf8a3ae18e8e.eddsa.ed25519.dr
```

Use multiple ZIP archives:
```bash
./recovery-tool-mac sandbox/backups1.zip sandbox/backups2.zip sandbox/backups3.zip
```

Note: Legacy ZIP archives of JSON exports are their own recovery path - do not combine
them with loose JSON/`.dr` files, or with Virtual Signer bundle zips.

Replace `mac` with one of the following depending on your computer's OS and architecture:
- `linux-amd64` - For Linux on x86-64 processors
- `linux-arm64` - For Linux on ARM64 processors (e.g., Raspberry Pi 4, AWS Graviton)
- `freebsd-amd64` - For FreeBSD on x86-64 processors
- `freebsd-arm64` - For FreeBSD on ARM64 processors
- `.exe` - For Windows (just use `recovery-tool.exe`)

> [!NOTE]
> The tool will try to auto-detect the optimal "reshare nonce" and "threshold/quroum" of the vault you are trying to recover.
> However, if you would like to override this behavior, you may specify custom values with `-nonce` and `-threshold` flags respectively.

### Virtual Signer backup bundles

`signerctl share backup` writes a Virtual Signer backup as a folder containing a
`manifest.json` plus one `.dr` file per share. Zip the folder's **contents** - not the
folder itself - so that `manifest.json` sits at the root of the archive, then pass the
zip to the recovery tool like any other input file:

``` bash
./recovery-tool-mac -keys sandbox/mlkem768_priv.pem sandbox/signer-backup.zip
```

`-keys` takes one or more ML-KEM-768 private key PEM paths - repeatable, or
comma-separated (`-keys a.pem,b.pem`). `-private-key` is the single-path alias for the
same flag. Without a key you are prompted for one. Bundle zips need no mnemonic.

Bundle zips, loose `.dr` files and mobile app JSON backups can all be combined in the
same run, and one `-keys` may carry a key per signer:

``` bash
./recovery-tool-mac -keys signer1.pem,signer2.pem signer1-backup.zip extra.dr vault.json
```

Prefer v5 mobile app exports over v4: v5 carries its own threshold and request ids,
while v4 carries neither, so a v4-only vault needs an explicit `-threshold`.

> [!NOTE]
> When you zip a Virtual Signer backup folder yourself, zip the folder's contents, not
> the folder - `manifest.json` must be at the archive root. A zip of a bare `dr/` tree
> with no `manifest.json` still works for a single signer; with several signers the
> `.dr` file names collide, so pass the `.dr` files individually instead, or zip one per
> signer.

> [!NOTE]
> Two combinations are rejected: a legacy vault export (flat reshare-nonce JSON, no
> request ids) cannot be combined with bundle zips or `.dr` files - recover it in its
> own run, with only its mnemonic. And a legacy ZIP archive of JSON exports cannot be
> combined with a Virtual Signer bundle zip - they are separate recovery paths.

### .dr file format and version compatibility

Each `.dr` file is a JSON envelope wrapping the encrypted share payload. Alongside the vault and
request metadata, Virtual Signer stamps two fields describing how the payload was produced:

| Field | Current value | Meaning |
| --- | --- | --- |
| `formatVersion` | `1` | Revision of the envelope structure itself |
| `kemSuite` | `ML-KEM-768+AES-256-GCM` | Key encapsulation mechanism and AEAD used for `dataB64` |

The recovery tool checks both **before** attempting decryption. If a file was produced by a newer
Virtual Signer using a suite this build does not implement, you get an explicit message naming the
suite:

```
.dr file declares KEM suite "ML-KEM-1024+AES-256-GCM", but this recovery tool only supports
"ML-KEM-768+AES-256-GCM"; use a recovery tool build matching the Virtual Signer that produced this file
```

rather than a misleading `wrong private key or corrupted file` error. If you see this, you need a
newer recovery tool build — not a different key.

Older `.dr` files written before these fields existed omit them entirely and remain fully
supported; they are read as `formatVersion: 1` with the `ML-KEM-768+AES-256-GCM` suite, which is
the only suite Virtual Signer has ever produced.

> [!NOTE]
> These envelope fields are outside the AES-GCM authentication tag and are therefore
> unauthenticated. They are a compatibility and diagnostic aid — a tampered value can only cause
> the tool to refuse to decrypt, never to decrypt incorrectly. Anything security-relevant (vault
> ID, threshold) is taken from the authenticated payload after decryption.

### Offline PRAWNS recovery transaction mode

`-pq-plan` selects the post-quantum recovery path. This path does not reconstruct or
print a private key. It collects canonical `PRAWNS` holder payloads from the same
mobile JSON, loose `.dr`, and backup-bundle discovery paths, requires at least two
backup files and three distinct logical slots, and asks the reviewed `tss-lib`
offline recovery signer for one signature.

The mode requires all of these flags:

```text
-vault-id <vault UUID>
-pq-plan <approved-plan.json>
-pq-journal <private-state-dir/authority.json>
-pq-export <signed-transaction.raw>
-pq-authority-command <external-authority-client>
```

Use `-keys` for PRAWNS `.dr` files as in classical recovery. On the first use of a
key epoch, also pass `-pq-first-use-evidence <file>`. A transfer to a new authority
host requires `-pq-handover-evidence <file>`; the external provider must fence the
old generation before acknowledging the handover.

The plan is strict JSON. Quantities are strings containing decimal or minimal
`0x` hex. Addresses and bytes are exact-width `0x` hex. Unknown fields, a recovered
account that does not match the factory/implementation/public key, and any transfer
to a destination other than `approvedDestination` are rejected before an index is
reserved.

```json
{
  "chainId": "701563864",
  "factory": "0x605c0b9e96313679805def28e5cbdf11bc6d7579",
  "implementation": "0x1111111111111111111111111111111111111111",
  "publicKey": "0x2222222222222222222222222222222222222222222222222222222222222222",
  "recoveredFrameAccount": "0x3333333333333333333333333333333333333333",
  "nonce": "0",
  "deployed": true,
  "maxFeePerGas": "1000000000",
  "maxPriorityFeePerGas": "100000000",
  "approvedDestination": "0x4444444444444444444444444444444444444444",
  "transfers": [
    {
      "asset": "native",
      "destination": "0x4444444444444444444444444444444444444444",
      "amount": "1000000000000000",
      "gas": "21000"
    },
    {
      "asset": "qualified-erc20",
      "token": "0x5555555555555555555555555555555555555555",
      "destination": "0x4444444444444444444444444444444444444444",
      "amount": "1000000",
      "gas": "100000",
      "tokenSemantics": "revert-on-failure"
    }
  ]
}
```

The plan keeps the existing `maxFeePerGas` JSON key for compatibility, but the
frame encoder commits that value as `max_fee`: a total transaction fee budget,
not a per-gas price cap. Qualification compares checked `gasUsed *
effectiveGasPrice` against this signed budget.

Every approved transfer becomes a SENDER frame in the listed order. The tool always
sets atomic grouping across the complete SENDER list. A token is accepted only with
the exact `qualified-erc20` / `revert-on-failure` declaration. The operator must
qualify that token implementation independently. A token that can return `false`
without reverting is unsupported because a direct SENDER call cannot turn that
return value into a frame failure; the tool rejects all other token semantics before
authority acquisition, reservation, or signing. Unsupported semantics is always a
pre-reservation stop, not a fresh action.

Before recovery signing, administratively fence every reachable original vault and
signing instance from authorizing another transaction. Where an approved archive
operation is the designated fencing control, archive each reachable instance under
that product's runbook before signing. Retain the fencing or archival evidence; do
not defer this control until submission or receipt review.

The canonical frame encoder is vendored from `PQ-tss-lib-docs` main revision
`1dd29047a3a69d519903d6e2999699a9d7b39871`; provenance and source digests are in
[`internal/prawnsframe/SOURCE.md`](internal/prawnsframe/SOURCE.md). It emits the
canonical 32-byte signing hash `M`, verifies the PRAWNS signature, and persists the
exact signed type-`0x06` envelope and transaction hash before export. The raw envelope
is written to `-pq-export`; the lowercase transaction hash is written to the sibling
`.txhash` file.

An exact rerun verifies and re-exports the byte-identical envelope and hash without
calling the signer. This is safe after a partial export or when broadcast outcome is
unknown. Changing a supported signed field, such as the nonce, fees, destination,
transfer order, amount, gas, or token address, changes `M` and consumes a fresh
index. Use a fresh approved plan and export path for a changed supported action; the
tool refuses to overwrite different output. `tokenSemantics` has only the supported
value `revert-on-failure`. Any other value is a pre-reservation stop, not a fresh
action and not a reason to consume an index. Among token-transfer edits, only
changes to supported transfer fields can form a fresh approved action.

#### Required authority provider

The repository contains an adapter, not an authority implementation. A copyable
journal, file lock, VM disk, backup, or local database is **not** an acceptable
authority. `-pq-authority-command` names one executable directly; no shell is used.
The executable receives `acquire`, `commit`, or `release` as its only argument, reads
one JSON request from stdin, and returns JSON on stdout. `acquire` returns a `Lease`
object with an opaque token and current `AnchorState`; `commit` and `release` return
`{"ok":true}`.

The provider behind that executable must:

- keep its monotonic anchor outside the copyable recovery host;
- validate first-use evidence against the immutable authority root in the key packages;
- allow one live writer lease per `(keyId,keyEpoch)` and fence every old lease at handover;
- reject a missing, cloned, stale, or rolled-back local journal;
- durably compare-and-set the complete anchored state, including `journalDigest`, before acknowledging `commit`;
- treat a lost or ambiguous write acknowledgement as requiring operator reconciliation, never as permission to retry from old state.

On Unix, the local journal and export directories must have mode `0700`, and the journal,
lock, uncertainty marker, envelope, and hash use mode `0600`. On Windows, the tool creates
those directories and files with protected DACLs that grant full access only to the current
user, and it rejects existing paths whose owner or DACL is not owner-only. Journal updates
and exports use atomic replacement and the platform durability primitives: file and directory
sync on Unix, and write-through replacement on Windows. A commit intent creates
`<journal>.uncertain` before the external compare-and-set and removes it only after the local
journal is durable. The marker contains the expected state, intended anchor state, and prospective journal
so the provider's reconciliation procedure has enough authenticated material to
complete or reject the write. Any error or crash in that interval leaves the marker
and intentionally fails closed until
the provider's reconciliation procedure compares the marker, anchor, and journal.
A reservation without a committed
envelope is spent; retry uses another index. Exhausting the 65,536-index recovery
allocation stops recovery.

Operational limitations:

- This mode builds the native devnet-0 frame format and does not broadcast or query a chain. Obtain chain ID, account deployment status, nonce, fees, gas, deployed factory/implementation addresses, and token qualification through an independent trusted process.
- Immediately before submission, independently re-read the frame-account nonce and every token's resolved implementation, proxy/implementation code hashes as applicable, and version. If the nonce changed, stop, do not broadcast stale bytes, and use a fresh approved plan, export path, and recovery index if recovery remains authorized. If token identity changed, stop and independently requalify it before any submission.
- `pqqualify` does not query nonce. For tokens, it verifies balances through `balanceOf`; it does not pin token implementations, code hashes, or versions.
- The external authority provider, its evidence issuance, durable backend, reconciliation procedure, and deployment are required operational pieces outside this repository.
- A stale `.lock` after process death must only be removed under the provider's reconciliation procedure. Removing it does not repair or override an anchor mismatch.
- Keep the journal and authority available after an unknown broadcast result. Do not edit either exported file or the journal.

### Devnet-0 qualification of a persisted PQ envelope

The separate `pqqualify` command submits an already signed T05 envelope from a
controlled submission host. It has no signer, recovery-share, journal, or authority
options. It verifies the T05 plan, raw bytes, hash sidecar, and PRAWNS signature,
then pins the client revision, chain ID, genesis, selected block, factory code,
account-implementation code, and account runtime before submission. It does not
query the frame-account nonce or pin token implementation, code, or version; its
token RPC calls verify balances through `balanceOf`. Its machine-readable evidence
records the raw transaction, receipt and per-frame statuses/logs, payer fee, and
native/token balances before and after inclusion.

Build it with:

```sh
go build -trimpath -o ./bin/pqqualify ./cmd/pqqualify
```

Ordinary tests use a deterministic controlled JSON-RPC server and submit no live
transaction. Approved manual execution, all required scenarios, security controls,
and the intentionally incomplete evidence register are documented in
[`docs/pq-e16-t06-devnet-0-runbook.md`](docs/pq-e16-t06-devnet-0-runbook.md).
Persistent-network qualification remains pending Q-33.

## Browser UI

The recovery tool includes a browser UI that provides a more user-friendly way to work with your recovered keys and blockchain assets. The browser UI runs locally in your browser and requires no internet connection.

To use the browser UI, run the recovery tool and navigate to the provided local URL (typically http://localhost:8080):

```
$ ./bin/recovery-tool -web
Starting http server on http://localhost:8080
```

The browser UI provides:

1. Step-by-step instructions for vault recovery
2. Balance checking functionality for XRP, Solana, and Bittensor networks
3. Command generation for secure transactions
4. Address validation and key management

## Key Recovery

### Ethereum & Ethereum-Like Recovery

The tool is able to export a wallet v3 JSON file for import into MetaMask. Set the `-password` flag on the command line to export the `wallet.json`, and make sure it's saved somewhere safe.

To import it, open your MetaMask and add an account, then choose the import from file option.

![MetaMask Screenshot](https://github.com/IoFinnet/io-vault-disaster-recovery-cli/assets/1255926/c7be2913-5f63-4bec-b5ff-09c0559d05b3)

### Bitcoin Recovery

The tool exports two WIFs for import into the Electrum Bitcoin wallet: one for mainnet (`bc1` address), and another for testnet (`tb1` address).
Choose the one depending on your vault's environment.

A WIF looks like: L1CujRNEhNfZgTS9b6e3hytTDu7gpUv1kiLx4ETEEhEc8nJcx4QA

You may download Electrum wallet, and follow these steps to import a WIF:

> [!IMPORTANT]
> If you intend to recover a **testnet** key (address with `tb1` prefix), you must run Electrum with the `--testnet` flag from your Terminal:
> On a Mac, this is done as follows:
> `open -n /Applications/Electrum.app --args --testnet`

![Screenshot 2022-11-10 at 23 01 51](https://user-images.githubusercontent.com/1255926/201128017-98226fa6-4729-4581-b4a8-d612d7f37b81.png)

![Screenshot 2022-11-10 at 23 02 00](https://user-images.githubusercontent.com/1255926/201128076-712df60e-bb51-4274-bc26-3f925035bf45.png)

Prefix the WIF string with with `p2wpkh:`, then paste it into the box.

![Screenshot 2022-11-10 at 23 05 03](https://user-images.githubusercontent.com/1255926/201129826-03da8a86-aa1d-4615-a5d0-c31c49818629.png)

Create a password for the wallet.

![Screenshot 2022-11-10 at 23 07 22](https://user-images.githubusercontent.com/1255926/201131143-97039c52-3bff-4ada-9dfb-f8b176db580d.png)

After syncing up the chain (may take a while), Electrum should show your balances, and the private key is recovered.

### Tron Recovery

Please use [TronLink](https://www.tronlink.org) to recover Tron and Tron assets. [Follow this guide](https://support.tronlink.org/hc/en-us/articles/5982285631769-How-to-Import-Your-Account-in-TronLink-Wallet-Extension) and import your vault's private key output by the tool.

## Scripts for Other Chains

Some other chains require the use of a node.js script which we have included.

### XRP Ledger Recovery & Transactions

We use a specific key format for XRPL. You can use the browser UI to generate the appropriate commands, or directly use the XRPL tool:

```
# Check balance
cd scripts/xrpl-tool && npm install
npm start -- --address rXXXYourAddressXXX --check-balance --network mainnet

# Create transaction
npm start -- --private-key YourPrivateKey --public-key YourPublicKey --destination rXXX... --amount 10 --network mainnet
```

### TAO (Bittensor) Recovery & Transactions

For Bittensor, the browser UI will provide commands, or you can use the Bittensor tool directly:

```
# Check balance
cd scripts/bittensor-tool && npm install
npm start -- --address XXXYourAddressXXX --check-balance --network mainnet

# Create transaction
npm start -- --private-key YourPrivateKey --destination XXX... --amount 10 --network mainnet
```

### Solana Recovery & Transactions

For Solana (SOL) recovery and transactions:

```
# Check balance
cd scripts/solana-tool && npm install
npm start -- --address XXXYourAddressXXX --check-balance --network mainnet

# Create transaction
npm start -- --private-key YourPrivateKey --destination XXX... --amount 10 --network mainnet
```

### Others (TON, ATOM, etc.)

Use the EdDSA key output for these chains that use EdDSA (Edwards / Ed25519) keys.

## HD Address Recovery

The recovery tool supports deriving child keys from recovered master keys using BIP32-style hierarchical deterministic (HD) derivation. This is useful when your vault has multiple derived addresses (e.g., multiple Ethereum accounts, Bitcoin addresses, etc.).

### HD Addresses CSV

The HD addresses CSV file contains information about derived addresses that need their private keys recovered. The io.vault dashboard does not export it yet, so build it from the io.finnet API:

- `xpub`: `GET /v2/vaults/{vaultId}`, field `curves[].xpub`. A vault has one xpub per curve. Use the `secp256k1` one for ECDSA rows and the `edwards` one for EdDSA rows.
- `address` and `path`: `GET /v2/treasury/vaults/{vaultId}/addresses/ecosystem/{ecosystem}/chain/{chain}/hd-addresses`, fields `address` and `derivationPath`. Repeat for every chain the vault uses.
- `algorithm` and `curve`: from the same address's `curve` field. `secp256k1` becomes `ECDSA,secp256k1`, and `edwards` becomes `EDDSA,Edwards25519`. The API's Bitcoin HD addresses are SegWit (`bc1q...`), so they are ECDSA rows.

Keep a current copy of this CSV together with your backups. Without the xpub's chain code, HD keys can't be derived, and the backup files don't contain it.

#### CSV Format

The CSV file must contain the following columns:

| Column | Description |
|--------|-------------|
| `address` | A label/identifier for the address |
| `xpub` | The extended public key (xpub) encoding the master public key and chain code |
| `path` | BIP32 derivation path (e.g., `m/44/60/0/0/0` for Ethereum, `m/0` for master key) |
| `algorithm` | Signing algorithm: `ECDSA` or `EDDSA` |
| `curve` | Elliptic curve: `secp256k1` or `Edwards25519` |
| `flags` | Reserved for future use (set to `0`) |

Example CSV content:
```csv
address,xpub,path,algorithm,curve,flags
0x...,xpub661MyMwAqRbcF...,m/44/60/0/0/0,ECDSA,secp256k1,0
0x...,xpub661MyMwAqRbcF...,m/44/60/0/0/1,ECDSA,secp256k1,0
0x...,xpub661MyMwAqRbcE...,m/44/144/0/0,EDDSA,Edwards25519,0
```

#### Supported Algorithm/Curve Combinations

| Algorithm | Curve | Use Case |
|-----------|-------|----------|
| ECDSA | secp256k1 | Ethereum, Bitcoin (legacy/segwit), Tron |
| EDDSA | Edwards25519 | XRP Ledger, Solana, Bittensor |

Other combinations, such as `SCHNORR/secp256k1` or `ECDSA/P-256`, are rejected: a vault backup only holds the ECDSA/secp256k1 and EdDSA/Edwards25519 keys, so no other key can be recovered from it.

#### Usage

**CLI Mode:**
```bash
./recovery-tool-mac -addresses-csv hd_addresses.csv file1.json file2.json file3.json
```

**Browser UI Mode:**
Upload the CSV file in the "HD Addresses CSV" field alongside your backup files.

#### Output

The tool generates a `*_recovered.csv` file containing all original columns plus:
- `publickey` - The derived public key (hex-encoded)
- `privatekey` - The derived private key (hex-encoded)
- `wif` - The derived key as a mainnet WIF, for ECDSA/secp256k1 rows only (the API has no Bitcoin testnet chain)

The browser UI shows the same values in its HD table, and "Copy All HD Addresses" includes the `wif` column.

Using the derived keys:
- **EVM**: import `privatekey` into MetaMask, as described in [Ethereum & Ethereum-Like Recovery](#ethereum--ethereum-like-recovery).
- **Bitcoin (SegWit)**: import `wif` into Electrum with the `p2wpkh:` prefix, as described in [Bitcoin Recovery](#bitcoin-recovery).
- **Solana, XRP, TAO**: pass `privatekey` (and `publickey` for XRP) to the scripts in [Scripts for Other Chains](#scripts-for-other-chains). A new XRP HD address needs the reserve before it is active.

> [!NOTE]
> - Only non-hardened derivation paths are supported (no `'` or `h` suffix)
> - Path `m` returns the master key unchanged (useful for verification)
> - ECDSA rows derive from the ECDSA master key, EdDSA rows from the EdDSA master key

> [!CAUTION]
> **Input CSV Security**: The input CSV contains extended public keys (xpubs) which allow anyone to view your vault's total balance and transaction history. While it does not contain private keys, you should avoid sharing this file publicly.
>
> **Output CSV Security**: The recovered CSV file contains private keys and must be treated as highly confidential. Only generate this file on an air-gapped machine with no network connection. Never share this file with anyone, ever. Anyone with access to the private keys can steal your funds.
