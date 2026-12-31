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
To move SOL or XRP, follow [docs/eddsa-scalar-keys.md](docs/eddsa-scalar-keys.md), which uses the tools in the [scripts](./scripts) area of this repository on a separate machine.

> [!IMPORTANT]
> This app does not do ANY communication with any external host or service. It does not need an Internet connection at all.
>
> It is recommended that you run it on a non internet connected ("air gapped") device such as a laptop not connected to any network.
>
> The app ends at showing your recovered keys and addresses. It does not check balances, and it does not build or broadcast transactions.

The threat model and security requirements for the tool are in [docs/security/threat-model.md](docs/security/threat-model.md).
The desktop app's Electron shell talks to the Go recovery code over the protocol in [docs/sidecar-protocol.md](docs/sidecar-protocol.md).

## Build from Source

You can build the code from source. Clone the repo, and make sure the latest [Go](http://go.dev) is installed.

Compile from source:
```bash
make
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

### Tests and fuzzing

Run the tests with `make test`. Every input parser also has a Go fuzz target (`func FuzzXxx`);
`go test` runs their seed inputs as ordinary tests. To fuzz one target locally:

```bash
go test -run='^$' -fuzz='^FuzzDecryptAndParseEnvelope$' -fuzztime=60s ./internal/dr
```

| Package | Targets |
| --- | --- |
| `./internal/dr` | `FuzzDecryptAndParseEnvelope`, `FuzzDecryptAndParsePayload`, `FuzzMobileSharePayload`, `FuzzMLKEMPrivateKeyPEM` |
| `./internal/recoverypipeline` | `FuzzSavedData`, `FuzzLegacyVault`, `FuzzBundleManifest`, `FuzzExpandBundle`, `FuzzReshareSelection`, `FuzzShareValidation` |
| `./internal/ziputils` | `FuzzZipDiscovery` |
| `./internal/hd` | `FuzzParseCSV` |

An input that makes a target fail is saved under `testdata/fuzz/<target>/` in that package.
Fix the bug and commit the file, so it stays a regression test. CI fuzzes every target for a
short time on each pull request and for longer every night. A nightly failure uploads the
failing input as a build artifact and opens an issue labelled `fuzzing` (or comments on the one
already open). GitHub pauses scheduled workflows after 60 days without repository activity; if
that happens, re-enable the Fuzz workflow from the Actions tab.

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

#### Bundle manifest versions

The tool reads `manifest.json` format versions **2, 3 and 4**, which are the versions
`signerctl share backup` has written. From the manifest it takes the SHA-256 and size of
every `.dr` file, to check the files in the zip, and each vault's `currentRequestId`. It also
reports the problems the Virtual Signer recorded when it made the backup.

The current reshare is chosen from the `.dr` files themselves: their `previousRequestId` links
order the reshares, and the newest one with enough shares is used. The manifest's
`currentRequestId` never makes that choice, since the manifest is not signed and describes the
bundle rather than the shares; when it names another reshare the tool warns
(`reshare.manifest-disagrees`).

When the links cannot order the reshares (rounds whose files are not linked to each other), the
tool looks for reshares with enough shares among them. If there is exactly one, it is used. If
there are several, the tool stops with an `ambiguous root request id` error that lists them and,
when the manifest names one of them, says which one it suggests:

```
vault <vault id>: ambiguous root request id: the .dr files' previousRequestId links do not order these reshares and each has enough shares (candidates: <request id A>, <request id B>); the bundle manifest suggests <request id B>, but it is not signed, so it is not used to choose; specify -request-id to disambiguate
```

Run the tool again with `-request-id` set to the reshare to recover. The browser UI has no
request ID field, so it shows the same error and points to the command-line tool. In every case
the recovered key is checked against the public key in every share used.

| Version | Changes | What the tool reads |
| --- | --- | --- |
| 2 | Per-file `sha256`, `bytes`, `problems`; per-vault `currentRequestId` and `integrity` | Everything listed above |
| 3 | Adds `wrappedKek` and the file problems `main-storage-copy-differs` and `file-too-large` | Same as 2. `wrappedKek` restores a signer, not a vault key, so it is not read |
| 4 | Adds `integrity.contentsVerified` / `integrity.contentsError` and the vault integrity `corrupt_share` | Same as 3, plus `contentsError` |

A manifest the tool cannot use is not silently skipped. The tool reports it as
`manifest.ignored` with the reason (a newer or older format version, invalid JSON, or a
required field that is missing or invalid) and then reads the `.dr` files without it, as
before. Without the manifest the file hashes are not checked and the current reshare is
found only by following the `.dr` files' `previousRequestId` links. If those links cannot
order the reshares and more than one has enough shares, the tool asks for `-request-id`. A newer
format version means a newer recovery tool is needed.

#### Warnings

Warnings are printed before the recovered keys, or before the error if recovery fails. The
browser UI shows them in the same places. Each line starts with a stable code in brackets
that scripts can match:

```
⚠ [manifest.ignored] backup-signer1.zip: ignoring manifest.json (unsupported bundle manifest version: format version 5 is newer than this tool reads (2 to 4); use a newer recovery tool); reading the .dr files without it, so file hashes are not checked and the current request id is not known
```

| Code | Meaning |
| --- | --- |
| `manifest.ignored` | The bundle's `manifest.json` was not used, for the reason given. |
| `manifest.integrity` | The Virtual Signer's share-integrity check found something when it made the backup: the check did not run, it could not verify that its live shares decrypt (`contentsError`), or a vault's live share was `missing_share`, `corrupt_share` or `indeterminate`. This describes the signer's live shares, not the `.dr` files, but it can explain a vault that is short on shares. |
| `bundle.file-mismatch` | A `.dr` file's size or SHA-256 differs from its manifest entry, the manifest lists a file the zip does not contain, or the zip contains a `.dr` file the manifest does not list. |
| `bundle.file-problem` | The Virtual Signer flagged the file when it made the backup (for example `envelope-parse-failed` or `main-storage-copy-differs`). The label and its meaning are shown. A file flagged `file-too-large` was left out of the bundle by the signer, so it is reported here and not as missing. |
| `bundle.entry-ignored` | A zip entry was not read (an unsafe path, not a `.dr` file, a name collision, or the size limit). |
| `input.duplicate-share`, `reshare.fallback-older`, `reshare.ambiguous-root` | Share selection: a signer supplied more than once, an older reshare used because the newest one is short on shares (or a file set aside because another file holds a newer reshare of the vault), or reshares the tool cannot order. |
| `reshare.manifest-disagrees` | A bundle manifest names another reshare as current than the one chosen from the `.dr` files. The files decide. |
| `input.envelope-mismatch` | A `.dr` file's envelope names a different vault than its encrypted payload. The file is used for the payload's vault, which is authenticated. |
| `cleanup.failed` | Temporary files could not be removed. |

A `.dr` file that does not match the manifest is still used. The manifest is not signed, so
anyone able to change a file could change the manifest too, and a match proves nothing. What
protects the keys is the AES-GCM authentication of each `.dr` file's encrypted payload
(`dataB64`): a changed payload fails to decrypt and the recovery stops with an error, shown
under the warning that names the file. The JSON envelope around the payload (vault and request
ids, algorithm, format fields) is not authenticated, so a change there gives a hash mismatch
without a decryption failure; the vault id and threshold are taken from the decrypted payload.
A file that still decrypts (for example the same share encrypted again) is used, and the
warning tells you it is not the file that was backed up.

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

## Input limits

Every input is checked against the limits below before it is read into memory or decompressed,
in the command line and the browser UI alike. The limits are far above what real backups need
(the Virtual Signer itself refuses to back up a `.dr` file over 16 MiB); they stop inputs that
are corrupt or built to exhaust memory or disk.

| Input | Limit |
| --- | --- |
| `.dr` file | 64 MiB |
| JSON backup (legacy or mobile) | 256 MiB |
| ML-KEM-768 private key PEM | 64 KiB |
| HD addresses CSV | 64 MiB, 100000 rows |
| Derivation path | 255 indexes |
| All input files together | 4 GiB, archives counted at their size on disk (what they expand to counts against the ZIP limits below) |
| Browser UI upload | 4 GiB plus the CSV and the key |
| ZIP archive on disk | 2 GiB |
| Entries in one ZIP archive | 100000 |
| Decompressed bytes from one ZIP archive | 8 GiB |
| Compression ratio of one ZIP entry | 1000 to 1 (entries up to 1 MiB are always allowed) |
| ZIP inside a ZIP | not read |
| Bundle `manifest.json` | 16 MiB |
| JSON nesting depth (files, decrypted payloads, manifests) | 64 levels |
| One compressed legacy share once decompressed | 64 MiB |

An input over a limit stops the recovery with an error that names the input and the limit:

```
⚠ input limit exceeded: .dr file `share.dr` is over the 64 MiB limit (see Input limits in the README)
```

ZIP entries are checked from the archive's directory first and again while decompressing, since
the directory can lie. A legacy ZIP (of JSON or `.dr` files) with an entry over a limit, a path
that leaves the archive (`../`, an absolute path, a backslash), a link or a nested archive is
refused as a whole. In a Virtual Signer bundle such an entry is skipped instead, with a
`bundle.entry-ignored` warning, and the other `.dr` files are still read. A bundle's
`manifest.json` is held to the same entry limits and its bytes count towards the archive's
decompressed total; one over a limit is ignored (`manifest.ignored`) and the `.dr` files are
read without it.

Share files are also checked before they count towards the threshold: a share without an ID,
with an ID of zero (modulo the curve order) or without a secret is refused; the same signer
supplied twice is counted once (`input.duplicate-share`); the same share ID with two different
secrets or two different public keys, or shares carrying different vault public keys, stop the
recovery with an error naming both files, whatever order the files are given in. After reconstruction, the public key of the recovered key must match the public key
in every share used.

## Temporary files

ZIP files and Virtual Signer bundles are extracted into one temporary directory per run,
`io-dr-<process id>-<random>` in the system temporary directory, readable by you only. What goes
there is still encrypted (backup JSON and `.dr` files); decrypted shares and keys stay in memory.
The directory is removed when the run ends, also on SIGINT (Ctrl-C), SIGTERM and when the
terminal is closed (SIGHUP). A signal during a prompt stops the run there: nothing more is
recovered or written. After that cleanup the tool ends with the signal itself, as it would without
the cleanup, so a calling script or supervisor sees what stopped it. A signal the tool was started
with ignored stays ignored: under `nohup` closing the terminal does not stop it. (Ctrl-C typed at a prompt is
a key press, not a signal: the run ends with "user aborted" and exit code 1.) If the tool crashes or is killed, the
next run removes the directory it left (it checks that the process that made it is gone, or that
the directory has not been touched for a day), and removes directories that versions before this
one left (`vault-recovery-zip-<number>`, `-bundle-` and `-web-`) once they are a day old. It only
touches your own directories with exactly those names, and a run's directory only if it holds the
marker file the tool puts there (`.io-dr-session`), so a folder of yours with a similar name is
left alone. The
process check only sees processes on the same machine and in the same container: if several
containers or machines share one temporary directory under the same user, give each run its own
`TMPDIR`.

## Browser UI

The recovery tool includes a browser UI that provides a more user-friendly way to recover your keys. The browser UI runs locally in your browser and requires no internet connection.

To use the browser UI, run the recovery tool and navigate to the provided local URL (typically http://localhost:8080):

```
$ ./bin/recovery-tool -web
Starting http server on http://localhost:8080
```

The browser UI provides:

1. Step-by-step instructions for vault recovery
2. The recovered ECDSA and EdDSA keys, the Ethereum, XRP and Solana addresses, and Bitcoin WIFs
3. Optional HD address derivation and wallet v3 export

## Key Recovery

### Ethereum & Ethereum-Like Recovery

The tool is able to export a wallet v3 JSON file for import into MetaMask. Set the `-password` flag on the command line to export the `wallet.json`, and make sure it's saved somewhere safe.

The file is created new, readable by you only (mode 600, or an access list for your account alone on Windows). The tool never writes over an existing file or a link at that path, and if writing fails it leaves no partial file. On Linux the data is written to a file with no name, which gets its name only once it is complete: if the tool is killed while writing, the system discards it. Elsewhere (macOS, Windows, and Linux drives without unnamed files, such as FAT, exFAT and network drives) the data is in `dr-export-<random>.partial` in the same folder while it writes, which is then renamed. Ctrl-C, SIGTERM and SIGHUP remove that file, but if the tool is killed outright (SIGKILL, a crash, a power cut) at that moment, it may remain and may hold the key: delete it. Where the drive cannot rename without replacing (exFAT on macOS, FAT on FreeBSD, some network and FUSE drives), the file is written directly instead, still new and removed again if writing fails. FAT and exFAT drives, including most USB sticks, have no owner permissions at all: on them anyone who can read the drive can read the file.

Two known exceptions, kept on purpose so that exports work on macOS, Windows and USB sticks:

- outside Linux's unnamed files, a tool killed outright while writing can leave the `.partial` file above, holding the key, outside the temporary directory that the next run cleans up;
- on a drive written directly, a tool killed outright while writing can leave an incomplete file under its final name. Open the export (or check its size) before you rely on it, and write it again under a new name if it is broken.

Refusing those destinations instead would refuse exports on macOS and Windows and to most USB sticks.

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

### Solana, XRP and other EdDSA chains

The EdDSA private key is a raw Ed25519 scalar, not the 32-byte seed that wallets import. **Do not import it into a wallet**: Phantom, Solflare, Trust Wallet, Xaman and others would show a different, empty address, with no error. Trust Wallet supports XRP only on secp256k1, so an ed25519 XRP account cannot be imported there at all.

To move SOL or XRP, follow [docs/eddsa-scalar-keys.md](docs/eddsa-scalar-keys.md). It uses [`scripts/solana-tool`](scripts/solana-tool) and [`scripts/xrpl-tool`](scripts/xrpl-tool) on a separate, online machine. They take the key at a hidden prompt or from a mode 600 file, never as a command-line argument. They have no built-in network endpoints: you name your own node with `--rpc-url`, and by default they only sign and print the signed transaction; `--broadcast` sends it.

Other EdDSA chains (TON, ATOM, etc.) have the same caveat. Only use a tool that signs with a raw Ed25519 scalar, and check the derived address before moving funds.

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
| EDDSA | Edwards25519 | XRP Ledger, Solana |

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

The file holds private keys in plain text. Like the wallet v3 file, it is created new and readable by you only, written the same way (so outside Linux a tool killed outright while writing may leave a `dr-export-<random>.partial` file next to it, holding keys: delete it), and the tool says so, with the file's full path, before it writes it, with an extra warning when the folder looks like a downloads folder or a cloud-synced one (OneDrive, Dropbox, iCloud Drive, Google Drive and others; recognised by folder name only, so check where it is yourself). The tool writes nothing until you confirm, wherever the file goes; without a terminal to ask on it does not write the file, unless you pass `-confirm-plaintext` to agree in advance. Keep it on the recovery machine and delete it once the funds are moved. Cells copied from your input CSV (`address`, `xpub`, `path`) that could run as a spreadsheet formula get a leading apostrophe, so a spreadsheet shows them as text: a cell that starts with `=`, `+`, `-`, `@` (or their fullwidth forms), a tab, a carriage return or other whitespace, and a cell that holds a semicolon, tab or line break, which also become spaces (spreadsheets in some languages split cells at semicolons). No real address, xpub or path looks like that; derived keys and addresses are written unchanged.

Using the derived keys:
- **EVM**: import `privatekey` into MetaMask, as described in [Ethereum & Ethereum-Like Recovery](#ethereum--ethereum-like-recovery).
- **Bitcoin (SegWit)**: import `wif` into Electrum with the `p2wpkh:` prefix, as described in [Bitcoin Recovery](#bitcoin-recovery).
- **Solana, XRP**: do not import `privatekey` into a wallet. Follow [docs/eddsa-scalar-keys.md](docs/eddsa-scalar-keys.md#hd-derived-keys), using `privatekey` (and `publickey` for XRP), and check the printed address against the row's `address` before sending. A new XRP HD address needs the reserve before it is active.

> [!NOTE]
> - Only non-hardened derivation paths are supported (no `'` or `h` suffix)
> - Path `m` returns the master key unchanged (useful for verification)
> - ECDSA rows derive from the ECDSA master key, EdDSA rows from the EdDSA master key

> [!CAUTION]
> **Input CSV Security**: The input CSV contains extended public keys (xpubs) which allow anyone to view your vault's total balance and transaction history. While it does not contain private keys, you should avoid sharing this file publicly.
>
> **Output CSV Security**: The recovered CSV file contains private keys and must be treated as highly confidential. Only generate this file on an air-gapped machine with no network connection. Never share this file with anyone, ever. Anyone with access to the private keys can steal your funds.
