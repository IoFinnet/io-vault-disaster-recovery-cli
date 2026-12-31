# Known-answer test set

Synthetic backups with expected outputs that were produced **independently of this code base**.
Every pull request, and every release binary before it is published, must reproduce them exactly.
No FreeBSD binary is published, since no GitHub runner can run one: FreeBSD users build from
source.

> [!WARNING]
> Everything here is public test data. Every key is derived from a public label in
> `spec.json`, so anyone can compute it. Never send funds to any address in this directory.

## Layout

| Path | What it is | Written by |
|---|---|---|
| `spec.json` | The synthetic vaults (labels their keys derive from) and the HD paths | by hand |
| `reference/kat_reference.py` | Independent reference: computes every expected output from `spec.json` | by hand |
| `reference/requirements.in`, `requirements.txt` | Reference libraries, pinned with hashes | `uv pip compile` |
| `expected.json` | Every key and address the tool must print, per vault and HD row | `kat_reference.py` |
| `fixtures/hd/addresses.csv` | HD addresses CSV the tool takes as input (xpubs and paths) | `kat_reference.py` |
| `gen/main.go` | Writes every other input file and `cases.json`, deterministically | by hand |
| `fixtures/` | Input files: mobile and legacy exports, `.dr` files, bundles, ML-KEM keys | `gen` |
| `cases.json` | Each case: input files, phrases, keys, flags and the expected vault or error | `gen` |
| `run-binary.py` | Runs a built binary on every case and compares what it prints | by hand |

`kat_test.go` in the repository root is the Go runner.

## How the values are produced

**Secrets.** Each key in `spec.json` is `SHA-256("<domain>/<label>/<counter>")` reduced modulo the
curve order (secp256k1 `n` or Ed25519 `L`). The counter is 0 unless a vault needs an edge case;
the counters were found by search and `kat_reference.py` asserts the property each one claims
(`short-x`, `short-y`, `short-private-key`, `parent-short-x`), so a changed counter cannot
silently drop the edge case. HD chain codes are `SHA-256("<domain>/<label>/0")`.

**Inputs (`gen`, Go).** The generator splits each secret into Shamir shares with its own
polynomial evaluation (not the tool's VSS code) and writes them in each backup format. All
randomness (share IDs, coefficients, phrases, ML-KEM seeds, ML-KEM encapsulation through
`crypto/mlkem/mlkemtest`, AES-GCM nonces) comes from SHA-256 of labels, so a rerun writes the same
bytes. Bundles are stored uncompressed with no timestamps. It reads only `spec.json` and the HD
CSV; it never reads `expected.json`.

**Expected outputs (`kat_reference.py`, Python 3.12).** Computed from `spec.json` alone, with
libraries the Go code does not use. The versions below are pinned in `requirements.txt` and also
recorded in `expected.json` under `producedBy`.

| Field in `expected.json` | Library |
|---|---|
| `ecdsa.privateKey` | the secret, 32 bytes big-endian |
| `ecdsa.publicKeyCompressed` / `publicKeyUncompressed` | coincurve 20.0.0 (libsecp256k1) |
| `ecdsa.ethereumAddress` (EIP-55) | eth-utils 6.0.0 `keccak` and `to_checksum_address` (eth-hash 0.8.0, pycryptodome 3.24.1) |
| `ecdsa.bitcoinWIF.mainnet` / `testnet` (compressed) | base58 2.2.0 `b58encode_check`, version `0x80` / `0xef` |
| `eddsa.privateKey` | the scalar, 32 bytes big-endian, as the tool prints it |
| `eddsa.publicKey` | PyNaCl 1.6.2 `crypto_scalarmult_ed25519_base_noclamp` (libsodium) |
| `eddsa.xrplAddress` | xrpl-py 5.2.2 `derive_classic_address` of the `ED`-prefixed key |
| `eddsa.solanaAddress` | solders 0.29.0 `Pubkey` |
| `hd` rows, secp256k1: keys, WIF, xpub | bip32 5.0.0 (on coincurve); child address with eth-utils |
| `hd` rows, Ed25519: keys, xpub | the script's own implementation of the tool's scheme (below), PyNaCl for points, base58 for the xpub; child address with solders |

The tool's Ed25519 HD derivation is non-hardened only: `I = HMAC-SHA512(chainCode, pub ‖ index)`,
`child = (parent + int_le(I[0:32])) mod L`, next chain code `I[32:64]`, where `pub` is the
32-byte public key. The Ed25519 xpub carries `0x00 ‖ pub` in place of the compressed key.

The tool prints no Bitcoin or Tron address and no ECDSA public key, so those are not compared.
An exported V3 keystore is decrypted with the test password by the Go tests (CLI and browser API),
and the key in it is compared with `ecdsa.privateKey`, its address with `ethereumAddress`.
`run-binary.py` compares only the keystore's cleartext address: the Python standard library has
no Keccak-256 or AES-CTR to decrypt it. Bittensor was removed in v7 and is not covered.

## Cases

| Case | Inputs | Covers |
|---|---|---|
| `mobile-v5` | 2 of 3 mobile v5 exports | threshold in the file; two reshares, the export names the current one; public key Y with a leading zero byte |
| `mobile-v4` | 2 mobile v4 exports | no threshold in the file, given with `-threshold` |
| `legacy` | 3 legacy exports | hex iv/tag, two vaults per file, reshare nonces 0 and 1 (highest used) |
| `legacy-ecdsa-only` | same files | vault made before EdDSA (old `shares` field): no EdDSA output |
| `dr-loose-fallback-hd` | loose `.dr` files | reshare chain keygen → reshare-1 → reshare-2 (3 of 4, one signer only): falls back to reshare-1 with `reshare.fallback-older`; HD CSV (secp256k1 and Ed25519 paths, see below); V3 keystore export |
| `dr-multikey` | loose `.dr` files | each signer encrypted to a different ML-KEM-768 key, all passed with `-keys` (CLI only: the browser UI takes one key) |
| `vs-bundle` | 2 bundles, manifest format 4 | two rounds not linked by `previousRequestId`, both with quorum; `-request-id` (API: `requestIdOverride`) names the current one |
| `vs-bundle-manifest-unsupported` | 2 bundles, manifest format 99 | the tool ignores a manifest version it does not read, warns `manifest.ignored` and recovers from the `.dr` envelopes (the bundles hold one round, since nothing else names the current one) |
| `mixed` | 1 mobile v5 export, `.dr` files, 1 bundle | one signer from each, 3 of 3 needed |
| `leading-zero` | loose `.dr` files | BONY-1942: public key X, ECDSA private key and EdDSA private key each start with a zero byte |

HD rows (`fixtures/hd/addresses.csv`): secp256k1 `m`, `m/0`, `m/44/60/0/0/7`, `m/2147483647`,
`m/113` (child private key with a leading zero byte), `m/362/5` (parent public key X with a
leading zero byte); Ed25519 `m`, `m/0`, `m/1/2/3`, `m/12` (child scalar with a leading zero byte).

The `address` column of the HD output is copied from the input CSV. The tool does not check yet
that it matches the derived key, so comparing that column only shows the row was passed through;
the derived keys, WIF and xpub are what is checked against the reference. A follow-up will add
the check to the tool. The expected Ed25519 HD values come from the reference script's own
implementation of the tool's derivation scheme, since no published library implements it, so
they check the tool against a second implementation of the same scheme, not against a standard.

Negative cases must fail with the error in `cases.json` and print no key:

| Case | Failure |
|---|---|
| `neg-below-threshold` | one share of a 2-of-3 reshare |
| `neg-wrong-mnemonic` | a valid phrase of another signer |
| `neg-wrong-mlkem-key` | an ML-KEM key the files were not encrypted to |
| `neg-truncated-dr`, `neg-tampered-dr` | `.dr` ciphertext cut short, or one bit flipped |
| `neg-truncated-mobile`, `neg-tampered-mobile` | mobile export ciphertext cut short, or one bit flipped |
| `neg-unsupported-version` | `.dr` envelope declaring format version 2 |
| `neg-pubkey-mismatch-ecdsa`, `neg-pubkey-mismatch-eddsa` | shares that reconstruct a key other than the public key they carry: the tool must check the recovered key before it prints anything |
| `neg-pubkey-mismatch-mobile` | the same for ECDSA shares from mobile v5 exports |
| `neg-vs-bundle-ambiguous` | the `vs-bundle` inputs without `-request-id`: two unlinked rounds that both have quorum, which the unsigned manifest must not choose between |

The errors are matched as substrings, so a reworded message still passes as long as it keeps the
matched part (for the public key mismatch, the prefix `recovered <algo> public key`).

A failed case must also print none of the lines the CLI prints on success (`Recovered ECDSA
private key`, the two WIF lines, `Recovered EdDSA private key`), and none of the keys in
`expected.json`. That includes `negativeVaults`: the vaults of the public key mismatch cases,
whose shares do reconstruct a key that the tool must refuse. They are listed in `spec.json` under
`negativeVaults` so the reference computes their keys too.

Mobile exports carry no format version: v4 and v5 differ by the shape of the decrypted payload, so
there is no unsupported version case for them. An unsupported bundle manifest version is not an
error (see `vs-bundle-manifest-unsupported` above).

## Running

Go runner (part of `go test ./...`):

```bash
go test -run 'TestKAT' -v .
```

`TestKAT` runs every case through the CLI's recovery path in process and through the browser
API (`POST /api/recover`), compares every field and HD row with `expected.json`, and checks the
CLI and the API agree. `TestKAT_CLIProcess` runs the real CLI as a subprocess on the cases that
need no typed phrase.

Against a built binary (Python 3, standard library only):

```bash
make build-linux-amd64
python3 testdata/kat/run-binary.py --binary bin/recovery-tool-linux-amd64
```

On Linux and macOS the phrases are typed into a pseudo-terminal. The CLI reads a phrase only from
its interactive prompt, which needs a terminal, and the Python standard library cannot drive a
Windows console, so on Windows `--conpty` names a small Go helper that does:

```bash
go build -o kat-conpty.exe ./testdata/kat/conpty
python testdata/kat/run-binary.py --binary bin/recovery-tool.exe --conpty kat-conpty.exe
```

The helper runs the binary in a Windows pseudo console (ConPTY), with stdin and stderr on the
console and stdout in a file, as on the other systems, and types each phrase when its prompt
appears. Without `--conpty` on Windows, or with `--no-pty` anywhere, the cases that need a phrase
are skipped and listed. `--case <name>` runs one case.

CI: the `Known-answer tests` workflow regenerates everything and fails on any difference, then
builds the Linux (amd64 and arm64), macOS and Windows release targets and runs each on its own OS.
The release workflow builds every release target once, runs `run-binary.py` on the linux-amd64 binary
in the build job and on the macOS, Windows and linux-arm64 binaries on their own runners, and
publishes those same files only after every run passed, phrase cases included on every OS. The
other runners and the publishing job check each downloaded binary against the SHA-256 the build
job recorded. It publishes no FreeBSD binary: GitHub has no FreeBSD runner to run one on.

## Regenerating

Change `spec.json` (or a generator), then from the repository root:

```bash
python3.12 -m venv /tmp/kat-venv
/tmp/kat-venv/bin/pip install --require-hashes --no-deps -r testdata/kat/reference/requirements.txt
/tmp/kat-venv/bin/python -I testdata/kat/reference/kat_reference.py   # expected.json, HD CSV
go run ./testdata/kat/gen                                             # fixtures/, cases.json
```

`*.pem` is ignored repo-wide; `.gitignore` makes an exception for `fixtures/keys/*.pem` only.
Each of those files starts with a `PUBLIC TEST KEY` line that the generator writes before the
PEM block. The tool reads the key with `pem.Decode`, which skips text before the BEGIN line.

Run the reference first: the generator keeps the HD CSV it wrote. Both are deterministic, so a
second run changes nothing. To update the pinned libraries, edit `requirements.in` and run
`uv pip compile requirements.in --generate-hashes --python-version 3.12 --universal --no-header -o requirements.txt`
in `reference/`, then regenerate and review every changed expected value.
