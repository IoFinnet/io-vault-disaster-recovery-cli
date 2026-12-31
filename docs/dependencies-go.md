# Go dependencies

The recovery tool rebuilds private keys, so every Go module compiled into it is code that handles key material. This page lists each module in `go.mod`, says why it is there, and describes how modules are pinned, verified and reviewed.

CI keeps this page honest. The `Go modules` workflow fails when a module appears in `go.mod` without a row in the [module tables](#modules), when a row names a module that is no longer in `go.mod`, when a row's "Linked" value does not match the built binary, and when the tss-lib pin below no longer matches `go.mod` or the upstream commit. Scripts in `scripts/` have their own page: [scripts/DEPENDENCIES.md](../scripts/DEPENDENCIES.md).

## Counts

Measured with Go 1.27.5 before and after go-ethereum was removed. "Linked" counts the `dep` lines that `go version -m` prints for a binary built with `-trimpath`, as `make build` does, and `CGO_ENABLED=0`.

| | Before | After |
| --- | --- | --- |
| `go.mod` direct requirements | 14 | 13 |
| `go.mod` indirect requirements | 46 | 40 |
| `go list -m all` (modules in the build list, without the main module) | 294 | 184 |
| `go mod graph` (edges) | 872 | 678 |
| Linked into linux/amd64 | 50 | 43 |
| Linked into darwin/arm64 | 49 | 43 |
| Linked into windows/amd64 | 52 | 46 |
| linux/amd64 binary size | 26.3 MB | 23.0 MB |

Most of `go list -m all` is modules named in the `go.mod` files of dependencies (older versions, test helpers of dependencies). Go reads their `go.mod` files to pick versions but never compiles them. What reaches the binary is the "linked" count.

Removed from the binary: `github.com/ethereum/go-ethereum`, `github.com/consensys/gnark-crypto`, `github.com/crate-crypto/go-eth-kzg`, `github.com/holiman/uint256`, `github.com/bits-and-blooms/bitset`, `github.com/deckarep/golang-set/v2`, `github.com/fsnotify/fsnotify`. Also gone from `go.mod`: `github.com/ethereum/c-kzg-4844/v2`, `github.com/supranational/blst`, `github.com/ProjectZKM/Ziren/crates/go-runtime/zkvm_runtime`. Three test-only modules of dependencies are now listed in `go.mod` (`github.com/kr/pretty`, `github.com/rogpeppe/go-internal`, `gopkg.in/check.v1`): go-ethereum's `go.mod` used to cover them, and none is compiled into the tool or its tests.

To measure again:

```sh
go list -m all | tail -n +2 | wc -l
go mod graph | wc -l
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o /tmp/recovery-tool .
go version -m /tmp/recovery-tool | grep -c $'^\tdep'
```

## go-ethereum

The tool used go-ethereum for two things: the EIP-55 (mixed-case checksum) form of an Ethereum address, and the wallet v3 keystore file written by `-password`. Both are now in [`internal/eth`](../internal/eth/eth.go), built on `golang.org/x/crypto` (legacy Keccak-256, scrypt) and the standard library (AES-128-CTR, JSON).

The output is the same bytes as go-ethereum v1.17.0:

- [`internal/eth/testdata/vectors.json`](../internal/eth/testdata/vectors.json) was written by go-ethereum v1.17.0 before it was removed, with the generator kept next to it ([`genvectors/main.go`](../internal/eth/testdata/genvectors/main.go)). It holds 71 addresses (including the private keys 1, 2 and n-1, and public keys whose X or Y coordinate starts with a zero byte) and 6 keystore files (a Unicode password, a scalar with leading zero bytes, and the scrypt parameters the tool uses, N=2^18 and p=1). The generator computes every address both with the code the tool used and with go-ethereum's `crypto.PubkeyToAddress`, and stops if they differ, so the vectors do not depend only on the Keccak implementation that `internal/eth` uses too.
- The tests also check the widely published addresses of the private keys 1, 2 and 3, which come from neither `internal/eth` nor the generator.
- The tests give `internal/eth` the salt and IV that go-ethereum drew for each keystore and compare the whole file, byte for byte. They also check the EIP-55 examples from the EIP and decrypt every file without the code that wrote it.
- `TestTool_WalletV3Export` recovers a test vault with a password set and opens the exported file the way a wallet does. It passes against both the old and the new code.

## Modules

"Linked" says whether the module is compiled into the release binary. `scripts/check-go-modules.sh` checks it against `go version -m` of a linux/amd64 and a windows/amd64 build: "yes" must be in the Linux binary, "Windows" only in the Windows one, "no" in neither. darwin and FreeBSD builds are not checked. The tables name modules, not versions: `go.mod` and `go.sum` hold the versions.

### Direct

| Module | Linked | Why |
| --- | --- | --- |
| `github.com/iofinnet/tss-lib/v3` | yes | Threshold-signature library the vault shares come from: share and point types, Feldman VSS reconstruction of the private key, the curves. Replaced by `github.com/IoFinnet/threshlib/v3`, see [tss-lib pin](#tss-lib-pin). |
| `github.com/IoFinnet/threshlib/v3` | yes | The source of `github.com/iofinnet/tss-lib/v3` (the `replace` in `go.mod`). |
| `github.com/decred/dcrd/dcrec/secp256k1/v4` | yes | secp256k1 keys: the recovered ECDSA key, its public key and Ethereum address. |
| `github.com/decred/dcrd/dcrec/edwards/v2` | yes | Ed25519 points: the recovered EdDSA public key. |
| `github.com/btcsuite/btcd/btcec/v2` | yes | secp256k1 scalar arithmetic in BIP-32 HD derivation (`internal/hd`). A thin layer over the decred package above; tss-lib uses it too. |
| `github.com/btcsuite/btcd/btcutil` | yes | Base58 only: xpub encoding (`internal/hd`) and Solana addresses. tss-lib uses the same module. |
| `github.com/tyler-smith/go-bip39` | yes | Turns each signer's 24-word mnemonic into its entropy, the AES key that decrypts the signer's share file. |
| `golang.org/x/crypto` | yes | Keccak-256 (Ethereum addresses), scrypt (wallet v3 file), RIPEMD-160 (XRP addresses). Through dependencies: PBKDF2 (go-bip39), BLAKE2 (hash-to-curve in tss-lib). |
| `github.com/google/uuid` | yes | Random ID of the wallet v3 file. |
| `github.com/pkg/errors` | yes | Error wrapping in a few packages. tss-lib uses it as well, so dropping it here would not remove the module. |
| `github.com/charmbracelet/bubbletea` | yes | Terminal UI runtime for the interactive prompts. |
| `github.com/charmbracelet/huh` | yes | Terminal forms: vault picker, file and mnemonic prompts. |
| `github.com/charmbracelet/lipgloss` | yes | Terminal styling of the output. |
| `github.com/stretchr/testify` | no | Tests only. |

### Indirect, linked

| Module | Linked | Why |
| --- | --- | --- |
| `filippo.io/edwards25519` | yes | Ed25519 field and point arithmetic in tss-lib. |
| `github.com/agl/ed25519` | yes | Ed25519 internals used by `github.com/decred/dcrd/dcrec/edwards/v2`. Replaced by `github.com/bnb-chain/edwards25519` (the `replace` in `go.mod`). |
| `github.com/bnb-chain/edwards25519` | yes | The source of `github.com/agl/ed25519`: a fork of that package kept by the BNB Chain project, pinned to one commit. |
| `github.com/armfazh/h2c-go-ref` | yes | Hash-to-curve in tss-lib (`common/hash`). |
| `github.com/armfazh/tozan-ecc` | yes | Curve and field types for `github.com/armfazh/h2c-go-ref`. |
| `github.com/hashicorp/go-multierror` | yes | Error lists in tss-lib keygen code. |
| `github.com/hashicorp/errwrap` | yes | Used by `github.com/hashicorp/go-multierror`. |
| `google.golang.org/protobuf` | yes | tss-lib message and key-data types. |
| `github.com/gogo/protobuf` | yes | Used by the tracer in `github.com/ipfs/go-log`. |
| `github.com/ipfs/go-log` | yes | tss-lib's logger. |
| `github.com/ipfs/go-log/v2` | yes | Backend of `github.com/ipfs/go-log`. |
| `github.com/opentracing/opentracing-go` | yes | Used by `github.com/ipfs/go-log`. |
| `go.uber.org/zap` | yes | Logging backend of `github.com/ipfs/go-log/v2`. |
| `go.uber.org/multierr` | yes | Used by `go.uber.org/zap`. |
| `github.com/charmbracelet/bubbles` | yes | Widgets for huh: text input, file picker, spinner, help. |
| `github.com/charmbracelet/x/ansi` | yes | ANSI parsing and width for lipgloss and bubbles. |
| `github.com/charmbracelet/x/term` | yes | Terminal state for bubbletea. |
| `github.com/charmbracelet/x/exp/strings` | yes | String helpers for huh. |
| `github.com/catppuccin/go` | yes | Colour palette of huh's themes. |
| `github.com/mitchellh/hashstructure/v2` | yes | huh hashes field values to cache dynamic options. |
| `github.com/dustin/go-humanize` | yes | File sizes in the file picker. |
| `github.com/atotto/clipboard` | yes | Paste in the text area widget. |
| `github.com/aymanbagabas/go-osc52/v2` | yes | Clipboard escape sequence for termenv. |
| `github.com/muesli/termenv` | yes | Terminal capability and colour detection for lipgloss. |
| `github.com/muesli/ansi` | yes | ANSI output compression for bubbletea. |
| `github.com/muesli/cancelreader` | yes | Cancellable reads of standard input for bubbletea. |
| `github.com/lucasb-eyer/go-colorful` | yes | Colour conversion for lipgloss and termenv. |
| `github.com/mattn/go-isatty` | yes | Detects whether output is a terminal. |
| `github.com/mattn/go-runewidth` | yes | Display width of text. |
| `github.com/rivo/uniseg` | yes | Unicode grapheme segmentation for text width. |
| `github.com/mattn/go-localereader` | Windows | Reads console input in the local code page (bubbletea). |
| `github.com/erikgeiser/coninput` | Windows | Windows console input events (bubbletea). |
| `golang.org/x/text` | Windows | Code page conversion for `github.com/mattn/go-localereader`. |
| `golang.org/x/sys` | yes | CPU feature detection and system calls (terminal, crypto). |
| `golang.org/x/sync` | yes | `errgroup` in bubbletea. |

### Indirect, tests only

These are used by the tests of the tool or of a dependency. None is compiled into the tool.

| Module | Linked | Why |
| --- | --- | --- |
| `github.com/davecgh/go-spew` | no | testify output. |
| `github.com/pmezard/go-difflib` | no | testify diffs. |
| `gopkg.in/yaml.v3` | no | testify YAML assertions. |
| `gopkg.in/check.v1` | no | Tests of `gopkg.in/yaml.v3`. |
| `github.com/kr/pretty` | no | Used by `gopkg.in/check.v1`. |
| `github.com/rogpeppe/go-internal` | no | Used by `github.com/kr/pretty`. |

What remains is two groups: the terminal UI (charmbracelet and its helpers, about 20 modules) and tss-lib's own dependencies, most of them logging (`ipfs/go-log`, `zap`, `opentracing`, `gogo/protobuf`). The logging chain can only go if tss-lib drops it; it is out of scope for this repository.

## tss-lib pin

`go.mod` requires `github.com/iofinnet/tss-lib/v3 v3.0.0` and replaces it with a pseudo-version of the public `github.com/IoFinnet/threshlib` repository. That repository has no release tags, so the pseudo-version is the pin: its last 12 hex digits are the commit.

| Field | Value |
| --- | --- |
| Module | `github.com/IoFinnet/threshlib/v3` |
| Version | `v3.0.0-20260908094305-2920c473e07b` |
| Commit | `2920c473e07bd0babd9b7fbb275dcff4853ab9bb` |
| go.sum | `h1:x1w424WkrzyxOeNjg3191UoegLJ5gihIiEQ1szvOfIU=` |

The `Go modules` workflow downloads that version straight from the git repository (`GOPROXY=direct`, an empty module cache) and checks that Go reports this commit and this `h1:` hash, and that `go.sum` has the same hash. So the code the build uses from the module proxy is exactly the tree of that commit. When tss-lib is updated, update this table in the same pull request; the check fails until it matches.

Moving the pin also trips the 7-day age check (see [How updates are reviewed](#how-updates-are-reviewed)). The module index dates a version by its first fetch through the module proxy, not by its commit, so a new pseudo-version is too new for 7 days even when its commit is old. The pull request that moves the pin therefore also adds the new version to `.github/go-module-age-exceptions`, for example `github.com/IoFinnet/threshlib/v3 <version> tss-lib pin update, new commits reviewed in this pull request`, and a later pull request removes the line. The exception is not automatic, so the pin update is visibly reviewed like any other early version.

Updates to tss-lib are not proposed by Dependabot. The weekly run of the `Go modules` workflow compares the pin with the HEAD of the threshlib default branch and, when they differ, shows a warning and opens an issue labelled `dependencies` (once per new HEAD; it does not fail). The crypto-core team, which owns `go.mod` in CODEOWNERS, reads the new commits, moves the pin in its own pull request when they are wanted, and closes the issue. A failed weekly run opens an issue too, or comments on the open one.

## How modules are pinned and verified

`go.sum` holds a hash of every module version, and the `go` command checks every download against it. The public checksum database (`sum.golang.org`) is consulted only when a version is not in `go.sum` yet, so on its own it does not catch a wrong hash committed to `go.sum`. The `Go modules` workflow therefore rebuilds `go.sum` from nothing in a copy of the module, which makes the `go` command look up every line in the database, and fails unless the result is the committed file. Every module here is public, including the tss-lib replacement `github.com/IoFinnet/threshlib/v3`, so the database has all of them and none needs an exception.

`GOPRIVATE`, `GONOSUMDB` and `GOINSECURE` stay empty in the workflow, and it fails if any is set or if `GOSUMDB` is off. Listing a module there would turn off the checksum database for it. If an IoFinnet module ever becomes private, list only that module's exact path (Go matches these patterns case-sensitively), and keep its commit pinned as above.

The workflow downloads from `https://proxy.golang.org` only, with no `direct` fallback, and with no module cache. `go mod verify` then checks that the downloaded modules match `go.sum`, and `go mod tidy -diff` fails when `go.mod` or `go.sum` lists something the code does not need, or misses something it does.

Builds use `-mod=readonly` and `GOWORK=off`, in the workflow and in the `Makefile` targets that the release job runs. A build fails instead of editing `go.mod` or `go.sum`, a `vendor` directory is never used even if one exists, and a `go.work` file in the repository or a parent directory cannot swap a module for a local copy. The workflow also fails if `go.work`, `go.work.sum` or `vendor/` is present at all, and CODEOWNERS names those paths.

## Vendoring

Not vendored. `go mod vendor` would add 20 MB and 1,322 files (about 411,000 lines of Go) to the repository; before go-ethereum was removed it was 29 MB. Every module update would then be a diff too large to review in practice, so it would add little review value. The integrity it would give is already there: `go.sum`, the checksum database, `go mod verify` and the tss-lib commit check fix the exact content of every module. A vendor directory is not allowed in the repository, as described above. A module proxy outage would still block a build without vendoring; that risk is accepted for now.

## Known advisories

This is a snapshot taken on 22 December 2026 with govulncheck v1.10.0, the version the workflow installs, for linux, windows and darwin. It will go out of date. The workflow runs govulncheck on every pull request and again every Monday, and fails when a vulnerability becomes reachable, so new findings show up there rather than here.

At that date govulncheck finds no vulnerability in code the tool calls. It lists three in `golang.org/x/crypto` v0.55.0 at module level, all in packages the tool does not import:

| ID | Package | Reachable |
| --- | --- | --- |
| GO-2026-6354 | `golang.org/x/crypto/ssh` | No: `ssh` is not imported by the tool or any dependency. |
| GO-2026-6355 | `golang.org/x/crypto/ssh` | No, as above. |
| GO-2026-5932 | `golang.org/x/crypto/openpgp` | No: `openpgp` is not imported. |

`govulncheck` reports these without failing, by design: it fails (exit code 3) only for vulnerabilities in code the tool can reach. They go away with the next `golang.org/x/crypto` update.

## How updates are reviewed

- Dependabot proposes Go module updates once a week, as one grouped pull request, and only for releases at least 7 days old. The wait applies to version updates; Dependabot security updates, where the repository has them on, are not delayed. tss-lib is excluded: it is pinned by commit through `replace`, and is updated by hand.
- `.github/CODEOWNERS` names the owners of `go.mod`, `go.sum`, `go.work`, `vendor/`, this page and its check script, so a change to them asks for their review.
- The `Go modules` workflow runs on every pull request to any branch, on every push to `master` and `release/*`, and every Monday. It checks the checksum database settings, that there is no `go.work` or vendor directory, `go.sum` against the checksum database, `go mod download` and `go mod verify`, `go mod tidy -diff`, a read-only build and vet, the module list and the Linked column against this page, the tss-lib commit, and `govulncheck` for linux, windows and darwin.
- On a pull request, every module version new to `go.sum` must have first appeared at least 7 days earlier, the same wait Dependabot applies, so an update made by hand cannot pull in a release from today. The module proxy's time is the commit time for a module fetched from git, so a tag pushed today on an old commit would look old there; the check therefore also reads the module index (`index.golang.org`) for the last 7 days and refuses any version listed in it. The index lists a version when the proxy first fetches it, so a version nobody fetched before, such as an old release of a rarely used module or a new tss-lib pseudo-version, counts as new from the day it is first requested. Reading the index takes a few minutes and only happens when a pull request adds module versions. If the proxy or the index cannot be read, the check fails. A version that has to go in sooner, such as a security fix or a tss-lib pin update, is listed in `.github/go-module-age-exceptions` with its reason, and that line is reviewed with the pull request. A line without a reason does not count, and a listed version is not looked up in the index. `scripts/check-module-age.sh` does the check, and `scripts/check-module-age_test.sh` tests it against a local stand-in for the proxy and the index.
- A reviewer reads the `go.mod` and `go.sum` diff: new modules (each needs a row here, with a reason), new `replace` directives, and version jumps that skip a major release.
- To add a module: `go get <module>@<version>`, `go mod tidy`, add a row above, then `scripts/check-go-modules.sh`.

## Making the checks blocking

The workflow and CODEOWNERS only report. A pull request can still be merged while the check fails, or without a review from the code owners, until a repository admin turns that on in a branch protection rule or ruleset for `master` (and `release/*` if those branches are used):

- require status checks to pass, with the check `Run govulncheck` (the job name in `.github/workflows/go-modules.yml`);
- require a pull request review from code owners.

The old `Go Vulnerability Check` workflow has been removed, since the same scan now runs in the `Go modules` workflow. Its job keeps the old check name, `Run govulncheck`, because master already requires a check with that name. To give it a clearer name, rename the job and switch the required check in the same change.

A scheduled workflow in a public repository stops after 60 days without activity in the repository. GitHub shows a banner on the Actions page when that happens, and the run can be turned back on there.
