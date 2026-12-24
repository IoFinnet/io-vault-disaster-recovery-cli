# Releases: how they are built and how to verify one

This page covers how a release of the recovery tool is produced, what has to pass before
anything is published, and how you can check a release yourself, also on a machine with no
network. The pipeline is `.github/workflows/build_and_release.yaml`. It covers the CLI parts of
SR-38 and SR-39 of the [threat model](security/threat-model.md), except releases from signed
tags (see [Follow-ups](#follow-ups)).

## What a release contains

| File | What it is |
| --- | --- |
| `recovery-tool-<target>-<version>.tar.gz` | The binary for one target, mode 0755. Targets: `mac` (Apple Silicon), `linux-amd64`, `linux-arm64`, `freebsd-amd64`, `freebsd-arm64`, `windows` (the archive holds `recovery-tool.exe`). |
| `recovery-tool-<target>-<version>.cdx.json` | CycloneDX SBOM of that binary: every Go module linked into it, with version and checksum, and the Go standard library version. |
| `SHA256SUMS` | SHA-256 of every file above and of every binary inside the archives. |
| `SHA256SUMS.sigstore.json` | Sigstore bundle: a keyless signature of `SHA256SUMS`, made by the release workflow on `master`. |

Every file in the table except the bundle, and every binary inside the archives, also has a
[build provenance attestation](https://docs.github.com/en/actions/security-for-github-actions/using-artifact-attestations)
stored on this repository. The release notes list the SHA-256 of each binary.

## How a release is made

A merge to `master` starts the workflow. [release-me](https://github.com/dev-build-deploy/release-me)
reads the conventional commit titles since the last release: `fix:` gives a patch release,
`feat:` a minor one, a breaking change a major one. With no releasable commit the workflow still
builds and checks everything, publishes nothing and asks nobody for approval.

| Stage | Job | What has to hold |
| --- | --- | --- |
| Plan | `plan` | Works out the next version (release-me dry run) and writes it, with the commits since the last release, to the job summary. With a version to release, the `release` environment must be protected as described in [Settings a repository admin keeps](#settings-a-repository-admin-keeps), or the run fails here. |
| Verify | `verify` | The downloaded modules match `go.sum` (`go mod verify`); `govulncheck` (pinned) finds no vulnerability the code can reach; every action in every workflow is pinned to a full commit SHA; `shellcheck` passes on `scripts/release/`. |
| Build | `build` | All six targets build with `make build`; `make sbom` writes one SBOM per binary; the linux-amd64 binary reproduces the [known-answer set](../testdata/kat/README.md). |
| Independent rebuild | `rebuild` | All six targets build again inside the official `golang` image pinned by digest, with the network turned off for the build. |
| Reproduce | `reproduce` | Both builds are byte-identical, and so are the archives and `SHA256SUMS` packaged from each. Outputs one digest of the compared build. |
| Known answers | `kat` | Only when `plan` found a version. The macOS, Windows and Linux ARM64 binaries from the build reproduce the known-answer set on their own OS. |
| Required checks | `required-checks` | Only when `plan` found a version. The `Go Test` and `CodeQL` workflows passed on the same commit (and `Go modules`, once that workflow exists), and the planned version is still the next one (see below). |
| Approval | `release` | Runs only when `plan` found a version. The job runs in the `release` environment, so it waits until a required reviewer approves the run. |
| Publish | `release` | Checks that the binaries it downloaded give the digest `reproduce` output and that the version is still the planned one; fails if an earlier attempt left a draft release or a tag without a release (`scripts/release/check-leftovers.sh`); signs `SHA256SUMS`, checks the signature and attests every file; tags the built commit; creates a draft release, uploads the files and writes the notes; checks the draft (`scripts/release/check-release.sh`); only then publishes it. |

The release job publishes the binaries the other jobs checked; it does not build again. The
signature and the attestations are made before the tag and the release exist, so if either
fails, nothing is created. The tag is created by the workflow on the exact commit that was built
(`$GITHUB_SHA`), not on whatever `master` points at by the time the release is approved.

Release jobs run one at a time and are never cancelled. While one waits for approval, later
pushes still build and check; their release jobs queue behind it (GitHub keeps only the newest
waiting one).

**Two releasable merges in a row.** Say A and B are merged one after the other and both runs
plan `v1.2.0` (B's plan includes A's commits). Once A's release is published, B's plan is stale:
the next version is no longer `v1.2.0`. `required-checks` runs release-me again after waiting for
the other workflows, so if A was published by then, B fails there, before anyone is asked to
approve it, with "a newer release was published since the plan: re-run all jobs". If A is
published only after B passed `required-checks`, the release job finds the same thing after B's
approval and fails before it signs or creates anything. Either way, re-run all jobs of B's run:
`plan` then works out the version again.

**Who approves.** Two people stand between a change and a release. Every change reaches
`master` through a pull request approved by two code owners ([CODEOWNERS](../.github/CODEOWNERS)).
Then the release run waits in the `release` environment until one of its required reviewers, a
maintainer other than the person who started the run, approves it; the environment accepts runs
from `master` only. GitHub needs only one environment reviewer to approve, which is why the two
approvals are required on the pull request. These are repository settings; see
[Settings a repository admin keeps](#settings-a-repository-admin-keeps).

### Why the required checks are checked this way

The release job must not publish a commit that failed its tests or scans, and that must hold
without relying on branch protection. Two ways do that:

- `go mod verify` and `govulncheck` are fast, so they run inside this workflow (`verify`) and the
  release job needs them directly. Nothing outside the workflow can stand in for them.
- The tests (Linux, and the Windows smoke tests) and CodeQL already run in their own workflows on
  every push. Running them again would double the cost, so `required-checks` waits for them
  instead, up to an hour, with `scripts/release/require-workflows.sh`. It looks up the workflow
  runs of the exact commit through the GitHub API and matches them by **workflow file**
  (`.github/workflows/test.yml`, `.github/workflows/codeql.yml`), not by check name, so another
  workflow or app reporting a check with the same name does not count. A failed, cancelled or
  missing run blocks the release.

The release therefore waits for a passing CodeQL run, so the CodeQL workflow must be enabled.
GitHub disables a workflow with a schedule (CodeQL has a weekly one) after 60 days without
activity in the repository; if that happens, enable it again before releasing.

### Pull requests and manual runs

On a pull request, and when the workflow is started by hand, the same `verify`, `build`,
`rebuild` and `reproduce` jobs run and stop there: nothing is signed, attested or published, no
environment is used, and no job has write access. `reproduce` keeps the release files it
packaged (with version `0.0.0-dryrun`) as the `release-files-dry-run` artifact, so a pull request
that changes the pipeline shows its result. The `kat` job runs only on `master`, when there is a
version to release; on pull requests `kat.yml` runs the same checks.

### If a release fails halfway

Nothing is visible to users until the last step: the release stays a draft until every file is
uploaded, the notes are written and `check-release.sh` has checked the draft against the local
files. If a step fails after the tag was created, a draft release (or only the tag) is left
behind. Until it is cleaned up, every later release fails before anything is signed or tagged:
the release job's `check-leftovers.sh` step fails while any draft release exists, or while a
`v*` tag newer than the newest release has no release of its own. A re-run fails the same way
instead of passing with nothing to do. A maintainer deletes the draft release; deleting the tag
needs a repository admin, because the `v*` tag ruleset restricts deletions (see
[Settings a repository admin keeps](#settings-a-repository-admin-keeps)). Then re-run all jobs.
This cleanup only works while the release is still a draft: with release immutability on, the
tag of a published release can never be deleted.

The signature and attestations of a failed attempt stay in the Rekor transparency log and in the
repository's attestations even though their files were never published. That is harmless: they
only vouch for files built by this workflow, and nobody can download those files from a release.

If the release was already published and only a later step failed (for example the final check
of the published release), use "Re-run failed jobs". The release job then sees that the planned
tag is on this commit with a published release, checks that release again and creates nothing.

The release job downloads the `release-binaries` artifact, which is kept for 30 days, the longest
a run can wait for approval. GitHub does not re-run a workflow run older than 30 days at all. To
release the pending commits after that, push a new commit to `master` (an empty `chore:` commit
is enough): its run plans again and releases everything since the last release. Starting the
workflow by hand does not release.

If a run finds nothing to release but the commit already has a release tag, `plan` checks that
this release is published and complete, and fails otherwise. Releases made before this pipeline
do not have the SBOMs, `SHA256SUMS` or bundle, so re-running the workflow on such an old commit
fails that check.

## Hardening

**Pinned toolchain.** `go.mod` names the exact Go toolchain (`toolchain go1.27.5`). The workflow
installs it with `go-version-file: go.mod`, and the Makefile builds with exactly that toolchain
(`GOTOOLCHAIN`), so a different local Go downloads the named one, checked against
`sum.golang.org`, instead of building with itself. The `rebuild` job uses the official `golang`
image for the same version, pinned by digest; update it together with `go.mod`.

**Pinned actions.** Every action in every workflow is pinned to a full commit SHA, and the
`verify` job fails if one is not. Dependabot proposes updates once a week, and only for releases
at least seven days old.

**Least privilege.** The workflow default is `contents: read`. Only the release job can write
(`contents`, `attestations`, and `id-token` for the Sigstore certificate). No job uses a
repository secret, and pull requests from forks get a read-only token. No job restores a cache:
a pull request can write to the Actions cache, and a release must not start from what it wrote.

**Outbound network.** Every job on a Linux x64 runner runs
[harden-runner](https://github.com/step-security/harden-runner) with `egress-policy: block`: any
connection to an endpoint not listed is refused and the job fails. harden-runner always allows
the GitHub Actions service itself (artifacts, the job's OIDC token, logs), so those endpoints are
not listed. The `kat` jobs run on macOS, Windows and Linux ARM64, where the free tier of
harden-runner cannot block; they have no write access and publish nothing.

| Endpoint | Jobs | Why |
| --- | --- | --- |
| `github.com` | all | `actions/checkout` fetches the repository; tool downloads from GitHub releases start here and redirect. |
| `api.github.com` | plan, verify, build, required-checks, release | release-me reads releases and commits; `plan` reads the environment's protection rules; `actions/setup-go` looks up its Go versions manifest; `required-checks` lists workflow runs, runs the release-me dry run again and reads tags and releases; the release job reads releases and tags, creates the tag and the release, edits its notes and stores attestations. |
| `raw.githubusercontent.com` | verify, build | `actions/setup-go` reads its Go versions manifest. |
| `release-assets.githubusercontent.com` | verify, build, release | Where GitHub release downloads redirect to: the Go toolchain archive (`actions/setup-go`, when the runner does not have it) and cosign (`sigstore/cosign-installer`). |
| `proxy.golang.org` | verify, build, rebuild | Go module downloads, including the pinned `govulncheck` and `cyclonedx-gomod`. |
| `sum.golang.org` | verify, build | Checksum database for `govulncheck` and `cyclonedx-gomod`, which are not in this module's `go.sum`. |
| `vuln.go.dev` | verify | The Go vulnerability database `govulncheck` reads. |
| `registry-1.docker.io`, `auth.docker.io` | rebuild | Pulls the pinned `golang` image (registry and token). The build itself runs with no network. |
| `production.cloudflare.docker.com`, `production.cloudfront.docker.com`, `docker-images-prod.6aa30f8b08e16409b46e0173d6de2f56.r2.cloudflarestorage.com` | rebuild | Docker Hub layer storage: the registry redirects layer downloads to one of these, and Docker documents all three. |
| `uploads.github.com` | release | `gh release upload` sends the release files here. |
| `tuf-repo-cdn.sigstore.dev` | release | Sigstore trust root and signing configuration (TUF), read by cosign and by the cosign installer's own signature check. |
| `fulcio.sigstore.dev` | release | Issues the short-lived signing certificate for the workflow's OIDC identity (signature and attestations). |
| `rekor.sigstore.dev` | release | Transparency log entry for the signature and the attestations. |
| `timestamp.sigstore.dev` | release | Signed timestamp for the cosign signature (cosign 3 takes it from the Sigstore signing configuration). |

If an action or Sigstore starts using another endpoint, the job fails and publishes nothing; the
endpoint is then reviewed and added here and in the workflow.

One such change is already announced: Sigstore is moving to Rekor v2, whose log shards have
their own host names, listed in the Sigstore signing configuration that cosign reads from TUF.
When cosign starts writing to a new shard, the release job fails at "Sign SHA256SUMS" or "Attest
build provenance" with a blocked connection (the harden-runner summary names the host). Nothing
is published. Merge the change that adds the host to the release job's list and to this table;
the push of that merge plans again and releases the pending commits. Re-running the failed run
does not help: a re-run uses the workflow file of its own commit, without the new host.

**No production data.** CI never sees production keys or backups. The known-answer set in
`testdata/kat` is synthetic: every key is derived from a public label in `spec.json`, and every
private key file starts with a `PUBLIC TEST KEY` line. The fixtures in `test-files/` are test
vault backups marked as not sensitive. Do not add real backups or keys to the repository or to
CI.

## Reproducible builds

The same commit builds byte-identical binaries on any machine. The Makefile:

- builds with the toolchain from `go.mod`, `CGO_ENABLED=0`, `GOAMD64=v1` and `GOARM64=v8.0`, and
  clears `GOFLAGS` from the environment;
- uses `go.mod` and `go.sum` only (`GOWORK=off`, `-mod=readonly`);
- leaves file paths and git state out of the binary (`-trimpath -buildvcs=false`);
- links with `-ldflags="-s -w -buildid="`: no symbol table, no DWARF, an empty build ID. Panics
  still print function names and line numbers. The tool prints no version, so nothing reads the
  VCS information this leaves out.

The archives are reproducible too: `scripts/release/package.sh` sorts the entries, sets owner,
group and mode, sets every time to the commit time and writes no name or time in the gzip header.

One caveat: `-trimpath` does not rewrite the path of an assembly file that a dependency includes
from another directory, so the location of the Go module cache ends up in the binary. Today this
comes from `gnark-crypto`, a dependency of `go-ethereum`. Both CI builders therefore keep modules
at `/tmp/recovery-tool-gomodcache`, and so must you to reproduce a release.

To rebuild a release yourself, check out the release tag and run:

```bash
GOMODCACHE=/tmp/recovery-tool-gomodcache GOCACHE="$(mktemp -d)" make build
sha256sum bin/*
```

The empty build cache (`GOCACHE`) matters: objects already in your cache from builds with other
settings or another module cache path can end up in the binary and change its hash.

Compare the output with the binary lines of the release's `SHA256SUMS`. Or build exactly like the
`rebuild` job, in the pinned image with no network for the build:

```bash
image=golang:1.27.5-trixie@sha256:9e90ede802d84ae4c908cea5ebd9751386bd5c925d94e51c45b38844341e4e50
docker volume create recovery-tool-gomodcache
docker run --rm -e GOMODCACHE=/tmp/recovery-tool-gomodcache \
  -v recovery-tool-gomodcache:/tmp/recovery-tool-gomodcache -v "$PWD:/src" -w /src \
  "$image" go mod download
docker run --rm --network none -e GOMODCACHE=/tmp/recovery-tool-gomodcache -e GOPROXY=off \
  -v recovery-tool-gomodcache:/tmp/recovery-tool-gomodcache -v "$PWD:/src" -w /src \
  "$image" make build
docker volume rm recovery-tool-gomodcache
```

Each `docker run` starts with the image's empty build cache. The module cache volume is mounted
writable: the Go command may write to it even when every module is already downloaded, and the
build has no network.

`make dist VERSION=<version>` runs the whole flow locally: build, SBOMs and the release files in
`dist/`. It needs GNU tar, gzip and coreutils (any Linux) and `jq`; `package.sh` stops with a
clear error otherwise. Run it from a regular git clone; `make sbom` cannot read the commit from
a linked worktree. The SBOMs in `bin/sbom` carry the pseudo-version cyclonedx-gomod derives from
git; the copies in `dist/` (and in a release) carry `v<VERSION>` as the main component's
version.

## Verify a release

Download the files you need into one folder: the archive for your platform, `SHA256SUMS`,
`SHA256SUMS.sigstore.json` and, if you want it, the SBOM. Each step below is independent; the
first one alone already detects a corrupted or swapped download if you trust where you got
`SHA256SUMS`, and the second one is what makes `SHA256SUMS` trustworthy.

### 1. Checksums

```bash
sha256sum --ignore-missing -c SHA256SUMS
```

`--ignore-missing` skips the files you did not download. After extracting an archive, the same
command also checks the binary. On macOS use `shasum -a 256 --ignore-missing -c SHA256SUMS`; on
Windows, compare the output of `Get-FileHash <file>` in PowerShell with the line in
`SHA256SUMS`.

### 2. Signature of SHA256SUMS

Install [cosign](https://docs.sigstore.dev/cosign/system_config/installation/) 3 or later, then:

```bash
cosign verify-blob \
  --bundle SHA256SUMS.sigstore.json \
  --certificate-identity https://github.com/IoFinnet/io-vault-disaster-recovery-cli/.github/workflows/build_and_release.yaml@refs/heads/master \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  SHA256SUMS
```

`Verified OK` means `SHA256SUMS` was signed by this repository's release workflow running on
`master`, and by nothing else: a fork, another branch or another workflow has a different
identity. The certificate is short-lived and tied to that workflow run; there is no long-lived
key to steal.

**Offline.** The bundle already holds the certificate, the signature, the Rekor transparency log
inclusion proof and a signed timestamp, so verification needs no network once cosign has the
Sigstore trusted root (the Fulcio, Rekor and timestamp authority keys). Without `--trusted-root`,
cosign downloads it. To verify on an offline machine, get it on a connected machine first:

```bash
cosign initialize    # fetches the trusted root through Sigstore's TUF repository
cp ~/.sigstore/root/tuf-repo-cdn.sigstore.dev/targets/trusted_root.json .
```

Copy `trusted_root.json` to the offline machine with the release files, and add
`--trusted-root trusted_root.json` to the `cosign verify-blob` command above. The trusted root
changes rarely (when Sigstore rotates keys); fetch a current one if verification fails with an
unknown certificate authority or log.

A signature made with a key held in a cloud key management service can be added next to the
keyless one later, for users who prefer to pin a public key.

### 3. Build provenance

With the [GitHub CLI](https://cli.github.com/):

```bash
gh attestation verify recovery-tool-linux-amd64-<version>.tar.gz \
  --repo IoFinnet/io-vault-disaster-recovery-cli \
  --signer-workflow IoFinnet/io-vault-disaster-recovery-cli/.github/workflows/build_and_release.yaml \
  --source-ref refs/heads/master
```

This works on any release file, on `SHA256SUMS`, and on an extracted binary. It shows that the file
was built by the release workflow on `master` of this repository, and from which commit.

**Offline.** On a connected machine:

```bash
gh attestation download recovery-tool-linux-amd64-<version>.tar.gz --repo IoFinnet/io-vault-disaster-recovery-cli
gh attestation trusted-root > trusted_root.jsonl
```

The first command writes `sha256:<digest>.jsonl`. Copy both files to the offline machine and add
`--bundle 'sha256:<digest>.jsonl' --custom-trusted-root trusted_root.jsonl` to the
`gh attestation verify` command above.

### 4. SBOM

The SBOM is covered by `SHA256SUMS` and has its own attestation, so check it like any other file
first. It is a [CycloneDX](https://cyclonedx.org/) JSON document listing every Go module linked
into that binary, with its version and the checksum Go records for it in `go.sum` (as hex), and
the Go version. Any CycloneDX tool reads
it; for example, list the modules with:

```bash
jq -r '.components[] | "\(.name) \(.version)"' recovery-tool-linux-amd64-<version>.cdx.json
```

or scan it for known vulnerabilities with a tool that accepts CycloneDX, such as
`osv-scanner scan --sbom recovery-tool-linux-amd64-<version>.cdx.json`.

## Settings a repository admin keeps

The workflow cannot set these; they are repository settings. The `plan` job checks the
environment settings before every release and fails if they are missing; the others are not
checked by the workflow.

- **Environment `release`**: required reviewers (maintainers from CODEOWNERS; GitHub asks
  only one of them to approve), "prevent self-review" on, admins not allowed to bypass,
  deployment branches and tags limited to selected ones, with `master` the only entry.
- **Ruleset on `master`**: pull request required, with two approvals and code owner review;
  stale approvals dismissed on new commits; signed commits; linear history; no force push or
  deletion; required status checks, by the names GitHub shows:
  - this workflow: `Verify modules and vulnerabilities`, `Build`, `Independent rebuild`,
    `Reproducible build and release files`;
  - `Run Tests`, `Windows CLI smoke tests` (Go Test);
  - `Fixtures and expected outputs reproduce`, `Build binaries` and `Run on <os>` for each
    runner (Known-answer tests);
  - `Analyze (go)`, `Analyze (javascript)`, `Analyze (typescript)` (CodeQL);
  - `dependency-review` (Dependency Review);
  - `Run Gofmt` (Go-fmt), `solana-tool` and `xrpl-tool` (Scripts);
  - `Run govulncheck` (Go Vulnerability Check) while that workflow exists, and `Verify Go
    modules` (Go modules) once it exists;
  - the fuzz jobs (Fuzz, one check per target, named after it, for example
    `FuzzDecryptAndParseEnvelope`), which run on pull requests only.

  Do not require `Plan the release`, `Known-answer check on <os>`, `Required checks on this
  commit` or `Release`: they run only on pushes to `master`, so a pull request never gets them.
- **Ruleset on tags `v*`**: creation, update and deletion restricted. Bypass: GitHub Actions,
  so the release workflow can create the tag, and repository admins, so one can delete the tag a
  failed release left behind while its release is still a draft (see
  [If a release fails halfway](#if-a-release-fails-halfway)).
- **Actions**: the CodeQL workflow enabled (GitHub turns scheduled workflows off after 60 days
  without repository activity); "require actions to be pinned to a full-length commit SHA" on;
  fork pull request workflows need approval; the default `GITHUB_TOKEN` permission is read-only.
- **Security**: secret scanning and push protection on; Dependabot alerts and security updates
  on.
- **Releases**: release immutability on, so the files and tag of a published release cannot be
  changed.
- **Artifact retention**: the repository setting at least 30 days. It caps the 30 days the
  workflow asks for `release-binaries`, which the release job needs after a long wait for
  approval.

Until the `release` environment exists, every push to `master` with a `fix:` or `feat:` commit
shows a failed `Plan the release` job, and nothing is released. Create the environment, and
enable the CodeQL workflow, before relying on releases from this pipeline.

## Follow-ups

- **Releases from signed tags.** SR-38 asks for releases from a signed tag. Today a release
  starts from a push to `master`, approved in the `release` environment. The tag-driven option:
  a maintainer pushes a signed `v*` tag on `master`; the workflow runs on that tag, checks the tag
  signature against the maintainers' keys and that the tag points at a commit on `master`, and
  publishes that version. This changes how the team releases, so it waits for agreement.
- **Key-based signature** of `SHA256SUMS` next to the keyless one, from a key held in a key
  management service.
- **SBOM attestations** (CycloneDX predicate) in addition to provenance on the SBOM files.
- **Egress blocking on macOS, Windows and ARM runners**, which the free tier of harden-runner does
  not support.
