# Customer guide: offline PRAWNS vault recovery

This guide covers the customer-operated PRAWNS disaster-recovery path. The
recovery tool combines encrypted backup material, signs one approved atomic
transfer plan, and exports exact binary type-`0x06` transaction bytes. It does
not reconstruct a private key, query a chain, or broadcast a transaction.

The separate `pqqualify` command is only the controlled **devnet-0** submission
and evidence harness described in the [T06 runbook](pq-e16-t06-devnet-0-runbook.md).
Persistent-network qualification remains pending Q-33. The repository includes
the runbook and deterministic tests. This documentation does not claim that a live
devnet T06 run occurred.

## Contents

- [Material to retain before an incident](#material-to-retain-before-an-incident)
- [Establish the authority before first use](#establish-the-authority-before-first-use)
- [Prepare and approve the transfer offline](#prepare-and-approve-the-transfer-offline)
- [Create the signed envelope](#create-the-signed-envelope)
- [Move exclusive control to another machine](#move-exclusive-control-to-another-machine)
- [Exact re-export and unknown broadcast results](#exact-re-export-and-unknown-broadcast-results)
- [Submit from a separate machine](#submit-from-a-separate-machine)
- [When recovery must stop](#when-recovery-must-stop)
- [After recovery](#after-recovery)
- [Platform security and backup guidance](#platform-security-and-backup-guidance)
- [Customer checklist](#customer-checklist)
- [Troubleshooting](#troubleshooting)

## Material to retain before an incident

Keep an immutable set for every PRAWNS key epoch. Record a SHA-256 inventory and
verify a restore without changing the originals.

| Retain | Requirement |
| --- | --- |
| Encrypted holder backups | Keep enough authenticated packages from the same request and key epoch to cover at least **three distinct logical slots**. The CLI also requires contributions from at least **two distinct backup files**. A bundle containing several `.dr` entries counts as one source because all entries have the bundle's source identity. Keep two bundles, two direct files, or another supported two-source combination as applicable. Do not count copied duplicates. |
| Manifest and authority identity | Preserve the complete PRAWNS manifest/package metadata, its manifest hash, and the immutable authority root, not only selected holder fragments. For a Virtual Signer bundle, also retain its root `manifest.json` and all declared `.dr` entries. The bundle manifest is useful inventory metadata; the authenticated PRAWNS packages remain the security source of truth. |
| Decryption material | For `.dr` files, keep the matching ML-KEM-768 private key. Keep every mobile-backup mnemonic needed to decrypt a mobile JSON source. |
| Recovery software | Keep the exact reviewed recovery-tool binary, the reviewed authority-client binary and compatible configuration/deployment material, and, when controlled devnet qualification is authorized, the matching `pqqualify` binary. Record each binary and configuration revision, release/version or VCS revision, platform, original archive, and SHA-256 checksum. Retain authority credentials separately from this software inventory. The recovery CLI has no version flag, so the external inventory is required. |
| Authority recovery material | Keep the customer authority provider's administrative recovery credentials, backend recovery procedure, first-use issuance records, handover procedure, and reconciliation procedure. Test those procedures without creating a second authority for the epoch. |
| Stateful recovery record | After first use, keep the current authority backend state, current local journal, every committed signed envelope and its `.txhash` sibling, and any `.uncertain` marker. Preserve old committed records as audit evidence. Never restore a journal without reconciling it to the authority. |
| Approval and transaction evidence | Keep each approved plan, approval, source-data record for nonce/gas/fees/token qualification, transport checksums, submission spec, broadcast response, receipt, qualification evidence, and relevant client logs. Keep the transaction hash even when the broadcast result is unknown. |

Treat holder backups, ML-KEM private keys or mobile mnemonics, authority
administration material, and journal state as separate security classes. Keep
them offline when not in use and in separately controlled encrypted locations.
Do not create one archive that contains enough backup slots, their decryption
material, and authority administrator access.

Static holder backups are intentionally reusable inputs. The authority and
journal are the changing anti-rollback state. Do not replace the static epoch
set with a later partial copy, and do not treat a restored static set as
permission to start a new authority.

## Establish the authority before first use

The repository supplies an authority command adapter, not an authority service.
Before invoking PRAWNS recovery for an epoch, the customer must provision one
logical noncopyable authority state for that `(keyId, keyEpoch)`. The provider
must keep its monotonic anchor outside the recovery machine and must bind it to
the packages' immutable authority root, key ID, key epoch, and manifest hash.

The provider must:

1. validate authenticated first-use evidence against the immutable authority
   root;
2. issue at most one live writer lease for the epoch;
3. durably compare-and-set the complete anchored state, including generation,
   sequence, next index, event-chain head, and complete journal digest;
4. reject a missing, stale, cloned, or rolled-back journal;
5. fence every old lease before acknowledging a handover; and
6. make an ambiguous commit acknowledgement require reconciliation.

Preserve the first-use evidence, its issuer/approval record, and its checksum.
Pass it only for the first creation of the epoch's journal with
`-pq-first-use-evidence`. It is not a reset credential and must not be used to
initialize a second authority after state is lost.

A copied local journal, `.lock` file, VM image, snapshot, disk backup, or local
database is insufficient. All of those can be cloned or rolled back together.
The local `.lock` prevents two processes on one filesystem from running at once;
it cannot identify the freshest copy across machines. Only the external
monotonic authority can reject an old generation, sequence, head, next index,
or journal digest.

`-pq-authority-command` must name one executable directly. The tool does not
invoke a shell. It calls that executable with exactly one operation argument,
`acquire`, `commit`, or `release`, sends one JSON request on standard input, and
expects JSON on standard output. The provider client and its service deployment
are customer-operated components.

## Prepare and approve the transfer offline

Prepare the strict JSON plan on an offline control machine, then approve its
exact bytes and checksum. The [README plan schema](../README.md#offline-prawns-recovery-transaction-mode)
is the implemented schema. Unknown fields and trailing JSON are rejected.

Obtain every public chain value through an independent trusted process, not
from the recovery request or the machine that will submit the result:

- `chainId`, the exact frame-account `nonce`, and whether the account is already
  `deployed`;
- deployed `factory` and `implementation` addresses;
- the PRAWNS `publicKey` and the `recoveredFrameAccount` independently derived
  from factory, implementation, and public key;
- a total transaction fee budget, gas limits, and priority fee based on an
  approved current chain snapshot; and
- destination, asset addresses, amounts, token implementation/version, and
  token behavior.

Despite its compatibility name, plan field `maxFeePerGas` is encoded as
`max_fee`, the **total transaction fee budget**, not a per-gas price cap.
`maxPriorityFeePerGas` must be a uint256 no greater than that budget. The T06
harness later checks `gasUsed * effectiveGasPrice` for uint256 overflow and
against the signed total budget.

Each transfer amount must be positive. Each call gas value must be from 21,000
to 5,000,000. All transfers must use the one `approvedDestination`; list order
is signed and retained. The tool always places the full SENDER list in one
atomic group.

A token transfer is accepted only with:

```json
{
  "asset": "qualified-erc20",
  "token": "0x5555555555555555555555555555555555555555",
  "destination": "0x4444444444444444444444444444444444444444",
  "amount": "1000000",
  "gas": "100000",
  "tokenSemantics": "revert-on-failure"
}
```

The values above are synthetic. Independently qualify the exact deployed token
implementation to revert on failure. A token that can signal failure by
returning `false` without reverting is unsupported because a direct SENDER call
cannot convert that return value into a frame failure. Stop rather than relabel
such a token.

The epoch has 65,536 recovery indices, from 983,040 through 1,048,575. A
reservation is committed before the signer call. A crash, signer failure, or
reservation without a committed envelope can therefore spend an index. Exact
re-export does not spend another index. Monitor the authority's `nextIndex` and
stop when the allocation is exhausted; there is no wraparound or reset.

## Create the signed envelope

Before any recovery reservation or signature, administratively fence every
reachable original vault and signing instance so it cannot authorize another
transaction. If an approved archive operation is the designated fencing
control, archive each reachable instance under that product's approved runbook
before signing. Retain the fencing or archival evidence. If an original
instance is unreachable, record that fact in the incident approval and do not
claim it was fenced or archived. Do not defer controls for reachable instances
until submission or receipt review.

Use a reviewed recovery binary and authority-client binary/configuration whose
checksums and revisions match the retained inventory. Keep the recovery machine
disconnected from chain RPC. If the authority client requires a separately
administered service, expose only that isolated authority path. Do not copy
submission credentials or RPC configuration to the recovery host.

The following is a synthetic first-use command. Paths, UUIDs, and filenames are
placeholders; no key bytes or live endpoint appears in the command.

```sh
./recovery-tool \
  -vault-id '00000000-0000-4000-8000-000000000007' \
  -keys '/offline-secrets/mlkem/epoch-7.pem' \
  -pq-plan '/offline-control/approved-plan.json' \
  -pq-journal '/offline-state/epoch-7/authority.json' \
  -pq-export '/offline-state/epoch-7/recovery-001.raw' \
  -pq-authority-command '/opt/customer-authority/authority-client' \
  -pq-first-use-evidence '/offline-control/epoch-7-first-use.evidence' \
  '/offline-backups/signer-a.zip' \
  '/offline-backups/signer-b.zip'
```

The exact implemented interface is:

- `-pq-plan` selects PQ mode;
- `-vault-id`, `-pq-plan`, `-pq-journal`, `-pq-export`, and
  `-pq-authority-command` are required;
- `-keys` is required when a selected source contains `.dr` files. It is
  repeatable and also accepts comma-separated paths. `-private-key` is its
  single-path alias;
- `-pq-first-use-evidence` is required only when neither a journal nor an
  authority anchor exists;
- `-pq-handover-evidence` is used only for an authenticated fenced handover;
- `-request-id` may select an approved request when the current PRAWNS request
  is genuinely ambiguous. Do not use it to bypass an unexplained epoch
  mismatch; and
- positional inputs may be supported mobile JSON, loose `.dr`, or Virtual
  Signer bundle files. Mobile files prompt for their mnemonic through the
  existing input flow.

Before the signer call, the tool validates the strict plan and recovered
account, loads at least three distinct slots from at least two source files,
opens the external writer lease, and durably commits one reservation. It then
verifies the signer result and commits the exact envelope before export.

A successful export creates:

- the exact binary type-`0x06` bytes at the `-pq-export` path; and
- a sibling `<pq-export>.txhash` containing exactly a lowercase `0x` prefix, 64
  lowercase hexadecimal digits, and one newline.

Do not edit, convert, pretty-print, or hex-decode the `.raw` file. Record
transport SHA-256 checksums for the plan, raw envelope, and `.txhash`; the
`.txhash` content is the chain transaction hash and is a different value.

## Move exclusive control to another machine

A filesystem copy is not a handover. Use the authority provider's approved
handover procedure:

1. Stop recovery work on the old host. Preserve its current journal, committed
   envelopes, `.txhash` files, lock state, and any `.uncertain` marker.
2. Reconcile any uncertain write or stale lock with the authority before moving
   state. Never delete those files merely to make the next command run.
3. Transfer the exact current journal and required public/control files through
   an authenticated, encrypted channel. Make the separately controlled static
   holder backups and their decryption material available on the new offline
   host without combining the custody sets. Verify inventory checksums on the
   new host and enforce private permissions.
4. Obtain authenticated handover evidence for this epoch from the authority
   administrator. The provider must fence the predecessor lease/generation and
   return a strictly newer generation while preserving the same sequence,
   `nextIndex`, head, and journal digest.
5. On the new host, invoke the normal recovery command with the current journal
   and `-pq-handover-evidence <file>`. Do not pass
   `-pq-first-use-evidence`.
6. Confirm that attempts from the old host are rejected as stale or fenced.
   Retire or sanitize its working copy according to the evidence-retention
   policy.

If the provider cannot prove which generation is current, if both hosts might
still hold a live lease, or if the journal does not exactly match the anchored
digest, recovery stops. Creating a new local lock or copying the journal again
does not resolve the ambiguity.

## Exact re-export and unknown broadcast results

An exact rerun takes the re-export path only when all of these remain true:

- the same vault, approved request/key epoch, holder material, and authority are
  selected;
- the current local journal exactly matches the external anchor and has no
  unresolved `.uncertain` marker;
- the journal already contains a fully committed envelope for the same
  canonical signing hash `M`;
- the persisted signature, envelope, and transaction hash validate against the
  same plan and public key; and
- the export target is absent or already contains byte-identical content and
  has private permissions.

Use the same command, same approved plan, current journal, and authority. Omit
first-use and handover evidence unless that specific operation is occurring.
The tool finds the committed record, verifies its PRAWNS signature, rebuilds
and byte-compares the envelope and transaction hash, and exports the exact raw
bytes and hash. It reports `re-exported without a signer call`. This path makes
no signer call and consumes no new index.

A changed chain ID, factory, implementation, public key/account, nonce, fee
budget, priority fee, deployment flag, destination, transfer order, amount,
call gas, or token address changes `M` or the validated action. It is a new
action, requires a fresh approval and export path, and consumes a fresh index.
Never change one of those values solely to retry a broadcast.

`tokenSemantics` has one supported value: `revert-on-failure`. Any other value
is an unsupported plan and a mandatory stop before authority acquisition,
reservation, or signing. Changing `tokenSemantics` is not a fresh action and
must not consume a fresh index. Among token-transfer edits, only changes to
supported transfer fields, such as token address, destination, amount, call
gas, or list order, can form a fresh approved action that consumes a fresh
index.

If a broadcast response is lost or otherwise unknown:

1. preserve the raw envelope, `.txhash`, approved plan, journal, authority
   state, submission evidence, selected-block metadata, and client logs;
2. reconcile the committed transaction hash with the submission client and
   chain before another submission attempt;
3. if another transport copy is needed, obtain it only through the exact
   re-export path above; and
4. never ask the signer for a new envelope solely because the first broadcast
   result is unknown.

Exact re-export recovers bytes; it does not prove that rebroadcast is needed.
The approved submission/reconciliation procedure must make that decision.

## Submit from a separate machine

Copy only public transaction artifacts to a separate submission host:

- exact approved plan;
- exact binary `.raw` envelope;
- exact generated `.raw.txhash` sibling;
- pinned network/submission specification;
- approved token-qualification record containing each expected implementation,
  code hash, and version; and
- reviewed submission binary.

Do not copy holder backups, ML-KEM private keys, mobile mnemonics, the journal,
uncertainty marker, authority lease/admin access, or signer access. Verify
transport checksums before use.

Before broadcasting, independently pin and compare:

- chain ID and genesis hash;
- a fixed selected block number and hash, never `latest`;
- exact client version and required revision;
- recovered account, verifier, and expected payer identity;
- factory and account-implementation code hashes;
- exact expected account runtime derived from the account implementation and
  PRAWNS public key, including whether the account should be deployed;
- the frame-account nonce, re-read independently immediately before
  submission, against the exact nonce in the approved plan; and
- for every token, its address, resolved implementation, implementation and
  proxy code hashes as applicable, and version, re-read independently
  immediately before submission against the exact qualified values.

Treat the last two comparisons as a final gate immediately before the one
submission call. `pqqualify` does not query the frame-account nonce. If the
nonce changed, stop and do not broadcast the stale bytes. Reconcile chain and
asset state, then, if recovery is still authorized, create and approve a fresh
plan with the current nonce and sign it through a fresh export path and fresh
recovery index. If any token implementation, code hash, or version changed,
stop and do not broadcast until the token has been independently requalified
and the required approval has been obtained.

The current `pqqualify` verifies token balances through `balanceOf`; it does
not pin token implementations, token code hashes, or token versions. Its code
identity checks cover the factory, account implementation, and frame-account
runtime only. The independent nonce and token checks must therefore occur
outside `pqqualify`.

For the implemented controlled devnet-0 path, encode the supported network,
client, account, and account-contract values above in the strict T06
qualification spec. The spec has no nonce or token-code fields, so retain the
independently approved expected nonce in the plan and retain token identity in
a separate approved qualification record. The spec requires `network` to be
`devnet-0`, and `account`, `verifier`, and `expectedPayer` must all equal the
T05 recovered frame account. Obtain expected values through an approved control
plane, not from the RPC under test.

This synthetic command uses the exact implemented `pqqualify` flags. It is for
an approved isolated devnet-0 only, never a persistent or production network:

```sh
# Prerequisite only; this comment is a placeholder, not an assignment:
# PQ_DEVNET_RPC_AUTHORIZATION=<inherited from approved secret injection>

./bin/pqqualify \
  -rpc-url 'https://controlled-devnet.invalid' \
  -rpc-authorization-env PQ_DEVNET_RPC_AUTHORIZATION \
  -spec './approved/synthetic-devnet-0-spec.json' \
  -plan './t05/synthetic-plan.json' \
  -envelope './t05/synthetic.raw' \
  -txhash './t05/synthetic.raw.txhash' \
  -evidence './qualification-evidence/synthetic-attempt-001.json'
```

`-txhash` defaults to `<envelope>.txhash`. `-rpc-url`, `-spec`, `-plan`,
`-envelope`, and `-evidence` are required. Use `-allow-http` only with explicit
approval for an isolated controlled network. The environment variable named by
`-rpc-authorization-env` must already contain the exact Authorization header
value. Supply it through an approved parent-process secret injector or an
approved wrapper that reads a protected file descriptor or no-echo prompt,
sets only the child process environment, and executes `pqqualify`. Do not type
or paste the bearer token into an `export` command, shell history, process
arguments, URL, spec, repository, or evidence.

Before its single `eth_sendRawTransaction` call, `pqqualify` verifies the plan,
raw bytes, exact hash-sidecar format, PRAWNS signature, client identity, chain,
genesis, selected block, factory code, account-implementation code, and account
runtime. It rechecks the selected block for a reorganization. It does not
perform the independent nonce or token-identity checks described above. The T06
controlled setup also requires the receipt block to be the direct child of the
selected block and contain only the qualified transaction. Follow the
[T06 acceptance review](pq-e16-t06-devnet-0-runbook.md#acceptance-review) for
frame status, atomic rollback, balance, and total-fee checks.

The repository does not provide a production broadcast command. Do not adapt
the devnet-only command to a live network while persistent-network
qualification Q-33 remains pending.

## When recovery must stop

Stop before another reservation, signer call, or broadcast when any of these
conditions occurs:

| Condition | Required response |
| --- | --- |
| Authority state is absent, ambiguous, unavailable, duplicated, or belongs to a different root/key/epoch/manifest | Preserve evidence and reconcile with the authority administrator. Never create a replacement authority for the same epoch. |
| Journal is missing while the authority already has state | Stop. Do not use first-use evidence to restart. Recover and reconcile the current journal through the provider procedure. |
| Journal, authority generation/sequence/next index/head/digest, holder epoch, manifest, vault, request, or approved account does not match | Treat the local writer as stale, cloned, or rolled back until proved otherwise. |
| Another writer may be live, the old machine was not fenced, or `.lock` remains after a crash | Stop. A local lock may be removed only under the provider's reconciliation procedure; removal does not repair an anchor mismatch. |
| `<journal>.uncertain` exists or an authority commit acknowledgement was lost | Preserve the marker. Reconcile its expected state, intended state, prospective journal, and provider anchor. Do not retry from either guessed state. |
| First-use or handover evidence is missing, invalid, for another epoch, or cannot be authenticated | Stop before authority acquisition or handover. |
| Fewer than three distinct logical slots or fewer than two distinct source files validate for one request/epoch | Restore the complete retained set. Do not count copies or mix epochs. |
| Nonce, deployment state, chain identity, destination, amount, gas, fee, public key/account derivation, token address, plan, envelope, sidecar, or transport checksum is mismatched or stale | Stop and obtain fresh independent data and approval. If a supported signed field changed, create a fresh approved plan and export using a fresh index; never broadcast stale bytes. |
| A token's resolved implementation, proxy or implementation code hash, or version differs from the independently qualified value | Stop and do not broadcast. Independently requalify the token and obtain the required approval. `pqqualify` does not pin these values. |
| Token may return `false` without reverting, exact deployed token behavior was not independently qualified, or `tokenSemantics` is not `revert-on-failure` | Stop before authority acquisition or reservation and do not include the token. This recovery mode has no checked wrapper for false-return tokens. Unsupported semantics is not a fresh action and must not consume an index. |
| Recovery `nextIndex` reached 1,048,576 | The 65,536-index region is exhausted. Do not wrap, reset, or initialize another authority. |
| Persisted signature is invalid, envelope differs from the plan/committed journal, transaction hash differs, or output path contains different bytes | Preserve all artifacts and investigate corruption or wrong inputs. Do not overwrite or re-sign as a repair. |
| Submission identity or selected-block checks fail, a reorg is detected, or the broadcast result is unknown | Do not sign a replacement. Preserve evidence and reconcile the exact committed hash. |

## After recovery

Starting disaster recovery is a terminal event for the recovered vault. Every
reachable original vault and signing instance must already be fenced or archived
under the pre-sign control above. After approved asset movement and independent
destination/receipt verification:

1. confirm that every pre-sign fence remains active, mark the vault and
   recovered key epoch permanently retired, and investigate any original
   instance that was unreachable before signing;
2. the recovered vault must never sign again; prevent the recovery path from
   authorizing another transaction, even if the original service later appears
   healthy;
3. revoke operational access while retaining the minimum immutable audit and
   reconciliation evidence required by policy;
4. retain destination and receipt evidence independently; and
5. rotate any authority administration or transport credentials exposed during
   the incident.

If the customer environment has an approved `io-sign` archive operation, use it
before recovery signing when archival is the designated fencing control, or use
it as an additional retirement control under that product's approved runbook.
This repository does not contain an `io-sign` archive command, so this guide
does not invent one. Archiving never authorizes another signature and is
optional only when a separate pre-sign fence already prevents every reachable
original instance from signing.

## Platform security and backup guidance

The tool refuses unsafe journal/export paths and uses atomic durable updates.
The controls below supplement, rather than replace, encrypted offline media and
separate custody.

### macOS, Linux, and FreeBSD

- Journal and export directories must grant no group or other access. The tool
  creates them with mode `0700` and rejects an existing directory if any
  group/other bit is set.
- Journal, `.lock`, `.uncertain`, raw envelope, `.txhash`, and temporary files
  must grant no group or other access. The tool creates them with mode `0600`
  and rejects symlinks and non-regular files.
- Store offline copies on encrypted media. On macOS use an organization-managed
  FileVault/APFS-encrypted device; on Linux use an approved LUKS-encrypted
  device; on FreeBSD use approved GELI/ZFS native encryption. Preserve ownership
  and mode metadata, and verify them after every restore.
- Do not place live state on a network share, cloud-synchronized folder, or
  filesystem whose atomic rename and durability behavior has not been approved.
  The implementation syncs files and directories, but storage must honor those
  operations.

### Windows

- The tool creates state directories and files with a protected DACL containing
  one full-access ACE for the current user and makes that user the owner. It
  rejects an existing path with another owner, inherited/unprotected entries,
  or access for another principal.
- Use an organization-managed BitLocker-encrypted system and BitLocker-encrypted
  removable media. Preserve NTFS owner and DACL metadata. Do not restore through
  FAT/exFAT or an archive process that drops ACLs and then assume the copy is
  usable.
- Do not pre-create state in a broadly inherited directory. Let the tool create
  the private directory below an approved parent, or have an administrator
  establish and verify the exact owner-only protected DACL first.
- Windows updates use write-through replacement. Use storage that preserves
  those semantics; do not use an unapproved synchronized or remote folder.

On every platform, keep at least two encrypted offline copies in separate
physical failure domains. A backup is not current merely because its files are
readable: reconcile dynamic journal state to the noncopyable authority after a
restore and before any use.

## Customer checklist

### Before an incident

- [ ] One immutable epoch set covers at least three distinct logical slots and
  at least two distinct source files.
- [ ] The full authenticated PRAWNS manifest/package metadata, manifest hash,
  authority root, key ID, key epoch, and request/vault identity are inventoried.
- [ ] ML-KEM private keys and mobile mnemonics are offline and separated from
  holder backups.
- [ ] Exact reviewed recovery and qualification binaries, and the reviewed
  authority-client binary and compatible configuration, are retained with
  their versions/revisions, original archives, and SHA-256 checksums for every
  supported platform.
- [ ] One noncopyable authority is provisioned per key epoch; first-use,
  handover, backend recovery, and uncertain-write reconciliation procedures are
  tested.
- [ ] Authority administrator material is offline and separated from recovery
  backups and decrypt keys.
- [ ] Restore tests verify file checksums, platform ACLs/modes, and authority
  reconciliation without consuming a recovery index.

### Before signing

- [ ] Incident approval states that recovery permanently retires the vault.
- [ ] Every reachable original vault and signing instance is fenced from
  authorizing transactions before recovery signing; approved archival is
  complete when it is the designated fencing control, and evidence is retained.
- [ ] The reviewed recovery and authority-client binary checksums,
  configurations, and retained versions/revisions match.
- [ ] The selected backup request has three distinct slots, two source files,
  one vault, one key epoch, one manifest hash, and one authority root.
- [ ] The current journal exactly matches the authority anchor; no other writer
  lease, stale `.lock`, or `.uncertain` marker exists.
- [ ] Chain ID, genesis/network identity, factory, implementation, public key,
  recovered account, deployed state, nonce, gas, total fee budget, priority fee,
  destination, amounts, and token implementation were obtained independently.
- [ ] Every token is qualified to revert on failure. No false-return token is
  present.
- [ ] The exact plan bytes and checksum have approval, and the authority has an
  unused recovery index.

### Before submission

- [ ] Only the plan, raw envelope, `.txhash`, pinned spec, approved token
  qualification record, and reviewed submission binary moved to the separate
  submission host.
- [ ] Transport checksums match and `.txhash` retains its exact lowercase
  `0x`-hash-plus-newline format.
- [ ] Client version/revision, chain ID, genesis, selected block, account,
  verifier, payer, factory/account-implementation code, and expected account
  runtime all match independent pinned values.
- [ ] Immediately before submission, an independent source confirms the current
  frame-account nonce exactly matches the approved plan. If it changed,
  submission stops and stale bytes are not broadcast; any continued recovery
  uses a fresh approved plan, export path, and index.
- [ ] Immediately before submission, every token's resolved implementation,
  proxy and implementation code hashes as applicable, and version match the
  independently qualified values. Any change stops submission.
- [ ] The Authorization value is inherited from approved secret injection or an
  approved protected-file-descriptor/no-echo-prompt wrapper; it is absent from
  URLs, files, process arguments, command history, repositories, and evidence.
- [ ] Operators understand that `pqqualify` does not query nonce and verifies
  token balances only; it does not pin token implementation, code, or version.
- [ ] Unknown-result handling preserves the exact hash and forbids replacement
  signing.

### After submission

- [ ] The exact committed transaction hash and receipt were reconciled.
- [ ] Frame status/rollback, balances, token movement, payer, gas, and total fee
  were independently reviewed where the approved harness provides them.
- [ ] The destination holds the expected assets and the vault/key epoch is
  finalized as permanently retired while every pre-sign fence remains active.
- [ ] The old vault and all old signing instances remain prevented from signing;
  optional additional `io-sign` archival followed its separate approved
  runbook.
- [ ] Plans, journals, committed envelopes, hashes, receipts, evidence, client
  logs, and approvals are retained under separate, access-controlled custody.

## Troubleshooting

### “PRAWNS recovery requires at least two distinct backup files”

Supply another independent source from the same request and epoch. Two copies of
one file do not count. Multiple entries from one Virtual Signer bundle share one
source identity, so add a second bundle or supported direct source.

### “PRAWNS recovery set has fewer than three distinct slots”

Restore enough authenticated holder packages to cover three different logical
slots. Do not duplicate a package or combine requests, manifests, authority
roots, or key epochs.

### The current request is ambiguous

Reconcile the request chain and bundle/mobile metadata with the retained
inventory. Use `-request-id <approved-request-id>` only after that review. The
flag selects a request; it does not make mixed or stale packages safe.

### First use asks for authority-root evidence

Confirm that this really is the first use and that neither provider anchor nor
journal exists. Then pass the provider-issued file with
`-pq-first-use-evidence`. If an anchor already exists or the journal was lost,
stop and use authority recovery/reconciliation instead.

### The journal is stale, cloned, rolled back, missing, or from another epoch

Do not edit it and do not initialize a new authority. Compare the provider's
current generation, sequence, next index, head, and journal digest through the
approved reconciliation procedure. A machine move requires authenticated
`-pq-handover-evidence` and predecessor fencing.

### A `.lock` file remains

Assume another writer or a crashed writer until the authority proves otherwise.
Remove the stale lock only as one recorded step in the provider reconciliation
procedure. Lock removal alone never makes the journal current.

### A `.uncertain` marker remains

The external compare-and-set may have succeeded even when its acknowledgement
was lost. Preserve the marker and have the provider compare its `expected`,
`next`, and prospective `journal` values to the current anchor and local
journal. Do not delete the marker or rerun from a guessed state.

### The signer failed after reservation

The reserved index remains spent. Reconcile authority and journal state. A later
approved signing attempt uses a fresh index; never roll the journal back to
reuse the old one.

### The export is missing or partial

If the journal contains the committed signed record and all exact re-export
conditions hold, rerun the same plan and current authority/journal. The tool
recreates the byte-identical envelope and hash without a signer call. If the
journal has only a reservation and no committed envelope, that reservation is
spent and cannot be re-exported.

### “export target already exists with different content”

Stop. Do not overwrite it. Compare inventories and identify whether the path
belongs to another plan or attempt. A changed action needs a new approved export
path and a fresh index.

### The token returns `false` instead of reverting

The token is unsupported. Do not set `tokenSemantics` to
`revert-on-failure`. Remove it from this recovery plan and use a separately
approved recovery mechanism.

### The signature, envelope, or `.txhash` fails validation

Preserve all copies and checksums. Confirm the exact plan, public key, raw binary
file, hash sidecar, journal, and tool revision. Do not repair the bytes, replace
the sidecar, overwrite the export, or sign again.

### Broadcast or receipt outcome is unknown

Preserve the `submission-unknown` evidence and client logs, then reconcile the
committed `.txhash` with the controlled client and chain. If bytes must be
recovered, use exact re-export only. Do not change nonce or fees and do not
create a replacement signature solely to retry.
