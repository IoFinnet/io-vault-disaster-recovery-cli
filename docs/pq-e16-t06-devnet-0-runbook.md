# PQ-E16-T06 devnet-0 qualification runbook

This runbook qualifies a previously persisted T05 signed type-`0x06` envelope on an approved, controlled devnet-0 client. Run it on a separate submission host. Do not copy PRAWNS shares, ML-KEM private keys, the T05 journal, signer access, or authority access to that host.

The `pqqualify` binary has no signer or authority command. It accepts only public transaction artifacts, pinned network identities, an RPC endpoint, and an evidence output path.

## Approval and isolation

Before each run:

1. Obtain written approval for the controlled client, RPC endpoint, scenario, funded devnet account, destination, amounts, token, selected block, and one-time envelope. Configure the controlled client so the qualified transaction is the only transaction in the direct child of the selected block.
2. Confirm the target is devnet-0. Never point this command at a persistent or production network.
3. Use a submission host separate from the T05 signing host. Copy only:
   - the exact approved T05 plan JSON;
   - the exact signed envelope;
   - its T05-generated `.txhash` sibling;
   - a completed qualification spec;
   - the approved token-qualification record containing each expected
     implementation, code hash, and version; and
   - the reviewed `pqqualify` binary.
4. Keep RPC authorization in an environment variable inherited through an
   approved parent-process secret injector, or use an approved wrapper that
   reads a protected file descriptor or no-echo prompt and sets only the child
   process environment. Do not type or paste the bearer token into an `export`
   command, URL, process argument, spec, evidence, shell history, or repository.
5. Use a new private evidence directory and one output filename per attempt. The command refuses to overwrite evidence. It enforces owner-only Unix permissions or a protected owner-only Windows ACL on the directory and file.

No funded key is needed or accepted. Funding belongs to the controlled devnet account identified by the already signed envelope.

## Build

From the reviewed source revision:

```sh
go build -trimpath -o ./bin/pqqualify ./cmd/pqqualify
```

Record and independently verify the binary checksum. The generated evidence also records the executable SHA-256, Go runtime, OS/architecture, and embedded VCS revision when the Go build contains it.

## Prepare the pinned spec

Create a strict JSON file with exactly these fields:

```json
{
  "schemaVersion": 1,
  "network": "devnet-0",
  "scenario": "success",
  "chainId": "0x29d103d8",
  "genesisHash": "0x0000000000000000000000000000000000000000000000000000000000000000",
  "selectedBlockNumber": "0x0",
  "selectedBlockHash": "0x0000000000000000000000000000000000000000000000000000000000000000",
  "clientVersion": "REPLACE_WITH_EXACT_web3_clientVersion",
  "clientRevision": "REPLACE_WITH_REVISION_SUBSTRING",
  "verifier": "0x0000000000000000000000000000000000000000",
  "account": "0x0000000000000000000000000000000000000000",
  "expectedPayer": "0x0000000000000000000000000000000000000000",
  "factoryCodeHash": "0x0000000000000000000000000000000000000000000000000000000000000000",
  "implementationCodeHash": "0x0000000000000000000000000000000000000000000000000000000000000000",
  "accountRuntimeCodeHash": "0x0000000000000000000000000000000000000000000000000000000000000000"
}
```

Replace every example value. Use a fixed block number and hash, never `latest`. Obtain the exact client version/revision, chain ID, genesis hash, selected block hash, and deployed code hashes through the approved control-plane process, not from the untrusted submission request. The account and verifier must equal the frame account derived by T05. The expected payer must be that same account.

`factoryCodeHash` and `implementationCodeHash` are Keccak-256 hashes of `eth_getCode` bytes at the selected block. `accountRuntimeCodeHash` is the Keccak-256 hash of the expected account runtime. The harness independently derives that account runtime from the T05 implementation address and PQ public key. A deployed account must match it byte for byte. An undeployed account must have empty pre-state code and the exact derived runtime after inclusion.

Allowed scenarios are:

- `success`
- `last-transfer-reverts`
- `first-transfer-reverts`

Each envelope must contain at least two transfers. A success run must include native coin and a qualified ERC-20. Use a fresh approved T05 plan and nonce for each scenario.

Immediately before execution, use an independent trusted process to re-read the
frame-account nonce and compare it with the exact nonce in the approved T05
plan. Also re-read every token's resolved implementation, proxy and
implementation code hashes as applicable, and version, and compare them with
the independently qualified values. If the nonce changed, stop and do not
broadcast the stale envelope. Reconcile chain and asset state, then, if the run
remains authorized, create and approve a fresh T05 plan and sign it with a fresh
export path and recovery index. If any token identity changed, stop and do not
submit until the token has been independently requalified and the required
approval has been obtained.

`pqqualify` does not query the frame-account nonce. For tokens, it calls
`balanceOf` to verify balances and transfer deltas; it does not pin token
implementations, code hashes, or versions. These checks are an external final
gate and must finish immediately before the one submission call.

## Execute once

Use HTTPS. Plain HTTP requires `-allow-http` and approval for an isolated network.

```sh
# Prerequisite only; this comment is a placeholder, not an assignment:
# PQ_DEVNET_RPC_AUTHORIZATION=<inherited from approved secret injection>
mkdir -m 700 ./qualification-evidence

./bin/pqqualify \
  -rpc-url 'https://REPLACE_WITH_CONTROLLED_RPC' \
  -rpc-authorization-env PQ_DEVNET_RPC_AUTHORIZATION \
  -spec ./approved/devnet-0-success-spec.json \
  -plan ./t05/success-plan.json \
  -envelope ./t05/success.raw \
  -txhash ./t05/success.raw.txhash \
  -evidence ./qualification-evidence/success-attempt-001.json
```

The placeholder above is not an executable assignment. The named environment
variable must already contain the exact Authorization header value before this
shell or approved wrapper starts `pqqualify`.

The command verifies the local plan, envelope, exact T05 hash-sidecar format, PRAWNS signature, client version/revision, chain ID, genesis, selected block, factory code, account-implementation code, and account runtime before calling `eth_sendRawTransaction`. It does not perform the independent nonce or token-code checks above. Factory, account-implementation, and account-runtime code reads, plus native-balance and token-balance reads, use EIP-1898 block-hash selectors with `requireCanonical: true`; block-number and block-hash responses must resolve to the same block metadata. It re-reads the selected block immediately before submission to detect a reorg. After inclusion, it requires the receipt block to be the direct child of the selected block and to contain only the qualified transaction, so unrelated block activity cannot masquerade as a transfer delta. It calculates the total transaction fee with checked uint256 multiplication of `gasUsed * effectiveGasPrice`, rejects multiplication overflow, and rejects a total fee above the `max_fee` budget committed in the signed T05 envelope.

The RPC client has per-call timeouts, a 4 MiB response limit, a 256 KiB request limit, no redirects, no proxy-environment use, no decompression, and no automatic retries. The evidence never records the RPC URL or Authorization header.

## Acceptance review

Review the generated JSON rather than terminal output.

For `success`:

- every SENDER frame status is `0x1`;
- destination native increase equals the approved native amount;
- source and destination token deltas equal the approved ERC-20 amount;
- source native decrease equals native amount plus the separately calculated payer fee;
- fee equals `gasUsed * effectiveGasPrice`;
- fee multiplication fits uint256 and the total fee does not exceed the signed frame `max_fee` transaction budget.

For `last-transfer-reverts`:

- earlier SENDER frames may retain status `0x1`;
- the last SENDER frame has status `0x0`;
- all SENDER-frame logs are empty because the atomic group was rolled back;
- every rolled-back SENDER frame reports `stateGasUsed` as `0x0`;
- native and token transfer deltas are zero;
- only the payer fee changes the source native balance.

For `first-transfer-reverts`:

- the first SENDER frame has status `0x0`;
- every later SENDER frame has status `0x2` (skipped);
- all SENDER-frame logs are empty;
- the rolled-back failed frame and every skipped SENDER frame report `stateGasUsed` as `0x0`;
- native and token transfer deltas are zero;
- only the payer fee changes the source native balance.

T05 only supports tokens independently qualified to revert on failure. A `returns-bool` declaration is rejected while parsing the T05 plan, before any RPC call here and before reservation/signing in T05. This task does not add a checked token wrapper.

The frame status and atomic rollback checks follow the draft [EIP-8141 receipt and atomic-batch semantics](https://eips.ethereum.org/EIPS/eip-8141). The protocol source states that skipped frames use status `2`, while earlier executed frames retain their execution status after group rollback but lose rolled-back logs and state-gas effects. Content was rephrased for compliance with licensing restrictions.

## Unknown submission outcome

If the command reports `submission-unknown`, preserve the evidence, raw envelope, hash, selected-block metadata, and client logs. Do not re-sign, change the T05 journal, or blindly rerun submission. Reconcile the committed transaction hash with the controlled client first. Record the outcome as a new operational attachment without editing the original evidence.

## Evidence status

Update [`pq-e16-t06-evidence-template.json`](pq-e16-t06-evidence-template.json) with the immutable evidence file hashes and approvals. Keep every persistent-network field pending. Persistent-network qualification remains blocked by **Q-33** and is outside this task.
