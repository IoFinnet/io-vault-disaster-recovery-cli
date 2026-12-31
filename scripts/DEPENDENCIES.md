# Script dependencies

The SOL and XRP tools in this directory handle a raw private key, so their dependencies are kept few, pinned and reviewed.

## How they are pinned

- `package.json` lists every direct dependency at an exact version (no `^` or `~`). `package-lock.json` pins the whole tree with integrity hashes.
- Install with `npm ci --ignore-scripts --loglevel=warn`. It installs exactly what the lockfile says and fails if `package.json` and the lockfile disagree.
- Each tool has an `.npmrc` with `save-exact=true` (new dependencies are saved exactly), `ignore-scripts=true` (no install scripts from dependencies), `engine-strict=true` (refuse an unsupported Node.js) and `loglevel=silent` (npm does not print the `npm start` command line, which can hold an API key in `--rpc-url`; add `--loglevel=warn` to see npm's own errors).
- Node.js 22 or later is required (`engines.node`). CI runs on Node.js 22.
- `overrides` force transitive versions that the direct dependencies would otherwise resolve to an older, vulnerable release.

## solana-tool

| Package | Version | Why |
| --- | --- | --- |
| `@solana/web3.js` | 1.98.4 | Builds and serializes the transfer, checks the signature, talks to the RPC node. Published by the Solana maintainers. |
| `@noble/ed25519` | 2.2.3 | Ed25519 point arithmetic: computes the public key and `R` from the scalar. Audited, no dependencies. |
| `@noble/curves` | 1.8.1 | Byte and big-integer helpers used by the signing code (`bytesToNumberBE` and similar). Same author as `@noble/ed25519`. |
| `readline-sync` | 1.4.10 | Interactive prompts, including the hidden key prompt. No dependencies. |
| `ws` (override) | 8.23.4 | Transitive, via `@solana/web3.js`. Forced to the first release that fixes GHSA-37g9-w4hg-h9qr, GHSA-rx28-c24h-x234, GHSA-w7p6-25gg-jppr, GHSA-8862-65x6-997w and GHSA-25qv-j4h4-x525. |
| `uuid` (override) | 11.1.1 | Transitive, via `jayson` and `rpc-websockets` (both from `@solana/web3.js`), which pin `uuid` 8.x. Forced to a release that fixes GHSA-w5hq-g745-h8pq (moderate). Those packages only call `v1` and `v4`, which `uuid` 11 still exports through its CommonJS build. |
| `esbuild` (override) | 0.28.1 | Transitive, via `tsx`. Kept at a release without known advisories. |

Development only: `typescript` 5.7.3 (type check), `tsx` 4.19.3 (runs the TypeScript directly, also used by `npm start`), `@types/node` 20.17.19, `@types/readline-sync` 1.4.8.

## xrpl-tool

| Package | Version | Why |
| --- | --- | --- |
| `xrpl` | 4.0.0 | Builds, encodes and hashes the payment, checks the signature, talks to the XRPL node. Published by Ripple. |
| `@noble/ed25519` | 2.1.0 | Ed25519 point arithmetic, as above. |
| `@noble/curves` | 1.7.0 | Byte and big-integer helpers used by the signing code. Was used without being declared; now a direct dependency. |
| `readline-sync` | 1.4.10 | Interactive prompts, including the hidden key prompt. |
| `ws` (override) | 8.23.4 | Transitive, via `xrpl`. Forced to the first release that fixes GHSA-37g9-w4hg-h9qr, GHSA-rx28-c24h-x234, GHSA-w7p6-25gg-jppr, GHSA-8862-65x6-997w and GHSA-25qv-j4h4-x525. |
| `esbuild` (override) | 0.28.1 | Transitive, via `tsx`. |

Development only: `typescript` 5.7.3, `tsx` 4.19.3, `@types/node` 22.10.2.

`@noble/hashes` was removed from both tools: it only set a SHA-512 hook for synchronous `@noble/ed25519` calls that the tools never make. The signing code hashes with Node's built-in Web Crypto.

## Known advisories

`npm audit` reports no vulnerabilities for either tool.

## How updates are reviewed

- Dependabot opens one grouped pull request per tool per week, and waits a few days after a release before proposing it.
- CI (`Scripts` workflow) runs `npm ci --ignore-scripts`, the type check, the tests and `npm audit --audit-level=high --omit=dev` for both tools. The tests include known-answer tests that sign with a synthetic key and check the result against independent Ed25519 implementations, so a dependency that changes the signed bytes fails the build.
- A reviewer checks the lockfile diff: new packages, changed maintainers or `resolved` hosts other than `registry.npmjs.org`, and new install scripts.
- To update by hand: change the exact version in `package.json`, run `npm install --package-lock-only --ignore-scripts --loglevel=warn`, then `npm ci --ignore-scripts --loglevel=warn && npm run typecheck && npm test`.
