# Threat model and security requirements for the recovery tool

- **Status:** Draft, pending review (see [Review](#11-review))
- **Ticket:** BONY-3612 (epic BONY-3611)
- **Applies to:** the recovery CLI (including its `-web` browser mode until it is retired, D3) and
  the planned desktop app described in [ADR 0001](../adr/0001-desktop-runtime.md): an Electron
  shell with the Go recovery pipeline as a sidecar.
- **Code read for this version:** `master` at `eba9173`.

## 1. Purpose and scope

The recovery tool rebuilds the private keys of an io.vault from backup files, without io.finnet's
servers. Whoever runs it ends up holding every key of the vault. This document says what we
protect, from whom, what we assume, and which requirements every ticket of the epic is checked
against.

It covers:

- the CLI and its `-web` localhost mode, until the desktop app replaces it (D3);
- the desktop app: Electron main process, UI renderer(s), preload scripts and IPC, the Go sidecar
  and its stdin/stdout protocol;
- the Go recovery pipeline and its parsers;
- input files: `.dr` files, JSON backups, ZIP archives and Virtual Signer bundles with
  `manifest.json`, ML-KEM-768 private key PEM files, HD address CSV files;
- outputs: shown keys, the clipboard, exported files (wallet V3 JSON, HD CSV), temporary files,
  the Electron/Chromium profile directory, crash dumps;
- OS isolation on each desktop platform and the installers that set it up;
- build and release: GitHub Actions, the Go toolchain and modules, npm (Electron, Electron build
  tooling, UI dependencies), signing keys, provenance;
- the second-stage chain scripts in `scripts/`, which run on a different, online machine.

The requirements reduce risk. None of them, alone or together, makes the tool or a recovery
"secure" in an absolute sense; section 9 lists what remains.

## 2. System overview

```text
  build and release (GitHub Actions, Go modules, npm, Electron, signing keys)
  ================================== B7 ======================================
                                     | signed packages, checksums, provenance
                                     v
  user's recovery machine (offline by procedure; app isolated by the OS)
  +--------------------------------------------------------------------------+
  |  OS isolation boundary B1 (macOS App Sandbox / Linux netns jail +         |
  |  AppArmor / Windows AppContainer)                                         |
  |                                                                           |
  |   +--------------------+  B2: contextBridge  +-------------------------+  |
  |   | UI renderer        |<------------------->| Electron main process   |  |
  |   | (web UI, npm deps) |   typed IPC only    | (window, dialogs, relay)|  |
  |   +--------------------+                     +-----------+-------------+  |
  |   +--------------------+  B2                             | B3: stdin/     |
  |   | reveal, input views|<--------------------------------+     stdout     |
  |   | (no third-party JS)|                                 v                |
  |   +--------------------+                     +-------------------------+  |
  |                                              | Go sidecar: recovery    |  |
  |                                              | pipeline, parsers, keys |  |
  |                                              +-----------+-------------+  |
  |                                                          | B4             |
  +----------------------------------------------------------|---------------+
          B5: clipboard, exports, temp files, profile dir,   v
          crash dumps, swap, other local processes      input files (.dr, JSON,
                                                         ZIP, PEM, CSV, manifest)
                                                         B6: untrusted content

  CLI (Go, one process, no OS jail of its own; optional -web localhost server)

  second stage, other machine, online:  scripts/solana-tool, scripts/xrpl-tool  (B8)
```

### Trust boundaries

| ID | Boundary | Crossing it |
|---|---|---|
| B1 | OS isolation around the whole app process tree | network traffic, process spawning, files outside the sandbox |
| B2 | Renderer(s) to main process | IPC messages through the preload `contextBridge` |
| B3 | Main process to Go sidecar | framed messages on stdin/stdout, nothing else |
| B4 | Sidecar to input files | bytes of untrusted files the user selected |
| B5 | App to the rest of the user session | clipboard, exported files, temp files, profile dir, memory, crash dumps, other processes of the same user |
| B6 | Backup content to the pipeline | the decrypted payload and the unauthenticated metadata around it |
| B7 | Source to shipped package | CI, toolchains, dependencies, signing |
| B8 | Recovery machine to second-stage machine | the user moves a revealed key to an online machine |

### What the code does today (`master`)

- The CLI decrypts legacy JSON backups with AES-256-GCM under a key derived from the mnemonics,
  then checks a SHA-512 of the plaintext. It decrypts `.dr` files with ML-KEM-768 decapsulation
  followed by AES-256-GCM.
- `.dr` envelope fields (`vaultId`, `requestId`, `formatVersion`, `kemSuite`, ...) and the bundle
  `manifest.json` are not authenticated. The pipeline takes the vault ID and threshold from the
  decrypted payload; a manifest hash mismatch produces a warning and does not drop the file.
- After reconstruction the tool derives the public key from the recovered ECDSA and EdDSA keys and
  compares it with the public key recorded in the shares; a mismatch stops the recovery.
- The browser UI starts with `-web`, or by choosing it in the menu the CLI shows when started with
  no arguments. Its server listens on `127.0.0.1` only. Every response carries a CSP
  (`default-src 'self'`, scripts from the server only) and headers that forbid framing. A POST
  whose `Origin` header names another origin is rejected, and so is an OPTIONS request without an
  allowed `Origin`; a POST with no `Origin` header is accepted. The server does not check the
  `Host` header. Any local process can therefore call the API (R15). The browser UI is retired
  when the desktop app ships ([D3](#10-decisions)).

The desktop app does not exist on `master` yet. Its isolation, hardening and tamper checks were
measured in the ADR 0001 spike; the requirements below assume those mechanisms ship as tested.

## 3. Assets

| Asset | Where it lives | Why it matters |
|---|---|---|
| Mnemonics (legacy backups) | typed by the user; CLI memory; desktop input view (D1) | decrypt JSON backups |
| ML-KEM-768 private keys (PEM) | file on disk, sidecar memory | decrypt `.dr` files |
| Decrypted shares | sidecar memory | a threshold of them gives the vault keys |
| Reconstructed private keys (ECDSA, EdDSA, HD children) | sidecar memory; reveal view; clipboard; exports | full control of the vault's funds |
| Export password (wallet V3) | typed or passed by the user | protects the exported keystore |
| Release signing keys (Apple, Windows, Linux packages, provenance identity) | signing service / CI | let anyone ship a build users will trust |
| Release artifacts, checksums, provenance | GitHub releases | what users install |
| Recovery result public data (vault ID, public keys, addresses) | everywhere | lower sensitivity; xpubs reveal balances and history |

## 4. Trust assumptions

1. The recovery machine runs an OS that is not compromised: no kernel malware, no malicious
   administrator, OS updates as the vendor ships them.
2. The machine and the room are physically secure during recovery: nobody watches the screen,
   films it, or takes the machine away mid-run.
3. The user follows the runbook (BONY-3626): verifies the download, uses an offline machine where
   possible, disposes of exports.
4. The OS isolation primitives (App Sandbox, Linux namespaces and AppArmor, Windows
   AppContainer) do what their vendors document.
5. Go's standard library cryptography (`crypto/mlkem`, `crypto/aes`, `crypto/cipher`) and the
   threshold library used for reconstruction are correct.
6. GitHub, Apple notarization and Sigstore operate as documented; their compromise is out of our
   control (see residual risks).
7. The backups were produced by io.finnet software; the tool does not defend the vault before the
   backups were made.

## 5. Out of scope

- A compromised administrator or root account on the recovery machine.
- Physical memory capture (cold boot, DMA, hardware implants), electromagnetic or acoustic side
  channels.
- Kernel or firmware malware, compromised hypervisor.
- Coercion of the user.
- Security of the vault and backups before recovery (key generation, backup storage, the Virtual
  Signer itself).
- Security of the wallets, nodes or RPC providers the user picks after recovery.

## 6. Attackers

| # | Attacker | Capability | Entry point | Impact if unmitigated |
|---|---|---|---|---|
| A1 | Malicious or tampered backup file | crafted `.dr`/JSON/ZIP/PEM/CSV/manifest; can be decryptable if the attacker holds the ML-KEM public key | B4, B6 | parser crash or resource exhaustion; misleading UI text; a forged share set that recovers an attacker's key; script injection into the UI |
| A2 | Compromised npm package (incl. a compromised component-library or design-system release) | arbitrary code at build time (install scripts, bundler plugins) or in the shipped bundle | B7, then B2 | secrets read in a renderer or main process; isolation weakened in a later release |
| A3 | Compromised Go module | arbitrary code in the sidecar and CLI | B7 | direct access to every secret |
| A4 | Compromised CI runner or GitHub Action | changes artifacts, steals tokens, signs malicious builds | B7 | malicious release with valid signatures and provenance |
| A5 | Stolen signing key | signs any binary as io.finnet | B7 | counterfeit release trusted by the OS |
| A6 | Malicious Electron release | Chromium/Node/Electron code we ship | B7 | as A2, in the most privileged process |
| A7 | Malicious local process, same user | starts the app with switches or env vars; reads process memory where the OS allows; reads clipboard, files, temp dirs; listens on D-Bus, unix sockets, named pipes; edits user-writable files | B5, B1 | secrets read from memory or leftovers; secrets carried out through local channels while the app's network is blocked |
| A8 | Tampered install directory (Linux) | changes `app.asar` or other shipped files; Linux Electron has no embedded asar integrity check | B7/B5 | modified code runs inside the isolation with access to secrets |
| A9 | Counterfeit build | user tricked into downloading a look-alike tool | outside our systems | all secrets |
| A10 | Network attacker, user on a networked machine | reachable if any process of the tool has network access; CLI has no jail | B1 | secrets sent out; for `-web`, local web pages or processes talk to the localhost server |
| A11 | Attacker on the second-stage machine | malware on the online machine or a hostile RPC endpoint | B8 | key theft; a misleading transaction view |

## 7. Threats per boundary

Each row names the requirements in section 8 that answer it.

### B1: OS isolation

| Threat | STRIDE | Requirements |
|---|---|---|
| Isolation not in place (user namespaces disabled, installer step skipped, rule missing) and the app runs anyway | E, I | SR-1, SR-2, SR-3 |
| A process the isolation does not cover (helper, sidecar, a child spawned later) reaches the network | I | SR-2, SR-7, SR-9 |
| A debug or test switch, env var or build flag turns isolation off in a release build | E | SR-3, SR-10, SR-11 |
| The recovery flow refuses to run under a verified jail and pushes the user to a "recover anyway" override | E | SR-4 |
| A listener (debug port, localhost server) lets a local process drive the app | E, I | SR-5 |
| Telemetry, update checks, crash upload or external links leak data or open a path out | I | SR-6 |

### B2: Renderer, preload and IPC

| Threat | STRIDE | Requirements |
|---|---|---|
| Third-party code in the UI renderer reads a mnemonic, share or key | I | SR-19, SR-20, SR-21 |
| A compromised renderer calls a generic IPC channel (file, shell, URL, eval) | E | SR-14, SR-12 |
| Untrusted file content is rendered as HTML and runs as script | T, E | SR-15, SR-12 |
| Navigation, `window.open`, downloads or permission prompts load remote or attacker content | E | SR-13 |
| DevTools or a debugger attached to a release build | I | SR-11 |

### B3: Main process and sidecar

| Threat | STRIDE | Requirements |
|---|---|---|
| A malformed or oversized message crashes or confuses the sidecar | D, T | SR-16, SR-29 |
| The main process (or code running in it) asks for operations out of order, e.g. reveal without a recovery, or for another vault | E | SR-17 |
| The sidecar keeps running with secrets after the app closes | I | SR-18 |
| Secrets cross stdio towards the main process when they are not being revealed or exported | I | SR-19 |

### B4 and B6: Input files and their content

| Threat | STRIDE | Requirements |
|---|---|---|
| ZIP bomb, huge file, deep JSON, oversize fields exhaust memory or disk | D | SR-29 |
| Parser bug on crafted input | T, E | SR-29, SR-33 |
| Unauthenticated metadata (manifest, `.dr` envelope) steers which shares or reshare are used | T | SR-30 |
| A forged but decryptable share set (anyone holding the ML-KEM public key can encrypt a `.dr` file) yields a key that is not the vault's, and the user trusts it | S, T | SR-31, SR-32 |
| Shares from different reshares or vaults are mixed | T | SR-30, SR-31 |
| Recovery gives a different key on CLI and desktop | T | SR-33 |

### B5: Local session

| Threat | STRIDE | Requirements |
|---|---|---|
| Secrets left in temp files, the Chromium profile, caches or crash dumps | I | SR-26, SR-27, SR-22 |
| Exports readable by other users or overwritten | I, T | SR-25 |
| Renderer chooses an arbitrary path to read or write | E | SR-24 |
| Secrets passed on the command line or in env vars (visible in process lists, shell history) | I | SR-28, SR-43 |
| Same-user process reads sidecar memory or a core dump | I | SR-22 (partly; see R3) |
| Clipboard history or sync keeps a copied key | I | SR-23 (partly; see R10) |
| Compromised code passes secrets to a local accomplice through files, clipboard, D-Bus, unix sockets or named pipes | I | SR-24, SR-27, SR-8, SR-9 (partly; see R4) |
| Debug switches or env vars (`ELECTRON_RUN_AS_NODE`, `NODE_OPTIONS`, `--inspect`, `--remote-debugging-port`) used to run code in the app | E | SR-10, SR-11 |
| `-web` mode: another local process or a local web page calls the localhost API | E, I | SR-34 (partly; see R15) |

### B7: Build and release

| Threat | STRIDE | Requirements |
|---|---|---|
| A dependency changes `app.asar` at build time | T | SR-35, SR-36 |
| A dependency is malicious in its pinned version | T | SR-36, SR-37, SR-46 |
| Go toolchain or module substitution | T | SR-37 |
| CI runner, action or token compromise | T, E | SR-38 |
| Shipped package differs from the reviewed source | T | SR-35, SR-39 |
| Signing key theft or misuse | S | SR-40 |
| Counterfeit build | S | SR-40, SR-41 |
| `app.asar` edited after install (macOS, Windows) | T | SR-10 |
| Install directory edited after install (Linux) | T | SR-8 |
| Electron security fixes not shipped, or a new Electron silently weakens isolation | T, E | SR-42, SR-44 |

### B8: Second stage

| Threat | STRIDE | Requirements |
|---|---|---|
| Key exposed through argv, env, shell history or logs on the online machine | I | SR-43 |
| Script sends a transaction the user did not intend, or to a hostile endpoint | T | SR-43 |
| Script dependencies compromised | T | SR-43 |
| Key present on an online machine at all | I | accepted, R9 |

## 8. Security requirements

Verification methods: **test** (unit/integration test in the repo, runs in CI), **evidence** (CI
evidence job on the packaged app per supported platform, BONY-3624), **review** (code or design
review against this requirement), **audit** (independent audit, BONY-3625). Every requirement maps
to at least one ticket; a requirement whose work is split names one ticket per part.

"Release build" means a build produced by the release pipeline for users, as opposed to a test
build from CI.

### Isolation and fail-closed start

| ID | Requirement | Mitigates | Ticket | Verification |
|---|---|---|---|---|
| SR-1 | The desktop app verifies OS network isolation of its whole process tree (main, every helper, sidecar) before any window opens and before any secret is accepted. If the check fails it exits with code 3 and shows no window. | A10, A7 | BONY-3616, BONY-3592 | evidence (control run without isolation exits 3 on every platform) |
| SR-2 | Isolation covers IPv4 and IPv6, TCP and UDP, and name resolution, for processes started at launch and any started later. The check probes these, waiting for a reply where a send can be dropped silently. | A10, A2 | BONY-3616 | evidence (isolated probes fail; baseline proves the probes can succeed) |
| SR-3 | No env var, command-line switch or configuration file can skip or weaken the isolation check in a release build. Test-only switches are compiled out of release builds, and CI checks the release binaries for their absence. | A7 | BONY-3616 | test, evidence |
| SR-4 | The recovery flow accepts a verified jail in place of "network interfaces are down". The desktop app has no "recover anyway" override. | A10 | BONY-3616, BONY-3316 | test |
| SR-5 | No process of the desktop app opens a TCP or UDP listener; there is no localhost server and no debug port. | A7, A10 | BONY-3592, BONY-3624 | evidence (TCP and UDP listener check for every process, every platform) |
| SR-6 | The app sends no telemetry, makes no update check, uploads no crash reports, loads no remote content and opens no external URL or program (`shell.openExternal` and equivalents unused). Help is bundled. | A2, A10 | BONY-3616, BONY-3617 | review, test (bundle scan) |
| SR-7 | Windows: the app and every executable it ships or starts run in an AppContainer with no network capability (D2), set up by the installer. The isolation check (SR-1, SR-2) covers it at start. AppContainer was not tested in the ADR 0001 spike; if the evidence job cannot confirm the block, D2 is reopened. | A2, A10 | BONY-3616 (check), BONY-4402 (installer) | evidence |
| SR-8 | Linux: the app is installed from a root-installed package that ships AppArmor profiles for Electron and the jail launcher. The install directory and everything in it are owned by root and not writable by other users; at start the app refuses to run (exit 3) if any shipped file is writable by the invoking user. | A8, A7 | BONY-4402 (package, profiles, ownership), BONY-3616 (start check) | test, evidence (package installs root-owned; the app exits 3 when a shipped file is made user-writable) |
| SR-9 | macOS: Mac App Store (`mas`) build with the App Sandbox on every binary, helpers and sidecar included (`app-sandbox` + `inherit`), and no network entitlement on any binary. CI reads the entitlements of every nested binary in the signed package. | A10, A2 | BONY-3616, BONY-63 | evidence |

### Electron hardening

| ID | Requirement | Mitigates | Ticket | Verification |
|---|---|---|---|---|
| SR-10 | Fuses: `RunAsNode`, `EnableNodeOptionsEnvironmentVariable` and `EnableNodeCliInspectArguments` off; `OnlyLoadAppFromAsar` and `EnableEmbeddedAsarIntegrityValidation` on. CI reads the fuses from the packaged app and runs the tamper checks: on macOS and Windows the app refuses an archive edited in place; on all three platforms it refuses an archive replaced by an `app` folder. Linux Electron has no embedded asar integrity check, so an archive edited in place runs there (ADR 0001); on Linux the control is the root-owned install and its start check (SR-8). | A7, A8 | BONY-3617 | evidence |
| SR-11 | The main process refuses to start with `--remote-debugging-*`, `--inspect*` or other debugging switches. DevTools and "Inspect element" are unavailable in release builds. | A7 | BONY-3617 | evidence (debug-switch checks), test |
| SR-12 | Every window uses `contextIsolation`, `sandbox`, no `nodeIntegration`, no `webviewTag`, loads content only from the packaged archive, and has a CSP with `default-src 'none'`, scripts only from the package, no `unsafe-eval` or inline scripts, and `connect-src 'none'`. | A1, A2 | BONY-3617 | test, review |
| SR-13 | Navigation, redirects, `window.open`, downloads, external protocols and all permission requests (camera, clipboard read, notifications, ...) are denied by handlers in the main process. | A1, A2 | BONY-3617 | test |
| SR-14 | Each preload script exposes a fixed list of typed operations that map one-to-one to sidecar operations. There is no generic channel for files, paths, shell, URLs or code. The main process forwards these operations and adds nothing secret. | A2 | BONY-3617 | review, test |
| SR-15 | Text from input files (vault names, IDs, warnings, errors) is shown as text and never parsed as HTML. | A1 | BONY-3617 | test |

### Sidecar and its protocol

| ID | Requirement | Mitigates | Ticket | Verification |
|---|---|---|---|---|
| SR-16 | The sidecar talks to the main process only over stdin and stdout, with a written, versioned protocol: message framing, a maximum message size, a closed set of operations and error codes. Anything else is rejected. | A2, A1 | BONY-4401 | test, fuzzing (BONY-3620) |
| SR-17 | The sidecar checks every request on its own: types, sizes, enum values, session state and order (for example, no reveal before a successful recovery of that vault). It does not rely on the UI for any check. | A2 | BONY-4401 (protocol checks), BONY-3615 (session state and order) | test |
| SR-18 | The sidecar exits and clears its secrets when stdin closes or the main process ends; it is never left running on its own. | A7 | BONY-4401 | test, evidence |

### Key handling

| ID | Requirement | Mitigates | Ticket | Verification |
|---|---|---|---|---|
| SR-19 | Mnemonics, ML-KEM private keys, decrypted shares and reconstructed private keys stay in the sidecar. The main UI renderer and any third-party package never receive them; the only exceptions are a mnemonic in the input view while it is typed (SR-21) and one key in the reveal view (SR-20). Recovery results sent to the main UI renderer contain public data (vault ID, curve, public keys, addresses, threshold, reshare) and opaque handles. | A2, A6 | BONY-3615 | test (CI captures IPC and stdio traffic during a fixture recovery and fails if a known fixture secret appears outside a reveal, an export or the input view's own operation), review |
| SR-20 | A private key is shown only after an explicit user action, one key at a time, in a separate view that loads no third-party package. It is masked by default and masked again on blur or after a timeout. Handles expire on reset, vault change, timeout and exit. | A2, A7 | BONY-3615 | test, review (reveal view bundle has no third-party imports) |
| SR-21 | Mnemonics are typed in a dedicated input view of the app (D1) that loads no third-party package, sends the phrase straight to the sidecar over its own preload operation and clears the field once sent. The main UI renderer never receives it. ML-KEM private keys are files picked in a native dialog (SR-24) and do not pass through any renderer. | A2 | BONY-3615 | review (input view bundle has no third-party imports), test |
| SR-22 | The sidecar keeps secrets for as short a time as the flow allows, overwrites the buffers it controls once done, and never writes secrets to logs, error messages or panic output. On Linux it marks itself non-dumpable and disables core dumps; on every OS the app disables Chromium crash reporting. | A7 | BONY-911, BONY-3615 | test (log and error scan with fixture secrets), review |
| SR-23 | Copying a private key needs an explicit action, warns that clipboard managers and sync may keep it, and the app clears the clipboard after a timeout if it still holds the key (best effort). | A7 | BONY-3615 | test |

### Files and exports

| ID | Requirement | Mitigates | Ticket | Verification |
|---|---|---|---|---|
| SR-24 | Files are chosen through native open and save dialogs run by the main process. Renderers never supply a path. The sidecar checks each path it receives and refuses network and UNC paths. | A2, A7 | BONY-3618 | test |
| SR-25 | Exports that contain private keys are written by the sidecar, never through JavaScript, to a new file (no overwrite) readable only by the user (mode 0600 or an owner-only ACL). | A7, A2 | BONY-3618 | test |
| SR-26 | No plaintext secret is written to a temporary file. Archive contents are extracted to a per-run directory readable only by the user and removed when the run ends, including on error. | A7 | BONY-3618 | test, evidence (leftover scan) |
| SR-27 | The Electron/Chromium profile (`userData`, caches, session data) lives in a per-run directory readable only by the user and is removed on exit. HTTP cache and spell-check downloads are off. After a run, no fixture secret is found on disk. | A7 | BONY-3618, BONY-3624 | evidence (leftover-secret scan) |
| SR-28 | The CLI takes no secret (mnemonic, export password, key) as a command-line argument or env var; it prompts with echo off or reads a file the user names. | A7 | BONY-3618 | test |

### Inputs and correctness of the result

| ID | Requirement | Mitigates | Ticket | Verification |
|---|---|---|---|---|
| SR-29 | Every parser (`.dr`, JSON, ZIP, PEM, CSV, manifest, sidecar protocol) enforces limits: file size, uncompressed size and entry count for archives, nesting depth, field lengths. Limits are documented; a breach is an error, not a crash. Each parser has a fuzz target run in CI. | A1 | BONY-3620 | test, fuzzing |
| SR-30 | Unauthenticated metadata (manifest, `.dr` envelope fields) never decides on its own which shares are combined. Security-relevant values (vault ID, threshold) come from the authenticated payload. A mismatch between metadata and content is shown to the user as a warning with its reason. | A1 | BONY-4368, BONY-3620 | test |
| SR-31 | Before any key is shown or exported, the public key derived from each reconstructed key equals the public key carried in every share used, for ECDSA and EdDSA. | A1 | BONY-3620 | test (fixture with one share carrying a different public key) |
| SR-32 | Decryption shows that a file was encrypted to the user's key, not who made it: anyone with the ML-KEM public key can make a decryptable `.dr` file. The tool therefore shows the vault's public keys and main addresses before reveal and asks the user to compare them with a record kept outside the backup (for example the addresses shown in io.vault). The runbook explains how. | A1 | BONY-3615, BONY-3626 | review, test (prompt shown before reveal) |
| SR-33 | A fixed set of synthetic inputs recovers to fixed keys and addresses, identical in the CLI and the desktop sidecar, for every supported format and curve, HD derivation included. | A1, A3 | BONY-3621 | test |

### CLI `-web` mode

| ID | Requirement | Mitigates | Ticket | Verification |
|---|---|---|---|---|
| SR-34 | The browser UI is removed from the CLI when the desktop app ships (D3): in that release neither the `-web` flag nor the menu shown when the CLI starts with no arguments can start it. Until then it keeps at least the controls it has today (listener on `127.0.0.1` only, the `Origin` check on POST and OPTIONS, the CSP; see [section 2](#what-the-code-does-today-master)); its gaps are accepted as R15. The docs say plainly that keys reach the browser's JavaScript and extensions and that the mode has no OS isolation. | A10, A7 | BONY-3592 (retired with the desktop app) | test (in the release that ships the desktop app: `-web` is rejected as an unknown flag, the no-argument start offers no browser option and opens no listener, and the web server package is not linked into the binary), review |

### Build, release and distribution

| ID | Requirement | Mitigates | Ticket | Verification |
|---|---|---|---|---|
| SR-35 | The Electron app and its UI are built from a lockfile with exact versions, with `npm ci --ignore-scripts` (any needed install script is on an explicit allowlist), Electron itself fetched as a pinned, checksum-verified artifact, and the build step itself run without network access after a separate, logged fetch step. CI rebuilds `app.asar` and fails if it differs from the released one. | A2, A6 | BONY-3614 | evidence (rebuild comparison), review |
| SR-36 | The shipped bundle is scanned for network APIs (`fetch`, `XMLHttpRequest`, `WebSocket`, `http(s)://` URLs), `eval` and `new Function` outside an allowlist. Dependency updates wait a cooldown period, need code-owner review and include a bundle diff. Transitive dependencies are on an allowlist. | A2 | BONY-3614 | test, review |
| SR-37 | Go: pinned toolchain, `go.sum` verified, module proxy and checksum database used, a reviewed allowlist of direct dependencies, every `replace` directive justified and reviewed, `govulncheck` in CI. | A3 | BONY-3623 | test, review |
| SR-38 | CI: actions pinned by commit SHA, least-privilege tokens per job, runner egress blocked to an allowlist on release jobs (not audit mode), releases only from a protected branch with two-person approval and a signed tag, no secrets available to pull-request jobs from forks. | A4 | BONY-3622 | review, audit |
| SR-39 | Every release has an SBOM (Go modules, npm packages, Electron, Chromium and Node versions) and build provenance for every artifact. The CLI and the sidecar build byte-identically from source; for the Electron packages the docs say which parts are reproducible and which (signatures, `mas` packaging) are not. | A4, A3, A2 | BONY-3622 | evidence (independent rebuild), review |
| SR-40 | macOS packages are Developer ID signed and notarized; Windows executables and installer are Authenticode signed; Linux packages are signed. Signing keys sit in a managed signing service or hardware module, cannot be exported, and every use is logged and tied to a release. | A5, A9 | BONY-63 (macOS, Windows, signing keys), BONY-4402 (Linux packages) | audit, evidence (signature checks on the packages) |
| SR-41 | Users can verify a download offline with published checksums, signatures and provenance, following a step-by-step guide. The README and the app's help name the only official download location. | A9 | BONY-3626, BONY-3622 | review |
| SR-42 | Electron stays on a pinned version. A new version is adopted only after the evidence jobs (isolation, listeners, debug switches, tamper checks) pass on it, and security releases are adopted within a stated time. | A6 | BONY-4403 | evidence, review |

### Assurance and second stage

| ID | Requirement | Mitigates | Ticket | Verification |
|---|---|---|---|---|
| SR-43 | Chain scripts are not part of the recovery app and never run on the recovery machine as part of it. They take the key at a hidden prompt or from a file readable only by the user, never as an argument or env var; ship pinned dependencies installed with `--ignore-scripts`; have no built-in network endpoint; sign only by default and broadcast only with an explicit option and confirmation. | A11, A2 | BONY-3619 | test |
| SR-44 | The evidence jobs fail on a missing or unexpected result (isolation not verified, a probe reaching the network, a listener found, an edited archive running on macOS or Windows, a folder-replaced archive running on any platform, a Linux app starting with a user-writable shipped file, a secret left on disk). A green run is required for every release and every Electron upgrade. | A6, A2, A8 | BONY-3624 | evidence |
| SR-45 | The runbook covers: verifying the download, using an offline machine, what exit code 3 means, comparing addresses before reveal, handling and deleting exports, and the risks of the second stage. | A9, A10, A11 | BONY-3626 | review |
| SR-46 | An independent audit covers the signed release candidate against this document before the first desktop release; findings are tracked to closure or accepted here as residual risks. | all | BONY-3625 | audit |
| SR-47 | This document is reviewed when the architecture changes (runtime, isolation mechanism, protocol, key entry, packaging) and before each major release; every new ticket in the epic names the requirements it implements. | all | BONY-3612 | review |

## 9. Residual risks

| # | Risk | Why accepted | Owner role | Revisit when |
|---|---|---|---|---|
| R1 | A revealed key, and a mnemonic typed into the input view, sit in a JavaScript heap that we cannot zero (the view's, and the main process's while it relays the phrase); they may reach swap or hibernation files. | Accepted cost of Electron in ADR 0001 and of D1; limited to one key or one phrase at a time, in views with no third-party code. | DR tool maintainers | mnemonic entry moves out of the renderer, or the Fyne fallback is taken |
| R2 | Go cannot guarantee that every copy of a secret is overwritten (garbage collector, `big.Int` internals, strings). | Language limitation; buffers we control are cleared. | DR tool maintainers | Go offers a supported secret-erasure mechanism |
| R3 | A same-user process may read sidecar or renderer memory where the OS allows it (Windows, Linux without non-dumpable, macOS for unhardened processes). | Same-user malware breaks trust assumption 1; partial mitigations in SR-22. | Security | per-OS hardening is reviewed in the audit |
| R4 | Compromised code inside the app can pass secrets to a local process through files, clipboard, D-Bus, unix sockets or named pipes, which then sends them out later. Network isolation does not stop this. | Requires both compromised app code and a local accomplice; build controls (SR-35 to SR-39) target the first. | Security | tighter per-OS sandbox profiles are feasible |
| R5 | Windows isolation by AppContainer (D2) was not tested in the ADR 0001 spike; a gap in it, or a fallback to per-executable firewall rules (which cover named executables only), could leave a process unblocked. | SR-1 and SR-2 probe the whole process tree at start and the app exits if any probe gets out. | DR tool maintainers | the Windows evidence job runs on the packaged app |
| R6 | On Linux, code integrity rests on file ownership, not a signature check at start. Anyone with root, or a compromised package source, can change the app. | No embedded asar check on Linux; root is out of scope. | Release managers | Electron adds asar integrity on Linux |
| R7 | A dependency that is malicious in the version we pin from the start passes reproducibility checks, which only show the build matches the source. | Review, cooldown, allowlist and audit reduce but do not remove it. | DR tool maintainers | each dependency update; audit |
| R8 | A forged, decryptable share set recovers a key that is not the vault's; detection depends on the user comparing addresses (SR-32). | `.dr` files carry no signature from the signer that made them. | Crypto-core | backups gain an authenticated origin (for example a signature over the bundle) |
| R9 | In the second stage, the key is present on an online machine. | Users need to move SOL and XRP funds, which standard wallets cannot do with the recovered key; scripts limit exposure (SR-43). | DR tool maintainers | wallets accept the key format, or offline signing returns to the app |
| R10 | Clipboard managers, OS clipboard history and cloud sync may keep a copied key. | Clearing is best effort; the user is warned. | DR tool maintainers | — |
| R11 | Electron and Chromium vulnerabilities between their fix and our release. | The app loads no remote content and runs isolated, which limits exploitability. | Release managers | each Electron security release |
| R12 | The CLI has no OS isolation of its own; a user may run it on a networked machine. | The CLI makes no network calls; the runbook asks for an offline machine. | DR tool maintainers | the isolation code is reusable by the CLI |
| R13 | A user installs a counterfeit build without verifying it. | Signing and notarization stop most of it at the OS; the rest depends on the user. | Release managers | — |
| R14 | Compromise of GitHub, Apple notarization, Sigstore or a signing service. | Outside our control; two-person release and audit logs help detect it. | Security | — |
| R15 | Until the browser UI is retired, any local process, of any user on the machine, can call its localhost API: a POST with no `Origin` header is accepted. There is no `Host` check, so a web page that rebinds its own name to `127.0.0.1` is stopped only because browsers send `Origin` on POST. | The mode is retired with the desktop app (SR-34); the attack needs code already running on the machine or a browser that leaves out `Origin`, and the runbook asks for an offline machine. | DR tool maintainers | the browser UI is not retired in the first desktop release |

## 10. Decisions

### Decided

| # | Decision | Outcome | Affects |
|---|---|---|---|
| D1 | How mnemonics reach the sidecar. | Typed in a dedicated input view of the app with no third-party packages, sent straight to the sidecar. The phrase passes through that view's JavaScript heap (R1). | SR-19, SR-21, R1 |
| D2 | Windows isolation mechanism (ADR 0001 open item 6). | AppContainer with no network capability as the baseline; reopened if the evidence job cannot confirm it. | SR-7, R5 |
| D3 | Future of the CLI `-web` mode once the desktop app ships. | Retired when the desktop app ships, from both the `-web` flag and the no-argument menu. | SR-34, R15 |

### Open

| # | Decision | Options | Affects |
|---|---|---|---|
| D4 | File access for the sidecar inside the macOS App Sandbox. | the sidecar inherits access to files picked in the main process (needs a test and the right entitlement), or the main process streams file contents over stdio (fine for encrypted inputs; exports must still be written by the sidecar). | SR-24, SR-25 |
| D5 | Address check before reveal. | the user compares on screen (SR-32), or the user can also enter an expected address or public key and the sidecar compares it. | SR-32, R8 |
| D6 | Whether the UI bundles a third-party component library. | a library adds npm surface to the main renderer; the reveal and input views load none in either case. | SR-35, SR-36 |
| D7 | Linux distributions supported by the desktop app (ADR 0001 open item 7). | test Fedora and Debian, or list them as unsupported. | SR-8 |
| D8 | Custody and process for the release signing keys, including Linux package signing. | managed signing service, hardware module, or both. | SR-40 |

## 11. Review

Every requirement above is meant to be checked by its verification method before the ticket it
maps to is closed. This draft needs approval from:

| Reviewer role | Status | Date | Notes |
|---|---|---|---|
| crypto-core | pending | | |
| Security | pending | | |

Changes after approval are made by pull request and need the same reviewers.
