# ADR 0001: Desktop runtime for the recovery tool

- **Status:** Accepted, 2026-12-07
- **Date:** 2026-12-04
- **Ticket:** BONY-3613 (V1 gate from BONY-3592, epic BONY-3611)
- **Spike branch:** `spike/BONY-3613-wails`
  - prototypes: `cmd/dr-desktop` (Wails) and `cmd/dr-desktop-fyne` (Fyne)
  - shared OS isolation: `internal/netjail`
  - probes for other runtimes: `spike/desktop` (WKWebView, legacy WebView, Electron, Sciter, Go sidecar)
  - CI: `.github/workflows/spike-desktop.yml`
- **Evidence runs** (all jobs green):
  - https://github.com/IoFinnet/io-vault-disaster-recovery-cli/actions/runs/47144203861 (commit
    `519638e`): every number below unless stated;
  - https://github.com/IoFinnet/io-vault-disaster-recovery-cli/actions/runs/47322905945 (commit
    `10f8746`): "Electron hardening";
  - https://github.com/IoFinnet/io-vault-disaster-recovery-cli/actions/runs/47325923725 (commit
    `7192a05`): "Electron on Linux under the default AppArmor policy";
  - https://github.com/IoFinnet/io-vault-disaster-recovery-cli/actions/runs/47787359885 (commit
    `25886df`): "Electron sealed into asar" and the Windows size

## Decision

**Electron 45.6.1 on every desktop OS**, with the Go recovery pipeline as a sidecar that talks to
the UI only over stdin and stdout. Agreed on 2026-12-07 with the engineering lead and the
cryptography lead.

- **Why:** it is the only option that meets the bar on every target OS, keeps the web UI and the
  component library, and is one runtime to build and test.
- **Accepted costs:** 250 to 360 MB per platform; a root-installed package with AppArmor profiles on
  Linux; Electron's Mac App Store build on macOS; a firewall rule per executable on Windows; an npm
  supply chain; an Electron upgrade about every 8 weeks.
- **Shipped as tested:** the fuses and the debug-switch guard from "Electron hardening", and the
  sealed `app.asar` from "Electron sealed into asar".
- **Version:** Electron 45.6.1 is pinned. A newer Electron is adopted only after the CI evidence
  jobs, tamper checks included, pass on it. The spike jobs print their results and stay green
  whatever they report, so they gate an upgrade only once they fail on a missing result or an
  unexpected isolation, listener or tamper outcome (see "Open items").
- **Platforms:** as in "Supported platforms": macOS arm64 and amd64, Windows amd64 and Linux amd64.
  Windows arm64 and Linux arm64 stay CLI-only until tested with the same evidence. FreeBSD stays
  CLI-only.
- **Fallback:** Fyne, if the web UI turns out not to be worth the extra attack surface.

The spike also settles two points that do not depend on the choice:

1. **Wails cannot be the runtime on macOS.** Its webview (WKWebView) renders nothing inside an App
   Sandbox without a network entitlement, and with the entitlement the page reaches the internet.
   This is WebKit behaviour, not Wails or our configuration (see "Why Wails fails on macOS"). The
   same applies to every WKWebView-based framework (Tauri, webview/webview, Wails v3).
2. **The bar is not lowered.** Every option below was run under OS-level network isolation with a
   control proving that the same probe reaches the internet without it.

## Context

The recovery tool is a CLI today, plus a browser UI served from localhost (PR #76). The desktop app
must be one packaged app per OS with:

1. no TCP or UDP listener, no localhost server, no debug port;
2. first launch working offline with no browser or toolchain installed;
3. network access blocked by the OS for the whole process tree, helper processes included, and
   checked before any secret is typed.

The prototypes reuse the Go recovery pipeline unchanged and share `internal/netjail`:

| OS | Isolation mechanism | Check before the window opens |
|---|---|---|
| Linux | Re-exec into a new user and network namespace with only `lo`. Child processes inherit it. | Only loopback interfaces; every network probe fails. |
| macOS | App Sandbox (`com.apple.security.app-sandbox`, no `network.client` / `network.server`), applied by the kernel at exec. | `sandbox_check()` reports sandboxed; every network probe fails. |
| Windows | Windows Firewall outbound block rule per executable, created by an elevated step. | Every network probe fails (TCP v4/v6, a DNS round trip over UDP, name resolution). |

If the check fails, the app exits with code 3 and never shows a window (fail closed).

## Options

### 1. Fyne v2.8.3 everywhere (native Go UI)

One process, no webview, no JavaScript, no npm. The UI calls the Go pipeline directly, so secrets
stay in Go memory and can be zeroed.

- **Passes** on Linux, macOS (arm64, amd64) and Windows.
- One executable, so one firewall rule on Windows and nothing to sign besides the app on macOS.
- Release binary about 30 MB.
- **Costs:**
  - the UI is written again in Go widgets; neither the PR #76 UI nor the component library can be
    reused, and the look differs from other io.finnet apps;
  - needs OpenGL 2.1: a real Mac or PC has it, a VM without GPU passthrough does not open the
    window;
  - the window has not been opened on macOS in CI (runners have no OpenGL; the Fyne test driver
    was used).

### 2. Electron 45.6.1 everywhere, Go recovery code as a sidecar

Electron renders the existing web UI. The Go recovery code runs as a separate executable that
Electron starts and talks to over stdin/stdout only, with no sockets.

- **Passes as a probe** on Linux, macOS (arm64, amd64) and Windows: the page renders, and the
  page, the main process and the sidecar are blocked by the OS isolation. The sidecar is a stand-in
  that answers a ping over stdio and reports whether TCP gets out, and the probe opens its window
  whatever the isolation check returns. Unlike the Wails and Fyne prototypes, it has not refused to
  start without isolation or recovered fixture shares through the real Go pipeline; both are open
  items.
- Keeps the web UI and the component library; one runtime on every OS.
- **Costs:**
  - 250 to 360 MB per platform (a full Chromium and Node);
  - 4 to 5 processes per app; each is a route for data to leave by IPC, though all of them are
    inside the isolation;
  - on macOS it must be the Mac App Store build (`mas`), with `ElectronTeamID` in `Info.plist`, an
    application group and every helper and the sidecar signed with `app-sandbox` + `inherit`;
  - on Windows every shipped executable needs its own firewall rule (`electron.exe` and the
    sidecar);
  - npm supply chain, and recovered keys pass through the renderer's JS heap;
  - the build must turn off the fuses `RunAsNode`, `EnableNodeOptionsEnvironmentVariable` and
    `EnableNodeCliInspectArguments`, and the main process must refuse `--remote-debugging-*` and
    `--inspect*` switches (there is no fuse for the Chromium ones); the spike does both and they
    close every hole it tried (see "Electron hardening");
  - the app must ship packed into `app.asar` with `OnlyLoadAppFromAsar` and
    `EnableEmbeddedAsarIntegrityValidation` on; on macOS and Windows an edited archive then refuses
    to start, on Linux Electron has no such check and the install directory must be root-owned (see
    "Electron sealed into asar");
  - on Linux, Chromium's own sandbox does not start under Ubuntu 24.04's default AppArmor policy
    (see "Electron on Linux under the default AppArmor policy");
  - Electron ships a new major about every 8 weeks; staying on a supported version is ongoing work.

### 3. Wails v2.17.1 on Linux and Windows, Electron 45.6.1 on macOS

- **Passes** on every OS, keeps the web UI.
- Smaller on Linux and Windows (about 19 to 22 MB, plus WebView2 on Windows).
- **Costs:** two runtimes and two packaging paths to build, test and maintain; the macOS app has all
  the costs of option 2; on Windows WebView2 is a separate set of processes whose firewall rule is
  tied to the versioned Evergreen path (see "Wails").

### 4. Wails v2.17.1 on Linux and Windows, legacy WebKit `WebView` on macOS

The legacy `WebView` (WebKitLegacy) renders in the app's own process, so the App Sandbox covers it
without a network entitlement.

- **Passes** on macOS arm64 and amd64 as a probe (page and custom scheme load, `fetch` blocked).
- Light and single-process.
- **Costs:** deprecated by Apple since macOS 10.14 and can be removed in any future macOS; Wails
  has no backend for it, so the macOS app needs its own Objective-C host; two runtimes, as in
  option 3.

### Rejected

| Runtime | Reason |
|---|---|
| Wails / any WKWebView runtime on macOS | Fails the bar (see below). |
| Sciter.JS (SDK commit `2a2a620`) | arm64: renders and `fetch` is blocked in the sandbox. amd64: `scapp` crashes (exit 139) even outside the sandbox. |
| Wails + a macOS Network Extension filter | Not tested. Needs an admin-installed system extension and user approval; a separate spike. |
| Qt WebEngine, CEF | Not tested. Both are Chromium with their own helper processes and documented App Sandbox conflicts; no advantage over Electron's MAS build, which is tested. |
| Ultralight | Not tested. Commercial licence. |

## Why Wails fails on macOS

A bare WKWebView probe with no Wails (`spike/desktop/wkprobe.m`), signed exactly like the app,
behaves the same as Wails:

| Run | Page renders | Scheme handler requests | WebContent crashes | `fetch` from the page | App TCP connect |
|---|---|---|---|---|---|
| Unsandboxed | yes | 1 | 0 | succeeds | connects |
| App Sandbox, no network entitlement | **no** | 0 | 2 (4 in the WebKit log) | n/a | blocked (EPERM) |
| App Sandbox + `network.client` | yes | 1 | 0 | **succeeds** | connects |

Same result on arm64 and amd64. WKWebView's Networking and WebContent processes are XPC services
started by launchd, outside our process tree. Without `network.client` the Networking process
exits at launch, WebContent dies with it, and nothing renders; there is no crash report. The only
difference between the failing and the working run is `network.client`, which is exactly the
entitlement that lets the page reach the internet.

Linux (WebKitGTK) and Windows (WebView2) are isolated differently (namespace, firewall) and pass.

## Evidence

GitHub-hosted runners: Ubuntu 24.04 amd64, macOS 15 arm64, macOS 15 amd64 (Intel), Windows Server
amd64. Each run builds the spike binary and a release binary, checks that the release binary
contains no spike switches, then runs:

- a **baseline** without isolation (proves the probes and the page *can* reach the internet);
- a **control** with isolation missing (the app must refuse to start with exit 3);
- the **isolated** run with a selftest that verifies three synthetic shares from the test fixtures
  (Wails also recovers them) and calls `fetch("https://example.com")` from the page;
- an **idle** check of every process of the app for listening sockets.

The Electron runs use a probe instead of an app (see option 2): no fail-closed control, no
selftest, and the listener check differs per OS (see its table).

The probes for other runtimes run a baseline or a control and the isolated run, use a fresh profile
and uncached requests per run, and report the process IDs of every helper so each one is checked.

### Wails v2.17.1

| | Linux amd64 | macOS arm64 | macOS amd64 | Windows amd64 |
|---|---|---|---|---|
| Control without isolation refuses to start | yes | yes | yes | yes |
| Isolation verified by the app | yes | yes | yes | yes |
| Page loads when isolated | yes | **no** (0 requests) | **no** (0 requests) | yes |
| Page `fetch` when isolated | blocked | n/a | n/a | blocked |
| Page loads with `network.client` | | yes, `fetch` **succeeds** | yes, `fetch` **succeeds** | |
| Recovery when isolated | success | n/a | n/a | refused by the "connected to a network" check (see "Other findings") |
| Processes isolated, listeners at idle | 3 (app, WebKit network, WebKit web), all in the jail netns with only `lo`, 0 listeners | | | 7 (app + 6 `msedgewebview2.exe`), 0 listeners |
| Release binary | 18.9 MB | 17.6 MB | 18.7 MB | 21.5 MB |

### Fyne v2.8.3

| | Linux amd64 | macOS arm64 | macOS amd64 | Windows amd64 |
|---|---|---|---|---|
| Window | Xvfb | not in CI, Fyne test driver | same | yes |
| Control without isolation refuses to start | yes | yes | yes | yes |
| Isolation verified by the app | yes | yes | yes | yes |
| Verify of three synthetic shares when isolated | recoverable | recoverable | recoverable | recoverable |
| Launched through LaunchServices (`open`) | | recoverable | recoverable | |
| App process, listeners at idle | 1, in the jail netns, 0 | 1, 0 internet sockets | 1, 0 internet sockets | 1, 0 |
| Release binary | 30.0 MB | 28.4 MB | 29.8 MB | 30.4 MB |

### Electron 45.6.1 with the Go sidecar

| | Linux amd64 | macOS arm64 | macOS amd64 | Windows amd64 |
|---|---|---|---|---|
| Build | `linux-x64` | `mas-arm64` | `mas-x64` | `win32-x64` |
| Isolation | netjail namespace, AppArmor restriction off (see below) | App Sandbox, no network entitlement | same | firewall rules for `electron.exe` and the sidecar |
| Page renders | yes | yes | yes | yes |
| Page `fetch` | blocked | blocked | blocked | blocked |
| Main process TCP | blocked (ENETUNREACH) | blocked (EPERM) | blocked (EPERM) | blocked (EACCES) |
| Sidecar TCP | blocked | blocked | blocked | blocked |
| Processes isolated | 4 of 4 in the jail netns, only `lo` | 5 of 5 sandboxed | 5 of 5 sandboxed | 5 of 5 under a rule |
| Listeners | 0 TCP (UDP not counted) | not enumerated, sandbox status only | same | 0 TCP, 0 UDP |
| Control: same probes reach the internet | baseline, yes | with `network.client`, yes | same | baseline, yes |
| Size | 278 MB unpacked | 254 MB app | 260 MB app | 361 MiB unpacked |

The zero TCP and UDP listener criterion is therefore verified for Electron on Windows only. On
Linux the check read TCP sockets only, and on macOS the runner records whether each process is
sandboxed without listing its sockets.

On Windows, with a rule for `electron.exe` only, the page and the main process are blocked but the
sidecar **connects**: it is a separate executable, so it needs its own rule. All Electron processes
run from `electron.exe`, so one rule covers the Electron tree.

### Legacy WebKit `WebView` (macOS only)

| | arm64 | amd64 |
|---|---|---|
| Page and custom scheme load in the sandbox | yes | yes |
| `fetch` from the page and from the custom scheme | blocked | blocked |
| App TCP connect | blocked (EPERM) | blocked (EPERM) |
| Processes | 1, sandboxed | 1, sandboxed |
| Control with `network.client` | `fetch` succeeds | `fetch` succeeds |

### Electron hardening

Run on the same builds: the unfused build with the main-process guard off is the control, then the
build as it would ship (fuses off with `@electron/fuses` 2.1.3, see `spike/desktop/electron-fuses`,
and the guard on). Checks in `spike/desktop/electron-debug-checks.sh`. A port counts as open when a
TCP connect to it on 127.0.0.1 succeeds.

| Attempt | Control, Linux / Windows | Control, macOS (sandboxed) | Hardened, all OSes |
|---|---|---|---|
| `ELECTRON_RUN_AS_NODE=1` runs a script | runs | runs | does not run |
| `NODE_OPTIONS=--require <script>` | runs | runs | does not run |
| `--inspect=127.0.0.1:9229` | debugger port open | no port (the sandbox denies listening) | refused at start, no port |
| `--remote-debugging-port=9222` | DevTools port open | no port (the sandbox denies listening) | refused at start, no port |

With the fuses off, Electron still renders and stays isolated on every OS, and the macOS signature
stays valid when the fuses are flipped before signing.

### Electron sealed into asar

The build as it would ship (`spike/desktop/electron-fuses/seal.mjs`): the app packed into
`app.asar` with `@electron/asar` 4.3.4, the hash of its header embedded where Electron looks for it
(`ElectronAsarIntegrity` in `Info.plist` plus the digest in the framework binary on macOS, an
`INTEGRITY/ELECTRONASAR` resource in `electron.exe` on Windows, both as `@electron/packager` writes
them), the fuses above off and `OnlyLoadAppFromAsar` and `EnableEmbeddedAsarIntegrityValidation` on.
Then two copies are changed after install: the archive edited in place (same length, so only the
per-file hashes catch it) and the archive replaced by a plain `app` folder. macOS copies are
re-signed ad hoc, so only Electron's own check can stop them.

| | Linux | macOS arm64 | macOS amd64 | Windows |
|---|---|---|---|---|
| Sealed app, isolated: renders, `fetch` and sidecar blocked | yes, 4 of 4 in the jail | yes, 5 of 5 sandboxed | yes, 5 of 5 sandboxed | yes, 5 of 5 under a rule |
| Archive edited in place | **changed code runs** | refused: `ASAR Integrity Violation`, exit 1 | same | same |
| Archive replaced by an `app` folder | refused, exit 1 | refused, exit 1 | refused, exit 1 | refused, exit 1 |

Electron has no embedded asar integrity check on Linux, so there the shipped JavaScript is only as
safe as the install directory: the root-installed package must keep it root-owned.

### Electron on Linux under the default AppArmor policy

Ubuntu 24.04 sets `kernel.apparmor_restrict_unprivileged_userns=1` by default. The Go apps pass
under it. Electron does not: Chromium's own sandbox needs a user namespace with capabilities, or
the setuid `chrome-sandbox` helper, and aborts otherwise (`FATAL: The SUID sandbox helper binary
was found, but is not configured correctly`). The jail for these runs is created like
`internal/netjail` does it (`spike/desktop/ejail`).

| Setup (default policy unless stated) | Without the jail | In the jail |
|---|---|---|
| Nothing installed | aborts | aborts |
| `chrome-sandbox` setuid root (installer) | runs | aborts: a setuid binary does not gain root inside our user namespace |
| AppArmor profile with `userns` for Electron (installer) | runs | aborts |
| AppArmor profiles for Electron and the jail launcher (installer) | | **runs, isolated** (4 of 4 processes in the jail netns, only `lo`, `fetch` and TCP blocked) |
| Restriction turned off for the whole machine (`=0`) | runs | runs, isolated |

Turning the restriction off machine-wide, or running Chromium with `--no-sandbox`, are not options
for a recovery tool. Electron on Linux therefore needs a root-installed package (`.deb` / `.rpm`)
that ships an AppArmor profile with `userns` for both the Electron executable and the program that
creates the jail; a portable download cannot work on a default Ubuntu. Distributions without
AppArmor's restriction (Fedora, Debian) were not tested.

### Other findings

- **Linux:** the namespace jail works on Ubuntu 24.04 with the default
  `kernel.apparmor_restrict_unprivileged_userns=1` for the Go apps (Wails and Fyne). For Electron
  see the section above. Where user
  namespaces are disabled outright the app refuses to start, which is the intended fail-closed
  behaviour; the user then needs the CLI on an offline machine.
- **Windows:** the firewall blocks traffic but leaves the network interfaces up, so the existing
  "this computer is connected to a network" check in the recovery flow still refuses to recover
  (Wails isolated run). Whichever runtime is chosen, the desktop app must treat a verified jail as
  satisfying that check.
- **Windows:** firewall rules need an elevated step (installer or first run as admin), and every
  shipped executable needs its own rule. A per-user alternative without admin rights is an
  AppContainer without the `internetClient` capability; not tested.
- **Windows:** blocked UDP is dropped silently, so a probe must wait for a reply (DNS round trip),
  not just check that the send succeeded.
- **Windows (Wails):** the WebView2 rule is tied to the versioned Evergreen path
  (`...\EdgeWebView\Application\157.0.4341.60\msedgewebview2.exe` in CI) and must follow WebView2
  updates. Going fully offline means shipping the Fixed Version runtime, about 150 MB.
- **Wails:** multipart POST through the asset server crashes on Linux (SIGSEGV) and loses the body
  on macOS (wailsapp/wails#6068); the prototype sends files through the bound Go method instead.
- **macOS:** inside the sandbox the inherited `TMPDIR` is not writable; the app switches to the
  container temp dir from `confstr(_CS_DARWIN_USER_TEMP_DIR)`.
- **macOS signing:** every nested binary must be signed inside out. The Electron x64 zip ships an
  unsigned `Electron Login Helper.app`, which leaves the whole app unsigned until it is signed too.

## Comparison

| | Fyne | Electron | Wails + Electron (macOS) | Wails + legacy WebView (macOS) |
|---|---|---|---|---|
| Meets the bar on all target OSes | yes | yes, as a probe (see option 2) | yes | yes |
| Reuses the web UI and component library | no | yes | yes | yes |
| Runtimes to maintain | 1 | 1 | 2 | 2 |
| Processes per app | 1 | 4 to 5 | 3 to 7 (Wails), 5 (macOS) | 3 to 7 (Wails), 1 (macOS) |
| Size per platform | about 30 MB | 250 to 360 MB | about 20 MB, 255 MB on macOS | about 20 MB |
| JavaScript and npm in the build | no | yes | yes | yes |
| Secrets in a JS heap | no | yes | yes | yes |
| Windows firewall rules | 1 | 2 | 2, one tied to the WebView2 version | 2, one tied to the WebView2 version |
| Linux install | portable binary | root-installed package with AppArmor profiles | portable binary | portable binary |
| Main risk | UI rewrite, OpenGL | size, attack surface, Electron upgrades | two codebases | Apple removes the API |

## Supported platforms

For the chosen option, Electron.

| Platform | Desktop app | CLI |
|---|---|---|
| macOS arm64 | yes | yes |
| macOS amd64 | yes | yes |
| Windows amd64 | yes, firewall rules from an elevated installer | yes |
| Linux amd64 | yes, needs unprivileged user namespaces; Electron needs a root-installed package | yes |
| Windows arm64, Linux arm64 | no, until tested with the same evidence | yes |
| FreeBSD amd64 / arm64 | no, CLI only | yes |

## Consequences

For any option:

- every release keeps the fail-closed check and the CI evidence jobs (baseline, control, isolated,
  idle) for each supported platform;
- macOS builds are signed with Developer ID and notarized, with the App Sandbox entitlement and no
  network entitlement on any binary;
- the Windows installer creates an outbound block rule for every shipped executable;
- the recovery flow accepts a verified jail instead of "interfaces are down".

Per option:

- **Fyne:** a new Go UI codebase; the PR #76 web UI stays for the browser mode or is retired
  (separate decision). BONY-3592, BONY-3316, BONY-3614, BONY-3615 and BONY-3617 assume a web UI and
  are rewritten or dropped.
- **Electron:** the web UI and the Go pipeline are split into a renderer and a sidecar with a
  stdio protocol; Electron upgrades become part of release work.
- **Wails + another runtime on macOS:** two app shells and two packaging pipelines share one web UI
  and one Go pipeline.

## Open items

1. **Electron:** sign with a real Developer ID team (the spike used ad-hoc signing and a
   placeholder team ID), notarize and staple the ticket; build the Linux package with the AppArmor
   profiles and a root-owned install directory.
2. **Electron app:** the main process runs the isolation check and exits with code 3 before any
   window opens when it fails, and an isolated run recovers fixture shares through the real Go
   sidecar, on every supported platform.
3. **Evidence jobs:** fail on a missing result or an unexpected outcome (isolation not verified,
   a probe reaching the internet, a listener found, changed code running after tampering), so a
   green run can gate an Electron upgrade.
4. **Listeners:** check TCP and UDP sockets for the packaged app, every helper and the sidecar on
   each supported platform, macOS arm64 and amd64 included.
5. **Release acceptance on macOS:** the downloaded, quarantined release package launches offline
   on first run on arm64 and amd64.
6. **Windows:** decide between installer-created firewall rules and an AppContainer.
7. **Linux:** run the evidence jobs on distributions other than Ubuntu 24.04 (Fedora, Debian).
