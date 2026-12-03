# ADR 0001: Desktop runtime for the recovery tool

- **Status:** Proposed
- **Date:** 2026-12-03
- **Ticket:** BONY-3613 (V1 gate from BONY-3592, epic BONY-3611)
- **Spike branch:** `spike/BONY-3613-wails`
  (prototypes in `cmd/dr-desktop` and `cmd/dr-desktop-fyne`, shared isolation in `internal/netjail`,
  scripts in `spike/desktop`, CI in `.github/workflows/spike-desktop.yml`)

## Decision

Build the desktop app with a **native Go UI: Fyne `fyne.io/fyne/v2 v2.8.3`**, pinned.

Wails is rejected because on macOS its webview does not load any page inside an App Sandbox that
has no network entitlement, and with the entitlement the sandbox no longer blocks the network.
The ticket's bar ("the OS can block network access for the whole process tree") cannot be met on
macOS with Wails, and the bar is not lowered. Electron is rejected for size and attack surface.

Before this ADR is accepted, the Fyne window must be checked once on a physical Mac (arm64 and
amd64) inside the App Sandbox: CI macOS runners have no OpenGL, so CI ran the Fyne macOS tests
with Fyne's in-memory driver (see "Open items").

## Context

The recovery tool is a CLI today, plus a browser UI served from localhost (PR #76). The desktop
app must be a single packaged app per OS with:

1. no TCP or UDP listener, no localhost server, no debug port;
2. first launch working offline with no browser or toolchain installed;
3. network access blocked by the OS for the whole process tree, helpers included, and checked
   before any secret is typed.

Both prototypes reuse the Go recovery pipeline unchanged. They share `internal/netjail`:

| OS | Isolation mechanism | Check before the window opens |
|---|---|---|
| Linux | Re-exec into a new user + network namespace (only `lo`). Child processes inherit it. | Only loopback interfaces, every network probe fails. |
| macOS | App Sandbox (`com.apple.security.app-sandbox`, no `network.client`/`network.server`), applied by the kernel at exec. | `sandbox_check()` says sandboxed, every network probe fails. |
| Windows | Windows Firewall outbound block rules for the app (and, for Wails, `msedgewebview2.exe`), installed by an elevated step. | Every network probe fails (TCP v4/v6, a DNS round trip over UDP, name resolution). |

If the check fails the app exits with code 3 and never shows a window ("fail closed").

## Options

### 1. Wails v2.17.1 (Go + system webview)

Reuses the PR #76 web UI. The page is served in-process through the `wails://` asset server, with
no TCP listener. API calls go through one bound Go method, `Bridge.Call`, limited to five
`/api/*` paths.

Problems found:

- **macOS: fails the bar.** WKWebView loads nothing in the App Sandbox without
  `network.client` (0 asset requests, the app hangs). With `network.client` the page loads and
  `fetch("https://example.com")` from the page succeeds, so the sandbox no longer isolates. The
  WebKit helper processes are XPC services started by launchd, outside our process tree, so a
  per-process mechanism like `sandbox-exec` does not cover them either.
- Multipart POST through the Wails asset server crashes on Linux (SIGSEGV) and loses the body on
  macOS (wailsapp/wails#6068). The spike works around it by sending files through the bridge.
- Several extra processes (WebKitGTK network and web processes; 6 `msedgewebview2.exe` on
  Windows), each a route for data to leave by IPC, and each needing its own firewall rule on
  Windows. The Windows rule is tied to the versioned Evergreen WebView2 path and must be refreshed
  when WebView2 updates.
- WebView2 on Windows: Evergreen is preinstalled on Windows 10/11 but updates itself; going fully
  offline means shipping the Fixed Version runtime (about 150 MB) next to the binary.
- JavaScript supply chain (npm), and recovered private keys are rendered in the webview's JS heap.
- `BrowserOpenURL` and similar runtime calls ask the OS to open URLs outside the jail.

### 2. Fyne v2.8.3 (native Go UI)

One process, no webview, no JavaScript, no npm. The UI calls the Go pipeline directly, so secrets
stay in Go memory and can be zeroed.

Costs:

- The component library cannot be reused; the look differs from other io.finnet apps.
- Needs OpenGL 2.1. It ran on Linux under Xvfb (Mesa software renderer) and on Windows runners
  without a GPU, but not on CI macOS runners (`NSGL: Failed to find a suitable pixel format`).
  Real Macs have a GPU; a macOS VM without GPU passthrough will not open the window.
- The UI has to be written again (the spike UI is about 120 lines: add file, enter phrase, verify).

### 3. Electron or another bundled Chromium

Rejected without a prototype: about 100 MB more per platform, a full browser with its own network
stack and helper processes, and the same npm supply chain as Wails. Nothing in the spike made
options 1 or 2 impossible on every OS, so there is no reason to revisit it.

## Evidence

All results come from the spike CI workflow on GitHub-hosted runners: Ubuntu 24.04 amd64,
macOS 15 arm64, macOS 15 amd64 (Intel), Windows Server amd64. Reference run:
https://github.com/IoFinnet/io-vault-disaster-recovery-cli/actions/runs/47078601629 (logs and
artifacts per job). Each run builds the spike binary and
a release binary, checks that the release binary contains no spike switches, then runs:

- a **baseline** without isolation (proves the probes and the page *can* reach the internet);
- a **control** where isolation is missing (the app must refuse to start, exit 3);
- the **isolated** run with a selftest that verifies (and, for Wails, recovers) three synthetic
  shares from the test fixtures, and tries `fetch("https://example.com")` from the page;
- an **idle** check of every process of the app for listening sockets.

### Wails

| | Linux amd64 | macOS arm64 | macOS amd64 | Windows amd64 |
|---|---|---|---|---|
| Baseline: page can fetch the internet | yes | yes | yes | yes |
| Control without isolation refuses to start | yes | yes | yes | yes |
| Isolation verified by the app | yes | yes | yes | yes |
| Page loads and the selftest runs when isolated | yes | **no** | **no** | yes |
| Page fetch to the internet when isolated | blocked | n/a | n/a | blocked |
| Recovery inside isolation | success | n/a | n/a | refused by the app's own "network connected" check (see below) |
| With `network.client` (macOS control) | | page loads, fetch **succeeds** | page loads, fetch **succeeds** | |
| Listeners at idle, all processes | 0 (app, WebKit network and web processes all in the jail's netns, only `lo`) | 0 | 0 | 0 (app + 6 `msedgewebview2.exe`) |

### Fyne

| | Linux amd64 | macOS arm64 | macOS amd64 | Windows amd64 |
|---|---|---|---|---|
| Window opens | yes (Xvfb) | not on CI (no OpenGL), headless driver used | same | yes |
| Control without isolation refuses to start | yes | yes | yes | yes |
| Isolation verified by the app | yes | yes | yes | yes |
| Verify of three synthetic shares when isolated | recoverable | recoverable | recoverable | recoverable |
| Launched through LaunchServices (`open`) | | recoverable | recoverable | |
| Listeners at idle | 0 | 0 | 0 | 0 (single process) |

### Other findings

- **Linux:** the namespace jail worked on Ubuntu 24.04 with
  `kernel.apparmor_restrict_unprivileged_userns=1` (the default). Where user namespaces are
  disabled outright (`user.max_user_namespaces=0`) the app refuses to start, which is the
  intended fail-closed behaviour; the user then needs the CLI on an offline machine.
- **Windows:** the firewall blocks traffic but leaves the network interfaces up. The existing
  "computer is connected to a network" check in the recovery flow therefore still refuses to
  recover. The desktop app must treat a verified jail as satisfying that check.
- **Windows:** firewall rules need an elevated step (installer or first run as admin). A
  per-user alternative with no admin rights is an AppContainer without the `internetClient`
  capability; not tested in this spike.
- **Windows:** blocked UDP is dropped silently, so a probe must wait for a reply (DNS round
  trip), not just check that the send succeeded.
- **macOS:** inside the sandbox the inherited `TMPDIR` is not writable; the app switches to the
  container temp dir from `confstr(_CS_DARWIN_USER_TEMP_DIR)`.
- **Size of the stripped release binaries:** neither desktop app needs anything installed besides
  the OS (WebView2 aside). The CLI is about 20 MB.

  | | Linux amd64 | macOS arm64 | macOS amd64 | Windows amd64 |
  |---|---|---|---|---|
  | Wails | 18.9 MB | 17.6 MB | 18.7 MB | 21.5 MB |
  | Fyne | 30.0 MB | 28.4 MB | 29.8 MB | 30.4 MB |

## Supported platforms

| Platform | Desktop app | CLI |
|---|---|---|
| macOS arm64 | yes | yes |
| macOS amd64 | yes | yes |
| Windows amd64 | yes (firewall rules from an elevated installer) | yes |
| Linux amd64 | yes (needs unprivileged user namespaces) | yes |
| Linux arm64 | no, until tested with the same evidence | yes |
| FreeBSD amd64 / arm64 | no, CLI only | yes |

## Consequences

- The desktop UI is a new Go codebase; the PR #76 web UI stays for the browser mode only, or is
  retired (separate decision).
- No JavaScript and no webview in the desktop app: no npm in its build, no keys in a JS heap,
  no webview helper processes to firewall, one firewall rule on Windows.
- Every release must keep the fail-closed check and the CI evidence jobs (baseline, control,
  isolated, idle) for each supported platform.
- macOS distribution must be signed and notarized with the App Sandbox entitlement and no network
  entitlement.

## Open items

1. Run the Fyne app on a physical Mac (arm64 and amd64), signed with
   `spike/desktop/entitlements.plist`, launched by double-click: window opens, verify works,
   `lsof -i` shows nothing.
2. Windows: decide between installer-created firewall rules and an AppContainer.
3. Make the recovery flow accept the verified jail instead of "interfaces are down" (Windows).
4. Accessibility and keyboard-only use of Fyne for phrase entry.
