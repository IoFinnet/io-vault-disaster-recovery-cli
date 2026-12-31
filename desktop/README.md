# Desktop app

The desktop recovery app: an Electron 45.6.1 shell around the Go recovery code, which runs as a
separate process (the sidecar) and talks to the shell only over stdin and stdout. Why Electron and
how the app must be isolated: [ADR 0001](../docs/adr/0001-desktop-runtime.md). The messages between
the two: [docs/sidecar-protocol.md](../docs/sidecar-protocol.md).

> [!WARNING]
> Work in progress. Network isolation is in place on Linux only
> ([docs/security/network-isolation.md](../docs/security/network-isolation.md)); on macOS and
> Windows the app refuses to start (exit code 3). Do not use it for a real recovery yet: use the
> CLI on an offline machine.

## Layout

| Path | What it is |
|---|---|
| `main/main.js` | Electron main process: isolation check, window, native dialogs, IPC |
| `main/isolation.js` | The fail-closed start: exit 3 unless the OS blocks the network |
| `main/checks/linux.js` | The Linux check: loopback only, IP sockets refused by the filter |
| `../cmd/dr-launch` | Linux launcher: starts the app in a network namespace under a seccomp filter |
| `main/guards.js` | Which frame may use IPC, which URLs the page may load |
| `main/build.js` | `DEVELOPMENT_BUILD`: true in the source tree, set to false for a release by `scripts/release-build.mjs` |
| `main/engine.js` | Starts the sidecar on first use and again after it stopped |
| `main/ipc.js` | One IPC channel per sidecar operation; file paths come only from native dialogs |
| `main/preload.cjs` | Exposes those channels to the page as `window.dr` |
| `renderer/` | The page. A plain working page for now; the PR #76 wizard replaces it |
| `sidecar/relay.js` | The main process's end of the sidecar protocol |
| `../cmd/dr-sidecar` | The sidecar: the recovery pipeline behind the protocol (`internal/sidecar/recovery`) |

Recovered keys stay in the sidecar. The page gets public keys, addresses and handles; a private
key reaches it only when the user asks to show it, and a keystore export is written by the sidecar
straight to the file picked in the save dialog.

## Run it locally

Needs Node.js 22 or later and Go.

```bash
cd desktop
npm ci
npm start                            # Linux: builds the sidecar and the launcher, runs the app isolated
npm start -- --dev-unisolated        # macOS, Windows: development run without isolation, test data only
```

`--dev-unisolated` works only in a development build run from this source tree: `DEVELOPMENT_BUILD`
in `main/build.js` is true, the app is not packaged, and its code is not inside an `.asar` archive.
The packaging step runs `scripts/release-build.mjs` on the copy it seals, which sets the flag to
false, so a shipped app has no way to turn it on. DevTools follow the same rule.

## Tests

```bash
cd desktop
npm test
```

The tests build the real sidecar and run the main process's handlers against the backups in
`../test-files`, with the native dialogs replaced, plus the relay's tests against a stand-in
sidecar. They do not start Electron. CI also starts the app on Linux and checks that it exits with
code 3.

## Still to do

| Ticket | What |
|---|---|
| BONY-3616 | Isolation on macOS (App Sandbox) and Windows (AppContainer); Linux is done |
| BONY-3617 | Electron lockdown: fuses, refusing debug switches, the rest of the hardening from the ADR |
| BONY-3615, BONY-911 | Keep recovery phrases and revealed keys out of JavaScript, and move the phrase and password copies the recovery pipeline and the keystore library keep as Go strings to byte slices |
| BONY-3614 | Sealed frontend build: `app.asar` with integrity checks |
| BONY-3316 | The PR #76 wizard in place of the plain page |
| BONY-4402 | Installers per OS |
