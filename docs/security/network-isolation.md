# Network isolation of the desktop app

The desktop app (ADR 0001) must not send or receive network traffic. The block is put in place by
the operating system, covers every process of the app (the Electron main process, its renderer and
helpers, and the Go sidecar), and is checked before the app accepts a phrase, a key or a share. When
it cannot be confirmed, the app exits with code 3 before it opens a window (threat model SR-1,
BONY-3616).

| OS | Mechanism | Status |
|---|---|---|
| Linux | network namespace + seccomp filter, set up by `cmd/dr-launch` | done |
| macOS | App Sandbox without network entitlements, from the app's signature | done |
| Windows | AppContainer without network capabilities, set up by `cmd/dr-launch` | done |

## Linux

**How the block is put in place.** The app is started by `dr-launch` (`cmd/dr-launch`), never
directly. It:

1. runs itself again in a new user namespace and a new network namespace. The user keeps its own
   user and group ids inside, so files and the display are reached as before. The new network
   namespace has one interface, loopback, and it is down;
2. inside, sets `no_new_privs` and installs a seccomp filter (`internal/netjail`) on every thread:
   `socket()` with `AF_INET`, `AF_INET6` or `AF_PACKET`, and `io_uring_setup()` (io_uring can
   create sockets without the `socket` system call), fail with `EACCES`. Any system call made under
   another architecture kills the process;
3. replaces itself with Electron.

Both the namespace and the filter are inherited by every process Electron starts, the sidecar
included, and cannot be removed from inside. If a step fails (user namespaces disabled, an AppArmor
policy that restricts them), `dr-launch` exits with code 3 and the app never starts: it never falls
back to running without them.

**How it is checked.** Each process checks for itself and trusts nothing the launcher says:

- the main process (`desktop/main/checks/linux.js`), before it starts anything else: no network
  interface but loopback, and a connection to `127.0.0.1` and `::1` is refused with the filter's
  `EACCES`;
- the sidecar (`netjail.Verify`), before it reads its first request: no interface but loopback, and
  creating an IPv4 and an IPv6 socket fails with the filter's `EACCES`. The main process starts the
  sidecar before it opens the window, so a sidecar that exits with code 3 stops the app too.

Neither check sends anything off the machine (on Windows see below). Outside the jail the loopback connection fails with
`ECONNREFUSED` (or connects), and in a namespace without the filter with `ENETUNREACH`; both fail
the check. So a build or a start with the block removed refuses to start.

**Covered:** IPv4, IPv6, TCP, UDP, DNS (resolving a name needs a UDP or TCP socket) and raw packet
sockets, for every process of the app. An inherited IP socket cannot exist: `dr-launch` starts the
app with only stdin, stdout and stderr, and the namespace has no route anyway.

**Limits:**

- Unix domain sockets stay allowed: Chromium needs them between its processes, and so do the
  display (X11 or Wayland) and D-Bus. A process outside the app that listens on a Unix socket and
  has network access (a system proxy agent, for example) could be asked by the app to connect for
  it. Electron's lockdown (BONY-3617) removes the routes the page could use to reach such a
  service; the app itself starts no such request.
- Ubuntu 24.04 restricts unprivileged user namespaces with AppArmor by default. Until the
  installer ships an AppArmor profile for `dr-launch` and Electron (BONY-4402), the restriction must
  be turned off (`kernel.apparmor_restrict_unprivileged_userns=0`), as the CI jobs do.
- Only amd64 and arm64 have a filter; on other architectures `dr-launch` refuses to start.

**Evidence in CI** (`.github/workflows/desktop.yml`): the app started without the launcher exits
with code 3 (`fail-closed`); started through the launcher with a release-built sidecar, it confirms
its isolation, runs and quits cleanly (`isolated-start`). The same pair runs on macOS, unsigned and
then bundled with the sandbox (`macos-sandbox`), and on Windows, directly and then through the
launcher (`windows-appcontainer`). The `internal/netjail` tests run the
check in a real namespace, with and without the filter. Tracing and packet-capture evidence on
packaged builds is BONY-3624.

## macOS

**How the block is put in place.** The app is Electron's Mac App Store build, signed with the
App Sandbox entitlement and no network entitlement (`desktop/macos/entitlements.plist`); its helper
apps and the sidecar are signed with `com.apple.security.inherit`, so they run in the same
sandbox. The kernel applies the sandbox when the app starts: nothing in the app can turn it off.
`desktop/scripts/bundle-mac.sh` builds and signs the app (ad hoc for now; a Developer ID signature
and notarisation are BONY-63, the installer BONY-4402).

**How it is checked.** The main process (`desktop/main/checks/darwin.js`) and the sidecar
(`netjail.Verify`) each connect to `127.0.0.1` and `::1`, and require the sandbox's `EPERM`.
Outside the sandbox, or with a network entitlement, the connection fails with `ECONNREFUSED` or
connects, and the app exits with code 3.

**Limits:**

- The sandbox lets only the process that showed an open or save panel use the file picked in it,
  but the sidecar reads the backups and writes the exports. So the app has file exceptions for the
  user's home folder and `/Volumes` (external drives), read and write; the sidecar inherits them.
  They widen file access only; the network stays closed.
- An app started from the source tree (`npm start`) is not signed, so not sandboxed: it refuses
  to start unless `--dev-unisolated` is given.

## Windows

**How the block is put in place.** The app is started by `dr-launch` in an AppContainer
(`IoFinnet.DRRecovery`) with no capability: no `internetClient`, no `privateNetwork`, so it reaches
neither the internet, nor the local network, nor the loopback address. Every process Electron
starts, the sidecar included, inherits it. The launcher also puts the app in a job that ends it if
the launcher ends, and moves its temporary and application data folders into the AppContainer's
own folder. If a step fails, it exits with code 3 and the app never starts.

**How it is checked.** The sidecar (`netjail.Verify`) first reads its own token: it must be an
AppContainer token with no capability. Then it, and the main process
(`desktop/main/checks/win32.js`), connect to `192.0.2.1`, a documentation address (RFC 5737) that
is never routed on the internet, and require the AppContainer's `WSAEACCES`. That also proves that
Windows filters the AppContainer's traffic (the Base Filtering Engine runs). Outside an AppContainer
the attempt is not refused: at most one packet goes to an address that leads nowhere, and the check
fails on a timeout. The loopback address cannot be the probe here: Windows answers a connection to
a closed loopback port with a reset even from an AppContainer.

**Limits:**

- An AppContainer sees only files it is given access to. The launcher grants it read access to the
  app's own folders and read and write access to the user's Documents, Desktop and Downloads; it
  sees no other user files. Backups elsewhere, or on an NTFS drive that does not grant access, must
  be copied there first. FAT and exFAT drives have no access lists and are readable.
- Node looks up a path one folder at a time from the drive's root, so the launcher also lets the
  AppContainer read the attributes, not the contents, of each folder above those, where the user
  may change its access list.
- Those grants are added to the folders' access lists and stay there.

## Development runs

A development build of the sidecar (built with the `devunisolated` Go build tag, as
`desktop/scripts/build-sidecar.mjs` does) reports a missing isolation and goes on, and the app run
from the source tree accepts `--dev-unisolated` (see `desktop/README.md`). A release build has
neither: the sidecar is built without the tag, and `scripts/release-build.mjs` turns the app's
development flag off.
