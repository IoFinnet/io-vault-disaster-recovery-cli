# Sidecar protocol, version 1

The desktop app runs the recovery code in a separate Go process, the sidecar. The Electron main
process starts it and talks to it over the sidecar's stdin and stdout, using the messages
described here and nothing else (requirement SR-16 in the [threat model](security/threat-model.md)).
The main process only relays. The sidecar checks every message on its own and never relies on
the main process or the UI for a check (SR-17).

Go: `internal/sidecar/protocol` (messages, limits, decoding) and `internal/sidecar` (session).
JavaScript: `desktop/sidecar` (the relay used by the main process).

## Transport

- The main process starts the sidecar with stdin and stdout as pipes, without a shell. No secret
  is passed as an argument or an environment variable (SR-28). The environment is empty, except
  `SystemRoot` on Windows, which a Windows process needs to start, and the directory for the
  sidecar's temporary files (extracted archives): `TMPDIR`, or `TMP` and `TEMP` on Windows. The
  main process sets it to an absolute path of a directory the sidecar can write and only the user
  can read, such as the app's own temp directory (inside the macOS App Sandbox, the container's).
  Without it Go's temp directory is `/tmp` on Linux and macOS, which the sidecar cannot write
  inside the App Sandbox, and the Windows directory on Windows, which a user cannot write.
- stdin carries requests from the main process. stdout carries responses. Nothing else is
  written to stdout: at start the sidecar points `os.Stdout` at stderr and, on Unix, moves the
  real stdout to a new descriptor and makes fd 1 a copy of stderr, so a stray write from a library,
  cgo or a child process lands on stderr.
- stderr carries diagnostic lines for developers. The sidecar's own lines never contain a
  secret. A crash the session cannot catch (see [Shutdown](#shutdown)) also prints Go's crash
  report there, which may quote the data being worked on, so the main process does not write
  stderr to disk or show it to the user. The relay drops it unless it is given a handler for it.
- The sidecar opens no socket and no listener.

## Framing

Every message is one frame:

```
+---------------------------+-------------------------------+
| length: uint32 big-endian | body: `length` bytes of JSON  |
+---------------------------+-------------------------------+
```

- The body is one JSON object in UTF-8.
- The sidecar reads the 4-byte length first and checks it before it allocates anything. A request
  body must be between 2 and 65,536 bytes. A response body is at most 16 MiB.
- Once the length has arrived, the whole body must arrive within 10 seconds.
- A frame that breaks these rules is a protocol error (see [Errors](#errors)). The stream cannot be
  resynchronised after a bad frame, so the sidecar exits.

A length prefix is used instead of newline-delimited JSON so that the size of a message is known
and checked before its body is read.

## JSON rules

The sidecar decodes a request body strictly. Each of these is a protocol error:

- the body is not valid UTF-8, or is not a single JSON object, or has anything after the object;
- a string holds a control character, or a `\u` escape that is not valid UTF-16 (a lone
  surrogate);
- an object has a duplicate key (keys are compared after unescaping, so `"\u0069d"` repeats
  `"id"`), or a key the message does not define. Keys are case-sensitive;
- nesting is deeper than 4 levels (objects and arrays counted together);
- a field has the wrong type, is missing when required, or breaks its limit (see each operation);
- a number is not an integer, or is out of range.

Secrets sent to the sidecar (a mnemonic, a keystore password) are JSON strings holding the
standard base64 encoding of their UTF-8 bytes, with padding and without any escape. The sidecar
parses request bodies with its own scanner, which records where each value is and copies nothing;
it decodes a secret's base64 straight from the request body into a byte slice, and overwrites the
body once the request is decoded. A general JSON library would leave copies of the secret in its
buffers and in immutable strings that cannot be overwritten.

## Envelope

Request:

```json
{"v": 1, "id": 7, "op": "verify", "args": {}}
```

| Field  | Type    | Rule |
|--------|---------|------|
| `v`    | integer | protocol version; 1 |
| `id`   | integer | 1 to 2,147,483,647. The first request of a session has id 1, and each request after it has the id of the one before plus 1, `cancel` included. A request the main process builds but does not send uses up no id. |
| `op`   | string  | one of the operations below |
| `args` | object  | that operation's arguments; `{}` when it takes none |

Response, on success and on failure:

```json
{"v": 1, "id": 7, "ok": true, "result": {}}
{"v": 1, "id": 7, "ok": false, "error": {"code": "wrong_mnemonic", "message": "..."}}
```

`id` repeats the request's id. A protocol error found before the request's id could be read is
answered with `id` 0; no other response has `id` 0.

A response body is 2 bytes to 16 MiB. A response has only the fields shown (`warnings` is
optional), and `error` has only `code` and `message`. The main process also checks each
operation's result: every field listed for it is there, of its type and in the form given under
the operation, and it hands on only those fields, so one the sidecar adds by mistake never reaches
the UI (SR-19). In particular, `hello` picked version 1; `recover` returned exactly the
fields listed for it, every key behind a handle, and each field in the form it claims (a
compressed secp256k1 public key, a `0x` address, base58 addresses), which catches a private key put
in a public field by mistake where the forms differ (SR-19); `reveal`
returned a secret of letters and digits (hex or WIF); `export` returned the path it was given; `cancel` returned its flag, `true` only
while the request it names is still waiting, and a `cancelled` error comes only for a request a
`cancel` was sent for and not answered `false`. `hello` and `cancel` are answered with a result or a protocol error, never an operation error. A response that breaks any of this, has an error code this document does not
list, or answers a request that is not waiting for an answer makes the main process kill the
sidecar.

## One request at a time

- The main process sends a request and waits for its response before it sends the next.
- The only exception is `cancel`, which may be sent while the main process waits for an answer.
  It names that request.
- Any other request that arrives while one is running is a protocol error.
- Responses carry the id of their request, so the main process can match them. The answer to a
  `cancel` and the answer to the request it names may arrive in either order.

## Session and order

A session is the life of one sidecar process. It holds:

- the inputs added so far, the mnemonic set for each, and the ML-KEM private key files;
- after a successful `recover`, the reconstructed keys of that one vault, each behind a handle.

Order rules the sidecar enforces:

1. The first request must be `hello`. Anything else first, or a second `hello`, is a protocol
   error.
2. `verify` and `recover` need at least one input.
3. `reveal` and `export` need a handle from the latest successful `recover` that has not expired.
   A handle that is unknown or expired is an operation error (`unknown_handle`): it can happen
   honestly when the UI shows a key after the handle timed out.
4. `add_inputs`, `set_mnemonic`, `add_key_file`, `verify`, `reset` and `recover` (whether it
   succeeds or not) drop the recovered keys and their handles, so a handle never outlives the
   inputs it came from and only the latest recovery's keys are kept.

Handles are random 128-bit values written as 32 lowercase hex characters. They carry no
information about the key. A handle expires:

- 5 minutes after the `recover` that issued it (if a `reveal` or `export` is running then, once it
  has finished);
- on any request in rule 4;
- when the sidecar exits.

## Timeouts

| Where | Limit | What happens |
|---|---|---|
| sidecar, body of a frame | 10 s after its length | protocol error, sidecar exits (code 2) |
| sidecar, no request at all | 15 min | sidecar clears the session and exits (code 0) |
| main process, `add_inputs`, `verify` and `recover` | 10 min | main process kills the sidecar |
| main process, any other request, `cancel` included | 30 s | main process kills the sidecar |

The main process checks every argument against the same limits before it sends a request, so a
mistake in the UI fails there and the session goes on; the sidecar checks them again (SR-17).
Whether a path is absolute and local is left to the sidecar, which answers `bad_path`.

The main process has no separate timeout for the body of a response; the request's timeout covers
it. It kills the sidecar with SIGKILL (TerminateProcess on Windows):

- when a response is late, malformed, too large or not for a waiting request;
- right after reading a protocol error, although the sidecar exits on its own;
- when writing to the sidecar's stdin fails (it then still reads what the sidecar wrote before
  stopping, to report the reason);
- when the sidecar has not exited 10 seconds after its stdin was closed.

The keys go with the process's memory.

## Shutdown

- When stdin closes or a read from it fails, also in the middle of a frame, the sidecar cancels the
  running request, overwrites the secrets it holds and exits with code 0 (SR-18). The pipe closes
  when the main process exits for any reason, crashes included.
- If the running request does not stop within 5 seconds of being cancelled, the sidecar exits
  without waiting for it. It overwrites nothing then, since the request may still be using the
  backend or a key; the process's memory is released with it.
- The main process ends a session by closing the sidecar's stdin, and kills the sidecar if it has
  not exited 10 seconds later: longer than the sidecar's own 5 seconds, so its clean exit is not
  cut short.
- Exit codes: 0 normal end (stdin closed, a write to stdout failed because the main process is
  gone, idle timeout); 1 internal error, including a crash
  (panic) inside the recovery engine, which is answered `internal` first (an ordinary `internal`
  error leaves the session running); 2 protocol error; 3 is reserved for the
  network isolation check (SR-1).
- The session catches a panic only on the goroutines it runs (its loop and the request's). A
  panic on a goroutine the recovery engine starts itself, or a fatal error of the Go runtime,
  ends the process at once with Go's own exit code 2, without an answer and without clearing
  anything. The engine therefore recovers panics on every goroutine it starts and reports them as
  an error of the request. Exit code 2 alone does not mean a protocol error: the main process
  knows one by the error response it read, and kills the sidecar right after it, so it often sees
  the kill rather than the code.

## Errors

There are two kinds.

**Protocol errors** mean the main process sent something no correct main process sends: a bad
frame, bad JSON, an unknown operation, arguments that break the rules, a request out of order. The
sidecar answers with one error response, overwrites its secrets and exits with code 2. A request
that was running at that moment gets no answer. The app shows that the recovery engine stopped
and offers to start again.

| Code | Meaning |
|---|---|
| `bad_frame` | length out of range, body too slow (stdin closing inside a frame is not an error: see [Shutdown](#shutdown)) |
| `bad_json` | not valid UTF-8, not one object, duplicate key, too deep, trailing data |
| `bad_envelope` | `v`, `id`, `op` or `args` missing, of the wrong type or out of range; `id` not one more than the last |
| `unsupported_version` | `v` is not 1, or `hello` offers no version the sidecar speaks |
| `unknown_op` | `op` is not an operation of this version |
| `bad_args` | arguments missing, unknown, of the wrong type or over a limit |
| `out_of_order` | first request is not `hello`; second `hello`; a request other than `cancel` while another runs; `cancel` naming a request that was never sent (an id not lower than its own) |

**Operation errors** are answers to valid requests that could not be done. The session continues.

| Code | Meaning |
|---|---|
| `bad_path` | path not absolute; a network, UNC, device or NT namespace path (`\\server\share`, `//server/share`, `\\?\`, `\\.\`, `\??\`); not a regular file; unreadable. A path that leads to a network share (a mapped drive, a symbolic link to one, an NFS or SMB mount) is refused when the file is added and each time it is read. |
| `unsupported_input` | not a backup format the tool reads |
| `input_limit` | an input breaks a size or count limit |
| `unknown_input` | `set_mnemonic` names an input that was not added |
| `mnemonic_not_needed` | the input is decrypted with an ML-KEM key, not a mnemonic |
| `invalid_mnemonic` | not a valid BIP-39 phrase |
| `wrong_mnemonic` | the phrase does not decrypt that input |
| `mnemonic_required` | `verify` or `recover` while an input that needs a phrase has none |
| `bad_key_file` | the ML-KEM private key file cannot be read or parsed |
| `key_required` | a `.dr` input needs an ML-KEM private key that has not been added |
| `wrong_key` | no added key decrypts a `.dr` input |
| `no_inputs` | `verify` or `recover` before any input was added |
| `unknown_vault` | `recover` names a vault the inputs do not hold |
| `not_enough_shares` | fewer shares than the threshold |
| `threshold_required` | `recover` without `threshold` for a vault whose inputs carry none (a version 4 mobile backup) |
| `ambiguous_reshare` | the inputs hold more than one candidate reshare; pass `requestId` |
| `key_mismatch` | a reconstructed public key differs from the one in a share (SR-31) |
| `unknown_handle` | the handle is unknown or expired |
| `export_exists` | the export file already exists (SR-25) |
| `export_failed` | the export file could not be written |
| `cancelled` | the request was cancelled; never sent for a request no `cancel` named |
| `internal` | anything else; the message says what |

`message` is English text for the user, at most 4,096 bytes of UTF-8 (the sidecar shortens a
longer one); `code` is at most 64 bytes, and so are warning codes. The main process refuses a text
over 4,096 (or 64) UTF-16 code units, which such a text never exceeds. It never contains a secret. It
may name an input by the file name the user picked. An `internal` error caused by a library carries
a fixed text: the library's own text may quote its input, so it is neither sent nor logged.

A request the backend finished is answered with its result even when a `cancel` for it arrived in
the meantime: the work is done (an input added, a file written). `cancelled` means the request
stopped before it was done.

Every response, success or failure, may carry `warnings`: a list of `{"code", "message"}` objects
about the inputs (for example a bundle file that does not match its manifest).

## Operations

Limits that apply to many operations:

| Value | Limit |
|---|---|
| path | 1 to 4,096 bytes of UTF-8, absolute, no C0 or C1 control character (U+0000 to U+001F, U+007F to U+009F), escaped or not |
| input id, handle | 32 lowercase hex characters |
| vault id, request id | 1 to 256 bytes, printable ASCII |
| mnemonic (decoded) | 1 to 1,024 bytes of valid UTF-8 |
| password (decoded) | 1 to 1,024 bytes of valid UTF-8 |
| paths in one `add_inputs` | 1 to 256, and the whole request within 64 KiB: send long paths in smaller batches |
| inputs in a session | 4,096 |
| key files in a session | 16 |

### `hello`

The first request of every session. It agrees on the protocol version.

```json
args:   {"versions": [1]}
result: {"version": 1, "tool": "7.1.0", "maxRequestBytes": 65536, "maxResponseBytes": 16777216}
```

`versions` lists 1 to 8 versions the main process speaks. The sidecar picks the highest it also
speaks, or answers `unsupported_version` and exits. `tool` is the recovery tool's version, 0 to 256
printable ASCII characters. `maxRequestBytes` and `maxResponseBytes` are the frame limits of the
version picked: for version 1, exactly the values shown.

### `add_inputs`

Adds backup files the user picked in a native open dialog (SR-24). The sidecar opens and reads them
itself; their contents never cross the pipe.

```json
args:   {"paths": ["/home/user/Downloads/backup.zip"]}
result: {"inputs": [{"id": "9f2c…", "name": "signer-a.json", "source": "backup.zip", "kind": "mobile", "needsMnemonic": true}]}
```

One input is listed for each file that is decrypted on its own: a JSON backup, a `.dr` file, a
Virtual Signer bundle, or each JSON or `.dr` file inside a plain ZIP. `name` is the file's name;
`source` is the name of the file the user picked, when that was an archive. `kind` is one of
`legacy`, `mobile`, `dr`, `bundle`. `needsMnemonic` is true for JSON backups. `id` is an input id,
different for each input; `name` and `source` are at most 4,096 UTF-16 code units; one result lists
at most 4,096 inputs.

### `set_mnemonic`

Sets the phrase that decrypts one input. The phrase comes from the app's input view (SR-21).

```json
args:   {"input": "9f2c…", "mnemonic": "<base64>"}
result: {}
```

The sidecar checks that the phrase is a valid BIP-39 phrase. Whether it decrypts the input shows at
`verify`. Setting a phrase again replaces the earlier one, which is overwritten.

### `add_key_file`

Adds an ML-KEM-768 private key file, picked in a native dialog, used to decrypt `.dr` inputs.

```json
args:   {"path": "/home/user/keys/vs.pem"}
result: {"id": "41ab…"}
```

The sidecar reads and parses the file at once and keeps the key in memory. `id` has the form of an
input id.

### `verify`

Decrypts every input with its phrase or key and lists the vaults found, without reconstructing any
key.

```json
args:   {}
result: {"vaults": [{"id": "cm3…", "name": "Treasury", "threshold": 2, "shares": 3, "curves": ["secp256k1", "ed25519"]}]}
```

`shares` counts the distinct shares found for the vault, 0 to 4,096. `id` is a vault id (as for
`recover`), `name` at most 4,096 UTF-16 code units, `threshold` 0 to 1,000, and `curves` lists each
of `secp256k1` and `ed25519` at most once. `threshold` is 0 when no input carries it (a version 4
mobile backup): `recover` then needs it passed as an argument. One result lists at most 4,096 vaults. Errors name the
input that failed.

### `recover`

Reconstructs one vault's keys and checks them against the public keys in the shares (SR-31). The
result holds public data and handles only (SR-19); no private key crosses the pipe.

```json
args:   {"vault": "cm3…", "requestId": "…", "threshold": 2}
result: {
  "vault": "cm3…",
  "threshold": 2,
  "ecdsa":  {"handle": "1d0e…", "publicKey": "02…", "ethereumAddress": "0x…"},
  "eddsa":  {"handle": "77b1…", "publicKey": "…", "xrplAddress": "r…", "solanaAddress": "…"},
  "expiresInSeconds": 300
}
```

Result fields and their form (the main process refuses anything else):

| Field | Form |
|---|---|
| `vault` | the vault id that was asked for |
| `threshold` | 1 to 1,000 |
| `ecdsa.publicKey` | compressed secp256k1 public key, 66 lowercase hex characters starting `02` or `03` |
| `ecdsa.ethereumAddress` | `0x` and 40 hex characters (EIP-55 mixed case allowed) |
| `eddsa.publicKey` | Ed25519 public key, 64 lowercase hex characters |
| `eddsa.xrplAddress` | `r` and 24 to 34 base58 characters |
| `eddsa.solanaAddress` | 32 to 44 base58 characters |
| handles | 32 lowercase hex characters, a different one for each key |
| `expiresInSeconds` | 0 or more |

`requestId` (Virtual Signer reshare round) and `threshold` are optional overrides, as the CLI's
`-request-id` and `-threshold`. `threshold` is 1 to 1,000. `eddsa` is absent when the vault has no
EdDSA key.

### `reveal`

Returns one private key, in one format. It is the only operation whose response holds a secret, and
it is only answered for a live handle.

```json
args:   {"handle": "1d0e…", "format": "hex"}
result: {"secret": "…"}
```

`format` is `hex` for either key, or `wif_mainnet` or `wif_testnet` for the ECDSA key.

### `export`

Writes one key to a file the user picked in a native save dialog. The sidecar writes the file
itself, to a new file only, readable only by the user (SR-25). The key does not cross the pipe.

```json
args:   {"handle": "1d0e…", "format": "keystore_v3", "path": "/home/user/wallet.json", "password": "<base64>"}
result: {"path": "/home/user/wallet.json"}
```

`format` is `keystore_v3` (Ethereum wallet v3, ECDSA key only).

### `cancel`

Asks the sidecar to stop the running request.

```json
args:   {"request": 12}
result: {"cancelled": true}
```

`cancel` names the request the main process is waiting for. It is answered at once:

- `{"cancelled": true}` if that request was still running. It stops at its next checkpoint and
  answers `cancelled`, or finishes first and answers with its result.
- `{"cancelled": false}` if it had already finished; its answer is already on its way.

Either way the named request is answered exactly once. A `cancel` naming a request that was never
sent is a protocol error.

### `reset`

Drops every input, phrase, key file and recovered key, overwriting what the sidecar can.

```json
args:   {}
result: {}
```

## Changing the protocol

- A change that a version 1 main process would not understand gets a new version number. The
  sidecar may speak several versions; `hello` picks one.
- A new operation, or a new optional argument, also needs a new version: the sidecar rejects
  unknown operations and arguments in version 1.
- No result has a field named `warnings`: that name belongs to the envelope.
- New result fields may be added within a version, except to the results of `recover`, `reveal`,
  `export` and `cancel`: the main process accepts exactly the fields listed for those, so adding
  one needs a new version. Elsewhere it drops fields it does not know (see [Envelope](#envelope)).
