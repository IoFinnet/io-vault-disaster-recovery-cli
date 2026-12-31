#!/usr/bin/env python3
# Copyright (C) 2021 io finnet group, inc.
# SPDX-License-Identifier: AGPL-3.0-or-later
# Full license text available in LICENSE file in repository root.
"""Run a built recovery-tool binary on the known-answer set and compare what it prints.

    python3 testdata/kat/run-binary.py --binary ./bin/recovery-tool-linux-amd64

Every case in cases.json is run in CLI mode, with the same flags an operator would use, and
the printed keys and addresses, the HD output CSV and the exported V3 keystore are compared
exactly with expected.json. Negative cases must exit 1 with their error and print no key.

The phrase prompt reads from a terminal, so on Linux and macOS phrases are typed into a
pseudo-terminal. Windows has none Python can drive: pass --conpty with the helper built from
testdata/kat/conpty, which runs the binary in a Windows pseudo console and types the phrases.
Without it, the cases that need a phrase are skipped and reported; pass --no-pty to skip them
anywhere. Standard library only.
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

KAT_DIR = Path(__file__).resolve().parent
TIMEOUT = 180  # seconds per case
CONPTY_TIMEOUT = 90  # seconds per case in a Windows pseudo console, where a case takes a few

ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|\x1b\][^\x07\x1b]*(\x07|\x1b\\)")
FIELDS = {
    "address": re.compile(r"(?m)^(0x[0-9a-fA-F]{40})\s*$"),
    "ecdsaPrivateKey": re.compile(r"Recovered ECDSA private key \(for MetaMask, Phantom, TronLink\): (\S+)"),
    "testnetWIF": re.compile(r"Recovered testnet WIF \(for BTC/Electrum Wallet\): (\S+)"),
    "mainnetWIF": re.compile(r"Recovered mainnet WIF \(for BTC/Electrum Wallet\): (\S+)"),
    "eddsaPrivateKey": re.compile(r"Recovered EdDSA private key: (\S+)"),
    "eddsaPublicKey": re.compile(r"Recovered EdDSA public key: (\S+)"),
    "xrplAddress": re.compile(r"XRP Address: (\S+)"),
    "solanaAddress": re.compile(r"Solana Address: (\S+)"),
}
WARNING = re.compile(r"\[([a-z]+\.[a-z-]+)\]")
# Lines the CLI prints only after a successful recovery (main.go). A failed run must print none
# of them, whatever the key, as kat_test.go's requireNoKeys checks for the Go runner.
KEY_LABELS = (
    "Recovered ECDSA private key",
    "Recovered testnet WIF",
    "Recovered mainnet WIF",
    "Recovered EdDSA private key",
)


def expected_fields(vault: dict) -> dict:
    e = vault["ecdsa"]
    out = {
        "address": e["ethereumAddress"],
        "ecdsaPrivateKey": e["privateKey"],
        "testnetWIF": e["bitcoinWIF"]["testnet"],
        "mainnetWIF": e["bitcoinWIF"]["mainnet"],
        "eddsaPrivateKey": "", "eddsaPublicKey": "", "xrplAddress": "", "solanaAddress": "",
    }
    if vault.get("eddsa"):
        d = vault["eddsa"]
        out.update(eddsaPrivateKey=d["privateKey"], eddsaPublicKey=d["publicKey"],
                   xrplAddress=d["xrplAddress"], solanaAddress=d["solanaAddress"])
    return out


def printed_fields(text: str) -> dict:
    out = {}
    for name, rx in FIELDS.items():
        found = rx.findall(text)
        out[name] = found[0] if len(found) == 1 else ("" if not found else f"<{len(found)} matches>")
    return out


def all_secrets(expected: dict) -> list:
    s = []
    for v in [*expected["vaults"].values(), *expected.get("negativeVaults", {}).values()]:
        s += [v["ecdsa"]["privateKey"], v["ecdsa"]["bitcoinWIF"]["mainnet"], v["ecdsa"]["bitcoinWIF"]["testnet"]]
        if v.get("eddsa"):
            s.append(v["eddsa"]["privateKey"])
    return s


def run_plain(cmd, cwd):
    p = subprocess.run(cmd, cwd=cwd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT, timeout=TIMEOUT)
    return p.returncode, p.stdout.decode("utf-8", "replace"), ""


def run_pty(cmd, cwd, phrases):
    """Runs cmd with stdin and stderr on a pseudo-terminal (where the prompts are drawn) and
    stdout on a pipe, typing each phrase when the prompt for its file appears."""
    import pty
    import select

    import fcntl
    import struct
    import termios

    master, slave = pty.openpty()
    # A zero-sized terminal makes the prompt render nothing; give it a usual size.
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 120, 0, 0))
    proc = subprocess.Popen(cmd, cwd=cwd, stdin=slave, stdout=subprocess.PIPE, stderr=slave, close_fds=True)
    os.close(slave)
    stdout_chunks = []
    reader = threading.Thread(target=lambda: stdout_chunks.append(proc.stdout.read()), daemon=True)
    reader.start()

    screen = b""
    seen_from = 0
    pending = list(phrases)
    deadline = time.monotonic() + TIMEOUT
    while True:
        if time.monotonic() > deadline:
            proc.kill()
            raise TimeoutError("timed out")
        ready, _, _ = select.select([master], [], [], 0.2)
        if ready:
            try:
                data = os.read(master, 65536)
            except OSError:  # the child closed the terminal
                data = b""
            if not data and proc.poll() is not None:
                break
            screen += data
        elif proc.poll() is not None:
            break
        if pending:
            name, phrase = pending[0]
            prompt = f'Mnemonics for "{name}"'.encode()
            at = ANSI.sub("", screen[seen_from:].decode("utf-8", "replace")).encode()
            if prompt in at:
                # Typed as one paste, then Enter as its own key press.
                os.write(master, phrase.encode())
                time.sleep(0.2)
                os.write(master, b"\r")
                seen_from = len(screen)
                pending.pop(0)
    proc.wait(timeout=TIMEOUT)
    reader.join(timeout=10)
    os.close(master)
    if pending:
        raise RuntimeError(f"never prompted for {pending[0][0]}")
    return proc.returncode, b"".join(stdout_chunks).decode("utf-8", "replace"), screen.decode("utf-8", "replace")


def run_conpty(helper: Path, cmd, cwd, phrases):
    """Runs cmd in a Windows pseudo console through the conpty helper, which types each phrase
    when its prompt appears. Like run_pty, stdout is kept apart from the terminal output."""
    cwd = Path(cwd)
    phrases_file, out, screen = cwd / "conpty-phrases.json", cwd / "conpty-stdout.txt", cwd / "conpty-screen.txt"
    phrases_file.write_text(json.dumps([list(p) for p in phrases]))
    p = subprocess.run([str(helper), "-phrases", str(phrases_file), "-stdout", str(out), "-screen", str(screen),
                        "-dir", str(cwd), "-timeout", f"{CONPTY_TIMEOUT}s", "--", *cmd],
                       stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       timeout=CONPTY_TIMEOUT + 60)
    read = lambda f: f.read_bytes().decode("utf-8", "replace") if f.exists() else ""
    if p.returncode in (124, 125):
        tail = ANSI.sub("", read(screen))[-1500:]
        raise RuntimeError((p.stdout.decode("utf-8", "replace").strip() or f"conpty exited {p.returncode}")
                           + f"\n--- console ---\n{tail}\n--- stdout ---\n{read(out)[-1500:]}")
    return p.returncode, read(out), read(screen)


def read_hd_csv(path: Path) -> list:
    import csv
    with open(path, newline="") as f:
        rows = list(csv.reader(f))
    header = rows[0]
    if header != ["address", "xpub", "path", "algorithm", "curve", "flags", "publickey", "privatekey", "wif"]:
        raise AssertionError(f"unexpected HD CSV header {header}")
    return [{"address": r[0], "xpub": r[1], "path": r[2], "algorithm": r[3], "curve": r[4],
             "publicKey": r[6], "privateKey": r[7], "wif": r[8]} for r in rows[1:]]


def run_case(binary: Path, case: dict, expected: dict, use_pty: bool, conpty: Path | None = None) -> list:
    """Returns the list of problems (empty when the case passed)."""
    problems = []
    with tempfile.TemporaryDirectory(prefix="kat-") as tmp:
        tmp = Path(tmp)
        cmd = [str(binary), "-vault-id", case["vaultId"]]
        for k in case.get("keys", []):
            cmd += ["-keys", str(KAT_DIR / k)]
        if case.get("threshold"):
            cmd += ["-threshold", str(case["threshold"])]
        if case.get("requestId"):
            cmd += ["-request-id", case["requestId"]]
        csv_path = None
        if case.get("hdCsv"):
            csv_path = tmp / Path(case["hdCsv"]).name
            shutil.copyfile(KAT_DIR / case["hdCsv"], csv_path)
            cmd += ["-addresses-csv", str(csv_path)]
        if case.get("keystore"):
            cmd += ["-export", str(tmp / "wallet.json"), "-password", "kat-test-only"]
        phrases = []
        for inp in case["inputs"]:
            path = KAT_DIR / inp["path"]
            cmd.append(str(path))
            if inp.get("mnemonic"):
                phrases.append((path.name, inp["mnemonic"]))

        if phrases and conpty:
            code, out, screen = run_conpty(conpty, cmd, tmp, phrases)
        elif phrases:
            code, out, screen = run_pty(cmd, tmp, phrases)
        else:
            code, out, screen = run_plain(cmd, tmp)
        text = ANSI.sub("", out)
        everything = text + ANSI.sub("", screen)

        want_error = case["expect"].get("error")
        if want_error:
            if code != 1:
                problems.append(f"exit code {code}, want 1:\n{text[-1500:]}\n--- terminal ---\n{ANSI.sub('', screen)[-1500:]}")
            if want_error not in text:
                problems.append(f"error {want_error!r} not printed")
            for secret in all_secrets(expected):
                if secret in everything:
                    problems.append("a key was printed by a failed recovery")
                    break
            for label in KEY_LABELS:
                if label in everything:
                    problems.append(f"a failed recovery printed {label!r}")
            return problems

        if code != 0:
            return [f"exit code {code}:\n{text[-2000:]}\n--- terminal ---\n{ANSI.sub('', screen)[-2000:]}"]
        want = expected_fields(expected["vaults"][case["expect"]["vault"]])
        got = printed_fields(text)
        for name in want:
            if want[name] != got[name]:
                problems.append(f"{name}: printed {got[name]!r}, want {want[name]!r}")
        for code_ in case["expect"].get("warnings", []):
            if code_ not in WARNING.findall(text):
                problems.append(f"warning {code_} not reported")
        if csv_path:
            out_csv = csv_path.with_name(csv_path.stem + "_recovered" + csv_path.suffix)
            got_rows = read_hd_csv(out_csv)
            want_rows = expected["hd"][case["expect"]["hd"]]["rows"]
            if got_rows != want_rows:
                for g, w in zip(got_rows, want_rows):
                    if g != w:
                        problems.append(f"HD row {w['path']} ({w['curve']}): got {g}, want {w}")
                if len(got_rows) != len(want_rows):
                    problems.append(f"HD rows: got {len(got_rows)}, want {len(want_rows)}")
        if case.get("keystore"):
            # Cleartext address only: decrypting needs Keccak-256 and AES-CTR, which the standard
            # library lacks. The Go tests decrypt the keystore and check the key.
            ks = json.loads((tmp / "wallet.json").read_text())
            if ks.get("address") != want["address"][2:].lower():
                problems.append(f"keystore address {ks.get('address')!r}, want {want['address'][2:].lower()!r}")
    return problems


def main() -> int:
    # Problems quote the tool's output, box-drawing characters included; a Windows console's
    # code page cannot print those. Line by line, so a cancelled CI job still shows each case.
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--binary", required=True, type=Path, help="recovery-tool binary to check")
    ap.add_argument("--no-pty", action="store_true", help="skip cases that need a typed phrase")
    ap.add_argument("--conpty", type=Path, help="Windows: the testdata/kat/conpty helper, to type phrases")
    ap.add_argument("--case", action="append", help="run only this case (repeatable)")
    args = ap.parse_args()

    binary = args.binary.resolve()
    if not binary.is_file():
        print(f"no binary at {binary}", file=sys.stderr)
        return 2
    conpty = None
    if args.conpty and not args.no_pty:
        if os.name != "nt":
            print("--conpty is for Windows", file=sys.stderr)
            return 2
        conpty = args.conpty.resolve()
        if not conpty.is_file():
            print(f"no conpty helper at {conpty}", file=sys.stderr)
            return 2
    use_pty = not args.no_pty and (os.name == "posix" or conpty is not None)
    cases = json.loads((KAT_DIR / "cases.json").read_text())["cases"]
    expected = json.loads((KAT_DIR / "expected.json").read_text())

    failed = skipped = passed = 0
    for case in cases:
        if args.case and case["name"] not in args.case:
            continue
        needs_phrase = any(i.get("mnemonic") for i in case["inputs"])
        if needs_phrase and not use_pty:
            print(f"SKIP {case['name']} (needs a terminal for the phrase prompt)")
            skipped += 1
            continue
        try:
            problems = run_case(binary, case, expected, use_pty, conpty)
        except Exception as e:  # a hang or a crash fails the case, not the run
            problems = [f"{type(e).__name__}: {e}"]
        if problems:
            failed += 1
            print(f"FAIL {case['name']}")
            for p in problems:
                print(f"     {p}")
        else:
            passed += 1
            print(f"ok   {case['name']}")
    print(f"\n{passed} passed, {failed} failed, {skipped} skipped")
    if passed == 0:
        return 1
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
