#!/usr/bin/env python3
# Copyright (C) 2021 io finnet group, inc.
# SPDX-License-Identifier: AGPL-3.0-or-later
# Full license text available in LICENSE file in repository root.
"""Independent reference for the recovery tool's known-answer set.

Reads ../spec.json and writes, without using any code of the recovery tool:

  ../expected.json              every key and address the tool must print, per vault and HD row
  ../fixtures/hd/addresses.csv  the HD addresses CSV the tool takes as input (xpubs, paths)

Each field comes from a library that is not used by the Go code base (see FIELD_SOURCES).
Every secret is derived from a public label in spec.json: it is test data and must never
hold funds. Run it from any directory:

    python testdata/kat/reference/kat_reference.py
"""

import csv
import hashlib
import hmac
import io
import json
import sys
from importlib.metadata import version
from pathlib import Path

import base58
import coincurve
import nacl.bindings
import solders.pubkey
from bip32 import BIP32
from eth_utils import keccak, to_checksum_address
from xrpl.core.keypairs import derive_classic_address

KAT_DIR = Path(__file__).resolve().parent.parent

SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
ED25519_L = 2**252 + 27742317777372353535851937790883648493
XPUB_MAINNET = bytes.fromhex("0488b21e")

# Which library produced each field, recorded in expected.json next to the versions.
FIELD_SOURCES = {
    "secret derivation": "hashlib (CPython): SHA-256 of '<domain>/<label>/<counter>', reduced mod the curve order",
    "ecdsa.publicKey*": "coincurve (libsecp256k1)",
    "ecdsa.ethereumAddress": "eth-utils keccak + to_checksum_address (EIP-55)",
    "ecdsa.bitcoinWIF": "base58 b58encode_check, version 0x80 mainnet / 0xef testnet, compressed flag 0x01",
    "eddsa.publicKey": "PyNaCl crypto_scalarmult_ed25519_base_noclamp (libsodium)",
    "eddsa.xrplAddress": "xrpl-py derive_classic_address of the 0xED-prefixed key",
    "eddsa.solanaAddress": "solders Pubkey (Rust)",
    "hd secp256k1": "bip32 (BIP-32 non-hardened derivation and xpub, on coincurve)",
    "hd ed25519": "this script (HMAC-SHA512 per the tool's documented scheme) + PyNaCl for points",
    "hd xpub ed25519": "this script + base58 b58encode_check",
}
LIBRARIES = ["coincurve", "pynacl", "base58", "pycryptodome", "eth-utils", "eth-hash", "bip32", "xrpl-py", "solders"]


def label_bytes(domain: str, label: str, counter: int) -> bytes:
    return hashlib.sha256(f"{domain}/{label}/{counter}".encode()).digest()


def derive_scalar(domain: str, ref: dict, order: int) -> int:
    k = int.from_bytes(label_bytes(domain, ref["label"], ref.get("counter", 0)), "big") % order
    if k == 0:
        raise SystemExit(f"{ref['label']}: zero scalar, pick another counter")
    return k


def secp_public(k: int) -> tuple[bytes, bytes]:
    pub = coincurve.PrivateKey(k.to_bytes(32, "big")).public_key
    return pub.format(compressed=True), pub.format(compressed=False)


def eth_address(uncompressed: bytes) -> str:
    return to_checksum_address(keccak(uncompressed[1:])[-20:])


def wif(k: int, testnet: bool) -> str:
    return base58.b58encode_check(bytes([0xEF if testnet else 0x80]) + k.to_bytes(32, "big") + b"\x01").decode()


def ed_public(k: int) -> bytes:
    # The tool's EdDSA key is a raw scalar (not an RFC 8032 seed), so no hashing or clamping.
    return nacl.bindings.crypto_scalarmult_ed25519_base_noclamp(k.to_bytes(32, "little"))


def check_properties(name: str, props: list, k: int, compressed: bytes, uncompressed: bytes | None):
    for prop in props:
        if prop == "short-x":
            ok = uncompressed[1] == 0
        elif prop == "short-y":
            ok = uncompressed[33] == 0
        elif prop == "short-private-key":
            ok = k < 2**248
        elif prop == "parent-short-x":
            ok = True  # checked where the parent is known
        else:
            raise SystemExit(f"{name}: unknown property {prop}")
        if not ok:
            raise SystemExit(f"{name}: property {prop} does not hold")


def ecdsa_outputs(name: str, domain: str, ref: dict) -> dict:
    k = derive_scalar(domain, ref, SECP256K1_N)
    compressed, uncompressed = secp_public(k)
    check_properties(name, ref.get("properties", []), k, compressed, uncompressed)
    return {
        "privateKey": k.to_bytes(32, "big").hex(),
        "publicKeyCompressed": compressed.hex(),
        "publicKeyUncompressed": uncompressed.hex(),
        "ethereumAddress": eth_address(uncompressed),
        "bitcoinWIF": {"mainnet": wif(k, False), "testnet": wif(k, True)},
    }


def eddsa_outputs(name: str, domain: str, ref: dict) -> dict:
    k = derive_scalar(domain, ref, ED25519_L)
    check_properties(name, ref.get("properties", []), k, b"", None)
    pub = ed_public(k)
    return {
        "privateKey": k.to_bytes(32, "big").hex(),
        "publicKey": pub.hex(),
        "xrplAddress": derive_classic_address("ED" + pub.hex().upper()),
        "solanaAddress": str(solders.pubkey.Pubkey.from_bytes(pub)),
    }


def parse_path(path: str) -> list[int]:
    parts = [p for p in path.split("/")[1:] if p != ""]
    indices = [int(p) for p in parts]
    if any(i >= 2**31 for i in indices):
        raise SystemExit(f"{path}: hardened indices are not supported by the tool")
    return indices


def ed_hd_child(k: int, chain_code: bytes, indices: list[int]) -> tuple[int, list[bytes]]:
    """The tool's non-hardened Ed25519 scheme: IL is read little-endian and added mod L.

    Returns the child scalar and the public key of every level, parent first.
    """
    pubs = [ed_public(k)]
    for index in indices:
        digest = hmac.new(chain_code, pubs[-1] + index.to_bytes(4, "big"), hashlib.sha512).digest()
        k = (k + int.from_bytes(digest[:32], "little")) % ED25519_L
        chain_code = digest[32:]
        pubs.append(ed_public(k))
    return k, pubs


def xpub_ed25519(chain_code: bytes, pub: bytes) -> str:
    payload = XPUB_MAINNET + b"\x00" + b"\x00" * 4 + b"\x00" * 4 + chain_code + b"\x00" + pub
    return base58.b58encode_check(payload).decode()


def hd_outputs(domain: str, spec_hd: dict, vaults: dict) -> dict:
    vault = vaults[spec_hd["vault"]]
    ecdsa_k = derive_scalar(domain, vault["ecdsa"], SECP256K1_N)
    eddsa_k = derive_scalar(domain, vault["eddsa"], ED25519_L)
    cc_secp = label_bytes(domain, spec_hd["chainCodes"]["secp256k1"], 0)
    cc_ed = label_bytes(domain, spec_hd["chainCodes"]["ed25519"], 0)

    secp_tree = BIP32(chaincode=cc_secp, privkey=ecdsa_k.to_bytes(32, "big"), network="main")
    secp_xpub = secp_tree.get_xpub()
    ed_xpub = xpub_ed25519(cc_ed, ed_public(eddsa_k))

    rows = []
    for row in spec_hd["rows"]:
        path, props = row["path"], row.get("properties", [])
        indices = parse_path(path)
        if row["curve"] == "secp256k1":
            child_k = int.from_bytes(secp_tree.get_privkey_from_path(path), "big")
            compressed, uncompressed = secp_public(child_k)
            if bytes.fromhex(secp_tree.get_pubkey_from_path(path).hex()) != compressed:
                raise SystemExit(f"{path}: bip32 public key disagrees with coincurve")
            check_properties(path, props, child_k, compressed, uncompressed)
            if "parent-short-x" in props:
                parent = secp_tree.get_pubkey_from_path("m/" + "/".join(map(str, indices[:-1])))
                if parent[1] != 0:
                    raise SystemExit(f"{path}: parent X is not short")
            rows.append({
                "address": eth_address(uncompressed),
                "xpub": secp_xpub,
                "path": path,
                "algorithm": "ECDSA",
                "curve": "secp256k1",
                "publicKey": compressed.hex(),
                "privateKey": child_k.to_bytes(32, "big").hex(),
                "wif": wif(child_k, False),
            })
        else:
            child_k, pubs = ed_hd_child(eddsa_k, cc_ed, indices)
            check_properties(path, props, child_k, b"", None)
            rows.append({
                "address": str(solders.pubkey.Pubkey.from_bytes(pubs[-1])),
                "xpub": ed_xpub,
                "path": path,
                "algorithm": "EDDSA",
                "curve": "Edwards25519",
                "publicKey": pubs[-1].hex(),
                "privateKey": child_k.to_bytes(32, "big").hex(),
                "wif": "",
            })
    return {"vault": spec_hd["vault"], "csv": spec_hd["csv"], "rows": rows}


def write_csv(path: Path, rows: list):
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(["address", "xpub", "path", "algorithm", "curve", "flags"])
    for r in rows:
        w.writerow([r["address"], r["xpub"], r["path"], r["algorithm"], r["curve"], 0])
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(buf.getvalue())


def main() -> int:
    spec = json.loads((KAT_DIR / "spec.json").read_text())
    if spec["formatVersion"] != 1:
        raise SystemExit("unsupported spec formatVersion")
    domain = spec["domain"]
    vaults = {v["id"]: v for v in spec["vaults"]}

    out_vaults = {}
    for vid, v in vaults.items():
        out_vaults[vid] = {
            "ecdsa": ecdsa_outputs(vid, domain, v["ecdsa"]),
            "eddsa": eddsa_outputs(vid, domain, v["eddsa"]) if v.get("eddsa") else None,
        }

    # Vaults of negative cases: the tool reconstructs their keys and must refuse them. Their keys
    # are listed so the runners can check that no output contains them.
    out_negative = {}
    for v in spec.get("negativeVaults", []):
        out_negative[v["id"]] = {
            "ecdsa": ecdsa_outputs(v["id"], domain, v["ecdsa"]),
            "eddsa": eddsa_outputs(v["id"], domain, v["eddsa"]) if v.get("eddsa") else None,
        }

    out_hd = {}
    for h in spec["hd"]:
        out_hd[h["id"]] = hd_outputs(domain, h, vaults)
        write_csv(KAT_DIR / h["csv"], out_hd[h["id"]]["rows"])

    expected = {
        "comment": "PUBLIC TEST DATA, never fund these keys. Generated by reference/kat_reference.py from spec.json; do not edit by hand.",
        "formatVersion": 1,
        "producedBy": {
            "python": f"{sys.version_info.major}.{sys.version_info.minor}",
            "libraries": {name: version(name) for name in LIBRARIES},
            "fields": FIELD_SOURCES,
        },
        "vaults": out_vaults,
        "negativeVaults": out_negative,
        "hd": out_hd,
    }
    (KAT_DIR / "expected.json").write_text(json.dumps(expected, indent=2, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
