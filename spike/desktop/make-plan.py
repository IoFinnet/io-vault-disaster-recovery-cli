#!/usr/bin/env python3
# BONY-3613 spike: writes the selftest plan (synthetic fixtures from test-files/ and their test
# mnemonics from internal/web/verify_test.go) into OUT_DIR, copying the fixtures next to it.
import json, os, re, shutil, sys

root, out = sys.argv[1], sys.argv[2]
src = open(os.path.join(root, "internal/web/verify_test.go")).read()
const = lambda name: re.search(name + r'\s*=\s*"([^"]+)"', src).group(1)
os.makedirs(out, exist_ok=True)
files = []
for key in ("bvn", "x2q", "u44"):
    name = f"new_{key}.json"
    shutil.copy(os.path.join(root, "test-files", name), os.path.join(out, name))
    files.append({"path": name, "mnemonic": const("fixtureMnemonic" + key.capitalize())})
json.dump({"vaultId": const("fixtureLqnsVaultID"), "files": files}, open(os.path.join(out, "plan.json"), "w"))
print(os.path.join(out, "plan.json"))
