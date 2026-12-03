"""BONY-3613 spike: summarise macOS crash reports (.ips) as RESULT lines.

An .ips file is one JSON header line followed by a JSON body. Prints the process, exception,
termination reason, WebKit's application-specific message and the top frames of the crashed thread.
Usage: python3 -I ips-summary.py <file.ips>...
"""

import json
import sys


def frames(body, limit=8):
    threads = body.get("threads") or []
    idx = body.get("faultingThread", 0)
    if idx >= len(threads):
        return []
    images = body.get("usedImages") or []
    out = []
    for f in threads[idx].get("frames", [])[:limit]:
        i = f.get("imageIndex")
        image = images[i].get("name", "?") if i is not None and i < len(images) else "?"
        out.append(f"{image}!{f.get('symbol', hex(f.get('imageOffset', 0)))}")
    return out


def main(paths):
    for path in paths:
        with open(path, encoding="utf-8") as fh:
            header = json.loads(fh.readline())
            body = json.loads(fh.read())
        name = body.get("procName") or header.get("name", "?")
        exc = body.get("exception") or {}
        term = body.get("termination") or {}
        asi = body.get("asi") or {}
        print(f"RESULT crash {name} ({path.rsplit('/', 1)[-1]})")
        print(f"RESULT crash   exception: {exc.get('type', '?')} {exc.get('signal', '')} {exc.get('subtype', '')}".rstrip())
        if term:
            reasons = "; ".join(term.get("reasons") or [])
            print(f"RESULT crash   termination: {term.get('namespace', '?')} {term.get('indicator', '')} {reasons}".rstrip())
        for lib, msgs in asi.items():
            for msg in msgs:
                print(f"RESULT crash   asi {lib}: {msg}")
        for fr in frames(body):
            print(f"RESULT crash   frame: {fr}")


if __name__ == "__main__":
    main(sys.argv[1:])
