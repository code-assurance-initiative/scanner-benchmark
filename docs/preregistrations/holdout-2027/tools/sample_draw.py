#!/usr/bin/env python3
"""sample_draw.py: holdout-2027's review sample (PROTOCOL.md section 8), reproducible by anyone from public inputs.

    python3 sample_draw.py --beacon <hex randomness of the named drand quicknet round> --keys <dir> > sample.tsv
    python3 sample_draw.py --hashes --keys <dir>           # the key hashes to publish at the key freeze

<dir> holds the frozen answer keys, one file per unit, named <unit>.json, exactly the bytes hashed at the key freeze.
Everything else is derived here, so nothing can be chosen after the beacon is known:

entries  = every entry of every key whose label is must-fire, must-not-fire, clean, not-applicable or score-band, with
           its unit (file name without .json), its own `id`, and its stratum: the language of its `file` by EXT below
           (a `.h` file takes the key's first language when that is C, C++ or Objective-C), else (no file, or an
           extension not in EXT) the key's first `languages` value
seed     = sha256( beacon bytes || for each key in unit-name order: unit UTF-8 || 0x00 || sha256(key bytes) hex || 0x0a )
rank     = sha256( seed || language UTF-8 || 0x00 || unit UTF-8 || 0x00 || entry id UTF-8 ), a big-endian integer
size     = per language, max(30, ceil(0.05 * entries of that language)), never more than the language has
sample   = per language, the `size` entries of smallest rank (ties broken by unit, then entry id)
Standard library only.
"""
import argparse
import hashlib
import json
import math
import os
import sys
from collections import defaultdict

LABELS = ("must-fire", "must-not-fire", "clean", "not-applicable", "score-band")
EXT = {
    ".cs": "C#", ".cshtml": "C#", ".razor": "C#", ".fs": "F#", ".fsi": "F#", ".fsx": "F#", ".vb": "Visual Basic .NET",
    ".java": "Java", ".kt": "Kotlin", ".kts": "Kotlin", ".scala": "Scala", ".sc": "Scala", ".py": "Python",
    ".php": "PHP", ".rb": "Ruby", ".ex": "Elixir", ".exs": "Elixir", ".heex": "Elixir", ".erl": "Erlang",
    ".hrl": "Erlang", ".go": "Go", ".swift": "Swift", ".m": "Objective-C", ".mm": "Objective-C", ".dart": "Dart",
    ".rs": "Rust", ".js": "JavaScript", ".mjs": "JavaScript", ".cjs": "JavaScript", ".jsx": "JavaScript",
    ".ts": "TypeScript", ".mts": "TypeScript", ".cts": "TypeScript", ".tsx": "TypeScript", ".html": "HTML",
    ".htm": "HTML", ".css": "CSS", ".c": "C", ".h": "C", ".cc": "C++", ".cpp": "C++", ".cxx": "C++", ".hpp": "C++",
    ".hh": "C++", ".r": "R", ".R": "R",
}


def load_keys(d):
    keys = []
    for name in sorted(os.listdir(d)):
        if name.endswith(".json"):
            raw = open(os.path.join(d, name), "rb").read()
            keys.append((name[:-5], hashlib.sha256(raw).hexdigest(), json.loads(raw)))
    return keys


def language_of(entry, key):
    """The stratum of the draw: the language of the entry's file by EXT (a `.h` header takes the key's first language
    when that is C, C++ or Objective-C), else the key's first `languages` value."""
    langs = key.get("languages") or ["(none)"]
    f = entry.get("file")
    if f:
        ext = os.path.splitext(f)[1]
        if ext == ".h" and langs[0] in ("C", "C++", "Objective-C"):
            return langs[0]
        if ext in EXT:
            return EXT[ext]
    return langs[0]


def entries_of(keys):
    out = []
    for unit, _sha, key in keys:
        for e in key.get("entries", []):
            if e.get("label") in LABELS:
                out.append((language_of(e, key), unit, e["id"]))
    return out


def seed_of(beacon_hex, keys):
    h = hashlib.sha256(bytes.fromhex(beacon_hex))
    for unit, sha, _key in sorted(keys, key=lambda k: k[0]):
        h.update(unit.encode() + b"\x00" + sha.encode() + b"\n")
    return h.digest()


def draw(seed, entries):
    by_lang = defaultdict(list)
    for lang, unit, eid in entries:
        rank = int.from_bytes(hashlib.sha256(seed + lang.encode() + b"\x00" + unit.encode() + b"\x00"
                                             + eid.encode()).digest(), "big")
        by_lang[lang].append((rank, unit, eid))
    out = []
    for lang in sorted(by_lang):
        pool = sorted(by_lang[lang])
        size = min(len(pool), max(30, math.ceil(0.05 * len(pool))))
        out += [(lang, unit, eid) for _, unit, eid in pool[:size]]
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--keys", required=True)
    ap.add_argument("--beacon")
    ap.add_argument("--hashes", action="store_true")
    a = ap.parse_args()
    keys = load_keys(a.keys)
    if a.hashes:
        for unit, sha, _ in keys:
            sys.stdout.write(f"{unit}\t{sha}\n")
        return
    if not a.beacon:
        ap.error("--beacon is required for a draw")
    seed = seed_of(a.beacon, keys)
    sys.stdout.write(f"# seed {seed.hex()}\n")
    for row in draw(seed, entries_of(keys)):
        sys.stdout.write("\t".join(row) + "\n")


if __name__ == "__main__":
    main()
