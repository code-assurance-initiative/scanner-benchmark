#!/usr/bin/env python3
"""Derive holdout-2027's quota.json and cell-table-gaps.md from the cell table and the dimension levels.

    python3 derive_quota.py cell-table.tsv levels.tsv [--out DIR] [--check]

Targets per cell by the dimension's level (PROTOCOL.md section 5); a breadth floor of min(3, kinds) where the page names
more than one kind. A cell below 10/10 carries nLt10 with its level as the reason. --check exits 1 when the files in
DIR differ from what the rules produce. Standard library only.
"""
import argparse
import csv
import json
import os
import sys

TARGET = {"element": (10, 10), "project": (6, 6), "repository": (5, 5), "history": (6, 6), "running": (5, 5)}
REASON = {
    "project": "project-level property: one label per project or module; a unit holds a few",
    "repository": "repository-level property: one label per repository",
    "history": "read from version history: needs a unit with scripted multi-author history",
    "running": "read from the started application: one label per started application",
}


def derive(cells_path, levels_path):
    levels = {r["dimension"]: r for r in csv.DictReader(open(levels_path, encoding="utf-8"), delimiter="\t")}
    cells, gaps = [], []
    for r in csv.DictReader(open(cells_path, encoding="utf-8"), delimiter="\t"):
        if r["yes_votes"] in ("2", "3"):
            gaps.append(r)
        if r["applies"] != "yes":
            continue
        lv = levels[r["dimension"]]
        plants, traps = TARGET[lv["level"]]
        cell = {"dimension": r["dimension"], "language": r["language"], "level": lv["level"],
                "plants": plants, "traps": traps, "votes": f"{r['yes_votes']}/{r['votes']}"}
        kinds = int(lv["kinds"])
        if kinds > 1:
            cell["minDistinctKinds"] = min(3, kinds)
        if plants < 10:
            cell["nLt10"] = REASON[lv["level"]]
        cells.append(cell)
    langs = sorted({c["language"] for c in cells})
    totals = {l: {"cells": sum(c["language"] == l for c in cells),
                  "plants": sum(c["plants"] for c in cells if c["language"] == l),
                  "traps": sum(c["traps"] for c in cells if c["language"] == l)} for l in langs}
    quota = {"set": "holdout-2027", "rubric": "rubric-2026.11.6", "cells": cells, "totals": totals,
             "total": {"cells": len(cells), "plants": sum(c["plants"] for c in cells),
                       "traps": sum(c["traps"] for c in cells),
                       "nLt10": sum("nLt10" in c for c in cells)}}
    md = ["# Cells decided three votes to two", "",
          "Each row is a (dimension, language) cell where the five votes split 3-2. The majority stands for this",
          "window; the dimension's page does not settle the language in its *Applies to* section and is clarified by a",
          "proposal under decision 0013 before the next protocol.", "",
          "| Dimension | Language | Verdict | Yes votes |", "|---|---|---|---|"]
    md += [f"| {g['dimension']} | {g['language']} | {g['applies']} | {g['yes_votes']}/5 |" for g in gaps]
    return quota, "\n".join(md) + "\n"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cells")
    ap.add_argument("levels")
    ap.add_argument("--out", default=".")
    ap.add_argument("--check", action="store_true")
    a = ap.parse_args()
    quota, md = derive(a.cells, a.levels)
    qj = json.dumps(quota, indent=1, ensure_ascii=False) + "\n"
    qp, mp = os.path.join(a.out, "quota.json"), os.path.join(a.out, "cell-table-gaps.md")
    if a.check:
        same = os.path.exists(qp) and open(qp).read() == qj and os.path.exists(mp) and open(mp).read() == md
        print("quota.json and cell-table-gaps.md match the rules" if same else "DIFFERS from the rules")
        return 0 if same else 1
    open(qp, "w").write(qj)
    open(mp, "w").write(md)
    print(json.dumps(quota["total"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
