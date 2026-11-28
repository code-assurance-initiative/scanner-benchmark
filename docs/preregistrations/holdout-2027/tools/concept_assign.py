#!/usr/bin/env python3
"""concept_assign.py: CAI's assignment of each harness concept to the scored dimensions it evidences (holdout-2027
PROTOCOL.md section 4), from the concept descriptions and the dimension pages only, never from an engine's mapping.

    python3 concept_assign.py vote  --out cells/concepts [--votes 5] [--batch 12] [--parallel 2]
    python3 concept_assign.py table --out cells/concepts --dir holdout-2027

A dimension is assigned to a concept when a majority of five votes says so. Each vote is a fresh `claude -p` session
with no tools and no memory that sees the concepts of its batch and, for every scored dimension, its name and its
page's Property section. `table` writes concept-assignment.tsv, concept-assignment-gaps.md (3-2 decisions) and
concept-gaps.md (concepts with no dimension, dimensions with no concept).
"""
import argparse
import collections
import concurrent.futures as cf
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from text_judge import call_claude, MODEL  # noqa: E402
from cell_table import pages  # noqa: E402

CAI = os.path.expanduser("~/RiderProjects/CAI")
TAXONOMY = os.path.expanduser("~/RiderProjects/scanner-benchmark/taxonomy.json")

PROMPT = """You are assigning the concepts of a code benchmark's taxonomy to the dimensions of a public code-quality
standard. A benchmark entry labels one concept at one place in a repository: a planted instance of it (a defect), or
a look-alike that is not one. A concept EVIDENCES a dimension when a planted instance of the concept is an instance of
the property the dimension's page defines, so that the entry tests whether an engine measures that dimension.

Rules:
- Assign a dimension only when the concept's description is an instance of that dimension's property as defined, not
  when the two are merely about the same topic.
- A dimension is defined by WHAT is wrong, never by how an engine finds it. Where a dimension's page says its property
  is observed in a particular way (for example on the running application, in rendered pages, or from history), a
  concept describing the same defect evidences it whatever way the concept's description says it shows: a missing
  security header is the same defect whether read from configuration or from a response.
- A concept may evidence several dimensions, or none.
- Go only by the texts below.

THE DIMENSIONS (id, name, and its page's Property section):

{dims}

THE CONCEPTS TO ASSIGN:

{concepts}

Answer with ONLY a JSON object: {{"<concept id>": ["<dimension id>", ...], ...}} covering every concept above.
"""


def dims_text():
    out = []
    for did, t in pages(CAI).items():
        name = t.splitlines()[0].lstrip("# ").strip()
        m = re.search(r"^## Property\n(.*?)(?=^## )", t, re.S | re.M)
        out.append(f"[{name}]\n{m.group(1).strip()}")
    return "\n\n".join(out)


def concepts():
    return {c["id"]: c for c in json.load(open(TAXONOMY))["concepts"]}


def vote(out, votes, batch, parallel, model):
    cs, dt = concepts(), dims_text()
    scored = set(pages(CAI))
    ids = sorted(cs)
    jobs = []
    for k in range(votes):
        todo = [c for c in ids if not os.path.exists(os.path.join(out, f"{c}.v{k}.json"))]
        order = todo[(k * 7) % len(todo):] + todo[:(k * 7) % len(todo)] if todo else []
        jobs += [(k, order[i:i + batch]) for i in range(0, len(order), batch)]

    def one(job):
        k, b = job
        body = "\n\n".join(f"- {c}: {cs[c]['title']} ({cs[c]['kind']}). {cs[c]['description']}" for c in b)
        meta = {}
        for _ in range(3):
            reply, meta = call_claude(model, PROMPT.format(dims=dt, concepts=body))
            m = re.search(r"\{.*\}", reply, re.S)
            try:
                d = json.loads(m.group(0)) if m else None
            except json.JSONDecodeError:
                d = None
            if isinstance(d, dict) and set(d) == set(b) and all(set(v) <= scored for v in d.values()):
                for c in b:
                    json.dump(sorted(d[c]), open(os.path.join(out, f"{c}.v{k}.json"), "w"))
                return f"v{k} {len(b)} concepts ok {meta.get('secs')}s"
        return f"v{k} {' '.join(b)} FAILED {meta}"

    with cf.ThreadPoolExecutor(parallel) as ex:
        for msg in ex.map(one, jobs):
            print(msg, flush=True)


def table(out, d):
    cs = concepts()
    scored = list(pages(CAI))
    rows, gaps, used = [], [], set()
    for c in sorted(cs):
        vs, k = [], 0
        while os.path.exists(os.path.join(out, f"{c}.v{k}.json")):
            vs.append(set(json.load(open(os.path.join(out, f"{c}.v{k}.json"))))); k += 1
        cnt = collections.Counter(x for v in vs for x in v)
        assigned = sorted(x for x, n in cnt.items() if n * 2 > len(vs))
        used |= set(assigned)
        rows.append((c, assigned, {x: n for x, n in sorted(cnt.items())}, len(vs)))
        gaps += [(c, x, n) for x, n in sorted(cnt.items()) if n in (2, 3) and len(vs) == 5]
    with open(os.path.join(d, "concept-assignment.tsv"), "w") as f:
        f.write("concept\tdimensions\tvotes_per_dimension\tvotes\n")
        for c, a, cnt, n in rows:
            f.write(f"{c}\t{','.join(a)}\t{json.dumps(cnt)}\t{n}\n")
    with open(os.path.join(d, "concept-assignment-gaps.md"), "w") as f:
        f.write("# Concept assignments decided three votes to two\n\n| Concept | Dimension | Yes votes | Verdict |\n|---|---|---|---|\n")
        for c, x, n in gaps:
            f.write(f"| {c} | {x} | {n}/5 | {'assigned' if n == 3 else 'not assigned'} |\n")
    none_c = [c for c, a, _, _ in rows if not a]
    none_d = [x for x in scored if x not in used]
    with open(os.path.join(d, "concept-gaps.md"), "w") as f:
        f.write(f"# Concept gaps\n\n## Concepts assigned to no scored dimension ({len(none_c)})\n\n")
        f.write("".join(f"- {c}: {cs[c]['title']}\n" for c in none_c))
        f.write(f"\n## Scored dimensions no concept evidences ({len(none_d)})\n\n")
        f.write("".join(f"- {x}\n" for x in none_d))
    print(json.dumps({"concepts": len(rows), "noDimension": len(none_c), "dimensionsWithoutConcept": len(none_d),
                      "splits": len(gaps)}))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["vote", "table"])
    ap.add_argument("--out", required=True)
    ap.add_argument("--dir", default=".")
    ap.add_argument("--votes", type=int, default=5)
    ap.add_argument("--batch", type=int, default=12)
    ap.add_argument("--parallel", type=int, default=2)
    ap.add_argument("--model", default=MODEL)
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    vote(a.out, a.votes, a.batch, a.parallel, a.model) if a.cmd == "vote" else table(a.out, a.dir)


if __name__ == "__main__":
    main()
