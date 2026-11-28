#!/usr/bin/env python3
"""catalogue.py: holdout-2027's category catalogue (PROTOCOL.md section 7), written by both model families under the
protocol's isolation: each session sees one dimension's page, the production-code page's name and the concepts the
taxonomy assigns to the dimension, and nothing else (no engine, no backlog, no repository).

    python3 catalogue.py claude --out cells/catalogue [--parallel 2]   # family 1 writes each dimension's categories
    python3 catalogue.py qwen   --out cells/catalogue                  # family 2 adds the shapes family 1 missed
    python3 catalogue.py review --out cells/catalogue                  # each family reviews the other's categories
    python3 catalogue.py build  --out cells/catalogue > categories.json  # only categories the other family kept

A category is one abstract line: a shape in which the property occurs (polarity TP) or a look-alike in which it does not
(polarity FP), with the concept it realises and the languages it fits. No code, no identifiers, no repository names.
"""
import argparse
import concurrent.futures as cf
import json
import os
import re
import sys
import time
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from text_judge import call_claude, MODEL  # noqa: E402
from cell_table import LANGS, pages  # noqa: E402

CAI = os.path.expanduser("~/RiderProjects/CAI")
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
QWEN = "qwen3.6:35b"
OLLAMA = "http://127.0.0.1:11434/api/chat"

RULES = """A category is one abstract line, written so that an author can later write many different plants or traps from
it. Write it from the dimension's page and general knowledge of real code. Rules:
- polarity "TP": a shape in which the property the page defines occurs (a real instance). polarity "FP": a look-alike
  that resembles an instance on the surface but is not one by the page's definition.
- one sentence each, abstract: no code, no identifiers, no file or repository names, no tool or engine names.
- concept: one of the concept ids listed below (the concepts CAI assigns to this dimension).
- languages: the languages (from the list below) the shape fits; ["*"] when it fits every language the page applies to.
- cover the kinds of instance the page names, the common real-world shapes, and the hard ones (instances that are easy
  to miss, look-alikes that are easy to mistake).
Languages: """ + ", ".join(LANGS)


def concepts_by_dim():
    t = json.load(open(os.path.expanduser("~/RiderProjects/scanner-benchmark/taxonomy.json")))["concepts"]
    out = {}
    for c in t:
        for d in c.get("dimensions", []):
            out.setdefault(d, []).append(f"- {c['id']}: {c['title']}. {c['description']}")
    return out


def parse(reply, concepts):
    m = re.search(r"\[.*\]", reply, re.S)
    try:
        a = json.loads(m.group(0)) if m else None
    except json.JSONDecodeError:
        return None
    ok = []
    for x in a or []:
        if not isinstance(x, dict) or x.get("polarity") not in ("TP", "FP") or not x.get("line"):
            continue
        if x.get("concept") not in concepts:
            continue
        langs = x.get("languages") or ["*"]
        if langs != ["*"] and not set(langs) <= set(LANGS):
            continue
        ok.append({"polarity": x["polarity"], "line": x["line"].strip(), "concept": x["concept"], "languages": langs})
    return ok or None


def prompt_first(did, page, cs):
    return f"""{RULES}

Write 6 to 14 categories for the dimension below: about two thirds TP, one third FP.
Answer with ONLY a JSON array of objects {{"polarity", "line", "concept", "languages"}}.

CONCEPTS ASSIGNED TO {did}:
{chr(10).join(cs)}

=== DIMENSION PAGE {did} ===
{page}"""


def prompt_second(did, page, cs, have):
    listed = "\n".join(f"- [{c['polarity']}] {c['line']}" for c in have)
    return f"""{RULES}

Another author has already written these categories for the dimension below:
{listed}

Add 2 to 6 categories that they MISSED: shapes or look-alikes that are genuinely different from every line above, not
rewordings. Answer with ONLY a JSON array of objects {{"polarity", "line", "concept", "languages"}}.

CONCEPTS ASSIGNED TO {did}:
{chr(10).join(cs)}

=== DIMENSION PAGE {did} ===
{page}"""


def prompt_review(did, page, cats):
    kind = {"TP": "REAL INSTANCE", "FP": "LOOK-ALIKE"}
    listed = "\n".join(f"{i}. [{kind[c['polarity']]}] ({c['concept']}) {c['line']}" for i, c in enumerate(cats))
    return f"""You review categories another author wrote for a code benchmark, against one dimension's page of a public
code-quality standard. There are two kinds of category:
- REAL INSTANCE: code in which the property the page defines occurs (the page would count it).
- LOOK-ALIKE: code that resembles an instance on the surface but in which the property does NOT occur by the page's
  definition (the page would not count it). A look-alike is correct when the page would NOT count it.
Keep a category only if ALL hold: it is correct for its kind by the page's definition; the line is consistent with
itself; it names no tool, engine, file or repository; and it is abstract (no code).
Answer with ONLY a JSON array, one object per category, in order: {{"n": <number>, "keep": true|false, "why": "<short>"}}.

CATEGORIES:
{listed}

=== DIMENSION PAGE {did} ===
{page}"""


def parse_review(reply, n):
    a = None
    m = re.search(r"\[.*\]", reply, re.S)
    if m:
        try:
            a = json.loads(m.group(0))
        except json.JSONDecodeError:
            a = None
    if not isinstance(a, list):  # some models answer with one object after another instead of an array
        a = []
        for t in re.findall(r"\{[^{}]*\}", reply, re.S):
            try:
                a.append(json.loads(t))
            except json.JSONDecodeError:
                pass
    got = {x.get("n"): x for x in a if isinstance(x, dict) and isinstance(x.get("keep"), bool)}
    return [got[i] for i in range(n)] if all(i in got for i in range(n)) else None


def call_qwen(prompt, timeout=1800):
    body = json.dumps({"model": QWEN, "messages": [{"role": "user", "content": prompt}], "stream": False,
                       "think": False, "options": {"num_ctx": 16384, "temperature": 0.4}}).encode()
    req = urllib.request.Request(OLLAMA, data=body, headers={"Content-Type": "application/json"})
    t0 = time.time()
    with urllib.request.urlopen(req, timeout=timeout) as r:
        d = json.loads(r.read())
    return d["message"]["content"], {"secs": round(time.time() - t0, 1), "digest": None}


def qwen_digest():
    req = urllib.request.Request("http://127.0.0.1:11434/api/tags")
    with urllib.request.urlopen(req, timeout=30) as r:
        for m in json.loads(r.read())["models"]:
            if m["name"] == QWEN:
                return m["digest"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["claude", "qwen", "review", "build"])
    ap.add_argument("--out", required=True)
    ap.add_argument("--parallel", type=int, default=2)
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    texts, cbd = pages(CAI), concepts_by_dim()
    if a.cmd == "claude":
        todo = [d for d in texts if not os.path.exists(os.path.join(a.out, f"{d}.claude.json"))]

        def one(did):
            cs = cbd.get(did, [])
            ids = {l.split(":")[0][2:] for l in cs}
            for _ in range(3):
                reply, meta = call_claude(MODEL, prompt_first(did, texts[did], cs))
                got = parse(reply, ids)
                if got:
                    json.dump({"family": "Claude", "model": MODEL, "categories": got},
                              open(os.path.join(a.out, f"{did}.claude.json"), "w"), indent=1)
                    return f"{did} claude {len(got)}"
            return f"{did} claude FAILED"
        with cf.ThreadPoolExecutor(a.parallel) as ex:
            for msg in ex.map(one, todo):
                print(msg, flush=True)
    elif a.cmd == "qwen":
        digest = qwen_digest()
        for did in texts:
            first = os.path.join(a.out, f"{did}.claude.json")
            dest = os.path.join(a.out, f"{did}.qwen.json")
            if os.path.exists(dest) or not os.path.exists(first):
                continue
            cs = cbd.get(did, [])
            ids = {l.split(":")[0][2:] for l in cs}
            have = json.load(open(first))["categories"]
            got = None
            for _ in range(3):
                reply, meta = call_qwen(prompt_second(did, texts[did], cs, have))
                got = parse(reply, ids)
                if got:
                    break
            if got:
                json.dump({"family": "Qwen", "model": QWEN, "digest": digest, "categories": got},
                          open(dest, "w"), indent=1)
            print(f"{did} qwen {len(got) if got else 'FAILED'} {meta.get('secs')}s", flush=True)
    elif a.cmd == "review":
        # Qwen reviews Claude's categories (one at a time, local); Claude reviews Qwen's (in parallel).
        def review(did, fam, caller):
            src = os.path.join(a.out, f"{did}.{fam}.json")
            dest = os.path.join(a.out, f"{did}.{fam}.review.json")
            if os.path.exists(dest) or not os.path.exists(src):
                return None
            cats = json.load(open(src))["categories"]
            for _ in range(3):
                reply, _meta = caller(prompt_review(did, texts[did], cats))
                got = parse_review(reply, len(cats))
                if got:
                    json.dump(got, open(dest, "w"), indent=1)
                    return f"{did} {fam} reviewed: kept {sum(g['keep'] for g in got)}/{len(got)}"
            return f"{did} {fam} review FAILED"

        def claude_call(p):
            return call_claude(MODEL, p)
        with cf.ThreadPoolExecutor(a.parallel) as ex:
            fut = [ex.submit(review, d, "qwen", claude_call) for d in texts]
            for did in texts:
                msg = review(did, "claude", call_qwen)
                if msg:
                    print(msg, flush=True)
            for f in fut:
                if f.result():
                    print(f.result(), flush=True)
    else:
        # A category whose concept the taxonomy no longer assigns to its dimension would label entries that count
        # toward no cell of it: left out, and logged on stderr.
        assigned = {c["id"]: set(c.get("dimensions", [])) for c in
                    json.load(open(os.path.expanduser("~/RiderProjects/scanner-benchmark/taxonomy.json")))["concepts"]}
        cats, n = [], 0
        for did in texts:
            for fam in ("claude", "qwen", "claude-fp"):
                p = os.path.join(a.out, f"{did}.{fam}.json")
                if not os.path.exists(p):
                    continue
                d = json.load(open(p))
                rp = os.path.join(a.out, f"{did}.{fam}.review.json")
                if not os.path.exists(rp):
                    continue  # never built from an unreviewed file
                kept = [r["keep"] for r in json.load(open(rp))]
                for c, k in zip(d["categories"], kept):
                    if not k:
                        continue
                    if did not in assigned.get(c["concept"], set()):
                        sys.stderr.write(f"left out: {did} {c['concept']} is no longer assigned to {did}\n")
                        continue
                    n += 1
                    cats.append({"id": f"{did}-{n:04d}", "dimension": did, **c, "family": d["family"],
                                 "model": d["model"], **({"digest": d["digest"]} if d.get("digest") else {})})
        print(json.dumps({"set": "holdout-2027", "categories": cats}, indent=1, ensure_ascii=False))


if __name__ == "__main__":
    main()
