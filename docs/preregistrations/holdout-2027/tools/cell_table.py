#!/usr/bin/env python3
"""cell_table.py: the (scored dimension x language) cells a holdout must cover, read from CAI's dimension pages only.

    python3 cell_table.py classify --cai ~/RiderProjects/CAI --out cells/ [--votes 3] [--batch 4] [--parallel 2]
    python3 cell_table.py settle   --out cells/ [--extra 2]      # 2 more blind votes on every page with a split cell
    python3 cell_table.py table    --cai ~/RiderProjects/CAI --out cells/ > cell-table.tsv

A cell applies when the page's "Applies to" section (read with the rest of the page) says the property can occur in
code of that language. Scored = in the rubric catalog and not declared advisory. Each vote is a fresh `claude -p` with
no tools, no MCP and no memory, seeing only the pages: never CCA's code, catalog or backlog (holdout independence).
A cell's verdict is the majority of its votes; a page with any split cell gets extra votes so the split cells have 5.
"""
import argparse
import concurrent.futures as cf
import json
import os
import collections
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from text_judge import call_claude, MODEL  # noqa: E402

LANGS = ["C#", "F#", "Visual Basic .NET", "Java", "Kotlin", "Scala", "Python", "PHP", "Ruby", "Elixir", "Erlang", "Go",
         "Swift", "Objective-C", "Dart", "Rust", "JavaScript", "TypeScript", "HTML", "CSS", "C", "C++", "R"]
RUBRIC = "rubric-2026.11.6"

PROMPT = """You are reading pages of a public code-quality standard. Each page defines one dimension: a property of
code. For each page below, decide for EACH of these {n} languages whether the dimension applies to a repository's code
written in that language, as the page's "Applies to" section states it (read with the rest of the page):

{langs}

Rules:
- Go only by what the page says. "Any language" means every language listed, markup and styles included, unless the
  page excludes them. "Any programming language" excludes HTML and CSS (they are markup and styles, not programming
  languages) unless the page includes them.
- Where the page says the dimension applies to any language that has some feature (for example "any language with
  classes", "any language in which a function can call itself"), decide from general knowledge of that language
  whether it has the feature. A language that has it applies.
- A page that names an explicit closed list of languages applies to exactly those.
- A page that applies to markup (HTML) applies to HTML; to styles, CSS. A page about web UI built in any language
  applies to HTML, CSS, JavaScript and TypeScript, and to other languages only where the page says so.
- Markup and styles are cells of HTML and CSS wherever they are written: markup in a server-side template (Razor,
  JSP, Thymeleaf, ERB, HEEx, Twig, Jinja and the like) is an HTML cell, not a cell of the template's host language.
  Markup written inside JavaScript or TypeScript code (JSX, TSX, single-file components) is also a cell of JavaScript
  and TypeScript when the page names that form. A dimension that reads a page as a browser renders it (what the
  user sees and what the page loads) applies to the languages of what is rendered (HTML, CSS, JavaScript,
  TypeScript), not to the server language that produced it. A dimension that reads what a running application does
  at its boundary (its HTTP responses, headers, cookies, which URLs answer, the ports it opens) applies to every
  language in which such an application can be written.
- When the page is ambiguous for a language, decide as a careful reader would and say why in the reason.

Answer with ONLY a JSON object: {{"<page id>": {{"applies": ["<language>", ...], "doubts": {{"<language>": "<why>"}}}}, ...}}
using the language names exactly as listed. "doubts" lists only languages you were unsure about.

{pages}
"""


def pages(cai):
    cat = json.load(open(os.path.join(cai, "rubrics", RUBRIC, "rubric-catalog.json")))["dimensions"]
    scored = sorted((d["id"] for d in cat if not d.get("advisory")), key=lambda s: (re.sub(r"\d+", "", s), int(re.sub(r"\D", "", s) or 0)))
    out = {}
    for did in scored:
        out[did] = open(os.path.join(cai, "docs", "spec", "dimensions", f"{did}.md"), encoding="utf-8").read()
    return out


def ask(batch, texts, model):
    body = "\n\n".join(f"=== PAGE {did} ===\n{texts[did]}" for did in batch)
    prompt = PROMPT.format(n=len(LANGS), langs="\n".join(f"- {l}" for l in LANGS), pages=body)
    reply, meta = call_claude(model, prompt)
    m = re.search(r"\{.*\}", reply, re.S)
    try:
        d = json.loads(m.group(0)) if m else None
    except json.JSONDecodeError:
        d = None
    if not isinstance(d, dict) or set(d) != set(batch):
        return None, meta
    for did, v in d.items():
        bad = [l for l in v.get("applies", []) if l not in LANGS]
        if bad:
            return None, {**meta, "error": f"unknown languages {bad}"}
    return d, meta


LEVEL_PROMPT = """You are reading pages of a public code-quality standard. Each page defines one dimension. For each
page below, read its "Unit and denominator" and "Population" sections and answer two questions:

1. level: at what level does the page locate one instance of the property (the thing a finding points at)? One of:
   - "element": a function, statement, file, type, manifest entry, dependency, configuration entry or similar, of
     which a repository can hold many;
   - "project": a project, module or package of the repository's build, of which a repository holds a few;
   - "repository": the repository as a whole (it has the property or not, or one score for the whole repository);
   - "history": an instance that can only be read from the repository's version history (commits, authors, age);
   - "running": an instance that can only be read from the started application (its HTTP responses, rendered pages,
     running containers).
2. kinds: how many distinct kinds of instance the page names that each count toward the dimension (for example
   several marker kinds, several rules, several cases). 1 when the page defines one kind.

Answer with ONLY a JSON object: {{"<page id>": {{"level": "<level>", "kinds": <n>, "why": "<one sentence>"}}, ...}}

{pages}
"""
LEVELS = {"element", "project", "repository", "history", "running"}


def run_level(texts, out, votes, batch, parallel, model):
    jobs = []
    ids = list(texts)
    for k in range(votes):
        todo = [d for d in ids if not os.path.exists(os.path.join(out, f"{d}.l{k}.json"))]
        order = todo[k % len(todo):] + todo[:k % len(todo)] if todo else []
        jobs += [(k, order[i:i + batch]) for i in range(0, len(order), batch)]

    def one(job):
        k, b = job
        for _ in range(3):
            body = "\n\n".join(f"=== PAGE {d} ===\n{texts[d]}" for d in b)
            reply, meta = call_claude(model, LEVEL_PROMPT.format(pages=body))
            m = re.search(r"\{.*\}", reply, re.S)
            try:
                d = json.loads(m.group(0)) if m else None
            except json.JSONDecodeError:
                d = None
            if isinstance(d, dict) and set(d) == set(b) and all(v.get("level") in LEVELS for v in d.values()):
                for did in b:
                    json.dump(d[did], open(os.path.join(out, f"{did}.l{k}.json"), "w"), indent=1)
                return f"l{k} {' '.join(b)} ok"
        return f"l{k} {' '.join(b)} FAILED {meta}"

    with cf.ThreadPoolExecutor(parallel) as ex:
        for msg in ex.map(one, jobs):
            print(msg, flush=True)


def vote_file(out, did, k):
    return os.path.join(out, f"{did}.v{k}.json")


def run_votes(texts, ids, votes_from, votes_to, out, batch, parallel, model):
    """Votes k in [votes_from, votes_to) for each page in ids, batched; a batch's pages are shuffled per vote so a
    page's neighbours differ between votes. Resumes: a vote already on disk is not asked again."""
    jobs = []
    for k in range(votes_from, votes_to):
        todo = [d for d in ids if not os.path.exists(vote_file(out, d, k))]
        order = todo[k % len(todo):] + todo[:k % len(todo)] if todo else []
        for i in range(0, len(order), batch):
            jobs.append((k, order[i:i + batch]))

    def one(job):
        k, b = job
        for attempt in range(3):
            d, meta = ask(b, texts, model)
            if d:
                for did in b:
                    json.dump(d[did], open(vote_file(out, did, k), "w"), indent=1)
                return f"v{k} {' '.join(b)} ok {meta.get('secs')}s"
        return f"v{k} {' '.join(b)} FAILED {meta}"

    with cf.ThreadPoolExecutor(parallel) as ex:
        for msg in ex.map(one, jobs):
            print(msg, flush=True)


def tally(out, did):
    vs = []
    k = 0
    while os.path.exists(vote_file(out, did, k)):
        vs.append(json.load(open(vote_file(out, did, k))))
        k += 1
    return vs


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["classify", "settle", "table", "level", "levels"])
    ap.add_argument("--cai", default=os.path.expanduser("~/RiderProjects/CAI"))
    ap.add_argument("--out", required=True)
    ap.add_argument("--votes", type=int, default=3)
    ap.add_argument("--extra", type=int, default=2)
    ap.add_argument("--batch", type=int, default=4)
    ap.add_argument("--parallel", type=int, default=2)
    ap.add_argument("--model", default=MODEL)
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    texts = pages(a.cai)
    if a.cmd == "classify":
        run_votes(texts, list(texts), 0, a.votes, a.out, a.batch, a.parallel, a.model)
    elif a.cmd == "settle":
        split = []
        for did in texts:
            vs = tally(a.out, did)
            for l in LANGS:
                yes = sum(l in v["applies"] for v in vs)
                if 0 < yes < len(vs) and len(vs) < a.votes + a.extra:
                    split.append(did)
                    break
        print(f"pages with a split cell: {len(split)}: {' '.join(split)}", flush=True)
        n = len(tally(a.out, split[0])) if split else 0
        run_votes(texts, split, n, a.votes + a.extra, a.out, a.batch, a.parallel, a.model)
    elif a.cmd == "level":
        run_level(texts, a.out, a.votes, a.batch, a.parallel, a.model)
    elif a.cmd == "levels":
        print("dimension\tlevel\tvotes\tkinds\tsplit")
        for did in texts:
            vs, k = [], 0
            while os.path.exists(os.path.join(a.out, f"{did}.l{k}.json")):
                vs.append(json.load(open(os.path.join(a.out, f"{did}.l{k}.json")))); k += 1
            c = collections.Counter(v["level"] for v in vs)
            lvl, n = c.most_common(1)[0]
            kinds = sorted(v.get("kinds", 1) for v in vs)[len(vs) // 2]
            print(f"{did}\t{lvl}\t{n}/{len(vs)}\t{kinds}\t{dict(c) if len(c) > 1 else ''}")
    else:
        print("dimension\tlanguage\tapplies\tyes_votes\tvotes\tdoubts")
        for did in texts:
            vs = tally(a.out, did)
            for l in LANGS:
                yes = sum(l in v["applies"] for v in vs)
                doubts = " | ".join(v.get("doubts", {}).get(l, "") for v in vs if v.get("doubts", {}).get(l))
                print(f"{did}\t{l}\t{'yes' if yes * 2 > len(vs) else 'no'}\t{yes}\t{len(vs)}\t{doubts[:300]}")


if __name__ == "__main__":
    main()
