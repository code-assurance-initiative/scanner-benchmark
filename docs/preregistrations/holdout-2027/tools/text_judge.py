#!/usr/bin/env python3
"""text_judge.py — five blind judges read a text and say whether it is correct, complete and understandable.

Each judge is a fresh `claude -p` session with no tools, no MCP, no memory and no session: it sees only the text, the
audience it is written for, and the FACTS it must be checked against (source text, data, the decisions it implements).
It does not see who wrote it, the other judges, or earlier rounds. Judges run at most two at a time (headless runs start
every MCP server otherwise; the box has OOMed on more).

    python3 text_judge.py run CASE.json [--judges 5] [--model ID] [--out VERDICT.json]
    python3 text_judge.py show VERDICT.json

CASE.json: {"title": str, "audience": str, "text": str, "facts": [{"name": str, "body": str}], "focus": [str]?}

Pass: at least 4 of 5 judges answer yes on each of correct, complete and understandable. Every issue any judge raises is
listed, so a pass with a named factual error is still read and fixed by the author.
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import hashlib
import json
import re
import subprocess
import sys
import time
from pathlib import Path

MODEL = "claude-opus-5-5"
CACHE = Path(__file__).resolve().parent.parent / "judge-cache"
QUORUM = 4

PROMPT = """You are an independent reviewer. You did not write the text below and you do not know who did. Review it on
your own; nobody else's opinion is available to you.

Audience: {audience}

Judge the TEXT on three questions:

1. CORRECT: every statement agrees with the FACTS given (and with general technical knowledge where the facts are
   silent). A number, a claim about what something does, or a rule that the facts contradict or do not support is an
   error. Say exactly which sentence is wrong and why.
2. COMPLETE: the text says what its audience needs to act on it or understand it; nothing the audience needs is left
   out or left implicit.
3. UNDERSTANDABLE: a reader of that audience, new to this project, understands it on first reading: no insider terms,
   internal codes or abbreviations left unexplained, no sentence that needs knowledge the text does not give.
{focus}
Give every issue a severity:
- "blocking": a factual error; a statement the facts do not support; a rule or scope that is wrong (too wide, too
  narrow, contradictory); something the audience needs and cannot do without; a sentence the audience would
  misunderstand or cannot understand.
- "minor": the text is right and usable, but could be clearer, shorter or better arranged.
Answer a criterion false ONLY if you found a blocking issue under it; minor issues alone leave it true.
Answer ONLY with one JSON object, no prose before or after:
{{"correct": true|false, "complete": true|false, "understandable": true|false,
  "issues": [{{"criterion": "correct"|"complete"|"understandable", "severity": "blocking"|"minor", "quote": "<the exact words>", "problem": "<what is wrong>", "fix": "<what it should say>"}}]}}
List every issue you find, blocking and minor; an empty list means you found none.

=== FACTS ===
{facts}

=== TEXT: {title} ===
{text}
"""


def prompt(case: dict) -> str:
    facts = "\n\n".join(f"--- {f['name']} ---\n{f['body']}" for f in case.get("facts", [])) or "(none given)"
    focus = ""
    if case.get("focus"):
        focus = "\nAlso check in particular:\n" + "\n".join(f"- {x}" for x in case["focus"]) + "\n"
    return PROMPT.format(audience=case["audience"], focus=focus, facts=facts, title=case["title"], text=case["text"])


READ_DIRS: list[str] = []   # set by a caller that lets the model read source (read-only tools only)


def call_claude(model: str, text: str, timeout: int = 1200) -> tuple[str, dict]:
    tools = "Read,Grep,Glob" if READ_DIRS else ""
    argv = ["claude", "-p", "--model", model, "--output-format", "json", "--tools", tools,
            "--safe-mode", "--no-session-persistence", "--strict-mcp-config",
            "--disable-slash-commands", "--system-prompt", ""]
    for d in READ_DIRS:
        argv += ["--add-dir", d]
    t0 = time.time()
    try:
        p = subprocess.run(argv, input=text, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return "", {"error": "Timeout"}
    if p.returncode != 0:
        return "", {"error": f"exit{p.returncode}", "stderr": (p.stderr or "")[:400]}
    try:
        d = json.loads(p.stdout)
    except json.JSONDecodeError:
        return "", {"error": "NonJsonEnvelope"}
    return d.get("result") or "", {"cost_usd": d.get("total_cost_usd"), "secs": round(time.time() - t0, 1)}


def parse(reply: str) -> dict | None:
    m = re.search(r"\{.*\}", reply, re.S)
    if not m:
        return None
    try:
        d = json.loads(m.group(0))
    except json.JSONDecodeError:
        return None
    if not all(isinstance(d.get(k), bool) for k in ("correct", "complete", "understandable")):
        return None
    d["issues"] = [i for i in d.get("issues") or [] if isinstance(i, dict)]
    return d


def judge_once(case: dict, j: int, model: str, call=call_claude) -> dict:
    text = prompt(case)
    key = hashlib.sha256(f"{model}|{j}|{text}".encode()).hexdigest()[:24]
    cached = CACHE / f"{key}.json"
    if cached.exists():
        return json.loads(cached.read_text())
    for _attempt in range(3):
        reply, env = call(model, text)
        verdict = parse(reply)
        if verdict is not None:
            out = {"judge": j, "verdict": verdict, "envelope": env}
            CACHE.mkdir(parents=True, exist_ok=True)
            cached.write_text(json.dumps(out, indent=1))
            return out
    return {"judge": j, "verdict": None, "envelope": env}


def tally(case: dict, results: list[dict]) -> dict:
    ok = [r["verdict"] for r in results if r["verdict"] is not None]
    counts = {k: sum(1 for v in ok if v[k]) for k in ("correct", "complete", "understandable")}
    passed = len(ok) >= QUORUM and all(n >= QUORUM for n in counts.values())
    issues = [dict(i, judge=r["judge"]) for r in results if r["verdict"] for i in r["verdict"]["issues"]]
    return {"title": case["title"], "judges": len(results), "answered": len(ok), "yes": counts, "passed": passed,
            "issues": issues}


def run(case: dict, judges: int, model: str, call=call_claude) -> dict:
    with cf.ThreadPoolExecutor(max_workers=2) as ex:
        results = list(ex.map(lambda j: judge_once(case, j, model, call), range(judges)))
    return tally(case, results)


def show(v: dict) -> str:
    lines = [f"{v['title']}: {'PASS' if v['passed'] else 'FAIL'}  ({v['answered']}/{v['judges']} answered; yes: "
             + ", ".join(f"{k} {n}" for k, n in v["yes"].items()) + ")"]
    for i in v["issues"]:
        lines.append(f"  [j{i['judge']} {i.get('criterion')} {i.get('severity','?')}] \"{(i.get('quote') or '')[:140]}\"\n      -> {i.get('problem')}\n      fix: {i.get('fix')}")
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run"); r.add_argument("case"); r.add_argument("--judges", type=int, default=5)
    r.add_argument("--model", default=MODEL); r.add_argument("--out")
    s = sub.add_parser("show"); s.add_argument("verdict")
    a = ap.parse_args()
    if a.cmd == "show":
        print(show(json.loads(Path(a.verdict).read_text()))); return 0
    case = json.loads(Path(a.case).read_text())
    v = run(case, a.judges, a.model)
    if a.out:
        Path(a.out).write_text(json.dumps(v, indent=1, ensure_ascii=False))
    print(show(v))
    return 0 if v["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
