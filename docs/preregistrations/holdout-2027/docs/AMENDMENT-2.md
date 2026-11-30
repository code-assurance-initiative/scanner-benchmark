# holdout-2027: amendment 2

Amends [PROTOCOL.md](PROTOCOL.md) and [AMENDMENT-1.md](AMENDMENT-1.md). The protocol was sealed with sha256
`bfc46a7153ed098dbf216d970ae00881d6fb4213c5a1f0039b7c18b9470b8a38`. Amendment 1 has the sha256 recorded for it in the
`amendments` list of the protocol's entry in the public harness's `registry.json`. Neither file was edited. Where they
and this amendment differ, this amendment governs.

This amendment is dated 30 November 2026. At that date no unit of the holdout had been written or frozen. It follows
pilot units, which are not part of the holdout and were run by no engine.

Names used below:
- **Claude** means `claude-opus-5-5`, Anthropic's model;
- **the 35B model** means Qwen3.6-35B-A3B, and **the 27B model** means Qwen3.8-27B, both published by Qwen (Alibaba)
  with open weights.

## 1 Claude writes every unit (section 6)

**Was.** Every language is written by both model families, Claude and the Qwen family, which wrote through the 35B
model. Every entry records the family that wrote it, and recall is published per authoring family.

**Now.** Claude writes every unit: its design, code, history and answer key. The Qwen family writes no unit and no
entry. Every entry still records the model that wrote it, which is now always Claude. Recall is published for the
whole holdout, with no split by authoring family.

**Why.** Pilots were written by each family on the same pipeline design. It was not the same version: the pipeline
was repaired during the Qwen family's tries, mostly in ways that should help them, and Claude's pilot was checked
again on the later Python build image and still passed (176 tests).
- **Claude's pilot,** `ho27-py-01` (Python), built, its tests passed, and its container started.
- **The Qwen family's pilot,** unit row `ho27-py-02` (Python), was tried five times:
  - four times by the 35B model;
  - once by the 27B model, to test whether a dense Qwen model did better.

  None of the five produced a unit that met the pipeline's bar (section 5 below): the code compiles, every test
  file loads, at most 5 % of the tests fail, and the container starts.
  The runtime differed between tries:
  - Try 1 ran the 35B model under ollama on the workstation from the files section 6 fixes.
  - Try 2 began there and moved to vLLM partway.
  - Tries 3 to 5 ran under vLLM on `canine-dgx1`, from the publisher's FP8 checkpoints (`Qwen/Qwen3.6-35B-A3B-FP8`
    and `Qwen/Qwen3.8-27B-FP8`), not the files section 6 fixes.

  So most of this evidence comes from model files the protocol did not register. That machine is no longer used for
  the holdout.

  The outcomes:
  - Try 1 (the 35B model) designed a product that needed a machine-learning library the offline build cannot hold,
    and was set aside.
  - Try 2 (the 35B model) passed the build, with 47 of 48 tests passing, but its container did not start.
  - Try 3 (the 35B model) ended after 55 repair rounds with 28 tests failing and 42 passing.
  - Try 4 (the 27B model) ended after 35 rounds with one test file not loading, 128 tests failing and 85 passing.
    The 27B model took 57 minutes to design against the 35B model's 21, and 2 h 9 min to write the code against
    16.5 minutes.
  - Try 5 (the 35B model, on try 3's design, with new instructions for small offline test suites) ended after 40
    rounds with one test file not loading, 22 tests failing and 39 passing.

Whether the fault lay only in the code or in the design behind it was then measured blind:
- **The method.** Three separate Claude sessions saw two designs side by side, in random order and without their
  authors: Claude's pilot design and the 35B model's design used in tries 3 and 5. Each session judged a random sample of 30 entries
  of each design.
- **What each session judged.** Whether the product is realistic, scored 0 to 10 as the judges' prompt asked, and whether each sampled entry is
  sound. A sound plant really is an instance of its concept at its site. A sound trap resembles the concept and is
  not an instance of it.

| | Claude's design | The 35B model's design |
|---|---|---|
| Product, out of 10 (three sessions) | 8, 8, 7 | 4, 4, 4 |
| Sound entries, of 30 | 24, 27, 26 | 6, 6, 8 |
| Unsound entries, of 30 | 0, 0, 1 | 15, 9, 11 |
| Verdict | flawed: usable after fixing named entries (all three) | unsound: the design itself is wrong (all three) |

Across the three sessions, the reasons given for the second design were these (not every session gave every one):
- The product is a thin template without the structures its entries need: feature slices, bounded contexts, events,
  deployment manifests, a version history.
- Entries are planted where their concept cannot occur.
- Sites are vague.
- Some plants describe themselves as traps.

The same sessions also found faults in Claude's design, and Claude now writes every unit:
- **Hints in the file plan.** The plan describes some files by the defect they carry. The plan is kept in the
  authoring record outside the unit's tree, and the prompt that writes each file says the code must have "no comment
  or identifier that hints at a defect, a benchmark, a tool or an engine". No step checks the written code for such
  hints, and none of the acceptance criteria covers them. This is listed under "What is weaker".
- **Concepts read wider than their definition.** Some plants rely on a dimension page that reads a concept more widely
  than the concept's taxonomy description. Such a plant can fail acceptance criterion 1, which asks that an entry
  realise its concept as the taxonomy description states it. The cross-family review and the review sample are asked
  to reject such a plant on that criterion. Whether they do is not measured: both are shown the same page, and the
  judges inferred the wider reading without seeing the pages. This is listed under "What is weaker".
- **A self-contradicting plant.** One plant contradicted its own rationale. Entries like it are what the review and
  the sample exist to remove.

When the second design's answer key was built, 6 entries could not be found in the code, and the key failed validation.

Since the fault lay in the design and not only in the code, repairing the code would not make these units usable. So
the Qwen family stops writing units.

**Who decided.** CAI's acting maintainer decided this on 30 November 2026, under the interim pragmatic rule of decision
0011. He fixed the rule before the measurement: if only the code was at fault, Claude would repair the Qwen family's
code; if the design was at fault, Claude would write every unit. He is the operator of section 10 and owns Canine
Development, which makes CCA. This change is added to the departures of section 12 and is stated on every result in
the window. It ends when an independent second model family can write units that meet this pipeline's bar, shown on
pilot units by a later amendment. The judges are Anthropic's model, as one of the two designs is. That is a
limit on this evidence, stated here and not removed by it.

**What is weaker.**
- **Shared blind spots.** One model family now writes every plant and every trap. The second family was meant to
  keep a key from carrying the blind spots of one model, and that guard is gone for authoring.
- **CCA.** CCA, the only engine that publishes CAI today, is developed with the same model: its rules, detectors and
  tests are written in Claude Code sessions running `claude-opus-5-5`, the model that now writes every plant and trap
  and judges the review sample. Its rules and the holdout's plants may
  therefore share a model's view of what a defect looks like. A score on this holdout cannot exclude that
  advantage, and every result in the window states it.
- **Disputes.** Section 9's five blind reviews still include at least two from each family. The Claude-family reviews
  now come from `claude-opus-5-5`, the model that wrote the disputed entry, because Fable is not used in any scripted
  run. The Qwen-family reviews come from the 27B model under section 2 below.
- **Concepts read wider than their definition.** Criterion 1 rests on the review and the sample to reject a plant
  that relies on a page reading wider than the taxonomy description, and neither has been shown to catch one. The
  27B model was the more lenient reviewer in amendment 1, and the sample judges are the authoring model.
- **Hints in the code.** No step checks a unit's code for names or comments that hint at a planted defect; the rule
  against them rests on the authoring prompt.
- **Python only.** The evidence comes from Python pilots, one unit row per family. The change covers all 23 languages.
- **Recall by family.** Recall by authoring family is no longer published, so a reader cannot see whether an engine
  does better on one family's plants.

The Qwen family keeps its role in the cross-family review (section 2 below) and in disputes.

## 2 The Qwen review covers every entry (section 8; amendment 1, section 1)

**Was.** Qwen reviews Claude's entries, and Claude reviews Qwen's.

**Now.** Every entry is Claude's, so the 27B model reviews every entry. Nothing else about the review changes:
- it is the model amendment 1 names, run under ollama on the operator's workstation from the files amendment 1 fixes
  by sha256 (weights `f5f1dd8920d417aac2718b0bda3403da274301efdd6760b4f0f4b864ff2ad57d`);
- amendment 1's rule for an entry without a verdict still holds;
- every review records its model and weights digest.

**What is weaker.** The Qwen family no longer writes entries, so no entry is reviewed by Claude, and the one model
that checks every entry from outside the author's family is a model of 27 billion parameters run from 4-bit files.

## 3 The review sample's judges (section 8; amendment 1, section 2)

Unchanged: four separate Claude sessions judge the sample, and three of four must accept.

Since Claude now writes every entry, the sample of every entry is checked by the model that wrote it. Amendment 1
already stated this for Claude's entries, and it now holds for all of them.

## 4 Where copies of the units are (section 10)

**Was.** The copies the Qwen sessions work on stay on the operator's own workstation.

**Now.** The units and their keys exist in these places:
- **The private holdout repository.** It is covered by section 10's access log.
- **Anthropic's API.** Claude writes every unit through it, so every unit's code and key pass through Anthropic, the
  maker of the model CCA is developed with. Section 6 already states this for what Claude writes.
- **The workstation.** The harness and the Qwen review run there.
- **`canine-ultra1`.** A build server on the operator's local network, where every unit is built, tested and started.

Section 10's access log covers neither machine's copies. That they are not read outside the pipeline rests on the
operator's undertaking alone, as section 10 already states for the workstation.

## 5 The pipeline's bar for a unit (section 6, criterion 3)

Criterion 3 asks that an entry builds and parses, as the unit's own build shows. The authoring pipeline holds every
unit to a stricter bar before its key is frozen:
- the code compiles;
- every test file loads;
- at most 5 % of the tests fail;
- the unit's containers start, with every network the unit defines made internal and no port published.

A unit with failing tests within that share is accepted, and its failing tests are recorded in the unit's build record
and published at reveal. This adds to criterion 3 and changes nothing it requires.

A failing test can show a real fault that no entry holds. So no production file that a failing test exercises is
certified `clean`. These are the production files on the failing test's traceback, and the product modules the test
file imports. A finding in such a file counts as neither a hit nor noise unless an entry covers it.

This narrows the `clean` certificates and is checked before the key freeze. A unit that is then left with fewer
clean files than section 6 requires (30 % of its production files, 80 % in a control unit) is not accepted.

## 6 Publication

This file is published in the public harness next to the protocol and amendment 1, the same way as the protocol, as
the protocol's opening rules require of an amendment. Its sha256 is recorded in the protocol's `amendments` list in
`registry.json`.
