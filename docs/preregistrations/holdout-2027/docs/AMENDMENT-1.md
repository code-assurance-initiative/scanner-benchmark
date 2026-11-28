# holdout-2027: amendment 1

Amends [PROTOCOL.md](PROTOCOL.md). The protocol was sealed with sha256
`bfc46a7153ed098dbf216d970ae00881d6fb4213c5a1f0039b7c18b9470b8a38`, the value recorded for it in the `preregistrations`
list of the public harness's `registry.json`. The sealed file was never edited, so its first line still reads "draft".
Where it and this amendment differ, this amendment governs.

This amendment is dated 29 November 2026. At that date no unit of the holdout had been written or frozen. It follows
one pilot unit, `ho27-py-01`: Python, written by `claude-opus-5-5`, reviewed, and run by no engine. The pilot is not
part of the holdout.

Names used below: Opus is `claude-opus-5-5`, Fable is `claude-fable-5-2` (both Anthropic), the 35B model is
`qwen3.6-35b-a3b` and the 27B model is `qwen3.8-27b` (both Qwen).

## 1 Which Qwen model reviews Claude's entries (section 8)

**Was:** Qwen reviews Claude's entries. Section 6 names one Qwen model only, the 35B model.

**Now:** Claude's entries are reviewed by the 27B model. It is a dense model of 27.3 billion parameters, quantised
Q4_K_M, served by ollama as `qwen3.8:latest`. It runs locally on the same workstation, and under the same section 10
rules, as the 35B model. Its files are fixed by sha256:

- weights `f5f1dd8920d417aac2718b0bda3403da274301efdd6760b4f0f4b864ff2ad57d` (16,810,714,464 bytes);
- projector `ac3714bfdddeca31351f2752bf1a63f266f4df87c0b68c895e44945ca704448e`.

What stays the same:
- The 35B model still writes the Qwen family's entries, with the digests section 6 gives.
- Opus still reviews Qwen's entries.
- Every review records the model that made it and, for a model run locally, its weights digest.
- A rejected entry is still handled as section 8 says: a plant or trap is withdrawn, a clean certificate is narrowed
  or dropped, and a score band or not-applicable entry is dropped.

**Entries without a verdict.** A reviewer can leave an entry out of its answer. Such an entry does not count as
reviewed. It goes back to the reviewer in a fresh session, on its own, at most three more times, and every pass is
logged. An entry still without a verdict after those passes is treated as rejected.

**Why.** On the pilot's 161 entries, three reviewers each made one pass:

| Reviewer | ok | failed | no verdict |
|---|---|---|---|
| 35B model | 87 | 70 | 4 |
| 27B model | 114 | 27 | 20 |
| Fable, the same family as the author but not the authoring model | 148 | 13 | 0 |

How often each Qwen model gave the same verdict as Fable, on the entries both had judged:
- the 35B model: 99 of 157;
- the 27B model: 115 of 141.

Of the 141 entries the 27B model judged, the 35B model rejected 43 that both the 27B model and Fable accepted.

A reviewer that rejects too much does not put wrong entries into the keys, because a rejected entry is only withdrawn,
narrowed or dropped. It does, however, remove correct entries in large numbers. More entries then have to be written
to fill the quotas of section 5, which fix how many plants and traps each cell needs. And its rejections say little
about which entries are really wrong.

The 27B model was chosen on these pilot figures alone, before any holdout unit was written. Fable's verdicts served as
the yardstick. Fable is of the author's family, so agreeing with it does not prove the 27B model right.

**What is weaker.** The 27B model is more lenient than the 35B model, so more wrong entries can pass the
cross-family review. On the pilot it accepted 6 entries that Fable rejected. For entries of that kind the blind-judge
sample of section 8 (section 2 below) is the remaining check.

## 2 Which model judges the review sample (section 8)

**Was:** four blind judges, four separate sessions of Fable.

**Now:** four blind judges, four separate sessions of Opus. Everything else in section 8 stays as it was: what each
judge sees, the rule that three of four must accept, the draw, and how rejected entries are removed.

**Why.** CAI's acting maintainer replaced the human review sample with model judges, and named Fable or Opus for it.
On 28 November 2026 the same maintainer decided that Fable is not to be used in any script, judge or headless
run, because Fable runs had used up the account's usage limit.

**What is weaker.** The swap makes the sample check less independent for both families:
- **Claude's entries.** Opus also wrote them. The stand-in check on them now comes from the same model, not just the
  same family.
- **Qwen's entries.** Opus also did their cross-family review. Before the swap, Fable was a second model checking that
  review. Now the sample is checked by the reviewing model a second time.

Both points extend the departure "human review sample replaced by blind model judges" in section 12 of PROTOCOL.md.
That section is to be read together with them.

**What the judges see.** Each judge runs in a fresh session and sees no other judge's answer. Answer-key entries
carry no authorship: the family, model and digest that wrote each entry are kept in a separate authoring record, and
no judge is shown it.

## 3 Publication

This file is published in the public harness next to the protocol, the same way as the protocol, as the protocol's
opening rules require of an amendment. Its sha256 is recorded in the `preregistrations` list of `registry.json`.
