# holdout-2027: window protocol (pre-registration), draft

Status: **draft**. Two events are called sealing here, and they are kept apart:

- the **protocol seal**, before any unit is written: this file and every pre-registered input in section 11 are
  published in full in the public harness, and their sha256 are recorded in the `preregistrations` list of its
  [`registry.json`](https://github.com/code-assurance-initiative/scanner-benchmark/blob/main/registry.json);
- the **holdout seal**, by 31 March 2027 (step 4 of the standard's lifecycle): the sha256 of every unit archive and
  answer key are published.

Published at the protocol seal: this file and its inputs. Published at the key freeze and the holdout seal: the key
hashes, the beacon round, the final hashes, the number of distinct entries and the review-sample seed. Everything
else stays private, in the private holdout repository, until reveal: the units, their keys, the frozen keys, the authoring
log (every candidate and rejection), the cross-family reviews, the judged review sample, the access log of section 10
and the results. A change
after the protocol seal is a numbered amendment, published the same way. This file is never edited in place.

This is step 1 of *The holdout lifecycle* in CAI's
[ENGINE-QUALIFICATION.md](https://github.com/code-assurance-initiative/CodeAssuranceIndex/blob/main/docs/ENGINE-QUALIFICATION.md)
(the standard). Every rule below either sets what the standard leaves *to be set*, or repeats a rule of the standard
so that an author can work from this file alone. It departs from the standard in three places, and reads one of its rules in a stated way, each listed with
its reason in section 12. Anywhere else that this file and the standard differ, the standard governs and this file is
amended.

**Terms.** A **unit** is one synthetic repository with its answer key. An **entry** is one line of an answer key: a
plant (`must-fire`, a planted defect), a trap (`must-not-fire`, code that looks like a defect and is not), a `clean`
certificate, a `not-applicable` entry or a `score-band` entry. The **public benchmark set** is the harness's released
units, including revealed holdouts. A **platform family** is a named row of the standard's family table (.NET, JVM, BEAM, Apple); each language in its
last row, *a family of one*, is a family by itself.

## 1 Windows

- **Covering window:** holdout-2027 is planned to be the first holdout that covers every language decision 0024 §3
  names (the standard's *The holdout's languages*). Decision 0024 plans the first window of 2027 for this, and
  provides that "if none is sealed by then, the first window that has one" is the covering window. None can be: at
  the quotas of section 5 the holdout needs some 350 units in 23 languages, about ten times holdout-2026-q4, and
  they cannot be authored, validated and sealed by 1 January 2027. The protocol therefore plans for the next window,
  2027-q2, 1 April to 30 June 2027.
- **2027-q1** has no holdout, for the same reason. holdout-2026-q4 is revealed after its own window, as the standard
  requires, and is not run again. This is a departure from the standard's four windows a year (section 12, 1).
  Because no engine can be measured in that quarter, it does not count as a missed window for any engine.
- **A language is covered** when every one of its cells holds at least five plants and five traps (the smallest target
  of section 5) after validation. A cell below its target but at or above that is reported with its actual numbers.
- **If holdout-2027 is not sealed by 31 March 2027 with every language of section 2 covered,** 2027-q2 runs provisionally on
  the units that are sealed, with no pass, grade or ceiling. The covering window then becomes the first window whose
  holdout is sealed with every language.

## 2 Languages

The standard's rule gives the languages from the engines that publish CAI or are registered. Today that is one
engine, CCA, which supports C#, F#, Visual Basic .NET, Java, Kotlin, Scala, Python, PHP, Ruby, Elixir, Erlang, Go,
Swift, Dart, Rust, JavaScript and TypeScript. The rule then gives:

| Comes from | Languages |
|---|---|
| CCA's supported languages | the 17 above |
| their platform families | adds Objective-C (Apple, with Swift) |
| the web front | adds HTML and CSS (JavaScript and TypeScript are already in) |
| named in the standard | adds C, C++ and R (Objective-C is already in) |

That is 23 languages. An engine registered by 1 March 2027 that supports a language outside this list adds that
language and its platform family by an amendment. Section 1's last rule applies if they cannot be sealed in time.

## 3 Cells

A **cell** is one scored dimension in one language. A dimension is scored when the rubric catalog does not declare it
advisory. This protocol uses `rubric-2026.11.6`, published after the standard's current text names
`rubric-2026.11.5`. Its catalog has 162 dimensions, 16 declared advisory, so 146 are scored. If another rubric
version is in force at the protocol seal, everything derived from the catalog and the pages is derived again from it
before the protocol seal: the cell table, the levels, the concept assignment, the quotas and the catalogue.

A cell exists where the dimension's page (`docs/spec/dimensions/<id>.md`, section *Applies to*) says the property can
occur in code of that language. The pages were written from today's scores, and today every score comes from one
engine, CCA, so the unit, thresholds and curves on the pages are those of CCA's current reading (decision 0024 says
the same). The holdout therefore measures every engine against definitions that match CCA's today. A parameter a page
marks *pending re-definition* is used at the value the page gives. This is stated on every result in the window.

**How the cell table was derived.** `tools/cell_table.py` asked fresh model sessions (`claude-opus-5-5`, no tools,
no memory) which of the 23 languages each page applies to. Each session saw four pages and the rules
below, and nothing else: never an engine's catalog, code or results. Every page got five votes, each in a differently
shuffled batch. A cell's verdict is the majority of its five votes. The result is 2,520 cells out of 3,358. Seventeen
cells were decided three votes to two; they are listed in `cell-table-gaps.md`, and their pages are clarified before
the next protocol by a proposal under decision 0013 (CAI's procedure for redefining a dimension, with measurement on
real code). For this window the majority stands. The rules the votes applied:

- "Any language" covers every listed language, markup and styles included, unless the page excludes them. "Any
  programming language" excludes HTML and CSS unless the page includes them.
- Where a page applies to any language that has a feature, a language applies if it has that feature.
- A closed list of languages on the page applies to exactly those.
- Markup and styles are cells of HTML and CSS wherever they are written. Markup in a server-side template is an HTML
  cell, not a cell of the template's host language. Markup written inside JavaScript or TypeScript (JSX, TSX,
  single-file components) is also a cell of those languages where the page names that form.
- A dimension that reads a page as a browser renders it applies to the languages of what is rendered (HTML, CSS,
  JavaScript, TypeScript). A dimension that reads what a running application does at its boundary (its responses,
  headers, cookies, reachable URLs, open ports) applies to every language in which such an application can be
  written.

## 4 Concepts and dimensions

Answer keys label **concepts** of the harness taxonomy (`taxonomy.json`). Up to harness contract 1.8 a concept
carried no dimension, and each engine's mapping said which dimensions its concepts count toward; holdout-2026-q4
counted its entries through the mapping of CCA. Harness contract 1.9 (published 26 November 2026) changes this:

- **CAI assigns each concept to the dimensions it evidences,** in the taxonomy itself. An engine's mapping still maps
  its rule identifiers to concepts, and may still group them its own way for its own use, but CAI's per-dimension
  figures (`caiDimensions`) follow the taxonomy's assignment, the same for every engine.
- **Method:** the assignment was derived the way the cell table was, by `tools/concept_assign.py`. Fresh model sessions
  (`claude-opus-5-5`, no tools, no memory) saw batches of twelve concepts with their taxonomy descriptions, and every
  scored dimension's name and *Property* section, and never any engine's mapping. Each concept got five votes, and the
  majority decided. The votes applied one rule beyond the texts: a dimension is defined by what is wrong, never by how
  it is found, so a concept describing a defect evidences a dimension whose page observes the same defect another way
  (for example on the running application).
- **Result:** the assignment was run twice. The first run used the pages before CAI corrected D29's *Property*
  section (commit `f6b5478`); the second, pre-registered here, used the pages at that commit. In the second run 245
  of the 276 concepts evidence at least one scored dimension, and every scored dimension has at least one concept;
  31 concepts evidence none (for example vulnerable dependencies, which the catalog measures in an advisory
  dimension); 14 assignments were decided three votes to two. The two runs differed on 40 concepts: 24 changed only in D29, in S1
  (web security controls) or in both, and 16 elsewhere. Only D29's *Property* text differed between the runs, but every batch saw it, so the
  runs do not separate its effect from the variance of five votes. The cell table and the levels
  were also derived again from the pages at that commit, and did not change.
- **Records:** every concept's votes are in `concept-assignment.tsv`, the three-to-two decisions in
  `concept-assignment-gaps.md`, and the concepts without a dimension in `concept-gaps.md`. All three, and
  `taxonomy.json`, are pre-registered inputs (section 11), published before registration opens, so engines map their
  rules to the taxonomy as published.

An entry counts toward every cell of a dimension its concept is assigned to, in the entry's language.

## 5 Quotas

**Targets per cell,** set by the level at which the dimension's page locates one instance of the property (sections
*Unit and denominator* and *Population*):

| Level | Plants / traps per cell | Dimensions | Wilson 95 % interval if all plants are found |
|---|---|---|---|
| element (a function, file, type, statement, manifest or configuration entry) | 10 / 10 | 101 | 72 % to 100 % |
| project or module | 6 / 6 | 8 | 61 % to 100 % |
| repository | 5 / 5 | 23 | 57 % to 100 % |
| history (read from version history) | 6 / 6 | 5 | 61 % to 100 % |
| running (read from the started application) | 5 / 5 | 9 | 57 % to 100 % |

A cell below 10/10 is marked **n<10** with its level as the reason. It is reported as such, never dropped and never
pooled. Its wider interval is the price of a property a repository holds only a few times. Where a dimension's page
names more than one kind of instance (several marker kinds, several rules), a cell's plants must span at least
min(3, kinds named) kinds, so that one shape cannot fill it.

The level and the number of kinds were taken from each page by `tools/cell_table.py level` in the same way as the
cells:
five votes in batches of six pages, and the most-voted level decides. No vote was tied. Seven dimensions were not
unanimous, and they are listed in `levels.tsv`.

**Counting.** Targets count entry-cells: one plant whose concept is assigned to two dimensions fills one plant in each
of their cells. The table is `quota.json`, derived by `derive_quota.py`, with 21,077 plant-cells and 21,077
trap-cells over 2,520 cells (871 n<10). The number of distinct entries is at most that, and fewer where an entry
counts in several cells. Which concepts the authors use decides that number, so it is known only once the units
exist, and it is published at the holdout seal. At about 60 plants per unit this is at most some 350 units, plus
control units.

**Traps** equal plants in every cell. Control units add traps only.

**Score bands.** Every unit carries one `score-band` entry for each repository-level scored dimension that applies to
its language and whose page defines a score curve. The entry holds a range: the score the page's curve gives for
what was planted, plus and minus one point on the page's 0 to 10 scale, kept within that scale. The width absorbs
rounding and the line tolerance of matching, and it is the same for every engine.
Band agreement is reported over these entries. A dimension measured only by bands has no F0.5 and is listed apart, as
the standard says.

**Not applicable.** A unit carries a `not-applicable` entry for each scored dimension that applies to its language but
has nothing to measure in that unit (for example a history dimension in a unit without history).

## 6 Authoring

- **Isolation.** An authoring session receives this protocol and five of its pre-registered inputs (section 11): the
  taxonomy, the answer-key schema, the dimension pages, the production-code page and the category catalogue. The
  last three go beyond the standard's list (section 12, 2), and all are public and hashed. A session
  receives no engine's source, documentation, findings, results, backlog or evidence, and has no network access.
- **No preview.** No engine is run against a unit, or any part of one, outside the window's run (section 9). The
  standard says "before reveal", but its own lifecycle runs engines in the window (step 5) before reveal (step 6);
  section 12, 4 states how this protocol reads it. A unit is checked by its own build and tests and by validation (section 8), never by
  an engine's findings.
- **Two model families.** Every language is authored by both families: Anthropic Claude (`claude-opus-5-5`, reached
  through Anthropic's API, so what Claude writes or reviews passes through Anthropic) and Qwen (Alibaba, open weights,
  `qwen3.6-35b-a3b`, run on the operator's own workstation, so what Qwen writes or reviews stays on that machine,
  which the owner of CCA's maker controls; see section 10). The Qwen model is fixed by the sha256 of its files: weights
  `d372de8e934898a59e6ccfabc3368474711384d8f1fd4d22d87a3f0a45400cdc` (21.7 GB, Q4_K_M) and projector
  `a62390d25b4b4a2d8afd7cc3c90021c11935c1fdd48d7cb0723ab71cd02a598e`. Every entry records the family, model and weights digest that
  wrote it, and recall is published per authoring family.
- **Domains.** Each unit tells a story in its own domain. No two units share one, and none reuses a domain of the
  public benchmark set or of holdout-2026-q4.
- **Estate units.** Repository-level, history and running cells are carried by estates: several services of one
  fictional company per platform family, each service its own unit, with scripted multi-author history, CI,
  containers and deployment manifests. Each service counts as one repository in every figure.
- **Control units** plant nothing. They hold traps and clean code, and count as repositories like any unit.
- **Clean regions.** At least 30 % of each unit's production files are certified clean (`clean` entries), and at
  least 80 % in control units. A finding in a clean region is noise.
- **Production lines.** Every unit records its production lines per language, counted by the production-code page,
  so that the window can check each engine's stated `productionLineShare`.

**Acceptance criteria.** A candidate entry is accepted only if every criterion that applies to its kind holds. Every rejection is logged with the
failed criterion.

1. It realises its concept as the concept's taxonomy description states it.
2. It is what its label says, for every dimension it counts toward: a plant holds the property each of those
   dimensions' pages defines, and a trap holds none of them. An entry whose concept is assigned to several dimensions
   is reviewed against each of their pages, and is rejected if it fails any one. This is decided by the review in
   section 8, which a model of the other family carries out against the pages. A trap must
   also share with a plant of its concept the surface feature a reader would take for the defect (the same call, the
   same construct, the same kind of value), so that it tests whether an engine can tell them apart.
3. It builds and parses in its language's current stable toolchain, as the unit's own build shows.
4. It sits in code that does the unit's domain work, not in a file that exists only to hold the entry.
5. A plant's site is the location its dimension's page names as the instance (the function, file, project or
   entry), so that a finding there can be matched.
6. A `clean` certificate holds no instance of any concept it certifies, a `not-applicable` entry names a dimension
   whose page gives nothing to measure in that unit, and a `score-band` range is the range the dimension's curve gives
   for what was planted. The review in section 8 checks these against the page as it checks plants and traps.

## 7 Category catalogue

Authors fill each cell from a catalogue of categories, with one abstract line per category: a shape in which the
property occurs (a real instance) or a look-alike in which it does not, the concept it realises and the languages it
fits. The catalogue names no repository, no engine and no engine's backlog item. Unlike holdout-2026-q4, whose
categories came from CCA's backlog and disputes, no category comes from an engine.

It was written by `tools/catalogue.py` under the isolation of section 6: each session saw one dimension's page and the
concepts the first assignment run (section 4) gave that dimension, and nothing else. It was then checked against the
second, pre-registered run, as the end of this section says. For every dimension, Claude wrote 6 to 14 categories and
Qwen then added 2 to 6 shapes Claude had missed. Each family then reviewed the other's categories against the page and
kept only those that are correct for their kind, consistent and abstract. Of 2,761 candidates, 2,161 were kept: Qwen
kept 1,763 of Claude's 2,024 and 12 of the 12 added for D29 (below), and Claude kept 386 of Qwen's 725. Every
candidate, the reviewer's verdict and its reason are in `catalogue-review.json`. Sixteen kept categories name a
concept that the second assignment run (section 4) no longer assigns to their dimension; they are left out, so the
catalogue holds 2,145.

Two passes were added. D29's first review dropped every look-alike, because its page then defined the dimension by
a method ("static-analysis findings"). The page was corrected under decision 0024 (CAI commit `f6b5478`), D29 was
reviewed again against the corrected page, and twelve further D29 look-alikes were written by Claude and kept by
Qwen. Every dimension has at
least five categories.

## 8 Validation

- Every entry is reviewed against acceptance criteria 1, 2, 4, 5 and 6 by a model of the other family than the one that
  wrote it: Qwen reviews Claude's entries, and Claude reviews Qwen's.
- Where a defect can be demonstrated (a test that exercises it, a secret present in history, a dependency resolved
  to the vulnerable version), it is demonstrated, and the demonstration is kept with the unit.
- **The human review sample is replaced, for this window, by blind model judges.** The standard asks for a human
  review of a random sample. CAI has no reviewer today who is independent of the only engine that publishes CAI, and
  the operator (section 10) owns that engine. So, as a stated departure from the standard decided by CAI's acting
  maintainer under the interim pragmatic rule of decision 0011, a random sample of at least 5 % of the entries of each
  stratum of the draw below (a language, by file extension), and no fewer than 30 per stratum, is reviewed by four blind judges: four separate sessions of one model,
  `claude-fable-5-2`. That model is Anthropic's, as is one of the two authoring families, though it is not the
  authoring model; for entries Claude wrote, the stand-in check therefore comes from the same family. Each judge sees
  only the entry, its unit, the description of every concept it names, and the page of every dimension it counts
  toward (for a `not-applicable` or `score-band` entry, the dimension it names), and answers whether the acceptance
  criteria that apply hold. An entry stands only if at least three of the four say yes; otherwise it is removed.
  The draw happens between two published steps, so that nobody can choose or foresee the sample:
  1. **Key freeze.** When authoring and the cross-family review are done, the sha256 of every unit archive (its code
     and history) and of every answer key is published, together with the number of a future round of the drand public randomness beacon (League of Entropy, chain
     `quicknet`), one that falls at least 24 hours later.
  2. **Draw.** `sample_draw.py`, pre-registered at the protocol seal (section 11), computes the sample from that
     round's published randomness and the frozen key files alone, by a procedure fixed in its text. It derives every
     input itself: each entry's unit is its key file's name, its id the entry's own `id`, and its stratum, the
     language its file's extension gives by a table in the tool (a `.h` header takes the unit's language when that is
     C, C++ or Objective-C), or else the key's first `languages` value. The strata follow file extensions, so they can
     differ from the cells of section 3: markup in a `.cshtml` or `.razor` template is an HTML cell but is drawn in the
     C# stratum. The sample size below is per stratum. The seed is the sha256 of the
     beacon value followed by each key's unit name and hash, in unit-name order; each entry is ranked by the sha256 of
     the seed, its language, unit and entry id; and in each language the lowest-ranked entries are taken, as many as
     the larger of 30 and 5 % of that stratum's entries (all of them if it has fewer than 30). The beacon
     value cannot be known when the units and keys are frozen, a unit or key changed after the freeze no longer
     matches its published hash, and anyone can rerun the draw.
  3. **Judging and removal.** The sampled entries are judged against the frozen units, before the holdout seal. A
     rejected plant or trap is relabelled `withdrawn` (harness contract 1.10): its code stays in the unit, and a
     finding of its concept at its site counts as neither a hit nor noise for any engine. A rejected clean
     certificate is narrowed to exclude the site, or dropped; a rejected score band or not-applicable entry is
     dropped. Every change is logged against the frozen key. A unit's code is not changed after the freeze; a removal
     changes only the key.
  The holdout seal then publishes the final hashes. At reveal the frozen keys are published as they were hashed at
  the key freeze, with the beacon value, so that anyone can rerun the draw and
  check that every difference between the frozen and the final keys is a logged removal and that the final units are
  the frozen ones. The
  sample size, every judged entry, the four answers and the outcome are published at reveal. This departure ends
  when a steering group exists and CAI is no longer run from Canine Development; from then a human reviewer
  independent of every participating engine reviews the sample.
- An entry still in doubt is removed before the holdout seal, never after, in the same way (a plant or trap is
  withdrawn, other entries are narrowed or dropped). An entry found wrong in a dispute after reveal is withdrawn the
  same way in the new key version.

## 9 Registration, run, reveal, disputes

- **Registration** closes on 1 March 2027. An engine files its record (supported languages, declared cells) by an
  issue titled *Engine registration* in the CAI repository.
- **Submission** by 15 March 2027, as a comment on the engine's registration issue. The comment gives the container
  image's registry path and sha256 digest, and links to the default shipped configuration and to the mapping from
  the engine's rule identifiers to the taxonomy's concepts, each with its sha256. None of them may change once the
  window opens.
- **Hosted runs.** An engine that cannot be submitted as an image asks for a hosted run in its registration issue by
  1 March 2027. It is then given access to the sealed units for 72 hours within the window, under an embargo that
  forbids keeping, copying or publishing any unit before reveal. Its record and results state *hosted run*, because
  the holdout was disclosed to the engine's operator.
- **Holdout seal** by 31 March 2027. The sha256 of every unit archive and answer key, the time of sealing, the number
  of distinct entries and the review-sample seed are published.
- **Run** in the window. CAI runs every engine that publishes CAI and every registered engine, offline and with no
  network. Each advisory database is supplied as one snapshot, the same for every engine. Each engine version gets one
  attempt, and every run is published.
- **Report** per cell: recall, trap resistance, noise (share of findings and repositories affected) and band agreement,
  with Wilson 95 % intervals. Per engine: the engine score (mean F0.5 of its declared cells), its coverage, and its
  95 % percentile bootstrap interval over the holdout's repositories within each language (10,000 resamples, seed
  published), plus its production-line share measured on the holdout.
- **Reveal** on 15 July 2027. The units, keys, the authoring log (every candidate and every rejection with its
  reason), the judged review sample and every result are published together. The run pipeline writes results to the
  holdout's private store and nothing reads them before reveal. That pipeline is operated by the Initiative, which
  today means the operator (section 10), so this rule rests on him, and is stated as such.
- **Disputes** are open for 60 days after reveal. A dispute is filed as an issue titled *Holdout dispute* in the CAI
  repository, naming the entry and the acceptance criterion it fails. It is decided by five blind reviews, at least
  two from each family, each seeing only the entry, its unit, the description of every concept it names, the page
  of every dimension it counts toward and the criterion, and the majority decides. An entry found wrong is corrected in a new key version, and every result in the window is rescored against
  it. Every dispute, its five reviews and its outcome are published.
- **Release:** the revealed holdout joins the public benchmark set, and every engine may use it alike.

## 10 Operator

The operator of the authoring and run pipelines is Jimmy Borch. He owns Canine Development, which makes CCA, today
the only engine that publishes CAI, and he sets this protocol as CAI's acting maintainer (decision 0011). This is
stated on the holdout and on every result in the window, as the standard requires.

Some of what limits that conflict is mechanical:

- the protocol, the cells, the quotas and the concept assignment are published and hashed before any unit exists;
- every entry is written, reviewed and sample-judged by model sessions that see no engine, and the operator has no
  review role (section 8);
- disputes are decided by blind reviews, not by the operator;
- everything is revealed for anyone to check against the hashes.

The rest rests on the operator, and is stated as an undertaking, not a control: he does not read units, keys or
results before reveal; no session working on CCA's rules, detectors, tests or backlog reads the private holdout
repository; and
nothing found in the holdout enters CCA's work before release. Every access to the holdout repository is logged, and
the log is published at reveal. The log does not cover the copies the Qwen sessions work on, on the operator's own
workstation (section 6): that those copies are not read outside the pipeline rests on his undertaking alone. These limits end when a steering group exists and CAI is no longer run from Canine
Development; the operator then passes to someone independent of every participating engine.

## 11 Pre-registered inputs

Published in full, and hashed, with this file at the protocol seal:

| File | Role |
|---|---|
| `cell-table.tsv` | every (dimension, language) pair, its verdict and its five votes |
| `cell-table-gaps.md` | the cells decided three votes to two |
| `levels.tsv` | each dimension's level and kinds, with its votes |
| `quota.json` | the targets per cell, derived by `derive_quota.py` |
| `taxonomy.json` | the concepts and CAI's assignment of each to dimensions (the second run of section 4), at scanner-benchmark commit `d1859ca` |
| the dimension pages and `production-code.md` | at CAI commit `f6b5478b0a82aca594f74e895707d14bd6bbe1e0` |
| the answer-key schema | the harness schema at contract 1.10 (answer keys use `schemaVersion` 1.3) |
| the scoring harness | `cai_bench` at scanner-benchmark commit `d1859ca` (contract 1.10), which fixes how a finding is matched to an entry (sites, line tolerance, file, resource, element and group scope, concepts, `caiDimensions` and withdrawn entries); the window scores with exactly this commit |
| `concept-assignment.tsv` | every concept's dimensions, with their five votes |
| `concept-assignment-gaps.md` | the assignments decided three votes to two |
| `concept-gaps.md` | concepts assigned to no dimension, and dimensions that no concept evidences |
| `categories.json` | the category catalogue (2,145 categories), with the family, model and digest that wrote each |
| `catalogue-review.json` | every candidate category, the other family's keep-or-drop and its reason |
| `tools/cell_table.py` (`classify`, `settle`, `table`, `level`, `levels`), `tools/concept_assign.py`, `derive_quota.py` | the derivations, so that anyone can rerun them |
| `sample_draw.py` | the review-sample draw of section 8 |

## 12 Departures from the standard

Each is decided by CAI's acting maintainer under the interim pragmatic rule of decision 0011, is stated on every
result in the window, and ends as written.

1. **No holdout in 2027-q1** (section 1). The standard has four windows a year. None can be sealed for 2027-q1 at this
   protocol's size, and rerunning holdout-2026-q4 would reuse a holdout that is due for reveal. Ends with 2027-q2.
2. **Authoring inputs** (section 6). The standard gives authors the taxonomy, the answer-key schema and the protocol,
   and nothing else. Authors here also receive the dimension pages, the production-code page and the category
   catalogue, because a plant or trap cannot be written to a dimension without its definition. All of them are public
   and hashed at the protocol seal. No engine's code, findings or results are among them, but the pages, and so the
   catalogue written from them, carry the unit, thresholds and curves of CCA's current reading (section 3). Ends when the standard is amended to list them.
3. **No human review sample** (section 8). Four blind model judges replace the human reviewer, because CAI has no
   reviewer independent of the only engine that publishes CAI. Ends when a steering group exists and CAI is no
   longer run from Canine Development.
4. **A reading, not a departure: "before reveal"** (section 6). The standard's Authoring rule says no participating
   engine is run against a holdout "before reveal", while its lifecycle runs every engine in the window (step 5),
   before reveal (step 6). This protocol reads the rule as: no engine is run on any part of the holdout except in the
   window's run, and a hosted run is part of that run (section 9). If the standard's maintainers read it otherwise,
   this protocol is amended to match.
