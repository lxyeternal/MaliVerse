# Detector evolution loop (pyguard three tiers)

Goal, in priority order: higher recall, lower false positives, lower cost, lower latency.
Every change to a tier is judged on those four numbers, measured by the harness below —
never by intuition about a rule.

## The loop

1. `tools/detector_eval.py` — rebuild OSV ground truth, attribute every scanned
   OSV-listed package to the tier that decided it (T1 rule / T2 model / T3 analyst /
   T3 cleared / never escalated). Only v2-era records (with a `static_detector` block)
   are scored. Output: `/tmp/detector_eval.json`.
2. `tools/inspect_misses.py` — for every ALLOWed miss, re-run the static stages on the
   archive and pin the loss to COVERAGE / FEATURES / RULES / NO_CODE.
3. `tools/rule_precision.py` — per-signal precision: traffic, analyst-cleared, confirmed,
   OSV hits. Tells which rules to trust outright and which only cost money.
4. `tools/candidate_rules.py` — score candidate *shape* rules (no IOC lists) on the miss
   archives (recall) and a sample of recent ALLOW archives still on disk (FP).
5. `tools/routing_sim.py` — replay stored verdicts under alternative T3 routing
   policies: analyst calls, malicious kept/lost, OSV kept/lost, benign sent to T3.
6. Decide per the tier ladder: fix at T1 if the FP cost measured in step 4 is
   acceptable; else check whether T2 separates the FPs; else leave it to T3 — and only
   then change code, rebuild, and re-run step 1 to record the delta.

All five steps are static (no LLM) and run inside `MaliVerse-PkgGuard`.

## Baseline measured 2026-09-20 (143 v2-era OSV packages, 28,486 recent detections)

| outcome | n | % |
|---|---|---|
| T1 rule caught | 23 | 16.1 |
| T2 model/review caught | 23 | 16.1 |
| T3 analyst caught | 0 | 0 |
| T3 cleared a static catch (recall lost) | 23 | 16.1 |
| ALLOW at T1+T2, never escalated | 65 | 45.5 |
| error/timeout | 9 | 6.3 |

Recall 32.2%. T3 can only lower recall by construction (`api.analyze` collects evidence
and calls the analyst only for BLOCK/REVIEW), and 96% of analyst calls end in a clear.

### Why the 65 were missed

| cause | n | what it is |
|---|---|---|
| RULES | 42 | indicators present (sysinfo/network/sensitive-path/process-exec) but no rule fired; S-rules require an IOC/webhook/install-hook conjunct the payload lacks |
| NO_SIGNAL | 18 | placeholder/PoC packages (2–3 files, json+md) listed by OSV for their name; plus a `.pth` carrying a prompt injection aimed at LLM reviewers |
| COVERAGE | 4 | `*-setup.pth` autorun in typosquat wheels; `features_py` reads `.py` only |
| FEATURES | 1 | |

Evidence density does **not** separate benign from malicious (benign CLI tools that reach
T3 carry *more* sysinfo/network/exec indicators per package). What separates them:
same-file co-occurrence of source+sink (19% vs 3% of evidence files), package size
(median 3 vs 9 files), and which rule fired.

### Levers, with measured cost

| lever | recall gain (of 65) | cost |
|---|---|---|
| read `.pth` in extractor + evidence | +4 (+1 prompt-injection case) | 1/2500 benign `.pth` with code, and that one is a legit bootstrap |
| C4 loader+stealth same-file, ≤8 code files | +5 | 0.67% FP (8/1200, all npm) |
| C5 sink+exec same-file, ≤8 files | +9 | 1.75% FP |
| C6 union of small-package shapes | +16 | 5.08% FP |
| T2 threshold 0.9→0.5 | +5 | +170 reviews / 27k (0.62%) |
| name-squat `typo_dist_le1` alone | +5 | 1.93% FP — only usable as a multiplier with a code shape |
| routing P3 (trust `rule:S*`, pair-gate `review_rule:*`) | — | T3 calls −64% (1070→387), 3/146 malicious lost, 76 analyst-cleared S-rule packages re-flagged |

Per-signal precision (30k sample): `rule:S4_install_time_network_ioc` 100%,
`S1_hook_cmd_malicious` 80%, `S2_exfil_flow` 69%, `S6_exfil_to_ioc` 66%;
the entire `review_rule:*` family 0–5% and it generates most T3 traffic.

## Guard rails

- "Analyst cleared" is a *proxy* for benign; 77 of those clears say "slicer found no
  security-relevant behaviour" — the analyst had nothing to look at. Re-validate FP
  numbers against an independent benign corpus (top-N packages) before trusting a rule.
- Never let T3 overrule a ≥66%-precision static rule: the `chroma-client` `.pth` shows
  attackers already write prompts for the reviewer.

## Round 1 — implemented 2026-09-20, measured before restart (static replay, no LLM)

What changed (all in `PkgGuard/tools/pkg_detector/detector/`, knobs in
`settings.detection_tools.pyguard_routing`, seeded in `Backend/api/config_defaults.py`):

1. **Coverage** — `.pth` files are read (`features_py._pth_as_python`, `evidence._CODE_EXT`);
   their `import` lines are analysed as start-up-time code (`is_setup`), so `inst_*`
   features and the S-rules built on them see them.
2. **Shape features** — `evidence.shape()` computes same-file co-occurrence
   (`shape_src_sink_same`, `shape_sink_exec_same`, `shape_loader_stealth_same`,
   `shape_n_code_files`) before the rules run; recorded in every report under
   `static_detector.shape`.
3. **Rule S9_loader_stealth_shape** (pypi + npm) — ≥2 of decode/download-exec/dynamic-exec
   plus a stealth marker in one file, ≤8 code files. IOC-free.
4. **Routing** (`api.analyze`, `_routing()`):
   - `high_confidence_rules` (S4_install_time_network_ioc, S1_hook_cmd_malicious,
     S8_discord_token) → final BLOCK, analyst never called;
   - `review_only_needs_shape` → a `review_rule:*`-only hit escalates only with a
     same-file shape, else ALLOW with `routing.gate = review_only_no_shape`;
   - `analyst_may_clear_rules` → whether the analyst may overturn the *other* block rules
     (default true = unchanged behaviour); `llm_override_denied` recorded when not;
   - `threshold` → tier-2 cut (null = 0.9).
   Every decision is stored under `static_detector.routing`.

| population | result |
|---|---|
| 65 OSV misses (old ALLOW) | **9 now flagged**: 5 BLOCK by S9 (the dropper family), 4 REVIEW (`.pth` wheels: ml + R6); 56 still ALLOW |
| 800 recent ALLOW archives (benign proxy) | **2 new flags (0.25%)**, both S9, both routed to the analyst not final (`wireal-run`, `codez48-cli`: single-file CLI launchers — the known benign-tool shape); 36 others were static BLOCK/REVIEW the analyst had cleared before (unchanged behaviour); **7 analyst-clears now held back by the gate** (pure cost saving); 10 review-only hits gated |
| `chroma-client` (prompt-injection `.pth`) | still ALLOW — that version carries no payload; the injection targets the reviewer, which the high-confidence path now never consults |

Still open after round 1: the 56 remaining misses are name/provenance cases
(dependency confusion `@emilgroup/*`, typosquats) and placeholder packages — a metadata
tier, not a code rule. Candidate next: `typo_dist_le1` × any shape as a multiplier
(alone it is 1.9% FP).

### Round 1 cost regression, caught by the latency check

`evidence.shape()` runs on every package (ALLOW included). Its first version scanned every
line of every code file with every indicator: **3.3× the cost of feature extraction**
(245 s vs 74 s on 30 recent archives; 183 s alone on a 35 MB npm tarball), and live p90
went 8 s → 35 s. Fixed the same day with budgets — skip members > 300 KB (vendored/minified
bundles carry no per-file signal), ≤ 3 MB and ≤ 200 files scanned per package, 2 s time
budget, only the 12 shape kinds tested, early exit per file — 245 s → 19 s on the same
archives, recall on the 65 misses unchanged (5 BLOCK + 4 REVIEW). `shape_truncated` and
`shape_ms` are recorded per report so the budget's effect stays visible.

Rule for the loop: **latency is measured on live traffic after every deploy**
(`tools/live_smoke.py` + the p50/p90/p99 query), not assumed from unit timings.

### Round 1, second cost regression: slice fragmentation (found once the relay quota returned)

The static slicer replaced one whole-file slicing prompt per file with *one fragment per
dependency site*. Stored reports show slices per analysed file went from median 0 / p90 2 /
max 6 (old LLM slicer, 09-16) to median 2 / p90 13 / max 28 (static, 09-20). Each fragment
costs one API-modelling call and one RAG-judge call (~23k tokens with retrieved context),
so analyst spend per package went up ~8× (≈62 LLM calls per analysed package, median
prompt 6.5k → 22.9k tokens) — the opposite of the goal.

Fix: fragments are coalesced (`static_slicer._coalesce`, `slice.js` step 4): ranges within
40 lines / 1,500 chars are bridged and the closest pairs are merged until a file yields at
most 4 fragments. `agt-cli`'s three files went 334/12/1 → 2/1/1 fragments with the
evidence intact. Tunables: `PYGUARD_SLICE_MAX_FRAGMENTS`, `PYGUARD_SLICE_BRIDGE_LINES`.

Interim live read after coalescing (245 detections): slices per file median 1 / p90 3 /
max 4 (was 2 / 13 / 28), but still ~36 LLM calls per analysed package — files the
detector found no evidence in were still contributing up to four fragments each. Second
step: a file without detector evidence now yields **one** merged fragment (its own
risky-call seeds only); seeded files keep the cap of four. Verified in isolation: the
risky calls stay in the single fragment.

Rule for the loop: after any slicer change, read **LLM calls per analysed package** and
**prompt tokens per call** from `llm_usage`, not just the slicing-stage saving.

### Fair cost/latency baseline and the third fix (fragment size)

A same-day "before" window is misleading here: from 09-17 18:40 to 09-20 16:44 the relay
quota was exhausted, so every analyst call failed instantly and latency looked
artificially good. The fair baseline is **09-16** (old LLM slicer, analyst alive, 39,080
detections): static-only packages p50 1.5 s / p90 2.6 s; analyst packages p50 76 s /
p90 161 s; **14 LLM calls and 154k tokens per analysed package**, 10.6k prompt tokens per
call.

After coalescing (≤4 fragments/file) the live read was still **29 calls and 562k tokens
per analysed package (3.6×)**, 18.4k prompt tokens per call — the fragments were fewer
but huge (up to 60k chars), and the RAG judge pays for every character. Third fix:
fragments are slice-sized — 12k chars per file, 5k per fragment (head kept for the
definitions, tail for the seed statement), 3 fragments per seeded file, 1 for a file
without detector evidence. `agt-cli`: 180k → 29k chars handed to the analyst, chains
intact on the synthetic samples.

Static-only latency also moved (p90 2.6 → 4.3 s): that is the `shape()` budget (≤2 s) on
large packages; acceptable, tracked.

### Round 1 final live read (size caps, 433 detections, analyst alive)

| metric | 09-16 baseline (old slicer) | round 1 final |
|---|---|---|
| overall p50 / p90 / p99 | 1.6 / 4.2 / 141 s | 1.8 / 5.2 / 120 s |
| static-only p50 / p90 | 1.5 / 2.6 s | 1.8 / 4.1 s (shape budget) |
| analyst packages p50 / p90 | 76 / 161 s | 92 / 132 s |
| packages reaching the analyst | ~6% | 5.1% (gate held back 1.2%) |
| LLM calls per analysed package | 14 | 25 |
| prompt tokens per call | 10.6k | 16.3k |
| tokens per analysed package | 154k | 436k (2.8×) |
| slices per analysed file (median / p90 / max) | 0 / 2 / 6 | 1 / 3 / 3 |

Reading: the static slicer now sends a fragment for **every** seeded file where the old
LLM slicer often sent nothing (median 0 — the "slicer found no security-relevant
behaviour" clears), so per-package analyst cost is higher by construction; per-file it is
capped. Cost parity needs one of: smaller fragments (`PYGUARD_SLICE_FRAGMENT_CHARS`
5000 → 2500, `PYGUARD_SLICE_BUDGET` 12000 → 6000), fewer files to the analyst
(`_MAX_FILES` 10 → 6 in the bridge), or batching a file's fragments into one RAG call
(analyzer change). All three trade coverage for cost — a decision, not a bug.
Latency on static-only packages (+1.5 s p90) is the `shape()` budget and is the price of
the shape features; lower `_SHAPE_TIME_BUDGET_S` if it matters more than S9 recall.

### Empirical gate loss (150 review_rule-only packages the old pipeline escalated)

Replayed through the new static tiers: 114 still escalate (they carry a same-file shape),
**36 (24%) are held back as ALLOW**. Of the 150, exactly 1 had ended malicious after the
analyst — and the gate kept it. Gate loss on this sample: **0**. (The stored-verdict
replay over 28k detections had estimated 3 of 146 malicious lost; both readings say the
review_rule family alone is almost never the signal that catches a real positive.)

### Day-after check (2026-09-21 02:20 UTC)

24 h: 30,184 pyguard detections, 997 analyst calls (3.3%), 242 held back by the
review-only gate, 22 high-confidence skips (S1_hook_cmd_malicious 21, S4 1). The 360
flag-2 timeouts in that window are the tail of the relay-quota outage (25–55/hour while
the analyst retried 403s into the 600 s tool limit); since the 17:45 deploy there were 3.
Throughput ~1,550 pyguard/hour — the 09-16 level. Nothing to act on.

## Round 2 — provenance tier for the name/dependency-confusion misses (in progress)

Signals under test (`tools/provenance_eval.py`, no network): existing `meta_*` features
(repo/homepage/author/readme/license/size/version shape), `detector.typosquat` name
distance to the top-N (never computed at inference so far), and our own history for the
name (versions seen, burst). Scored on the still-missed OSV packages vs 1,200 recent
ALLOW archives; conjunctions are the candidates, a lone signal is not.

### Round 2 measurement (57 still-missed vs 1,200 recent ALLOW archives)

| signal | recall | FP |
|---|---|---|
| no repo/homepage | 31/57 | 21.4% |
| tiny package (≤3 files / ≤2 .py) | 30/57 | 9.9% |
| weird version | 27/57 | 24.0% |
| first time seen | 22/57 | 22.5% |
| name distance ≤1 to a top package | 1/57 | 2.4% |
| name contains a top package name | 8/57 | 31.2% |
| **no provenance + no author + no README + tiny** | **12/57** | **1.50%** |
| version burst + no provenance | 4/57 | 1.9% |
| union of the low-FP conjunctions | 16/57 rows = **7 of 41 unique names** (faiss-cpu-avx512 alone is 8 rows) | ≤6% |

Reading: the remaining misses are *not* classic typosquats (those were caught in round 1
through their `.pth`); name distance alone is worthless here. What is left is
"no-provenance, tiny, first-seen" packages. Even the best conjunction (1.5% FP) is far too
loose for a block rule — 1.5% of ~30k/day is ~450 packages/day — and as a bare T3
escalation it would buy roughly one extra true positive per day for ~450 analyst calls.
So provenance cannot be a rule on its own; it is being tested as a **multiplier** on a
code signal (shape / review rule / any evidence) and as a **T2 feature**.

Count by unique name, not by row: the 57 rows are 41 packages, and the union catches 7 —
chroma-client, faiss-cpu-avx512, pyjstat-smooth, n8n-nodes-sysdiag, blue-string-formatter-utils
and two kartyk placeholders. Still uncaught: the whole `@emilgroup/*` dependency-confusion
family, the placeholder `randompkg*` / `kartyk*` set, and SDK-sized packages (`math`,
`@magda/*`, `@tink/*`) whose only tell is the name's relationship to a private/popular
package — information that needs the registry (does the scope publish anything else? was
the name internal before?), i.e. a network-backed source, not archive metadata.

### Round 2 outcome — provenance recorded, not enforced

Provenance as a multiplier on a same-file code shape: 8/57 rows at 0.58% FP, but the 8
rows are **one package** (`faiss-cpu-avx512`, 8 versions). At ~30k packages/day that
trigger would add ~175 analyst calls per day to recover one name. Rejected as a rule.

Shipped instead (2026-09-21 03:23 UTC, `api._provenance`): every report now carries
`static_detector.provenance` — no-provenance / no-author / no-README / tiny /
weird-version, the typosquat distances (computed at inference for the first time), and
the two conjunctions — plus the knob `pyguard_routing.provenance_escalate` (default
false) that turns the provenance × shape multiplier into a REVIEW. Behaviour is
unchanged; the point is to collect the signal on all traffic so the tier-2 retrain (OSV
labels vs benign corpus) can weigh it against the code features instead of us guessing.

What archive metadata cannot do: the `@emilgroup/*` dependency-confusion family, the
`randompkg*` / `kartyk*` placeholders and SDK-sized names. Telling those apart needs the
registry — whether the scope publishes other packages, whether the name was private
before, download history. That is a network-backed source with its own latency and cost,
so it is a design decision, not a tier tweak.

### Cost round (2026-09-21): slice sizes become a runtime knob and are halved

User decision: deploy the cost reduction and measure. Slice sizes now come from
`settings.detection_tools.pyguard_slicing` (`budget_chars`, `fragment_chars`,
`max_fragments`; env/module defaults as fallback) so they can be retuned from the console.
Set to 6000 / 2500 / 3 (was 12000 / 5000 / 3). Isolated check: `agt-cli` 28,974 → 14,473
chars handed to the analyst, synthetic exfil/dropper chains intact. Live measurement follows.

### 2026-09-21 04:50 — relay daily quota out again; retry loop stalled the whole pipeline

The relay key hit its daily limit (600; monthly now 10,000) at 04:50. `utils/llm_client.py`
retried the 403 five times with 10/15/20/25 s sleeps — ~70 s per LLM call, ~25 calls per
analysed package — so every PkgMonitor worker sat ~30 min on one package and completed
detections fell to **0** for the window. Fix: quota/auth errors (403/401/400, "quota
exceeded", "permission_error") are non-retryable and fail immediately, and a
module-level breaker (`LLM_BREAKER_SECONDS`, default 120) makes the following calls skip
the network. Deployed 05:20; within 4 min PkgMonitor was back to 64 completed (126 in the
next 10 min). 18 packages recorded flag 3 during the outage — rescan when quota returns.
The halved-slice cost measurement is invalid under the outage and must be re-run once
the analyst is alive again.

### Why the cost had not come down — the anatomy (991 analysed packages, 09-20 17:45 → 09-21 04:50)

Per analysed package: 7.5 files analysed (8.4 carry evidence — padding is only 0.6), 10.7
fragments, 6.9 files with ≥1 fragment. **Every fragment cost one API-modelling call (a
13k-char template + the fragment) and one RAG-judge call (template + 5 retrieved cases +
the fragment)** — roughly 10k fixed prompt tokens per call regardless of fragment size.
So 10.7 fragments → 21.5 chat calls per package (measured 25 with package-level calls),
and halving the fragment size moved almost nothing: the bill tracks the **number of
calls**, not the characters. The old LLM slicer was cheap because it returned zero
fragments for most files (median 0) — it did not analyse them.

Fixes (`core/package_analyzer._analyze_file_core`, knobs in `pyguard_slicing`):

| knob | effect | predicted calls/pkg |
|---|---|---|
| baseline (size caps only) | — | 21.5 (+overhead → 25 measured) |
| `batch_per_file` (default on) | a file's fragments become ONE context → one extractor + one judge call | 13.9 |
| `skip_judge_on_empty` (default on) | no judge call when modelling found no API/action sequence (19% of slices) | ≈ 12.6 |
| `max_files` (default 10) | files handed to the analyst | 6 → ≈ 8–9 |

Mock test: 3 fragments → 1 extractor + 1 judge call (was 3 + 3); empty sequence → judge
skipped. Deployed in place 05:49 UTC; the live number waits for the relay quota. Cache hit
on prompts is 56% (relay), which is why the reported cost is lower than raw prompt tokens
suggest.

## Round 3 (2026-09-21) — two ways an unjudged slice was reading as "benign"

Measured first, on 168 OSV-listed packages the v2 pipeline scanned:

| outcome | packages |
|---|---|
| T1 catch (block rule) | 26 |
| T2 catch (model / review rule) | 29 |
| missed by T1+T2 (never reached the analyst) | 73 |
| **flagged by T1/T2 and then cleared by the analyst** | **24** |
| error / timeout | 16 |

Tier 3 still adds **zero** catches and now destroys 24. Across 582 analysed packages it
called a slice malicious 28 times against 6,198 benign — it is not a judge, it is a
clearing house. Two defects turned that bias into silent recall loss.

**1. A failed modelling call looked exactly like an empty one.** `core/api_extractor.py`
caught every exception and returned four empty sequences. With `skip_judge_on_empty` (the
09-21 cost knob) an empty result records the slice as benign and skips the judge, so
during the relay quota outage **137 packages were cleared to flag 0 with not one real
judgement**. npm was saved by accident: `package.json` has no static slice, falls back to
the LLM slicer, and that failure was already alarmed — a pure-Python package had nothing
to raise a hand. `APIModelOutput.error` now carries the reason, the analyzer records the
slice as an LLM-stage failure, and the bridge refuses to clear on it.

**2. An empty extraction is not evidence of innocence.** A file reaches the analyst
*because* it carries detector evidence; "no API modelled here" means the modelling missed
it. Slices now carry `judged`, and `detect/pyguard_detector.py` keeps the static verdict
when a package has no judged slice at all (`slices_judged == 0`). The judge call is still
skipped, so the cost saving is intact.

Regression test: `tools/test_outage_guard.py` builds a block-shaped and a review-shaped
pure-Python package, forces every LLM call to fail, and asserts neither is cleared. The
negative control (which strips the new error field) reproduces the bug: the review package
comes back FILTERED / flag 0, and with the fix REVIEW / flag 3. Empty extraction never
occurred in 3,645 slices while the analyst was healthy, so the change only alters what
happens when the LLM is broken.

### Per-rule measurement on 30,000 detections (traffic / analyst-cleared / confirmed / OSV)

| signal | traffic | cleared | confirmed | OSV |
|---|---|---|---|---|
| review_rule:R3_net_to_exec | 632 | 209 | 8 | 7 |
| rule:S6_exfil_to_ioc | 380 | 233 | 147 | 0 |
| review_rule:R3_exfil_to_ioc | 253 | 201 | 9 | 11 |
| rule:S2_exfil_flow | 250 | 153 | 97 | 0 |
| review_rule:R4_reverse_shell_any | 168 | 137 | 0 | 0 |
| review_rule:R5_raw_ip_c2 | 153 | 131 | 0 | 0 |
| rule:S1_hook_cmd_malicious | 40 | 0 | 40 | 0 |
| rule:S9_loader_stealth_shape | 82 | 55 | 27 | 1 |

Routing replay over 29,995 detections:

| policy | analyst calls | malicious kept | OSV kept | OSV lost | re-flagged |
|---|---|---|---|---|---|
| P0 current | 1641 | 263 | 19 | 0 | 0 |
| P1 trust block rules | 1116 | 263 | 19 | 0 | 294 |
| P3 P1 + same-file pair gate | 693 | 255 | 18 | 1 | 294 |

P1 costs 32% fewer analyst calls and loses no OSV package. Its whole risk sits in the 294
packages a block rule flagged and the analyst cleared — if those are真 malware, P1 is a
recall gain too. The analyst cannot answer that about itself, hence `tools/adjudicate.py`.

### Offline evolution channel (2026-09-21)

Evolution work must not run on the pipeline's LLM configuration, and the user's official
OpenAI key must not leak into production traffic. `settings.llm.pkgguard_evolve`
(provider `openai`, model `gpt-5.5`) is selected only by `LLM_CONTEXT=pkgguard_evolve`;
`utils/llm_client.py` gained a per-context embedding override (`embedding_provider` /
`embedding_model` on a service block) so offline work can embed on OpenAI while
`settings.llm.embedding` keeps the pipeline on the relay. Verified both ways: the
evolution context reports openai/gpt-5.5 + openai embeddings, the pipeline context still
reports custom/gpt-5.6-luna + relay embeddings. Every evolution tool refuses to start
unless `LLM_CONTEXT=pkgguard_evolve` is set.

### Analyst file selection: spend the budget on code that runs (2026-09-21)

Files were ranked by evidence hit count alone, so a package's own documentation and
examples competed with its shipping code for the 10-file budget. `pyjstat-smooth` 2.5.1
spent 5 of 8 slots on vendored JS under `docs/build/html/_static/` and was cleared on
`examples/example.py` fetching a public dataset, while the obfuscated import-time payload
sat unread in `pyjstat/pyjstat.py`. The independent adjudication called 2.5.14 malicious
for exactly that file.

`_is_ancillary` now demotes tests / examples / docs / fixtures / mocks (by directory and
by filename convention), and at most `_MAX_ANCILLARY` (2) of them may take a slot, after
the shipping files. Demoted, never dropped — a payload hidden in `tests/` is still
analysed when there is room.

Measured on 117 recent packages: files handed to the analyst 648 -> 638 (-1.5%, so cost
is unchanged), of which tests/examples/docs 58 -> 25. Thirty-three junk files traded for
twenty-three that actually run. On pyjstat-smooth the malicious module now ranks first.

### Measured and rejected: an npm install-payload rule

The adjudication made the shape look obvious — `"postinstall": "node postinstall.cjs"` with
the collect-and-send inside that file, which our npm rules never read because they only
match the hook COMMAND. The extractor already computes `inst_*` from the hook's target
file (PyPI uses them in `S5_install_time_sysinfo_exfil`; npm had no equivalent), so the
rule was one line away. `tools/hook_payload_probe.py` scored the candidates first:

| candidate | analyst-cleared npm | npm missed entirely | benign FP |
|---|---|---|---|
| inst_NET + inst_SYSINFO/ENV, not a build tool | 4/18 | **0/46** | 0.60% |
| + small package | 3/18 | 0/46 | 0.60% |
| inst_NET + inst_PROC_EXEC | 0/18 | 0/46 | 0.60% |
| any install-time suspicious capability | 7/18 | 0/46 | 2.20% |

The middle column decides it: **zero** of the 46 npm packages no tier flagged carry this
shape. It only appears on packages some other rule already caught, so it cannot raise
recall — its only use would be forbidding the analyst to clear them, and 0.6% of npm
traffic is hundreds of new false positives a day to recover four packages. Rejected as a
rule; recorded as a tier-2 feature candidate alongside provenance.

What this leaves: the packages we miss outright are still the name-and-registry cases
round 2 identified (typosquats like `openaii`, `langgrap`, `ollamaa`, dependency
confusion), which archive contents cannot decide. The packages we flag and then throw
away are a *judge* problem — an independent gpt-5.5 reading the same evidence called 12 of
the 24 malicious and 6 uncertain, where our analyst cleared all 24. That is the lever with
something left in it, and it is what the knowledge-base work targets.

### Knowledge-base update: tooled, not run — the host cannot absorb it live

The tier-3 knowledge base is from October 2025 (304 patterns, 1,326 cases) and none of it
is the malware we are missing now. `tools/kb_update.py` builds new cases from our own
ground truth — malware = slices from packages OSV lists at that version (above all the
ones our judge cleared: "this code, which we called benign, is malware"), benign = slices
from unlisted packages the analyst cleared, i.e. the confusable ones — and stages them
next to the shipped base. `tools/kb_eval.py` then scores both bases on held-out packages
(catch on OSV-listed vs clear on unlisted) and only a win justifies `--promote`. The
hold-out set is derived from the staged base itself, so it cannot silently overlap.

Both attempts were stopped to protect the pipeline, and the reason is worth recording:

| approach | what it did | effect on the live pipeline |
|---|---|---|
| `--from-archives` (first attempt) | extract each tarball, re-slice it | detections 108 -> 37 per 5 min; builder processes in state D (blocked on disk) |
| stored reports (second attempt) | read `slice_analyses` back out of Mongo | detections ~23 -> 2 per 3 min while scanning 25k report blobs |

Re-slicing archives competes for disk with package downloads and unpacking; reading the
reports back pulls gigabytes of JSON through the same MongoDB the pipeline writes every
detection to. Neither is safe to run at scale beside the pipeline on this host.

Three rewrites of the collection step later, the real obstacle is a data-modelling one,
and it is worth stating plainly because it will block every future evolution round the
same way.

**The analyst's slices live inside `pyguard_details.report`, a large JSON blob, and
nothing indexed says whether a package reached the analyst at all.** Only ~5% ever do. So
every way of finding those rows is a scan of a collection whose documents are enormous:

* projecting `report` while scanning pulls gigabytes (this is what starved the pipeline);
* projecting only the names and then `find_one`-ing each candidate does thousands of
  point reads of those same enormous documents, because most candidates turn out to have
  no slices;
* `pyguard_threats.detection_results.pyguard` is not indexed either, so it cannot narrow
  the candidate set first.

The fix is one field: set an indexed marker (say `analyst_ran: true`, or a
`slice_count` integer) when `detect/pyguard_detector.py` writes a detail row with slice
analyses. Then every harness that wants the judge's own history — this one, a tier-2
retrain, any future case mining — asks for a few hundred rows by index instead of reading
the collection. Until then the knowledge-base build needs a window with the pipeline
stopped; with it, the build is a few seconds of query and a few hundred LLM calls.

## Round 4 (2026-09-21) — the judge was never shown the payload

The round-3 adjudication said tier 3 was the problem, and the obvious reading was that the
judge needed a better model or a better prompt. Both readings are wrong, and the data says
so in two steps.

**Step 1 — a weaker model than production catches these.** `tools/exec_context_ab.py`
replays the judge on the payload file of five OSV-listed npm packages the analyst had
cleared, plus ten benign controls chosen to be install-time code as well, using
`gpt-5.4-nano` (production runs gpt-5.6-luna). Each package is judged twice: as today, and
with one added sentence saying the file is run automatically by the npm install hook.

| arm | caught malicious | benign kept clear |
|---|---|---|
| A without execution context | **5/5** | **10/10** |
| B with execution context | 5/5 | 10/10 |

The sentence changes nothing — the small model already flags every one of them. So the
execution-context prompt was reverted rather than shipped (`_execution_roles` stays: the
harness uses it to find the file that runs). Swapping in a stronger judge would have been
the wrong fix for the same reason.

**Step 2 — what production actually did.** The payload file was selected and ranked first,
and then sliced into nothing:

| package | payload file | slices stored | verdict |
|---|---|---|---|
| gmgn-trading-kit | package/postinstall.cjs | **0** | FILTERED |
| idx_form_script | package/callback.js | **0** | FILTERED |
| sql-limit-enforcer | package/main.js | **0** | FILTERED |
| soltinel-pro | package/postinstall.cjs | **0** | FILTERED |

No error, no failure — the slicer returned an empty list (the old LLM slicer's median was
zero fragments per file), the judge was handed nothing from the one file that mattered,
and the package was cleared on whatever else was left. The round-3 guards did not catch
this: they cover a slice that exists but was not judged, not a file that produced no slice
at all.

`detect/pyguard_detector.py` now refuses to clear when **no evidence-bearing file produced
a judged slice** — "the analyst never saw the flagged code; static verdict kept". Covered
by a third case in `tools/test_outage_guard.py`, which blinds the slicer while the LLM
works and asserts the package is not cleared.

The lesson for the loop: before concluding that a tier judges badly, check that it was
shown the evidence. Three separate defects this round were all the same shape — a missing
input read as a clean answer.

### Round 4 verified in place (2026-09-21, after deploy)

Re-running the deployed detector over the real archives, without writing to the database:

| package | before | after |
|---|---|---|
| gmgn-trading-kit@1.7.2 | flag 0 (FILTERED) | **flag 1 (BLOCK)** |
| soltinel-pro@0.2.1 | flag 0 (FILTERED) | **flag 1 (BLOCK)** |
| idx_form_script@999.0.4 | flag 0 (FILTERED) | **flag 1 (BLOCK)** |
| sql-limit-enforcer@10.0.0 | flag 0 (FILTERED) | **flag 1 (BLOCK)** |

Twelve recently cleared npm packages re-run through the same build stayed at flag 0
(eleven ALLOW, one FILTERED). Four OSV-listed packages recovered, no false positive added,
and no model was changed: production still runs gpt-5.6-luna through the relay.

Still outstanding: these rows are flag 0 in the database until a rescan, which needs the
relay quota; and the same defect will have cleared other packages that OSV does not list,
which only a rescan of FILTERED reports with `slice_count == 0` would find. The
`analyst_ran` / `slice_count` marker added this round makes that query cheap for
detections from now on — older rows still need a report scan.
