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
