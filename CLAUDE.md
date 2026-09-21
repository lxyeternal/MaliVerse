# MaliVerse Project Development Guidelines

## Git Commit Rules (NON-NEGOTIABLE)

When committing and pushing code to GitHub:

- **NEVER** include "Claude", "claude", "AI assistant", or any AI tool name in commit messages
- **NEVER** add `Co-Authored-By: Claude` or any AI co-author trailer
- **NEVER** mention AI assistance in commit messages, PR descriptions, or code comments
- Commit messages must be written as if authored solely by the developer
- Keep commit messages concise and focused on the "what" and "why" of the change

## Core Rule: Containerized Development Environment

This project uses Docker containerized deployment. All code is modified on the **host machine**, while services run in **containers**.

**Code changes require rebuilding images and restarting containers to take effect!**

## Runtime Config: DB-driven via the admin console (NO rebuild)

LLM models/providers/keys, pipeline schedules, detection-tool toggles, pricing, log retention, and secrets are **NOT in config files** — they live in the MongoDB `settings` collection and are edited from the admin frontend **Platform Config** (`/admin/config`, admin-only). Config changes apply **live (~30s cache), no rebuild**; only CODE changes need a rebuild.

- Each service reads settings via its own `runtime_config.py` (cache+TTL, falls back to defaults). Defaults live in `Backend/api/config_defaults.py`, seeded at backend startup by `ensure_default_settings` (idempotent — only seeds MISSING top-level sections; new nested keys must be seeded manually via mongosh).
- **No `llm_config.json` for PkgGuard / SkillGuard / IntelliRadar** (deleted) — all LLM config comes from the DB. **Do NOT reintroduce them.** (LLMService keeps its own.)
- Provider `custom` = the relay (中转站, `https://api.umodelverse.ai/v1`) which serves all chat + embedding models (incl. the Anthropic `/v1/messages` shape for Claude-Agent tools); `openai` = official. Credentials in `settings.secrets.providers` (`relay` {base_url,api_key}, `openai` {api_key}). aikido cookie in `settings.secrets.aikido_cookies`; GPU scanner URL (llm_guard) in `settings.endpoints.gpu_scanner_url`.
- LLM client per service = `<service>/utils/llm_client.py` (lowercase `utils`). PkgGuard & SkillGuard share the unified (nested-schema) client; IntelliRadar keeps its own flat-schema client (intentionally not unified). gpt-5.x / o-series need `max_completion_tokens` not `max_tokens` — handled by `_needs_completion_tokens`.
- Token usage + cost (input/output/**cached**) logged to the `llm_usage` collection; cost computed from `settings.pricing` (DeepSeek = relay RMB via `usd_per_cny`, GPT/Claude = official USD, with a `cache` rate per model); shown in the Cost tab. Cached-token counts come straight from the API (`usage.prompt_tokens_details.cached_tokens`).

## Data Sources & Detection Gating

- **ClawHub** = clawhub.ai REST API (`/api/v1/skills`, newest-first, incremental by `updatedAt` watermark). **SkillsMP** = skillsmp.com, behind a Cloudflare JS challenge → fetched via the **FlareSolverr** sidecar (`MaliVerse-FlareSolverr`); curl_cffi/cloudscraper alone get 403. SkillsMP full-scan enumerates via an occupation sweep (~988 occupation slugs scraped from `/occupations`, up to 5 pages × 100 per occupation — the API hard-caps per-filter depth; replaced the old category×keyword DFS).
- Detection tools are toggled **per pipeline** under `settings.detection_tools`: `skillguard` (UserDetect/user-facing), `skillguard_clawhub`, `skillguard_skillsmp_inc`, `skillguard_skillsmp_full`, `pkgguard_pypi`, `pkgguard_npm`. SkillGuard's `/detect` resolves the enabled set from the caller's `tool_profile`. `skillguard_scan` (Claude-Agent SDK, high token cost) is reserved for UserDetect only.

## PkgGuard `pyguard` tool = PyGuard v2 (since 2026-09-08)

- `pyguard` is **pkg-detector** (`PkgGuard/tools/pkg_detector/`, vendored verbatim: AST features → BLOCK rules → LightGBM + REVIEW rules) with the **legacy PyGuard LLM+RAG pipeline** (`core/PackageAnalyzer`) swapped in as its Tier-3 analyst. Bridge: `PkgGuard/detect/pyguard_detector.py`. ALLOW never touches an LLM; only BLOCK/REVIEW packages (~2-3%) reach the legacy analyzer, which sees only the files the bridge selects: evidence-bearing files ranked by hit count + setup.py / package.json / index.js / package.json main+bin entry points, max 10 (+ README). Filter policy (`tools/pkg_detector/detector/api.py`, MaliVerse variant): a benign legacy verdict clears **BLOCK or REVIEW** (→ FILTERED, flag 0; upstream only cleared REVIEW — changed 2026-09-09 at user request, `llm_disagrees` still recorded). If the analyst fails on a REVIEW package the tool returns **3 (error, `analysis_incomplete`)**, not malicious — `pyguard_rescan.py` re-runs error rows; BLOCK + failure stays 1.
- **PkgMonitor discovery queue (2026-09-10)**: RSS feeds are only a window (PyPI updates 100, npm 50, new releases 40) and a processing cycle used to take longer than the window, so packages published mid-cycle scrolled out and were never detected. Now `PkgMonitor/pkg_queue.py` + `start_monitoring.py` run one **discovery thread per feed** (polls RSS every `DISCOVER_INTERVAL_SEC`=60 s, upserts entries into Mongo `pkg_queue`, unique on feed+key) and the processing loop claims batches from the queue (40/100/50) and feeds them to the unchanged `parse_data()`; no sleep while a backlog exists, `settings.scheduler.*.interval_sec` (now 60) only applies when the queue is empty. Restart-safe (processing rows requeued on startup), done rows purged after 7 days. `PARALLEL_WORKERS` (compose env, now 6) = packages processed concurrently by the update monitors; the thread-safety fixes that made this safe: `DetectionTools._save_error_results` takes explicit args, `insert_package_record`/`insert_detection_detail` are upserts.
- **Backlog policy (2026-09-10)**: `pkg_queue` is processed **newest-first**; pending entries older than `QUEUE_MAX_AGE_HOURS` (24) are marked `expired` (kept for accounting, purged with done rows). The host caps at ~1,000 packages/hour (CPU-bound: guarddog semgrep + tool process spawn); npm alone publishes ~2,000-2,400/hour, so npm cannot be fully covered on this box — expired counts in the hourly `queue report` log line show the gap. `ossgadget` is switched OFF for pypi and npm via `settings.detection_tools` (slowest tool, most timeouts). `PARALLEL_WORKERS` sweet spot is 8; 16 saturated CPU with no throughput gain.
- **IntelliRadar pending-link safety net (2026-09-10)**: links whose content/analysis fetch failed were saved as `status=pending` and never revisited (URL dedup) — 5,597 had piled up (GitHub Selenium-era failures Jul–Aug, ~45% of thehackernews articles). `IntelliRadar/backfill_pending_links.py` re-processes them (CLI) and its `retry_pending()` runs as Step 2/3 of every scheduled cycle (50 links/cycle, ≤30 days old, ≤3 attempts → `failed`), result stored in `intelliradar_tasks.pending_retry`.
- **IntelliRadar merger watermark (2026-09-10)**: the merger is incremental — it only re-aggregates packages that have `intelliradar_analysis` verify records with `created_at` > max(`intelliradar_threat.metadata.last_updated`); affected packages are rebuilt from ALL their records and `save_merged_results` keeps the existing `id`/`created_at` (IDs are stable). Every writer of verify records MUST set `created_at` — the structured branch of `save_link_with_data` (aikido) only wrote `analyzed_at`, so 25k aikido records / 11k packages (2.4k with no threat doc at all) were never merged between 2026-05-17 and 2026-09-10; fixed + repaired via `IntelliRadar/remerge_verify_records.py --missing-created-at` (idempotent: backfills created_at from analyzed_at, then targeted re-merge through the normal merger path). The scheduled pipeline is strictly sequential (crawl → retry → merge), so nothing writes during a merge. **Out-of-band writers** (backfill_pending_links.py, retry scripts run by hand) DO race it: records written between the merger's fetch and its save fall below the new watermark and are never re-selected — after any manual backfill run `remerge_verify_records.py --since <backfill start ISO>`.
- **IntelliRadar source health (2026-09-10)**: a crawler that reports `success` with 0 links for weeks is usually BROKEN, not quiet — the task table cannot tell. Check `intelliradar_links` per-source `collected_at` freshness. Fixed that day (all now plain `requests`, Selenium kept only as fallback): **socketdev** (site moved to Next.js, old Chakra selectors matched nothing; listing+articles parsed from server-rendered HTML, Atom feed `/api/blog/feed.atom` as fallback), **xmirror** (headless Chrome never fires `load` → 120 s timeouts; `?page=N` was ignored by the server and ids were computed arithmetically; now uses the site's JSON API `/api2/Data/getNewsList` + RSC payload for bodies), **koisecurity** (Koi acquired by Palo Alto 2026-04, koi.ai redirects to a PAN product page; now reads PAN blog RSS feeds filtered for Koi — consider a dedicated Unit 42 crawler), **medium** (Cloudflare WAF blocks page fetches intermittently and the listing DOM lost `data-href`; listing now via `medium.com/feed/tag/<tag>` RSS (10 items/feed), articles via requests→Selenium with block-page detection). **adversaai** (2026-09 redesign: posts are `a.ds-blog-card`/`a.ds-blog-row`, the `<article>` elements are a promo block; requests+bs4 now, `.ds-blog-prose` body). **tuxcare** (server-rendered ~650 KB pages crashed/timed out headless Chrome → ~40% of articles lost; now requests-first via `ContentExtractor.soup_to_text`, Selenium fallback). `ContentExtractor.soup_to_text(tag)` is the bs4 counterpart of `parse_elements` — prefer it for any server-rendered source. `crawler/base.py::get_session` installs a response hook that defaults `.text` to UTF-8 when the server sends no charset (requests' ISO-8859-1 default produced mojibake). The container has no IPv6 route, so `main.py` pins urllib3 to IPv4 (`HAS_IPV6=False`) — sporadic "Network is unreachable" errors came from AAAA records.
- **SkillMonitor collection audit (2026-09-11)**: (1) the GPU box behind `llm_guard` (`settings.endpoints.gpu_scanner_url`, Tailscale 100.72.237.121) has been OFFLINE since 2026-08-30 — every skill waited 60 s and, because the final flag is malicious > error > timeout > benign, every non-malicious skill since then was recorded as `timeout` (≈60k rows; only 93 `benign` in 14 days); `batch_process` Step 4 re-queues ALL completed rows with timeout/error tools, so each weekly fullscan re-ran those 60k and never caught up. llm_guard is now toggled OFF for `skillguard_clawhub` / `skillguard_skillsmp_inc` / `skillguard_skillsmp_full` (still on for UserDetect); re-enable when the GPU box is back, then rescan timeout rows (`retry_timeout_tools.py`). (2) SkillsMP's recent feed is depth-capped at 25 pages ≈ 1,200 skills per incremental run; a run that reports exactly 1200 has missed the rest until the weekly fullscan — keep incremental cycles short. (3) `crawler/utils/download.py::parse_github_url` used to reject repo-root URLs (`github.com/{owner}/{repo}`), so 18.7k SkillsMP skills were never downloaded; it now resolves the default branch and fetches the repo as ONE tarball (`_download_repo_tarball`), extracting with limits: skip node_modules/.git/dist/media/binaries, ≤1 MB per file, ≤400 files / 10 MB per skill, abort tarballs >150 MB (a few huge repos stalled workers 10–30 min). Tree/blob URLs keep the old per-file Contents-API path unchanged. `retry_failed_downloads.py` re-downloads recoverable failures (cannot-parse / 401 token outage May–Jun / 5xx / connection), leaving detection to the normal batch; 404/409/400 are permanent (repo deleted/empty) and not retried. `skill_security_scan` maps any risk level (even LOW) to malicious — ~30% of skills — by design, unlike PkgGuard's analyst-confirmed policy.
- **llm_guard GPU box back + 60 s timeout was eating verdicts (2026-09-16)**: the A5000 host returned on a NEW Tailscale IP (`100.69.127.67:8000`, was `100.72.237.121`); `settings.endpoints.gpu_scanner_url` updated and `llm_guard` re-enabled on all skill profiles. Separately, `GPU_SCANNER_TIMEOUT` defaulted to **60 s**, but a 50-file / 270 KB skill needs ~**90 s** on that GPU — those scans were stored as flag 2 (timeout) even though the server later answered `critical`. The timeout is now runtime-configurable next to the URL (`settings.endpoints.gpu_scanner_timeout`, set to **300**) and read in `detection/llm_guard.py` — so a slow GPU no longer needs a rebuild. **Every client-side limit was wider than what the GPU server actually accepts**, so oversized skills silently produced flag 2/3 instead of a verdict. Measured ceilings (2026-09-16): a single file over ~200 KB → 413, and a total body over ~1 MB → 413 (800 KB across 8 files is fine, so both limits exist independently). `MAX_FILE_BYTES` 256 KB → **150 KB**, `MAX_PAYLOAD_BYTES` 2 MB → **700 KB** (the counter sums raw content bytes while the server measures the JSON body, which escaping inflates 10-20%), plus a post-decode re-check because `st_size` is the on-disk length. Files dropped for size are now logged instead of silently skipped. Third bug found the same way: the per-scan report file is named `lg_<skill_id>_report.json`, and skill_ids running past 255 chars raised OSError "File name too long" AFTER a successful scan — the write is now best-effort (long names get truncated + sha1-suffixed) so a file error can never discard a verdict. Backfill of the 2,042 verdict-less rows (1,466 timeout + 552 error) ran in 4 passes as each ceiling was found — final tally **1,864 malicious / 178 benign, 0 left unresolved** (`skillguard_details` with llm_guard result 2/3 is now 0; 8 orphan `skillguard_threats` rows keep a stale 2/3 with no matching detail row). It runs via `SkillMonitor/retry_timeout_tools.py`, which gained: `RETRY_RESULTS` (default `2,3` — it only re-ran timeouts before), a **pipeline gate** (pauses while the newest `skill_monitor` task is running, ignoring orphaned rows older than `RETRY_GATE_STALE_MIN`=30 min so a stale row cannot block it forever), and default `RETRY_WORKERS` 2. It also pre-converted `local_path` to `/app/skillguard/packages` (missing the `/SkillMonitor` segment `SkillGuardClient._convert_path` adds) → every request 404'd; it now passes the raw path.
- **Disk / retention (2026-09-15)**: the root FS hit 100% (965 GB). Cause: `pkgmonitor_osv_cleanup` had shipped with `dry_run: true` AND a keep rule of "anything not explicitly benign" — records with NO pyguard verdict (everything before the v2 rollout) counted as keep, so ~34k archives were never deleted. Now `settings.scheduler.pkgmonitor_osv_cleanup = {enabled, interval_sec 86400, grace_days 10, dry_run false, keep_only_malicious true}`: the 10-day grace window is unchanged (only `created_at` older than it is considered), but past it an archive is kept ONLY when pyguard flagged it malicious (flag 1) or OSV lists it — benign/timeout/error/no-verdict are removed (re-downloadable). One run removed 17,346 archives, 82 GB. `--legacy-keep` / `keep_only_malicious=false` restores the old rule. Also: PkgMonitor downloads and RSS fetches had NO timeout — one stalled npm connection froze both npm threads for 36 h (2026-09-11→13, silent, container still "healthy"); now `download_pkg` uses (10 s, 120 s) + streaming, feeds are fetched via `_fetch_feed` (requests + timeout) instead of `feedparser.parse(url)`, and `start_monitoring.py` sets a 180 s process-wide socket default.
- **Detector evolution loop (2026-09-20)**: `Docs/DETECTOR_EVOLUTION_LOOP.md` + five static (no-LLM) harness scripts in `PkgGuard/tools/` — `detector_eval.py` (OSV ground truth → per-tier attribution), `inspect_misses.py` (COVERAGE/FEATURES/RULES/NO_CODE per missed archive), `rule_precision.py` (per-signal precision), `candidate_rules.py` (IOC-free shape rules: recall on misses vs FP on recent ALLOW archives), `routing_sim.py` (replay T3 routing policies). Baseline: recall 32% on 143 v2-era OSV packages; **T3 adds 0 catches and clears 23** (it is only ever asked about BLOCK/REVIEW), 96% of analyst calls end in a clear, `review_rule:*` family is 0–5% precision while `rule:S*` is 66–100%. Evidence *density* does not separate benign from malicious; same-file source+sink co-occurrence (19% vs 3%) and package size (3 vs 9 files) do. Known extraction gap: `.pth` files are never read (4 typosquat wheels use `*-setup.pth` autorun; one carries a prompt injection aimed at LLM reviewers). Round 1 (same day, after the user chose fixes): `.pth` read as start-up code, `evidence.shape()` same-file co-occurrence features, rule `S9_loader_stealth_shape`, and confidence routing in `api.analyze` — knobs in `settings.detection_tools.pyguard_routing` (`high_confidence_rules` skip the analyst entirely, `review_only_needs_shape` gates the 0–5%-precision review family, `analyst_may_clear_rules`, `threshold`). Static replay: 9/65 misses recovered, +0.25% new flags on 800 benign (all S9 → analyst, not final), 7/800 analyst-clears avoided. Round-1 results and remaining gaps in the doc. **Round 2 (2026-09-21)**: archive-only provenance (no repo/author/README, tiny, typosquat distance) recovers 7 of the 41 still-missed names at best and ×shape only 1 at 0.58% FP — so `api._provenance` RECORDS it on every report (`static_detector.provenance`) for the tier-2 retrain, and `pyguard_routing.provenance_escalate` (default false) is the only enforcement knob. Dependency-confusion names (`@emilgroup/*`) need a registry lookup, not metadata. **LLM fail-fast**: `utils/llm_client.py` treats 403/401/400 + "quota exceeded"/"permission_error" as non-retryable and opens a 120 s breaker (`LLM_BREAKER_SECONDS`); before this, a quota outage made every PkgMonitor worker block ~30 min per package (5 retries × growing sleeps × ~25 calls) and throughput hit 0 (2026-09-21 04:50). Slice sizes are DB knobs: `settings.detection_tools.pyguard_slicing` {budget_chars 6000, fragment_chars 2500, max_fragments 3, **batch_per_file true, skip_judge_on_empty true, max_files 10**}. Analyst cost tracks the NUMBER of extractor+judge calls (~10k fixed tokens each), not fragment size: 10.7 fragments/pkg = 21.5 calls; batching per file → 13.9, empty-skip −19%. Never judge a slicer change by characters saved. **Cost guard**: `evidence.shape()` runs on every package and must stay budgeted (member ≤300 KB, ≤3 MB/≤200 files, 2 s, shape kinds only) — its unbudgeted first version tripled per-package latency; always re-check p90 on live traffic after a detector deploy. **Second cost guard**: the static slicer must coalesce fragments (≤4 per file, `_coalesce` / `slice.js` step 4) — one fragment per dependency site produced ~62 analyst LLM calls per package (8× the old slicer); after any slicer change check `llm_usage` calls-per-analysed-package, not just slicing-prompt savings. Files with no detector evidence get a single fragment (`cap=1`), seeded files ≤4 (`PYGUARD_SLICE_MAX_FRAGMENTS`, `PYGUARD_SLICE_BRIDGE_LINES`).
- **All 5 PkgGuard tools now run in parallel on every package** (PkgMonitor `detection_tools.py` no longer gates pyguard behind guarddog). PkgMonitor also honours `settings.detection_tools.pkgguard_*`, so a disabled tool is neither requested nor recorded.
- Report stored in `pyguard_details.report` keeps the legacy `PackageAnalysisResult` JSON shape (frontend unchanged) plus a `static_detector` block (verdict/score/rules/evidence/filtered_reason). pkg-detector needs Node ≥18 + lightgbm in the PkgGuard image.
- Legacy analyzer hardening (2026-09-09): the slicing LLM sometimes INVENTS code (e.g. an "example usage" call with an attacker URL) — `code_slicing_prompt.txt` now forbids it and `detect/pyguard_detector.py::_drop_fabricated_lines` strips any slice line not found verbatim in the source (slice dropped if >30% invented; `fabricated_lines_removed` recorded). The RAG judge prompt (`rag/query_engine.py`) now states malicious = the package itself actively does harm; insecure defaults / misuse potential / configurable endpoints are vulnerabilities, not malware.
- pyguard LLM model is `settings.llm.pkgguard` (currently `gpt-5.6-luna` via relay with `reasoning_effort: low`, user's choice 2026-09-09; benchmarked: 7–25 s per call, no output-budget blowups even on 56 KB files). gpt-5.x goes through the client's reasoning branch (`max_completion_tokens`, JSON mode kept, `reasoning_effort` read from `settings.llm.<svc>.reasoning_effort`); `extract_json_from_reasoning_output` tries the whole reply as JSON first so the `{slices:[...]}` wrapper is not lost. Relay-hosted deepseek-v4/glm models are hybrid thinkers: thinking shares `max_tokens` (16k) with the answer and exhausted it on large inputs (empty replies, 300 s). PkgGuard's `utils/llm_client.py` therefore sends `extra_body={"thinking": {"type": "disabled"}}` to the relay whenever `reasoning_mode` is off (config `disable_thinking`, default True) — measured 95→5 s on small files, 330 s empty → 87 s valid on hard ones. Do not remove it.

## Backups (since 2026-09-09)

- **Local full dump**: `Database/backups/local_backup.sh` runs in a user-started tmux session, every 6 h (`INTERVAL_HOURS`, dumps immediately on start), writing a gzip'd `mongodump` of `intelliradar` to `Database/backups/intelliradar/` (single copy, atomically replaced; log `Logs/Backup/backup.log`). It uses a throwaway `mongo:7.0` container on the compose network — no sudo, no `docker cp`. `init-db.sh` auto-detects `*.bson.gz` and restores with `--gzip`. The old `sync_to_remote.sh` (dump + rsync to `100.106.19.87`) is retired: that host is unreachable.
- **Remote MongoDB incremental sync**: `Database/scripts/sync/daily_sync.sh` in tmux session `sync`, daily 03:00 → `4.5.0.250:27017`. `vuln_advisories`/`vuln_tasks` added to its PLAN 2026-09-09 (mode full); `weekly_reconcile.sh` is not running.

## Ops Gotchas

- **Compose recreate can wedge (seen 2026-09-17 IntelliRadar, 2026-09-20 PkgGuard)**: `docker compose up -d <svc>` leaves the OLD container `Dead` (removal stuck) and the NEW one stuck in `Created` under a hashed name (`<id>_MaliVerse-PkgGuard`), so the service is down while `compose` reports "Started". Recover with `docker rm -f <old-name>` → `docker start <hashed>` → `docker rename <hashed> <canonical>` (rename fails until the dead one is gone; network alias + compose labels survive). Any `until … healthy` wait loop must match the hashed name too, or it spins forever. PkgGuard was down ~3 min (16:46–16:49 UTC): 49 packages, 32 with pyguard flag 3 — rescanned.
- `docker compose` (v2) works in the **foreground only** — NOT in background shells (PATH missing); same for `docker-compose` (v1). Long jobs: run detached **inside** the container (`docker exec -d`).
- Rebuilds can orphan tasks in `running`/`started` state — mark them terminal (`failed`/`error`) in the task collections; **never delete detection data** (pyguard_threats / skillguard_threats / packages / skills).
- SkillGuard's `reports/` dir bloats (1 JSON per scan, redundant with DB); admin **Logs** tab + daily retention manage log/disk growth.

## Module, Service, Image, Container Reference Table

| Module Directory | Service Name | Image Name | Container Name | Port |
|------------------|--------------|------------|----------------|------|
| `Backend/` | backend | maliverse_backend:latest | MaliVerse-Backend | 20001 |
| `Frontend/` | frontend | maliverse_frontend:latest | MaliVerse-Frontend | 443 |
| `PkgGuard/` | pkgguard | maliverse_pkgguard:latest | MaliVerse-PkgGuard | 8001 |
| `LLMService/` | llmservice | maliverse_llmservice:latest | MaliVerse-LLMService | 8002 |
| `IntelliRadar/` | intelliradar | maliverse_intelliradar:latest | MaliVerse-IntelliRadar | - |
| `PkgMonitor/` | pkgmonitor | maliverse_pkgmonitor:latest | MaliVerse-PkgMonitor | - |
| `UserDetect/` | userdetect | maliverse_userdetect:latest | MaliVerse-UserDetect | 8003 |
| `SkillGuard/` | skillguard | maliverse_skillguard:latest | MaliVerse-SkillGuard | 8004 |
| `SkillMonitor/` | skillmonitor | maliverse_skillmonitor:latest | MaliVerse-SkillMonitor | - |
| `Database/` | mongodb | mongo:7.0 | MaliVerse-Database | 27017 |

## After Code Changes

Rebuild the corresponding service after modifying code:

```bash
# Rebuild single service (recommended)
docker-compose up -d --build backend
docker-compose up -d --build frontend
docker-compose up -d --build pkgguard
docker-compose up -d --build llmservice
docker-compose up -d --build intelliradar
docker-compose up -d --build pkgmonitor
docker-compose up -d --build userdetect
docker-compose up -d --build skillguard
docker-compose up -d --build skillmonitor

# Rebuild multiple services
docker-compose up -d --build backend pkgguard

# Rebuild all services
docker-compose up -d --build
```

## Common Commands

```bash
# Check container status
docker-compose ps

# View service logs
docker-compose logs -f backend
docker-compose logs -f pkgguard

# Enter container for debugging
docker exec -it MaliVerse-Backend bash
docker exec -it MaliVerse-PkgGuard bash

# Stop all services
docker-compose down

# Full rebuild (clear cache)
docker-compose build --no-cache backend
```

## Public Access: Cloudflare Tunnel

Public access (`maliverse.org`, `www.maliverse.org`, `sbomsec.com`, `www.sbomsec.com`) is served **only** through a Cloudflare Tunnel. The server's public/egress IP is dynamic and **irrelevant** — the tunnel is an outbound connection from `cloudflared`. **Never point a domain at the server IP with an A record;** always use the proxied tunnel CNAME.

**Current setup (on the host, not in a container):**
- Active tunnel: `67792490-9354-41d7-85eb-2d07595d3912` (name `maliverse-new`).
- Runs as the systemd service `cloudflared`, **locally managed** via `/home/dev/.cloudflared/config-new.yml`.
- Ingress for all 4 hostnames → `http://localhost:443` (the frontend nginx serves plain **HTTP**; host `443` maps to container `80`). Using `https://` as the origin causes a TLS error → 502.
- Transport forced to **http2** (drop-in `/etc/systemd/system/cloudflared.service.d/protocol.conf`, `TUNNEL_TRANSPORT_PROTOCOL=http2`) because this cloud network drops sustained QUIC/UDP traffic.
- DNS: all hostnames are proxied CNAMEs → `<tunnel-id>.cfargotunnel.com`.

**To add or change a public hostname:** edit `/home/dev/.cloudflared/config-new.yml`, then `sudo systemctl restart cloudflared`. (It is NOT managed in the Cloudflare dashboard.) For `maliverse.org`, the DNS record must be edited in the Cloudflare dashboard — the host's `cert.pem` only authorizes the `sbomsec.com` zone, so `cloudflared tunnel route dns` only works for `sbomsec.*`.

**Troubleshooting "Bad gateway 502":**
1. Confirm the tunnel is connected and the origin is reachable: `journalctl -u cloudflared -n 20` and `curl -I http://localhost:443/` (expect 200).
2. **Intermittent / location-dependent 502 → check for duplicate connectors:** `cloudflared tunnel info <tunnel>`. A stale connector (e.g. an old/migrated server still running `cloudflared` with the same token) makes Cloudflare load-balance onto a dead origin. Stop `cloudflared` on the old host; if it is unreachable, rebuild the tunnel (create new tunnel → repoint DNS → switch systemd → delete old tunnel) since the token cannot be rotated from the CLI.
3. Verify externally: `for i in $(seq 5); do curl -s -o /dev/null -w "%{http_code}\n" https://www.maliverse.org/; done`.
