# MaliVerse Architecture

Deep-dive into MaliVerse's services, data flows, detection pipelines, and the
internal (service-to-service) APIs. For the client-facing API see
[API.md](API.md); for collection schemas see [DATABASE.md](DATABASE.md).

## Service Topology

```
                          ┌────────────────────────────┐
   Browser / API client ─▶│  Frontend (Nginx, 443→80)  │
                          │  React SPA + /api/* proxy   │
                          └─────────────┬───────────────┘
                                        │  /api/*
                          ┌─────────────▼───────────────┐
                          │  Backend API Gateway (20001) │
                          │  FastAPI · JWT · rate limit  │
                          └──┬─────────┬─────────┬───────┘
                  proxy /upload        │ read    │ read
                          │            ▼         ▼
                ┌─────────▼────────┐  ┌──────────────────────────┐
                │ UserDetect (8003)│  │        MongoDB (27017)     │
                └──┬───────────┬───┘  │  intelliradar (single DB)  │
        /detect    │           │ /detect└─────▲───────▲──────▲─────┘
                   ▼           ▼              │       │      │ write
          ┌────────────┐ ┌──────────────┐    │       │      │
          │PkgGuard 8001│ │SkillGuard 8004│   │       │      │
          └─────▲───────┘ └──────▲───────┘    │       │      │
   /detect      │                │            │       │      │
                │                │ (SkillMonitor→SkillGuard  │
        ┌───────┴──────┐  ┌──────┴───────┐    via FlareSolverr for skillsmp.com)
        │ PkgMonitor   │  │ SkillMonitor │ │Intelli│ │  ...   │
        │ (no port)    │  │ (no port)    │ │Radar  │ │        │
        └──────────────┘  └──────────────┘ └───────┘ └────────┘

  Each service reaches the LLM directly (relay/中转站 or official OpenAI),
  with provider/model/keys read from the MongoDB `settings` collection.
  LLMService (8002) is built but currently unused.
```

All containers share the `maliverse-network` Docker bridge and resolve each
other by **service name** (e.g. `http://pkgguard:8001`).

## Services at a Glance

| Service | Port (host→container) | Type | Role |
|---------|----------------------|------|------|
| Backend | 20001→8000 | FastAPI | API gateway, auth, all client reads/writes |
| Frontend | 443→80 | Nginx + React | SPA UI, reverse-proxies `/api/*` |
| LLMService | 8002 | FastAPI | Standalone LLM service — **built but currently unused** |
| PkgGuard | 8001 | FastAPI | Stateless package malware detection |
| SkillGuard | 8004 | FastAPI | Stateless skill malware detection |
| UserDetect | 8003 | FastAPI | User-upload detection orchestrator |
| IntelliRadar | — | scheduler | Threat-intel crawl + LLM merge |
| PkgMonitor | — | scheduler | Real-time PyPI/npm release & update monitoring |
| SkillMonitor | — | scheduler | SkillsMP + ClawHub skill collection |
| FlareSolverr | — | sidecar | Solves skillsmp.com's Cloudflare JS challenge for SkillMonitor |
| MongoDB | 27017 | database | Single shared datastore |
| db-init | — | one-shot | Restores the bundled DB dump on first boot, then exits |

> **Why PkgGuard/SkillGuard are stateless:** they accept a file path, run all
> tools, and return results. They do **not** write to MongoDB. The *calling*
> service (PkgMonitor / SkillMonitor / UserDetect) persists the results. This
> keeps detection horizontally scalable.

---

## Data Flows

### 1. Threat Intelligence (IntelliRadar)
```
schedule loop (every cycle, then wait ~10 min)
  → crawl ~28 sources (curl_cffi / Selenium)         → intelliradar_links
  → extract page content                             → intelliradar_content
  → LLM analysis: extract → relation → verify        → intelliradar_analysis
  → merge into normalized threat records             → intelliradar_threat
  → (optional) collect source code for pypi/npm
  task log per cycle                                 → intelliradar_tasks
```
Entry: `IntelliRadar/main.py` with subcommands `crawl | merge | full | collect |
schedule`. The container runs `schedule`. LLM calls use IntelliRadar's own
client (`utils/llm_client.py`) configured from the DB `settings` collection.

### 2. Package Monitoring (PkgMonitor → PkgGuard)
```
3 independent threads, each every MONITOR_CHECK_INTERVAL (default 600s):
  pypi-release · pypi-update · npm-update
    → detect new/updated packages (RSS / index diff)
    → download + unzip package
    → POST PkgGuard /detect  (pyguard, bandit4mal, pypiwarehouse, ossgadget, guarddog)
    → persist                → pyguard_threats + pyguard_details
  task log per cycle         → pyguard_tasks
```
`pyguard_rescan.py` re-detects existing `pyguard_threats` rows after model/tool changes.

### 3. Skill Monitoring (SkillMonitor → SkillGuard)
```
incremental loop (default 7200s; + a weekly SkillsMP full scan):
  ClawHub  collector  (clawhub.ai REST API, incremental by updatedAt watermark)
  SkillsMP collector  (skillsmp.com behind Cloudflare → FlareSolverr → curl_cffi)
    → download skill directory
    → POST SkillGuard /detect (tools resolved from the pipeline's tool_profile)
    → persist                 → skillguard_threats + skillguard_details
  task log per cycle          → skillguard_tasks
```
Helper scripts: `start_fullscan.py`, `skillguard_rescan.py`,
`backfill_skillguard_scan.py`, `retry_failed_detections.py`, `clawhub_batch.py`.

### 4. User Upload (Backend → UserDetect → PkgGuard / SkillGuard)
```
client → POST /api/userdetect/upload (auth, multipart)
  Backend checks detection_quota, forwards file → UserDetect /detect
  UserDetect:
    package_manager ∈ {pypi, npm} → PkgGuard /detect
    package_manager = mcp / skill → SkillGuard /detect
    persists                     → userdetect_uploads + userdetect_details
  Backend decrements quota on success
```

---

## Detection Tools

### PkgGuard (`POST /detect` on :8001)
Runs each requested tool in its **own `multiprocessing.Process`** so timed-out
tools can be killed (process-tree kill). Per-tool timeout `TOOL_TIMEOUT=600s`,
`MAX_WORKERS=5`.

| Tool | Target | Notes |
|------|--------|-------|
| `pyguard` | pypi + npm | LLM + RAG semantic analysis (`core/PackageAnalyzer`; LLM from DB `settings`) |
| `bandit4mal` | pypi only | Modified Bandit static analysis |
| `pypiwarehouse` | pypi only | YARA rules |
| `ossgadget` | pypi + npm | Microsoft OSSGadget backdoor detection |
| `guarddog` | pypi + npm | Datadog GuardDog heuristics |

npm requests automatically drop the PyPI-only tools (`bandit4mal`, `pypiwarehouse`).

### SkillGuard (`POST /detect` on :8004)
Runs tools in a shared `ProcessPoolExecutor` (`spawn`, `MAX_WORKERS=10`),
per-tool timeout `DETECTION_TIMEOUT=600s`. Which tools run is resolved from the
caller's `tool_profile` against `settings.detection_tools` (the `ENABLE_*` env
vars are only fallback defaults).

| Tool | Notes |
|------|-------|
| `skill_security_scan` | Static/heuristic skill scan (vendored CLI) |
| `llm_guard` | GPU-scanner judgment (`settings.endpoints.gpu_scanner_url`) |
| `skillguard_scan` | Claude-Agent-SDK analyst (high cost; reserved for UserDetect) |
| `clawdex` | External Clawdex reputation API (`CLAWDEX_API_URL`) |

Aggregation (both services): any tool `malicious` → overall `malicious`; else any
`error` → `error`; else any `timeout` → `timeout`; else `benign`.
`risk_score = round(malicious_tools / total_tools * 100)`.

---

## Internal Service APIs

These are **not** exposed to end users (no auth); they are called by other
containers over the Docker network.

### LLMService — `:8002` (built, currently UNUSED)
A standalone LLM gateway that still builds and exposes `/health`, `/info`,
`/query`, `/embedding`, `/tokens/count`, `/tokens/slice` — but **no service calls
it**. Each detection service embeds its own LLM client (`*/utils/llm_client.py`)
and reads provider/model/keys from the MongoDB `settings` collection instead.
`LLMService/configs/llm_config.json` is the only surviving `llm_config.json`, and
editing it changes nothing for the detection services. Left in place as a
standalone utility / rollback option; safe to ignore for a normal deployment.

### PkgGuard — `:8001`
| Method | Path | Notes |
|--------|------|-------|
| GET | `/` , `/health` | tool availability |
| POST | `/detect` | `{ package_path, compressed_path, package_name, version, package_manager, detect_tools[], max_workers? }` → `{ success, results: {tool: {flag, report, execution_time}} }` |

> **Claude auth note:** historically `pyguard` used the Claude Agent SDK and
> required `claude login` inside the container (`pkgguard_claude_auth` volume).
> The current `pyguard` runs on an OpenAI-compatible path (relay or official
> OpenAI) configured in DB `settings` — no `claude login` needed.

### SkillGuard — `:8004`
| Method | Path | Notes |
|--------|------|-------|
| GET | `/` , `/health` | enabled tools |
| POST | `/detect` | `{ skill_path, skill_id, detect_tools?[] }` → `{ success, skill_id, results: {tool: {flag, report, execution_time}} }` |

### UserDetect — `:8003`
| Method | Path | Notes |
|--------|------|-------|
| GET | `/` , `/health` | also reports PkgGuard/SkillGuard reachability |
| POST | `/detect` | multipart upload; runs detection in a background thread |
| GET | `/uploads`, `/uploads/{id}`, `/statistics` | per-user records |
| DELETE | `/uploads/{id}` | delete record + details |

The Backend's `/api/userdetect/*` routes are thin authenticated proxies to these.

---

## Configuration & Environment

Key environment variables (see `.env.example` and `docker-compose.yml`):

| Variable | Default | Used by |
|----------|---------|---------|
| `MONGODB_URL` / `DATABASE_NAME` | `mongodb://mongodb:27017` / `intelliradar` | all |
| `SECRET_KEY`, `ACCESS_TOKEN_EXPIRE_MINUTES` | — / 30–60 | Backend (JWT) |
| `DEFAULT_USER_VIEW_LIMIT`, `FREE_USER_MAX_ITEMS` | 500 / 200 | Backend view gating |
| `GOOGLE_CLIENT_ID` | (preset) | Backend Google login |
| `ADMIN_EMAILS` | (set in `.env`) | Backend admin bootstrap (promotes existing accounts only) |
| `LLM_SERVICE_URL` | `http://llmservice:8002` | wired on IntelliRadar/PkgGuard but **dead** (LLMService unused) |
| `PKGGUARD_API_URL` / `SKILLGUARD_API_URL` | `http://pkgguard:8001` / `http://skillguard:8004` | PkgMonitor, UserDetect |
| `USERDETECT_API_URL` | `http://userdetect:8003` | Backend |
| `FLARESOLVERR_URL` | `http://flaresolverr:8191/v1` | SkillMonitor (skillsmp.com) |
| `MONITOR_CHECK_INTERVAL` | 600 | PkgMonitor (fallback; live value in `settings.scheduler`) |
| `SKILLGUARD_SCAN_INTERVAL` | 7200 | SkillMonitor (fallback; live value in `settings.scheduler`) |
| `ENABLE_SECURITY_SCAN` / `ENABLE_LLM_GUARD` / `ENABLE_SKILLGUARD_SCAN` / `ENABLE_CLAWDEX` | all `true` | SkillGuard tool fallbacks (real toggles: `settings.detection_tools`) |
| `CLAWDEX_API_URL` | `https://clawdex.koi.security` | SkillGuard `clawdex` |
| `GPU_SCANNER_URL` | `http://100.103.66.1:8000` | SkillGuard `llm_guard` fallback (live value: `settings.endpoints.gpu_scanner_url`) |

## Runtime Config Control Plane (the `settings` collection)

The operational configuration is **not** in files — it lives in the MongoDB
`settings` collection, one document per section, and is edited from the admin
console at **`/admin/config`** (`Backend/api/routes/config_routes.py`, admin-only).
Defaults are seeded at Backend startup by `ensure_default_settings`
(`Backend/api/config_defaults.py`). Each service reads it via its own
`runtime_config.py` (pymongo, ~30s TTL cache, fails open to defaults), so changes
apply **live, no rebuild** — only code changes need a rebuild.

Sections: `llm` (per-pipeline provider/model + embedding), `scheduler`
(per-pipeline enable + interval), `sources` (SkillMonitor per-source toggles),
`detection_tools` (per-pipeline tool profiles), `pricing`, `endpoints`
(`gpu_scanner_url`), `logs` (retention), `secrets` (relay/OpenAI keys, aikido
cookies, GitHub token — masked in API responses). LLM token usage + cost is
logged to the `llm_usage` collection and surfaced in the admin Cost tab.

To change LLM models/providers/keys: edit them at `/admin/config` → they apply
within ~30s. Do **not** edit any `llm_config.json` for the detection services —
there isn't one.

---

**Last Updated**: August 28, 2026
