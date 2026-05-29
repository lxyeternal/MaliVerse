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
          │ + 8005 (x2) │   │              │       │      │
          └─────▲───────┘ └──────▲───────┘    │       │      │
   /detect      │                │            │       │      │
                │                │            │       │      │
        ┌───────┴──────┐  ┌──────┴───────┐ ┌──┴────┐ ┌┴──────┴┐
        │ PkgMonitor   │  │ SkillMonitor │ │Intelli│ │  ...   │
        │ (no port)    │  │ (no port)    │ │Radar  │ │        │
        └──────────────┘  └──────────────┘ └───────┘ └────────┘
                                  │  shared LLM
                          ┌───────▼────────┐
                          │ LLMService 8002 │  (OpenAI/Azure/Ollama/Xinference)
                          └─────────────────┘
```

All containers share the `maliverse-network` Docker bridge and resolve each
other by **service name** (e.g. `http://pkgguard:8001`).

## Services at a Glance

| Service | Port (host→container) | Type | Role |
|---------|----------------------|------|------|
| Backend | 20001→8000 | FastAPI | API gateway, auth, all client reads/writes |
| Frontend | 443→80 | Nginx + React | SPA UI, reverse-proxies `/api/*` |
| LLMService | 8002 | FastAPI | Unified LLM access for all services |
| PkgGuard | 8001 | FastAPI | Stateless package malware detection |
| SkillGuard | 8004 | FastAPI | Stateless skill malware detection |
| SkillGuard-2 | 8005→8004 | FastAPI | Second SkillGuard instance (separate Claude creds) for throughput |
| UserDetect | 8003 | FastAPI | User-upload detection orchestrator |
| IntelliRadar | — | scheduler | Threat-intel crawl + LLM merge |
| PkgMonitor | — | scheduler | Real-time PyPI/npm release & update monitoring |
| SkillMonitor | — | scheduler | SkillsMP + ClawHub skill collection |
| MongoDB | 27017 | database | Single shared datastore |

> **Why PkgGuard/SkillGuard are stateless:** they accept a file path, run all
> tools, and return results. They do **not** write to MongoDB. The *calling*
> service (PkgMonitor / SkillMonitor / UserDetect) persists the results. This
> keeps detection horizontally scalable (hence SkillGuard-2).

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
schedule`. The container runs `schedule`. LLM calls go through LLMService.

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
loop every SKILLGUARD_SCAN_INTERVAL (default 7200s):
  SkillsMP collector  (curl_cffi, TLS impersonation)
  ClawHub  collector  (git fetch/diff of openclaw/clawhub repo)
    → download skill directory
    → POST SkillGuard /detect (skill_security_scan, llm_guard, skillguard_scan, clawdex)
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
| `pyguard` | pypi + npm | LLM-based semantic analysis (via LLMService / PackageAnalyzer) |
| `bandit4mal` | pypi only | Modified Bandit static analysis |
| `pypiwarehouse` | pypi only | YARA rules |
| `ossgadget` | pypi + npm | Microsoft OSSGadget backdoor detection |
| `guarddog` | pypi + npm | Datadog GuardDog heuristics |

npm requests automatically drop the PyPI-only tools (`bandit4mal`, `pypiwarehouse`).

### SkillGuard (`POST /detect` on :8004 / :8005)
Runs tools in a shared `ProcessPoolExecutor` (`spawn`, `MAX_WORKERS=10`),
per-tool timeout `DETECTION_TIMEOUT=600s`.

| Tool | Enabled by | Notes |
|------|-----------|-------|
| `skill_security_scan` | `ENABLE_SECURITY_SCAN` (default on) | Static/heuristic skill scan |
| `llm_guard` | `ENABLE_LLM_GUARD` (default on) | LLM judgment (optionally GPU scanner `GPU_SCANNER_URL`) |
| `skillguard_scan` | `ENABLE_SKILLGUARD_SCAN` | Project's own detector (primary signal; lowest false-positive) |
| `clawdex` | `ENABLE_CLAWDEX` | External Clawdex API (`CLAWDEX_API_URL`) |

Aggregation (both services): any tool `malicious` → overall `malicious`; else any
`error` → `error`; else any `timeout` → `timeout`; else `benign`.
`risk_score = round(malicious_tools / total_tools * 100)`.

---

## Internal Service APIs

These are **not** exposed to end users (no auth); they are called by other
containers over the Docker network.

### LLMService — `:8002`
Unified LLM gateway with a request queue (concurrency-limited). Backend
configured once in `LLMService/configs/llm_config.json`, shared by all services.

| Method | Path | Body / notes |
|--------|------|--------------|
| GET | `/health` | model, queue stats |
| GET | `/info` | model, embedding model/dim, queue config |
| POST | `/query` | `{ messages[], max_tokens?, temperature?, response_format?, reasoning_effort?, extract_json?, … }` → `{ content, model, query_type }` |
| POST | `/embedding` | `{ text }` → `{ embedding[], dimension, model }` |
| POST | `/tokens/count` | `{ text }` → `{ count, model }` |
| POST | `/tokens/slice` | `{ content, token_limit? }` → `{ segments[], count }` |

Backends: `openai` / `azure` / `ollama` / `xinference` (set `query_type`).

### PkgGuard — `:8001`
| Method | Path | Notes |
|--------|------|-------|
| GET | `/` , `/health` | tool availability |
| POST | `/detect` | `{ package_path, compressed_path, package_name, version, package_manager, detect_tools[], max_workers? }` → `{ success, results: {tool: {flag, report, execution_time}} }` |

> **Claude auth note:** historically `pyguard` used the Claude Agent SDK and
> required `claude login` inside the container (`pkgguard_claude_auth` volume).
> The current default routes `pyguard` through the OpenAI path via LLMService.

### SkillGuard — `:8004` (and SkillGuard-2 `:8005`)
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
| `LLM_SERVICE_URL` | `http://llmservice:8002` | IntelliRadar, PkgGuard |
| `PKGGUARD_API_URL` / `SKILLGUARD_API_URL` | `http://pkgguard:8001` / `http://skillguard:8004` | PkgMonitor, UserDetect |
| `USERDETECT_API_URL` | `http://userdetect:8003` | Backend |
| `MONITOR_CHECK_INTERVAL` | 600 | PkgMonitor |
| `SKILLGUARD_SCAN_INTERVAL` | 7200 | SkillMonitor |
| `ENABLE_SECURITY_SCAN` / `ENABLE_LLM_GUARD` / `ENABLE_SKILLGUARD_SCAN` / `ENABLE_CLAWDEX` | true/true/false*/true | SkillGuard tools |
| `GPU_SCANNER_URL`, `CLAWDEX_API_URL` | — | SkillGuard |

\* `ENABLE_SKILLGUARD_SCAN` defaults to `false` in docker-compose but `true` in
the service config; set explicitly per deployment.

## LLM Centralization

All LLM access flows through **LLMService**. To switch models/providers, edit
`LLMService/configs/llm_config.json` and restart only the `llmservice`
container — no other service needs code changes.

---

**Last Updated**: May 29, 2026
</content>
