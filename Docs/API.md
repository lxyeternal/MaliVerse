# MaliVerse API Documentation

Complete API reference for the MaliVerse platform.

All client-facing traffic goes through the **Backend API Gateway**. Internal
detection/LLM services (PkgGuard, SkillGuard, UserDetect, LLMService) expose
their own APIs for **service-to-service** calls only and are documented in
[ARCHITECTURE.md](ARCHITECTURE.md#internal-service-apis).

## Base URLs

- **Backend API**: `http://localhost:20001/api` (or `https://YOUR_SERVER_IP/api` via Nginx)
- **Interactive Docs**: `http://localhost:20001/api/docs` (Swagger UI)
- **Alternative Docs**: `http://localhost:20001/api/redoc` (ReDoc)

## Route Map

| Prefix | Module | Auth |
|--------|--------|------|
| `/api/auth` | Authentication (local + Google) | mixed |
| `/api/threats`, `/api/packages`, `/api/statistics`, `/api/public` | Threat Intelligence (IntelliRadar) | optional |
| `/api/pkgguard` | PkgGuard package detection results | none |
| `/api/skillguard` | SkillGuard skill detection results | none |
| `/api/userdetect` | User-uploaded file detection | required |
| `/api/admin` | Detection verification, review & user management | admin only |
| `/api/admin/config` | Runtime config control plane (LLM, detection tools, schedules, secrets, cost) | admin only |
| `/api/admin/logs` | Per-service log inspection & retention cleanup | admin only |
| `/api/articles` | Blog / article CMS | public read, admin write |
| `/api/intelliradar/tasks` | IntelliRadar pipeline task monitoring | none |
| `/api/pkgmonitor/tasks` | PkgMonitor pipeline task monitoring | none |
| `/api/skillmonitor/tasks` | SkillMonitor pipeline task monitoring | none |

> ⚠️ **Breaking change vs. older docs:** IntelliRadar task endpoints moved from
> `/api/tasks/*` to **`/api/intelliradar/tasks/*`**.

---

## 🔐 Authentication

JWT bearer tokens. Obtain a token via `/api/auth/login` or `/api/auth/google`,
then send `Authorization: Bearer <token>` on subsequent requests.

### Register
```http
POST /api/auth/register
Content-Type: application/json

{
  "email": "user@example.com",
  "password": "your_password",        // min 6 chars
  "full_name": "Your Name"
}
```
New accounts get server-controlled defaults — `view_limit: 500`, `detection_quota: 10`,
`role: user` — regardless of any values in the request body (`view_limit` is deliberately
**not** self-settable). Rate limit: **5/min**.

### Login
```http
POST /api/auth/login
Content-Type: application/x-www-form-urlencoded

username=user@example.com&password=your_password
```
Returns `{ "access_token": "...", "token_type": "bearer" }`. The `username`
field accepts the email. Records login history. Rate limit: **10/min**.

### Google Login / Register
```http
POST /api/auth/google
Content-Type: application/json

{ "credential": "<google-id-token-jwt>" }
```
Verifies the Google ID token. Links to an existing local account by email, or
auto-registers a new Google user. Returns a MaliVerse JWT. Rate limit: **10/min**.

### Refresh Token
```http
POST /api/auth/refresh
Authorization: Bearer YOUR_JWT_TOKEN
```
Issues a fresh token with sliding expiration.

### Get Current User
```http
GET /api/auth/me
Authorization: Bearer YOUR_JWT_TOKEN
```
Returns the authenticated user (role, view_limit, detection_quota, auth_provider, avatar_url, …).

---

## 🏥 Health Check

| Method | Path | Description |
|--------|------|-------------|
| GET | `/api/health` | Backend health + timestamp |
| GET | `/` | API info and module map |

---

## 📊 Statistics

### Platform Statistics
```http
GET /api/statistics
```
Overall threat-intelligence statistics (cached 5 min): total threats, package
manager distribution, confidence distribution, recent updates, per-source
counts, 6-month monthly trends, today's count, and source-code coverage stats.

---

## 🔍 Threat Intelligence (IntelliRadar)

### List Threats
```http
GET /api/threats?page=1&page_size=10&sort_by=metadata.last_updated&sort_order=desc
       &package_manager=pypi&confidence_level=high&package_name=request
       &data_source=Checkmarx&date_from=2025-01-01&date_to=2025-12-31
Authorization: Bearer YOUR_JWT_TOKEN   // optional, raises view limit
```

**Query parameters**
- `page` (default 1), `page_size` (default 20, max 100)
- `sort_by` (default `metadata.last_updated`), `sort_order` (`asc`/`desc`)
- `package_manager` — normalized; accepts `npm, pypi, rubygems, nuget, skill,
  maven, vscode, github, go, docker, crates.io, composer, mcp`
- `confidence_level` — `high` / `medium` / `low`
- `package_name` — partial match
- `data_source` — exact data-source name
- `date_from`, `date_to` — filter on `metadata.last_updated`

**View limits** — anonymous: max **200** items; logged-in: max **view_limit**
(default 500). Paging past the limit returns 401 (anonymous) or 403 (logged-in).

### Latest Threats
```http
GET /api/threats/latest
```
10 most recently discovered/updated threats (compact records).

### Threat Trends
```http
GET /api/threats/trends?package_manager=pypi
```
Monthly threat-discovery counts from 2020-01 to present, zero-filled. Counts
each package once by its **earliest** discovery date.

### Threat Detail
```http
GET /api/threats/{threat_id}
Authorization: Bearer YOUR_JWT_TOKEN   // optional
```
Full threat record. `threat_id` matches the business `id` or the Mongo `_id`.

### Search Threats
```http
POST /api/threats/search
Content-Type: application/json
Authorization: Bearer YOUR_JWT_TOKEN   // optional

{
  "query": "malicious",
  "package_manager": "pypi",
  "confidence_level": "high",
  "date_from": "2025-01-01",
  "date_to": "2025-12-31",
  "attack_methods": ["typosquatting", "backdoor"]
}
```
Free-text search over package name, attack methods/vectors and IoCs, plus filters.

### Query Package Details
```http
POST /api/packages/query
Content-Type: application/json
Authorization: Bearer YOUR_JWT_TOKEN   // optional

{
  "package_name": "request",
  "package_manager": "pypi",
  "package_versions": "2.0.0"           // optional string; wildcard records always match
}
```

### Public Package Security Check (No Auth)
```http
POST /api/public/package/check
Content-Type: application/json

{ "package_name": "request", "package_manager": "pypi", "package_versions": "2.0.0" }
```
Same matching as `/packages/query` but **no authentication and no view limit** —
intended for CI / external integrations. Returns `[]` when the package is clean.

---

## 🛡️ PkgGuard Detection Results

Detection results for packages scanned by PkgGuard. Read-only; no auth.
Detection tools: **pyguard, bandit4mal, pypiwarehouse, ossgadget, guarddog**.
Result codes everywhere: `0=benign, 1=malicious, 2=timeout, 3=error`.

### Statistics
```http
GET /api/pkgguard/statistics
```
Package counts by `detection_results.pyguard` outcome + total detail-row counts.

### List Packages
```http
GET /api/pkgguard/packages?pyguard_result=1&package_manager=pypi&min_risk_score=70
       &tool_filter=bandit4mal&limit=500&skip=0
```
- `pyguard_result` (0–3) — filter by PyGuard's own verdict
- `package_manager` — `pypi` / `npm` / `maven` (case-insensitive)
- `min_risk_score` (0–100)
- `tool_filter` — one of `pyguard, bandit4mal, guarddog, ossgadget, pypiwarehouse`; shows only packages that tool flagged malicious
- `limit` (default 500, max 1000), `skip`

### Package Full Report
```http
GET /api/pkgguard/packages/{package_name}/{version}?package_manager=pypi
```
Full report: summary, per-tool result map, execution times, package metadata,
and `tool_details[]` (one detailed report per tool, PYGUARD first). `package_name`
may contain slashes (path param).

### Package Versions
```http
GET /api/pkgguard/packages/{package_name}?package_manager=pypi
```
All scanned versions of a package.

### Malicious Packages
```http
GET /api/pkgguard/malicious?limit=100&skip=0&min_risk_score=0
```
All `detection_flag = malicious` packages, sorted by risk score desc.

### Search Packages
```http
GET /api/pkgguard/search?q=requests&package_manager=pypi&tool_filter=pyguard&limit=50
```
Case-insensitive partial name search.

### Tool Detections
```http
GET /api/pkgguard/tools/{tool_name}/detections?result=1&limit=100&skip=0
```
Raw detail rows for one tool. `tool_name` ∈ `pyguard, bandit4mal, pypiwarehouse, ossgadget, guarddog`.

### Recent Detections
```http
GET /api/pkgguard/recent?hours=24&detection_flag=malicious&limit=100
```
Packages detected in the last N hours (max 168).

---

## 🧩 SkillGuard Detection Results

Detection results for Claude/agent skills. Read-only; no auth. Detection tools:
**skill_security_scan, llm_guard, skillguard_scan, clawdex**. Platforms:
`SkillsMP`, `ClawHub`.

### Statistics
```http
GET /api/skillguard/statistics
```
Skill counts, detection counts, and per-tool stats (total/malicious/benign/timeout/error).

### List Skills
```http
GET /api/skillguard/skills?detection_result=malicious&platform=ClawHub
       &tool_filter=skillguard_scan&min_risk_score=60&limit=500&skip=0
```

### Search Skills
```http
GET /api/skillguard/search?q=deploy&tool_filter=skillguard_scan&limit=50
```

### Malicious Skills
```http
GET /api/skillguard/malicious?limit=100&skip=0&min_risk_score=0
```

### Recent Detections
```http
GET /api/skillguard/recent?hours=24&detection_flag=malicious&limit=100
```

### ClawHub Statistics
```http
GET /api/skillguard/clawhub/statistics
```
ClawHub-focused view built around the **skillguard_scan** tool (others have high
false-positive rates). Returns deduplicated totals, scanned/not-scanned counts,
skillguard_scan result breakdown, risk-score distribution, and top malicious authors.

### Skill Detail
```http
GET /api/skillguard/skills/{sg_id}
```
Full skill record + `tool_details[]` from every tool. `sg_id` format `SG-YYYYMMDD-hash8`.

---

## 📤 User Detection (Auth Required)

Authenticated users upload a package/skill file; the Backend forwards it to the
UserDetect service (which calls PkgGuard for packages and SkillGuard for MCP skills).
Each successful upload consumes one unit of the user's `detection_quota`.

### Upload File
```http
POST /api/userdetect/upload
Authorization: Bearer YOUR_JWT_TOKEN
Content-Type: multipart/form-data

file=@package.tar.gz
package_name=...        // optional
package_version=...     // optional
package_manager=pypi    // pypi | npm | mcp
```
Allowed extensions: `.tar.gz, .tgz, .zip, .whl, .py`. Max 50 MB. 403 when quota is exhausted.

### List My Uploads
```http
GET /api/userdetect/uploads?page=1&page_size=20&status=completed
Authorization: Bearer YOUR_JWT_TOKEN
```

### Upload Detail
```http
GET /api/userdetect/uploads/{upload_id}
Authorization: Bearer YOUR_JWT_TOKEN
```
Ownership-checked (403 if the upload belongs to another user).

### Delete Upload
```http
DELETE /api/userdetect/uploads/{upload_id}
Authorization: Bearer YOUR_JWT_TOKEN
```

### My Statistics
```http
GET /api/userdetect/statistics
Authorization: Bearer YOUR_JWT_TOKEN
```
Per-user detection stats plus remaining `detection_quota`.

### Service Health
```http
GET /api/userdetect/health
```

---

## 🛠️ Admin — Detection Verification (Admin Only)

Human review of PkgGuard detections; produces a labeled dataset. All endpoints
require `role: admin`.

| Method | Path | Description |
|--------|------|-------------|
| GET | `/api/admin/pending` | List detections by `verification_status` (paginated, grouped by package) |
| GET | `/api/admin/package/{package_id}` | All detail rows + threat summary for a package id |
| POST | `/api/admin/verify/{package_id}` | Set verification verdict for all detail rows of a package |
| GET | `/api/admin/statistics` | Counts + accuracy / false-positive / false-negative rates |
| GET | `/api/admin/export` | Export verified data (grouped by package) for analysis/training |

`/api/admin/pending` filters: `detection_flag`, `package_manager`, `tool_name`,
`verification_status` (`pending`/`confirmed`/`false_positive`/`false_negative`/`all`).

**Verify body**
```json
{
  "verification_status": "confirmed",        // pending | confirmed | false_positive | false_negative
  "actual_label": "malicious",               // optional: malicious | benign
  "verification_note": "manually reviewed"
}
```

### Admin — User Management (Admin Only)

The back-office console for accounts, usage, and per-user quotas.

| Method | Path | Description |
|--------|------|-------------|
| GET | `/api/admin/users/overview` | Platform stats: user counts (total/admins/active/new), total user detections, dataset sizes (intel / pyguard / skillguard) |
| GET | `/api/admin/users?page=1&page_size=20&search=&role=&is_active=` | Paginated user list with detection-usage (`detections_used`, `detections_malicious`) |
| GET | `/api/admin/users/{user_id}` | One user's profile + recent `login_history` |
| PATCH | `/api/admin/users/{user_id}` | Update `full_name` / `view_limit` / `detection_quota` / `role` / `is_active` |
| POST | `/api/admin/users/{user_id}/topup` | `{ "add": 50 }` — add (or deduct, if negative) detection cases; clamped to ≥ 0 |

**Quota model**
- `view_limit` — max IntelliRadar intelligence rows the user may page through (PyGuard/SkillGuard browsing is public, ungated).
- `detection_quota` — remaining detection **cases**, shared across PyGuard package uploads and SkillGuard skill uploads. Decrements by 1 per successful `/api/userdetect/upload`; replenished only by an admin (PATCH set, or `/topup` add).

**Guardrails** — an admin cannot remove their own admin role or deactivate their
own account, and the **last remaining admin** cannot be demoted or deactivated.

**Admin bootstrap** — emails listed in the `ADMIN_EMAILS` env var are promoted to
`admin` on Backend startup (idempotent; survives DB restores). Only accounts that
already exist are promoted — the bootstrap never creates accounts. There is no
hardcoded fallback in source; the value comes from the environment (`.env` /
docker-compose).

---

## ⚙️ Admin — Runtime Config Control Plane (Admin Only)

Prefix `/api/admin/config`. This is where LLM providers/models/keys, per-pipeline
detection-tool toggles, scheduler intervals, pricing, log retention, the GPU-scanner
endpoint, and secrets (relay/OpenAI keys, aikido cookies, GitHub token) live — in the
MongoDB `settings` collection, **not** in config files. Each service re-reads it at
runtime (~30s cache), so changes apply live with **no rebuild**.

| Method & Path | Description |
|---------------|-------------|
| `GET /api/admin/config` | All config sections (secrets masked) + metadata |
| `GET /api/admin/config/{key}` | One section (e.g. `llm`, `detection_tools`, `scheduler`) |
| `PUT /api/admin/config/{key}` | Replace a whole section |
| `PUT /api/admin/config/secret/{name}` | Update one secret (deep-merged; blank preserves) |
| `GET /api/admin/config/llm-usage` | Aggregated LLM token usage + cost (Cost tab) |

## 🪵 Admin — Logs (Admin Only)

Prefix `/api/admin/logs`.

| Method & Path | Description |
|---------------|-------------|
| `GET /api/admin/logs` | Per-service log sizes / file counts |
| `POST /api/admin/logs/{service}/clear` | Clear a service's logs (keeps the active file) |
| `POST /api/admin/logs/cleanup` | Run the retention sweep now (`settings.logs.retention_days`) |

---

## 📝 Articles / Blog

Public read, admin write. Categories: `threat-analysis, ai-security, research,
release, tutorial`. Status: `draft` / `published`.

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| GET | `/api/articles?page=1&page_size=12&category=&search=` | public | List published articles |
| GET | `/api/articles/slug/{slug}` | public | Get published article by slug (increments view count) |
| GET | `/api/articles/admin/list?page=1&page_size=20` | admin | List all articles incl. drafts |
| GET | `/api/articles/admin/{article_id}` | admin | Get any article by id (incl. drafts) |
| POST | `/api/articles` | admin | Create article (auto-slug) |
| PUT | `/api/articles/{article_id}` | admin | Update article |
| DELETE | `/api/articles/{article_id}` | admin | Delete article + referenced images |
| POST | `/api/articles/upload-image` | admin | Upload an image (png/jpg/jpeg/gif/webp, ≤10 MB) → `{ "url": "/uploads/articles/YYYY/MM/file.ext" }` |

---

## 📋 Pipeline Task Monitoring

Each collector pipeline exposes execution history for dashboards. No auth.

### IntelliRadar — `/api/intelliradar/tasks`
| Method | Path | Description |
|--------|------|-------------|
| GET | `/dashboard/summary` | Today / yesterday / week summary |
| GET | `/latest?limit=10` | Recent tasks (max 100) |
| GET | `/running/current` | Currently running tasks |
| GET | `/statistics/sources?days=30` | Per-source performance (max 90 days) |
| GET | `/statistics/overview?days=7` | Aggregate task statistics (max 90 days) |
| GET | `/by-date/{YYYY-MM-DD}` | All tasks on a date |
| GET | `/{task_id}` | Task detail |

### PkgMonitor — `/api/pkgmonitor/tasks`
| Method | Path | Description |
|--------|------|-------------|
| GET | `/dashboard/summary` | Today / yesterday / week summary |
| GET | `/latest?limit=10` | Recent monitor tasks |
| GET | `/running/current` | Currently running tasks |
| GET | `/statistics/tools?days=7` | Per-tool detection statistics |
| GET | `/package-logs/{task_id}` | Individual package detection logs |
| GET | `/{task_id}` | Task detail (by `metadata.task_id`) |

### SkillMonitor — `/api/skillmonitor/tasks`
| Method | Path | Description |
|--------|------|-------------|
| GET | `/dashboard/summary` | Today / yesterday / week summary |
| GET | `/latest?limit=10` | Recent monitor tasks |
| GET | `/running/current` | Currently running tasks |
| GET | `/{task_id}` | Task detail (by `metadata.task_id`) |

---

## 🔧 Error Responses

Consistent error shape `{ "detail": "..." }`:

- **400** Invalid request parameters
- **401** Not authenticated / login required for more results
- **403** Access denied, viewing limit reached, or detection quota exhausted
- **404** Resource not found
- **429** Rate limit exceeded (auth endpoints)
- **500** Internal server error
- **503 / 504** Downstream detection service unavailable / timeout (UserDetect proxy)

---

## 📝 Usage Examples

```bash
# 1. Register
curl -X POST http://localhost:20001/api/auth/register \
  -H "Content-Type: application/json" \
  -d '{"email":"analyst@example.com","password":"SecurePass123!","full_name":"Security Analyst"}'

# 2. Login → JWT
TOKEN=$(curl -s -X POST http://localhost:20001/api/auth/login \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "username=analyst@example.com&password=SecurePass123!" | jq -r '.access_token')

# 3. Platform statistics
curl http://localhost:20001/api/statistics

# 4. Public package check (no auth)
curl -X POST http://localhost:20001/api/public/package/check \
  -H "Content-Type: application/json" \
  -d '{"package_name":"requests","package_manager":"pypi"}'

# 5. PkgGuard full report
curl "http://localhost:20001/api/pkgguard/packages/some-pkg/1.0.0?package_manager=pypi"

# 6. Upload a package for detection (auth)
curl -X POST http://localhost:20001/api/userdetect/upload \
  -H "Authorization: Bearer $TOKEN" \
  -F "file=@./suspicious-1.0.0.tar.gz" -F "package_manager=pypi"
```

### Python SDK Example

```python
import requests

class MaliVerseClient:
    def __init__(self, base_url="http://localhost:20001"):
        self.base_url = base_url
        self.token = None

    def login(self, email, password):
        r = requests.post(f"{self.base_url}/api/auth/login",
                          data={"username": email, "password": password})
        self.token = r.json()["access_token"]

    @property
    def _auth(self):
        return {"Authorization": f"Bearer {self.token}"} if self.token else {}

    def check_package(self, name, manager="pypi", version=None):
        """Public check — no auth required."""
        body = {"package_name": name, "package_manager": manager}
        if version:
            body["package_versions"] = version
        return requests.post(f"{self.base_url}/api/public/package/check", json=body).json()

    def pkgguard_report(self, name, version, manager="pypi"):
        return requests.get(f"{self.base_url}/api/pkgguard/packages/{name}/{version}",
                            params={"package_manager": manager}).json()

client = MaliVerseClient()
print(client.check_package("requests"))
```

---

## 📚 Additional Resources

- **Interactive Docs**: http://localhost:20001/api/docs
- **Architecture & internal service APIs**: [ARCHITECTURE.md](ARCHITECTURE.md)
- **Database schema**: [DATABASE.md](DATABASE.md)

---

**Last Updated**: August 28, 2026
</content>
