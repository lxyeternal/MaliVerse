# MaliVerse - Malicious Package Intelligence Platform

**MaliVerse** is a comprehensive threat intelligence platform that monitors, analyzes, and detects malicious components across major package managers. It provides real-time threat detection, intelligent analysis, and proactive security protection for software supply chains.

## 🚀 Features

### Core Capabilities
- **Real-time Threat Monitoring**: Continuous monitoring of malicious packages across multiple package managers
- **Intelligent Analysis**: Advanced threat analysis with confidence scoring and risk assessment
- **Multi-source Intelligence**: Aggregates data from 28+ authoritative security sources
- **Skill / Agent Security**: Detects malicious Claude/agent **skills** from SkillsMP and ClawHub
- **User Upload Detection**: Authenticated users submit packages/skills for on-demand scanning (quota-based)
- **User Account Dashboard**: Per-user page (`/account`) showing detection quota, intelligence view limit, usage stats and recent detection history
- **Admin Console**: User management (`/admin/users`) to view usage, set per-user **view limit** & **detection quota**, change **role**, enable/disable accounts and top up quota; plus detection **verification** review (`/admin`) and a blog/article CMS
- **Blog / CMS**: Built-in article system for publishing threat analysis and research
- **Advanced Search**: Multi-dimensional search capabilities with filtering and sorting
- **Statistical Analytics**: Comprehensive statistics and trend analysis
- **RESTful API**: Full-featured API for integration with external systems
- **Automated Detection**: AI-powered malicious code detection and analysis
- **Auth**: JWT (bcrypt) + Google Sign-In, role-based access (user / admin); admin accounts bootstrapped from `ADMIN_EMAILS`

### Supported Package Managers
- **NPM** (Node.js packages)
- **PyPI** (Python packages)
- **Maven** (Java packages)
- **NuGet** (.NET packages)
- **Cargo** (Rust packages)
- **RubyGems** (Ruby packages)

## 🏗️ Architecture

MaliVerse adopts a **microservices architecture** with complete decoupling of components:

```
MaliVerse/
├── Backend/               # FastAPI backend service (API Gateway)
│   ├── api/
│   │   ├── main.py        # Main API application
│   │   ├── auth.py        # Authentication & authorization
│   │   ├── database.py    # Database connections
│   │   ├── models.py      # Data models
│   │   └── routes/        # API route handlers
│   ├── Dockerfile
│   └── requirements.txt
│
├── IntelliRadar/          # Threat intelligence collection service
│   ├── crawler/           # Multi-source web crawlers
│   │   ├── pipeline.py    # Processing pipeline
│   │   └── sources/       # 28 threat intelligence sources
│   ├── downloader/        # Package downloaders
│   ├── database/          # Database management
│   ├── main.py            # Main scheduler
│   ├── Dockerfile
│   └── requirements.txt
│
├── PkgGuard/              # Python package detection service (API)
│   ├── api_server.py      # FastAPI service (Port 8001)
│   ├── core/              # Core analysis modules
│   ├── rag/               # RAG-based pattern matching
│   ├── tools/             # Static analysis tools (bandit4mal, OSSGadget, YARA)
│   ├── Dockerfile
│   └── requirements.txt
│
├── PkgMonitor/            # Real-time package monitoring service
│   ├── crawler/           # RSS feed crawlers
│   ├── database/          # Database operations
│   ├── pyguard_client.py  # PkgGuard API client
│   ├── start_monitoring.py # Main monitoring loop
│   ├── Dockerfile
│   └── requirements.txt
│
├── SkillGuard/            # Skill file detection service (API)
│   ├── api_server.py      # FastAPI service (Port 8004)
│   ├── detection/         # Detection tools
│   ├── tools/             # Security scanners
│   ├── Dockerfile
│   └── requirements.txt
│
├── SkillMonitor/          # Skill file collection & monitoring service
│   ├── crawler/           # Skill marketplace crawler (curl_cffi)
│   ├── database/          # Database operations
│   ├── skillguard_client.py # SkillGuard API client
│   ├── start_monitoring.py  # Main monitoring loop
│   ├── Dockerfile
│   └── requirements.txt
│
├── LLMService/            # Standalone LLM API service (built, but currently UNUSED —
│   ├── app/               #   detection services call the LLM directly, not through this)
│   │   ├── main.py        # FastAPI service (Port 8002)
│   │   └── llm_agent.py   # LLM agent implementation
│   ├── configs/
│   │   └── llm_config.json # LLMService's own config (the ONLY surviving llm_config.json)
│   ├── Dockerfile
│   └── requirements.txt
│
├── UserDetect/            # User-uploaded package detection service
│   ├── api_server.py      # FastAPI service (Port 8003)
│   ├── configs/           # Service configuration
│   ├── database/          # Database operations
│   ├── Dockerfile
│   └── requirements.txt
│
├── Frontend/              # React frontend application
│   ├── src/
│   │   ├── components/    # Reusable UI components
│   │   ├── pages/         # Application pages
│   │   └── services/      # API service layer
│   ├── nginx.conf         # Nginx reverse proxy
│   ├── Dockerfile
│   └── package.json
│
├── Database/              # Database initialization
│   ├── scripts/
│   │   ├── init-mongo.js
│   │   └── init-db.sh
│   └── backups/
│
├── Logs/                  # Centralized logging (mounted into containers)
│   ├── IntelliRadar/
│   ├── PkgGuard/
│   ├── PkgMonitor/
│   ├── SkillGuard/
│   ├── SkillMonitor/
│   ├── LLMService/
│   └── UserDetect/
│
├── Packages/              # Downloaded packages (mounted into containers)
│   ├── IntelliRadar/
│   ├── PkgMonitor/
│   ├── SkillGuard/       # Shared by SkillGuard + SkillMonitor
│   └── UserDetect/
│
└── docker-compose.yml     # Container orchestration
```

## 🔧 Microservices Architecture

### Service Overview

| Module | Service | Container | Port | Description |
|--------|---------|-----------|------|-------------|
| `Backend/` | backend | MaliVerse-Backend | 20001 | API Gateway & Authentication |
| `IntelliRadar/` | intelliradar | MaliVerse-IntelliRadar | - | Threat Intelligence Collection |
| `PkgGuard/` | pkgguard | MaliVerse-PkgGuard | 8001 | Python Package Detection API |
| `PkgMonitor/` | pkgmonitor | MaliVerse-PkgMonitor | - | Real-time Package Monitoring |
| `SkillGuard/` | skillguard | MaliVerse-SkillGuard | 8004 | Skill File Detection API |
| `SkillMonitor/` | skillmonitor | MaliVerse-SkillMonitor | - | Skill File Collection & Monitoring |
| `LLMService/` | llmservice | MaliVerse-LLMService | 8002 | Standalone LLM API service (built but currently unused) |
| `Database/` | db-init | MaliVerse-Database-Init | - | One-shot DB restore/init (exits after run) |
| — | flaresolverr | MaliVerse-FlareSolverr | - | Cloudflare-challenge solver (used by SkillMonitor for skillsmp.com) |
| `UserDetect/` | userdetect | MaliVerse-UserDetect | 8003 | User-uploaded Package/Skill Detection |
| `Frontend/` | frontend | MaliVerse-Frontend | 443 | Web UI (React + Nginx) |
| `Database/` | mongodb | MaliVerse-Database | 27017 | MongoDB 7.0 (single `intelliradar` DB) |

### Service Communication Architecture

![MaliVerse Architecture](./Docs/images/maliverse-architecture.png)

> 📐 **Deep dive**: see [Docs/ARCHITECTURE.md](./Docs/ARCHITECTURE.md) for data
> flows, detection pipelines, and internal service APIs;
> [Docs/DATABASE.md](./Docs/DATABASE.md) for the MongoDB collection schemas.

### Key Design Principles

1. **Decoupled Services**: Each service is independently deployable and scalable
2. **API-First**: All inter-service communication through well-defined APIs
3. **Shared Database**: MongoDB serves as the central data store
4. **Containerized**: Docker containers for consistent deployment
5. **Health Checks**: Built-in health monitoring for all services
6. **Centralized Logging**: Unified logging directory for all services
7. **🆕 DB-driven runtime config**: LLM models/keys, detection-tool toggles, schedules, pricing and secrets live in the MongoDB `settings` collection and are edited from the admin console (`/admin/config`) — changes apply live (~30s), no rebuild. Each service reads them via its own `runtime_config.py`.

## 🌐 Network Configuration

### Port Architecture
MaliVerse uses a flexible network configuration that supports deployment on any server:

```
External Access:
├── Frontend (HTTPS): https://YOUR_SERVER_IP (Port 443)
├── Backend API: http://YOUR_SERVER_IP:20001
├── PkgGuard API: http://YOUR_SERVER_IP:8001
├── SkillGuard API: http://YOUR_SERVER_IP:8004
└── Database: Internal only (Port 27017)

Internal Container Network (maliverse-network):
├── Frontend:     nginx:80        → External:443
├── Backend:      fastapi:8000    → External:20001
├── PkgGuard:     fastapi:8001    → External:8001
├── LLMService:   fastapi:8002    → External:8002  (built, currently unused)
├── UserDetect:   fastapi:8003    → External:8003
├── SkillGuard:   fastapi:8004    → External:8004
├── IntelliRadar: python          (Internal only)
├── PkgMonitor:   python          (Internal only)
├── SkillMonitor: python          (Internal only)
├── FlareSolverr: node            (Internal only)
└── MongoDB:      mongo:27017     (Internal + External:27017)
```

### Key Network Features
- **Portable Configuration**: Uses relative API paths (`/api`) for maximum portability
- **Reverse Proxy**: Nginx automatically proxies `/api/*` requests to backend
- **CORS Enabled**: Supports cross-origin requests for development and production
- **SSL Ready**: Frontend serves on port 443 for HTTPS deployment
- **Service Discovery**: Docker network enables service-to-service communication

## 🛠️ Technology Stack

### Backend Services
- **Framework**: FastAPI (Python 3.11)
- **Database**: MongoDB 7.0
- **Authentication**: JWT with bcrypt
- **Web Scraping**: curl_cffi (TLS impersonation) + BeautifulSoup + Selenium
- **AI/ML**: Per-service LLM clients (relay/中转站 or official OpenAI, configured in DB `settings`) + RAG (FAISS)
- **Containerization**: Docker + Docker Compose

### Frontend
- **Framework**: React 18
- **UI Library**: Ant Design
- **State Management**: React Query
- **Routing**: React Router
- **Styling**: CSS Modules + Ant Design
- **Charts**: Recharts
- **Animations**: Framer Motion
- **Web Server**: Nginx

### Analysis Tools
- **Static Analysis**: Modified Bandit4Mal
- **Package Analysis**: Microsoft OSSGadget
- **Pattern Matching**: RAG with FAISS vector database
- **Code Understanding**: LLM-based analysis

## 🚀 Quick Start - Super Simple Deployment!

### Prerequisites
- **Docker** + **Docker Compose v2** (`docker compose`, not the old `docker-compose`)
- **Git**
- **Free host ports**: 443 (frontend), 20001 (backend), 8001 (pkgguard), 8002 (llmservice), 8003 (userdetect), 8004 (skillguard), 27017 (mongodb). Port 443 needs root/privileged bind.
- **RAM**: 8GB+ recommended (MongoDB + a headless Chrome in IntelliRadar + the detection services)
- **Disk**: the repo ships a pre-populated MongoDB backup that db-init restores automatically. It is **large** (tens of GB once restored — `pyguard_details` alone is ~13GB). Budget **60GB+** free, more with ongoing collection.

### Deployment 🎯

**Step 1: Clone the repository**
```bash
git clone <repository-url>
cd MaliVerse
```

**Step 2: Create your `.env`**

Compose auto-loads a `.env` file from the project directory. Copy the template and set at least the security values:
```bash
cp .env.example .env
```
Edit `.env` and set:
- `SECRET_KEY` — a strong random string (JWT signing). **Change it.**
- `ADMIN_EMAILS` — comma-separated emails that become admins (use the email you will register with).
- For a real HTTPS deployment behind your domain: `CORS_ORIGINS`, `PRODUCTION_ORIGIN` (your domain) and `ENABLE_HSTS=true`.

> Everything else has safe defaults baked into `docker-compose.yml`, so `.env` only needs your secrets/domain. (`project.env` is **not** used by compose — ignore it.)

> **🎯 LLM configuration is NOT done in files.** There is no `llm_config.json` to edit for the detection services. LLM providers/models/keys live in the database and are set from the **admin console after deploy** (Step 5). The `LLMService` container exists but is currently unused.

**Step 3: Build and start everything**
```bash
docker compose up -d --build
```
This builds all images, starts MongoDB, and the one-shot `db-init` container **restores the bundled database** (threats, packages, skills, articles, default settings) before the app services come up. First build takes a while (the images include .NET, Chrome, YARA, etc.); the DB restore is large.

**Step 4: Create the admin account**

The admin bootstrap only *promotes existing* accounts — it never creates one. So:
1. Open the frontend (`https://<host>`), **register** using an email you listed in `ADMIN_EMAILS`.
2. Restart the backend so it re-runs the promotion: `docker compose restart backend` (it also re-checks on every startup).

That account is now `role: admin`.

**Step 5: Configure LLM providers (required for detection)**

Log in as the admin and open **`/admin/config`**. Under **Providers/Models**, set your LLM credentials — either the relay (`secrets.providers.relay` base_url + key) or official OpenAI (`secrets.providers.openai` key) — and pick the per-pipeline models. Changes apply live (~30s), no rebuild. Optionally set the aikido cookie and GitHub token there for those intel sources, and the GPU-scanner URL for SkillGuard's `llm_guard` tool.

> **Without LLM credentials** the app still runs and you can browse all the pre-loaded data — but LLM-backed detection (pyguard, skillguard_scan, IntelliRadar analysis) will error until Step 5 is done.

**Access**: `https://YOUR_SERVER_IP` (port 443).

> The convenience script `./deploy.sh` wraps a clean rebuild (down → prune → `up -d --build`). `docker compose up -d --build` is the canonical path.

### Verify Deployment

Check all services are running:
```bash
docker compose ps
```

You should see these containers running:
- `MaliVerse-Frontend`
- `MaliVerse-Backend`
- `MaliVerse-Database`
- `MaliVerse-IntelliRadar`
- `MaliVerse-PkgGuard`
- `MaliVerse-PkgMonitor`
- `MaliVerse-SkillGuard`
- `MaliVerse-SkillMonitor`
- `MaliVerse-LLMService`
- `MaliVerse-UserDetect`

### Troubleshooting

If any service fails:
```bash
docker compose logs <service>   # Check logs
docker compose restart <service> # Restart service
```

### Environment Variables

Environment variables have safe defaults in `docker-compose.yml`. For
production, put secrets in a gitignored `.env` file (see `.env.example`):

```bash
# Database
MONGODB_URL=mongodb://mongodb:27017
DATABASE_NAME=intelliradar
USER_DATABASE_NAME=intelliradar

# Security — MUST set a strong unique value in production.
# Rotating SECRET_KEY invalidates existing sessions (everyone re-logs in once).
SECRET_KEY=<generate a strong 48+ char random string>
ACCESS_TOKEN_EXPIRE_MINUTES=60

# Auth / accounts
DEFAULT_USER_VIEW_LIMIT=500          # default intelligence rows a user can browse
DEFAULT_DETECTION_QUOTA=10           # default detection cases per new user
# Comma-separated emails auto-promoted to admin on Backend startup.
# Only promotes accounts that already exist; never creates accounts.
ADMIN_EMAILS=you@example.com

# Service Configuration
DOCKER_ENV=true
PYTHONPATH=/app/{service}            # e.g. /app/backend, /app/pkgguard
```

> 🔐 **Secret management**: the real `SECRET_KEY` / `ADMIN_EMAILS` live in a
> local `.env` (gitignored) — never commit them. `.env.example` documents the keys.

## 📊 Documentation

- 📖 **API Reference** (client-facing endpoints): [Docs/API.md](Docs/API.md)
- 📐 **Architecture** (services, data flows, internal APIs): [Docs/ARCHITECTURE.md](Docs/ARCHITECTURE.md)
- 🗄️ **Database Schema** (all MongoDB collections): [Docs/DATABASE.md](Docs/DATABASE.md)
- 📝 **Changelog**: [Changelogs/CHANGELOG.md](Changelogs/CHANGELOG.md)

## 🛡️ Security Features

- **JWT Authentication**: Secure user authentication and authorization
- **Password Hashing**: bcrypt for secure password storage
- **Input Validation**: Comprehensive input validation and sanitization
- **CORS Protection**: Configurable CORS policies
- **Rate Limiting**: API rate limiting to prevent abuse
- **Health Monitoring**: Continuous health checks for all services
- **Container Isolation**: Docker network isolation for services

## 📈 Data Sources

### IntelliRadar Intelligence Sources (28+)

MaliVerse aggregates threat intelligence from multiple authoritative sources.
Source crawlers live in `IntelliRadar/crawler/sources/`. Current set includes:
AdversaAI, Aikido, Backslash, BleepingComputer, Checkmarx, Checkpoint,
CyberSecurityNews, DatadogHQ, Datadog Security Labs, Fortinet, GitHub Advisory,
Invariant Labs, JFrog, Koi Security, Medium, OSV, Phylum, Qianxin,
ReversingLabs, RHISAC, SecurityAffairs, Snyk, SnykDB, Socket.dev, Sonatype,
The Hacker News, TuxCare, and XMirror.

A representative subset:

| Source | Type | Description |
|--------|------|-------------|
| Aikido | Security Platform | Package vulnerability database |
| BleepingComputer | News | Security news and threat reports |
| Checkmarx | Security Research | Supply chain security research |
| Checkpoint | Threat Intelligence | Malware and threat analysis |
| CyberSecurityNews | News | Latest security incidents |
| DatadogHQ | Security Blog | Security advisories |
| Fortinet | Threat Research | FortiGuard threat intelligence |
| GitHub Advisory | Official | GitHub security advisories |
| JFrog | Security Research | Xray security research |
| Medium | Blogs | Security researcher blogs |
| OSV | Database | Open Source Vulnerabilities |
| Phylum | Security Platform | Package risk analysis |
| Qianxin | Threat Intelligence | Chinese threat intelligence |
| ReversingLabs | Malware Analysis | Malware threat intelligence |
| RHISAC | Information Sharing | Retail threat intelligence |
| SecurityAffairs | News | Security news and analysis |
| Snyk | Security Platform | Vulnerability database |
| SnykDB | Database | Snyk vulnerability database |
| Socket.dev | Security Platform | Package security analysis |
| Sonatype | Security Research | OSS Index intelligence |
| TuxCare | Security | Linux security advisories |
| XMirror | Chinese Platform | Chinese security intelligence |

### PkgGuard Detection Capabilities (packages)

Five tools run in parallel per package (result codes `0=benign, 1=malicious,
2=timeout, 3=error`):

- **pyguard**: LLM + RAG semantic analysis (slice → API-triple extraction → FAISS dual-similarity retrieval → LLM verdict; LLM configured in DB `settings`)
- **bandit4mal**: Modified Bandit static analysis (PyPI only)
- **pypiwarehouse**: YARA malware-pattern rules (PyPI only)
- **ossgadget**: Microsoft OSSGadget backdoor detection (v0.2.38)
- **guarddog**: Datadog GuardDog heuristics

> npm packages run only `pyguard`, `ossgadget`, `guarddog` (bandit4mal/pypiwarehouse are PyPI-only). The per-pipeline tool set is toggleable in `settings.detection_tools` (`pkgguard_pypi` / `pkgguard_npm`).

### SkillGuard Detection Capabilities (skills)

- **skill_security_scan**: static/heuristic skill scan
- **llm_guard**: LLM judgment (optional GPU scanner)
- **skillguard_scan**: project's own detector (primary, low false-positive)
- **clawdex**: external Clawdex API


## 🔧 Service Configuration

### IntelliRadar Configuration
- **Collection Frequency**: Continuous loop — runs a full crawl+merge cycle, then waits ~10 min before the next (`main.py schedule`)
- **Data Sources**: 28+ threat intelligence sources
- **Processing Pipeline**: Link discovery → Content extraction → LLM analysis (extract → relation → verify) → merge into `intelliradar_threat`
- **Package Download**: Optional source-code collection for PyPI/npm packages (`collect` subcommand)

### PkgGuard Configuration
- **Analysis Mode**: On-demand via API (Port 8001), stateless — the caller persists results
- **Detection Methods**: Static analysis (bandit4mal, YARA, OSSGadget, GuardDog) + LLM + RAG (`pyguard`)
- **Knowledge Base**: FAISS vector database with malicious patterns/cases
- **LLM config**: from the DB `settings` collection (`/admin/config`) — no `claude login`, no config file

> **No Claude login required.** The `pyguard` tool runs on an OpenAI-compatible path (relay or official OpenAI) configured in DB settings. The older Claude-Agent-SDK detector under `PkgGuard/tools/claude_detector/` is retired and kept only as a rollback branch. Verify with `curl http://localhost:8001/health`.

### PkgMonitor Configuration
- **Monitoring Interval**: 10 minutes (600 seconds, configurable via `MONITOR_CHECK_INTERVAL`)
- **Monitoring Mode**: Three parallel threads:
  - `pypi-release`: New PyPI package releases
  - `pypi-update`: PyPI package updates
  - `npm-update`: NPM package updates
- **Detection**: Automatic PkgGuard analysis for new/updated packages

### SkillGuard / SkillMonitor Configuration
- **SkillGuard**: Stateless detection API (Port 8004). Tools: `skill_security_scan`, `llm_guard`, `skillguard_scan`, `clawdex` — toggled per pipeline in `settings.detection_tools` (`skillguard`, `skillguard_clawhub`, `skillguard_skillsmp_inc`, `skillguard_skillsmp_full`). `skillguard_scan` (Claude-Agent SDK, high cost) is reserved for user uploads (UserDetect)
- **SkillMonitor**: Two collectors — **ClawHub** (clawhub.ai REST API, incremental by `updatedAt` watermark) and **SkillsMP** (skillsmp.com behind a Cloudflare JS challenge → fetched via the **FlareSolverr** sidecar). Sends downloaded skills to the SkillGuard API and persists results
- **Incremental interval**: default 2 hours (`settings.scheduler.skillmonitor_incremental`); a weekly full scan runs separately

## 🌐 Deployment Flexibility

### Option 1: Default Configuration (Recommended)
Works on **any server** — see the full [Deployment](#deployment-) steps above (clone → `.env` → `docker compose up -d --build` → register admin → `/admin/config`):
```bash
git clone <repository-url>
cd MaliVerse
cp .env.example .env      # then set SECRET_KEY + ADMIN_EMAILS
docker compose up -d --build
```

**Access URLs:**
- Frontend: `https://YOUR_SERVER_IP` (Port 443)
- Backend API: `http://YOUR_SERVER_IP:20001`
- PkgGuard API: `http://YOUR_SERVER_IP:8001`
- SkillGuard API: `http://YOUR_SERVER_IP:8004`

### Option 2: Custom Port Configuration
Modify `docker-compose.yml`:
```yaml
frontend:
  ports:
    - "YOUR_FRONTEND_PORT:80"
backend:
  ports:
    - "YOUR_API_PORT:8000"
pkgguard:
  ports:
    - "YOUR_PKGGUARD_PORT:8001"
```


## 🐳 Docker Configuration

### Container Convention

All Python services follow a unified container layout:

```
/app/{service}/              # Application code (COPY . /app/{service}/)
/app/{service}/logs/         # Logs directory   (volume: ./Logs/{Dir})
/app/{service}/packages/     # Packages dir     (volume: ./Packages/{Dir})

WORKDIR    = /app/{service}
PYTHONPATH = /app/{service}
```

Where `{service}` is the **lowercase** service name (e.g. `backend`, `pkgguard`, `userdetect`).

### Volume Mounts

| Service | Host Path | Container Path |
|---------|-----------|----------------|
| mongodb | `mongodb_data` (named volume) | `/data/db` |
| intelliradar | `./Logs/IntelliRadar` | `/app/intelliradar/logs` |
| | `./Packages/IntelliRadar` | `/app/intelliradar/packages` |
| llmservice | `./Logs/LLMService` | `/app/llmservice/logs` |
| pkgguard | `./Logs/PkgGuard` | `/app/pkgguard/logs` |
| | `./Packages` | `/app/pkgguard/packages` |
| pkgmonitor | `./Logs/PkgMonitor` | `/app/pkgmonitor/logs` |
| | `./Packages/PkgMonitor` | `/app/pkgmonitor/packages` |
| userdetect | `./Logs/UserDetect` | `/app/userdetect/logs` |
| | `./Packages/UserDetect` | `/app/userdetect/packages` |
| skillguard | `./Logs/SkillGuard` | `/app/skillguard/logs` |
| | `./Packages/SkillGuard` | `/app/skillguard/packages` |
| skillmonitor | `./Logs/SkillMonitor` | `/app/skillmonitor/logs` |
| | `./Packages/SkillMonitor` | `/app/skillmonitor/packages` |

> **Note**: PkgGuard and SkillGuard mount the entire `./Packages` directory since they analyze package/skill paths produced by multiple collectors. The collector services (SkillMonitor, PkgMonitor) write into their own `./Packages/<Service>` subdirectories.

### Maintenance

```bash
# Remove all dangling images (unused layers from previous builds)
docker image prune -f
```


---

**MaliVerse** - Protecting software supply chains through intelligent threat detection and analysis.
