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
│   │   └── sources/       # 22+ threat intelligence sources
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
├── LLMService/            # Unified LLM API Service
│   ├── app/
│   │   ├── main.py        # FastAPI service (Port 8002)
│   │   └── llm_agent.py   # LLM agent implementation
│   ├── configs/
│   │   └── llm_config.json # Centralized LLM configuration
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
| `SkillGuard/` | skillguard2 | MaliVerse-SkillGuard-2 | 8005 | Second SkillGuard instance (separate Claude creds, throughput) |
| `LLMService/` | llmservice | MaliVerse-LLMService | 8002 | Unified LLM API Service |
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
7. **🆕 Centralized LLM**: All LLM access through unified LLM Service (easy model switching)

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
├── LLMService:   fastapi:8002    → External:8002
├── UserDetect:   fastapi:8003    → External:8003
├── SkillGuard:   fastapi:8004    → External:8004
├── IntelliRadar: python          (Internal only)
├── PkgMonitor:   python          (Internal only)
├── SkillMonitor: python          (Internal only)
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
- **AI/ML**: Centralized LLMService (OpenAI / Azure / Ollama / Xinference) + RAG (FAISS)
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
- Docker and Docker Compose installed
- Git
- 4GB+ RAM
- 20GB+ disk space
- Ports 443, 20001, 8001, and 27017 available

### One-Command Deployment 🎯

**Step 1: Clone the Repository**
```bash
git clone <repository-url>
cd MaliVerse
```

**Step 2: Configure LLM API Keys**

> **🎯 Architecture Note**: All LLM configurations are centralized in `LLMService` — configure once and all services share it!

Edit the LLM Service configuration file:

```bash
# LLM Service Config (centralized, shared by all services)
nano LLMService/configs/llm_config.json
```

Update these fields:
```json
{
  "query_type": "openai",
  "openai_api_key": "your-api-key-here",
  "openai_api_model": "gpt-4.1-mini"
}
```

**Supported LLM Backends**:
- `openai` - OpenAI API
- `azure` - Azure OpenAI
- `ollama` - Ollama (local models)
- `xinference` - Xinference

**Switching Models**: Simply edit `LLMService/configs/llm_config.json` and restart the LLMService container — no code changes needed in other services!

**Step 3: Deploy Everything with One Command**

   ```bash
# Make the deployment script executable
   chmod +x deploy.sh

# only deploy special docker (per service)
   cd /home/dev/MaliVerse && docker compose up -d mongodb

   cd /home/dev/MaliVerse && docker compose build backend
   cd /home/dev/MaliVerse && docker compose up -d backend

   cd /home/dev/MaliVerse && docker compose build frontend
   cd /home/dev/MaliVerse && docker compose up -d frontend

   cd /home/dev/MaliVerse && docker compose build pkgguard
   cd /home/dev/MaliVerse && docker compose up -d pkgguard

   cd /home/dev/MaliVerse && docker compose build intelliradar
   cd /home/dev/MaliVerse && docker compose up -d intelliradar

   cd /home/dev/MaliVerse && docker compose build llmservice
   cd /home/dev/MaliVerse && docker compose up -d llmservice

   cd /home/dev/MaliVerse && docker compose build pkgmonitor
   cd /home/dev/MaliVerse && docker compose up -d pkgmonitor

   cd /home/dev/MaliVerse && docker compose build skillguard
   cd /home/dev/MaliVerse && docker compose up -d skillguard

   cd /home/dev/MaliVerse && docker compose build skillmonitor
   cd /home/dev/MaliVerse && docker compose up -d skillmonitor

   cd /home/dev/MaliVerse && docker compose build userdetect
   cd /home/dev/MaliVerse && docker compose up -d userdetect


# Run the deployment - that's it!
   ./deploy.sh
   ```
   
**🎉 Done!** The entire MaliVerse platform will be deployed automatically in 2-3 minutes.

### What `deploy.sh` Does Automatically

The deployment script handles everything:
1. Builds all Docker images
2. Creates Docker network (`maliverse-network`)
3. Starts MongoDB container
4. Initializes database collections
5. Starts all microservices
6. Configures Nginx reverse proxy

**Access**: `https://YOUR_SERVER_IP` (Port 443)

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

- **pyguard**: LLM-based semantic analysis (via LLMService)
- **bandit4mal**: Modified Bandit static analysis (PyPI only)
- **pypiwarehouse**: YARA malware-pattern rules (PyPI only)
- **ossgadget**: Microsoft OSSGadget backdoor detection
- **guarddog**: Datadog GuardDog heuristics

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
- **Analysis Mode**: On-demand via API (Port 8001)
- **Detection Methods**: Static analysis + RAG + LLM + Claude Agent
- **Knowledge Base**: FAISS vector database with malicious patterns
- **Tools**: Bandit4Mal, OSSGadget, YARA, Claude CLI

### PkgGuard Setup (Claude Code Authentication Required)

PkgGuard uses Claude Agent SDK for intelligent malware detection, which requires Claude Code CLI authentication inside the container.

```bash
# Build and start PkgGuard container
docker compose build pkgguard
docker compose up -d pkgguard

# Enter the container and login to Claude Code
docker exec -it MaliVerse-PkgGuard bash
claude login

# Start the API server inside container
nohup python api_server.py > /tmp/pkgguard.log 2>&1 &
```

Claude Code authentication is persisted via the `pkgguard_claude_auth` Docker volume.

```bash
# Verify PkgGuard is running
curl http://localhost:8001/health
```

### PkgMonitor Configuration
- **Monitoring Interval**: 10 minutes (600 seconds, configurable via `MONITOR_CHECK_INTERVAL`)
- **Monitoring Mode**: Three parallel threads:
  - `pypi-release`: New PyPI package releases
  - `pypi-update`: PyPI package updates
  - `npm-update`: NPM package updates
- **Detection**: Automatic PkgGuard analysis for new/updated packages

### SkillGuard / SkillMonitor Configuration
- **SkillGuard**: Stateless detection API (Port 8004; a second instance `skillguard2` on 8005). Tools: `skill_security_scan`, `llm_guard`, `skillguard_scan`, `clawdex` (toggled via `ENABLE_*` env vars)
- **SkillMonitor**: Two collectors — **SkillsMP** (curl_cffi TLS impersonation) and **ClawHub** (git fetch/diff of the `openclaw/clawhub` repo). Sends downloaded skills to the SkillGuard API and persists results
- **Scan Interval**: default 2 hours (`SKILLGUARD_SCAN_INTERVAL`, seconds; default 7200)

## 🌐 Deployment Flexibility

### Option 1: Default Configuration (Recommended)
Works on **any server** without modifications:
```bash
git clone <repository-url>
cd MaliVerse
./deploy.sh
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
| skillguard2 | `./Logs/SkillGuard2` | `/app/skillguard/logs` |
| | `./Packages` | `/app/skillguard/packages` |
| skillmonitor | `./Logs/SkillMonitor` | `/app/skillmonitor/logs` |
| | `./Packages/SkillMonitor` | `/app/skillmonitor/packages` |

> **Note**: PkgGuard and SkillGuard/SkillGuard-2 mount the entire `./Packages` directory since they analyze package/skill paths produced by multiple collectors. The collector services (SkillMonitor, PkgMonitor) write into their own `./Packages/<Service>` subdirectories.

### Maintenance

```bash
# Remove all dangling images (unused layers from previous builds)
docker image prune -f
```


---

**MaliVerse** - Protecting software supply chains through intelligent threat detection and analysis.
