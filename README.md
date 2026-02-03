# MaliVerse - Malicious Package Intelligence Platform

**MaliVerse** is a comprehensive threat intelligence platform that monitors, analyzes, and detects malicious components across major package managers. It provides real-time threat detection, intelligent analysis, and proactive security protection for software supply chains.

## 🚀 Features

### Core Capabilities
- **Real-time Threat Monitoring**: Continuous monitoring of malicious packages across multiple package managers
- **Intelligent Analysis**: Advanced threat analysis with confidence scoring and risk assessment
- **Multi-source Intelligence**: Aggregates data from 22+ authoritative security sources
- **Advanced Search**: Multi-dimensional search capabilities with filtering and sorting
- **Statistical Analytics**: Comprehensive statistics and trend analysis
- **RESTful API**: Full-featured API for integration with external systems
- **Automated Detection**: AI-powered malicious code detection and analysis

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
├── Backend/                # FastAPI backend service (API Gateway)
│   ├── api/
│   │   ├── main.py        # Main API application
│   │   ├── auth.py        # Authentication & authorization
│   │   ├── database.py    # Database connections
│   │   ├── models.py      # Data models
│   │   └── routes/        # API route handlers
│   │       ├── auth_routes.py
│   │       ├── intelliradar_routes.py
│   │       ├── intelliradar_task_routes.py
│   │       └── pyguard_routes.py
│   ├── Dockerfile
│   └── requirements.txt
│
├── IntelliRadar/          # Threat intelligence collection service
│   ├── crawler/           # Multi-source web crawlers
│   │   ├── base.py        # Base crawler framework
│   │   ├── pipeline.py    # Processing pipeline
│   │   └── sources/       # 22+ threat intelligence sources
│   ├── analysis/          # Intelligence analysis
│   │   ├── intelligence_analyzer.py
│   │   ├── intelligence_merger.py
│   │   └── source_code_collector.py
│   ├── downloader/        # Package downloaders
│   │   ├── npm_downloader.py
│   │   ├── pypi_downloader.py
│   │   └── nuget_downloader.py
│   ├── database/          # Database management
│   │   ├── mongodb_manager.py
│   │   ├── mongodb_schema.py
│   │   └── task_logger.py
│   ├── main.py            # Main scheduler
│   ├── Dockerfile
│   └── requirements.txt
│
├── PyGuard/               # Python package security analysis service
│   ├── api_server.py      # FastAPI service (Port 8001)
│   ├── core/              # Core analysis modules
│   │   ├── malice_detector.py      # Malicious code detection
│   │   ├── package_analyzer.py     # Package analysis
│   │   ├── package_understanding.py # Package comprehension
│   │   ├── code_slicer.py          # Code slicing
│   │   └── api_extractor.py        # API extraction
│   ├── rag/               # RAG-based pattern matching
│   │   ├── query_engine.py
│   │   ├── knowledge_builder.py
│   │   └── database/      # FAISS knowledge base
│   ├── detect/            # Detection tools
│   │   └── cascade_tools.py
│   ├── tools/             # Static analysis tools
│   │   ├── bandit4mal/    # Modified Bandit scanner
│   │   └── OSSGadget/     # Microsoft OSS Gadget
│   ├── Dockerfile
│   └── requirements.txt
│
├── LLMService/            # 🆕 Unified LLM API Service
│   ├── app/
│   │   ├── main.py        # FastAPI service (Port 8002)
│   │   └── llm_agent.py   # LLM agent implementation
│   ├── configs/
│   │   └── llm_config.json # Centralized LLM configuration
│   ├── utils/
│   │   └── llm_client.py  # Client library for other services
│   ├── Dockerfile
│   └── requirements.txt
│
├── Monitor/               # Real-time package monitoring service
│   ├── crawler/           # RSS feed crawlers
│   │   ├── pypi_release.py # New release monitoring
│   │   └── pypi_update.py  # Update monitoring
│   ├── database/          # Database operations
│   │   ├── mongo_client.py
│   │   ├── models.py
│   │   └── task_logger.py
│   ├── pyguard_client.py  # PyGuard API client
│   ├── start_monitoring.py # Main monitoring loop
│   ├── Dockerfile
│   └── requirements.txt
│
├── Frontend/              # React frontend application
│   ├── src/
│   │   ├── components/    # Reusable UI components
│   │   ├── pages/         # Application pages
│   │   │   ├── HomePage.jsx
│   │   │   ├── ThreatDatabase.jsx
│   │   │   ├── ThreatDetail.jsx
│   │   │   ├── PyGuardDatabase.jsx
│   │   │   ├── PyGuardDetail.jsx
│   │   │   ├── PipelineMonitor.jsx
│   │   │   ├── Statistics.jsx
│   │   │   ├── Search.jsx
│   │   │   └── Auth.jsx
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
├── Logs/                  # Centralized logging
│   ├── IntelliRadar/
│   ├── PyGuard/
│   └── Monitor/
│
├── Packages/              # Downloaded packages
│   ├── IntelliRadar/
│   └── Monitor/
│
└── docker-compose.yml     # Container orchestration
```

## 🔧 Microservices Architecture

### Service Overview

| Service | Port | Description | Technology |
|---------|------|-------------|------------|
| **Backend** | 20001 | API Gateway & Authentication | FastAPI + JWT |
| **IntelliRadar** | Internal | Threat Intelligence Collection | Python + Selenium |
| **PyGuard** | 8001 | Python Package Analysis | FastAPI + LLM + RAG |
| **LLMService** | 8002 | 🆕 Unified LLM API Service | FastAPI + OpenAI/Azure/Ollama |
| **Monitor** | Internal | Real-time Package Monitoring | Python + RSS |
| **Frontend** | 443 | Web UI | React + Ant Design + Nginx |
| **Database** | 27017 | Data Storage | MongoDB 7.0 |

### Service Communication Architecture

![MaliVerse Architecture](./Docs/images/maliverse-architecture.png)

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
├── PyGuard API: http://YOUR_SERVER_IP:8001 (Optional, for direct access)
└── Database: Internal only (Port 27017)

Internal Container Network (maliverse-network):
├── Frontend Container: nginx:80 → External:443
├── Backend Container: fastapi:8000 → External:20001
├── PyGuard Container: fastapi:8001 → External:8001
├── LLMService Container: fastapi:8002 → External:8002 (🆕 Unified LLM API)
├── IntelliRadar Container: python (Internal only)
├── Monitor Container: python (Internal only)
└── MongoDB Container: mongo:27017 (Internal + External:27017)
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
- **Web Scraping**: Selenium + BeautifulSoup
- **AI/ML**: OpenAI GPT-4 + RAG (FAISS)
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

> **🎯 新架构说明**：现在所有 LLM 配置都集中在 `LLMService` 中，只需配置一次即可！

Edit the LLM Service configuration file:

```bash
# LLM Service Config (统一配置，IntelliRadar 和 PyGuard 都使用这个)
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

**支持的 LLM 后端**：
- `openai` - OpenAI API
- `azure` - Azure OpenAI
- `ollama` - Ollama (本地模型)
- `xinference` - Xinference

**切换模型**：只需修改 `LLMService/configs/llm_config.json` 并重启 LLM Service 容器即可，无需修改 IntelliRadar 或 PyGuard 的代码！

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

   cd /home/dev/MaliVerse && docker compose build pyguard
   cd /home/dev/MaliVerse && docker compose up -d pyguard

   cd /home/dev/MaliVerse && docker compose build intelliradar
   cd /home/dev/MaliVerse && docker compose up -d intelliradar

   cd /home/dev/MaliVerse && docker compose build llm-service
   cd /home/dev/MaliVerse && docker compose up -d llm-service

   cd /home/dev/MaliVerse && docker compose build monitor
   cd /home/dev/MaliVerse && docker compose up -d monitor


# Run the deployment - that's it!
   ./deploy.sh
   ```
   
**🎉 Done!** The entire MaliVerse platform will be deployed automatically in 2-3 minutes.

### What `deploy.sh` Does Automatically

The deployment script handles everything:
1. ✅ Builds all Docker images (Backend, Frontend, PyGuard, IntelliRadar, Monitor)
2. ✅ Creates Docker network (`maliverse-network`)
3. ✅ Starts MongoDB container
4. ✅ Initializes database collections
5. ✅ Starts all microservices
6. ✅ Configures Nginx reverse proxy
7. ✅ Sets up SSL certificates (if configured)
8. ✅ Starts data collection services (IntelliRadar + Monitor)

**Access**: `https://YOUR_SERVER_IP` (Port 443)

### Verify Deployment

Check all services are running:
   ```bash
docker ps
```

You should see 6 containers running:
- `MaliVerse-Frontend`
- `MaliVerse-Backend`
- `MaliVerse-PyGuard`
- `MaliVerse-IntelliRadar`
- `MaliVerse-Monitor`
- `MaliVerse-Database`

### Troubleshooting

If any service fails:
```bash
docker logs MaliVerse-Backend  # Check logs
docker-compose restart         # Restart all
```

### Environment Variables

The system uses environment variables defined in `docker-compose.yml`:

```yaml
# Database Configuration
MONGODB_URL=mongodb://mongodb:27017
DATABASE_NAME=intelliradar
USER_DATABASE_NAME=intelliradar

# Security
SECRET_KEY=your-super-secret-key-change-this-in-production-2024
ACCESS_TOKEN_EXPIRE_MINUTES=30

# Service Configuration
DOCKER_ENV=true
PYTHONPATH=/app
```

## 📊 API Documentation

📖 **Complete API Documentation**: [Docs/API.md](Docs/API.md)

## 🛡️ Security Features

- **JWT Authentication**: Secure user authentication and authorization
- **Password Hashing**: bcrypt for secure password storage
- **Input Validation**: Comprehensive input validation and sanitization
- **CORS Protection**: Configurable CORS policies
- **Rate Limiting**: API rate limiting to prevent abuse
- **Health Monitoring**: Continuous health checks for all services
- **Container Isolation**: Docker network isolation for services

## 📈 Data Sources

### IntelliRadar Intelligence Sources (22+)

MaliVerse aggregates threat intelligence from multiple authoritative sources:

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

### PyGuard Detection Capabilities

- **Static Analysis**: Modified Bandit4Mal scanner
- **API Analysis**: Dangerous API call detection
- **Pattern Matching**: RAG-based malicious pattern detection
- **Code Understanding**: LLM-based semantic analysis
- **Behavior Analysis**: Dynamic behavior prediction


## 🔧 Service Configuration

### IntelliRadar Configuration
- **Collection Frequency**: Every 12 hours (configurable via cron)
- **Data Sources**: 22+ threat intelligence sources
- **Processing Pipeline**: Link discovery → Content extraction → LLM analysis
- **Package Download**: Automatic download of malicious packages

### PyGuard Configuration
- **Analysis Mode**: On-demand via API
- **Detection Methods**: Static analysis + RAG + LLM + Claude Agent
- **Knowledge Base**: FAISS vector database with malicious patterns
- **API Port**: 8001 (accessible internally and externally)

### PyGuard Setup (Important: Claude Code Authentication Required)

PyGuard uses Claude Agent SDK for intelligent malware detection, which requires Claude Code CLI authentication inside the container.

**Step 1: Build and create PyGuard container (without starting)**
```bash
cd /home/dev/MaliVerse
docker compose build pyguard
docker compose up -d --no-start pyguard
```

**Step 2: Start container in interactive mode and login to Claude Code**
```bash
# Start container with tail to keep it running
docker compose up -d pyguard

# Enter the container
docker exec -it MaliVerse-PyGuard bash

# Inside container: Login to Claude Code (opens browser auth flow)
claude login

# Follow the prompts:
# 1. Press Enter to open browser
# 2. Complete authentication in browser
# 3. Return to terminal and verify login success
```

**Step 3: Start the API server inside container**
```bash
# Still inside container, start the API server
nohup python /app/pyguard/api_server.py > /tmp/pyguard.log 2>&1 &
```

**Step 4: (Optional) Keep API server running in background**
```bash
# Exit container first (Ctrl+D)
# Then restart container - it will use the saved auth
docker compose restart pyguard
```

**Note**: Claude Code authentication is stored in the container. If you recreate the container (not restart), you'll need to login again.

**Verify PyGuard is running:**
```bash
curl http://localhost:8001/health
```

**Alternative: Persistent Authentication with Docker Volume**

To persist Claude Code authentication across container recreations, add this volume to `docker-compose.yml`:
```yaml
pyguard:
  volumes:
    - claude-auth:/root/.claude  # Persist Claude Code auth
```

### Monitor Configuration
- **Monitoring Interval**: 10 minutes (600 seconds, configurable via `MONITOR_CHECK_INTERVAL`)
- **Monitoring Mode**: Three parallel threads, each with independent 10-minute cycles:
  - `pypi-release`: New PyPI package releases (`pypi.org/rss/packages.xml`)
  - `pypi-update`: PyPI package updates (`pypi.org/rss/updates.xml`)
  - `npm-update`: NPM package updates (`registry.npmjs.org/-/rss`)
- **Detection**: Automatic PyGuard analysis for new/updated packages
- **Task Types**: Each monitor creates separate tasks (`pypi-release`, `pypi-update`, `npm-update`)
- **Alert System**: Database logging for suspicious packages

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
- PyGuard API: `http://YOUR_SERVER_IP:8001`

### Option 2: Custom Port Configuration
Modify `docker-compose.yml`:
```yaml
frontend:
  ports:
    - "YOUR_FRONTEND_PORT:80"
backend:
  ports:
    - "YOUR_API_PORT:8000"
pyguard:
  ports:
    - "YOUR_PYGUARD_PORT:8001"
```


## 🐳 Docker Configuration

### Container Details

| Container | Base Image | Purpose | Health Check |
|-----------|------------|---------|--------------|
| MaliVerse-Database | mongo:7.0 | Data storage | MongoDB ping |
| MaliVerse-Backend | python:3.11-slim | API Gateway | HTTP /api/health |
| MaliVerse-IntelliRadar | python:3.11-slim | Intelligence collection | N/A (scheduled) |
| MaliVerse-PyGuard | python:3.11-slim | Package analysis | HTTP /health |
| MaliVerse-Monitor | python:3.11-slim | Real-time monitoring | N/A (continuous) |
| MaliVerse-Frontend | node:18 + nginx | Web UI | HTTP /health |

### Volume Mounts

```yaml
Volumes:
  - mongodb_data:/data/db                    # Database persistence
  - ./Logs/IntelliRadar:/app/logs            # IntelliRadar logs
  - ./Logs/PyGuard:/app/logs                 # PyGuard logs
  - ./Logs/Monitor:/app/monitor/logs         # Monitor logs
  - ./Packages/IntelliRadar:/app/packages    # Downloaded packages
  - ./Packages/Monitor:/app/monitor/packages # Monitored packages
   ```

### Maintenance

```bash
# Remove all dangling images (unused layers from previous builds)
docker image prune -f
```


---

**MaliVerse** - Protecting software supply chains through intelligent threat detection and analysis.
