<p align="center">
  <img src="Docs/images/logo.svg" width="128" height="128" alt="MaliVerse logo">
</p>

<h1 align="center">MaliVerse</h1>

<p align="center">
  Knowledge-driven software supply chain security: a threat-intelligence database, real-time malicious package detection for npm and PyPI, and security scanning for AI agent skills, in one self-hosted platform.
</p>

<p align="center">
  <b>English</b> · <a href="README.zh-CN.md">简体中文</a>
</p>

<p align="center">
  <a href="https://www.maliverse.org">Live platform</a> ·
  <a href="#features">Features</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="Docs/ARCHITECTURE.md">Architecture</a> ·
  <a href="Docs/API.md">API</a>
</p>

![A tour of MaliVerse: home, threat database, threat detail, vulnerabilities, package detection, skill detection, ClawHub, statistics and reports](Docs/images/tour.gif)

Every day attackers publish malicious packages to npm and PyPI, and AI agent marketplaces have become a new way to ship them. What is known about these attacks is spread over vendor blogs, advisories and databases, and new releases come out faster than anyone can review them. MaliVerse works on both halves of the problem: it collects everything already reported into one deduplicated database, and it scans every new release as it is published to catch what nobody has reported yet.

The public deployment at **[maliverse.org](https://www.maliverse.org)** tracks about **255,000 malicious packages** in **13 ecosystems**, gathered from **30 intelligence sources**, plus **62,000 vulnerability advisories**. It has scanned more than **55,000 ClawHub skills**.

## Why MaliVerse

- **One answer for "is this package known to be malicious?"** OSV, GitHub Advisories, Snyk, Aikido, Socket and more than twenty research blogs each see part of the picture. MaliVerse merges them into one record per package, lists the affected versions, and tells you how many independent sources agree.
- **Detection that does not wait for a report.** New npm and PyPI releases are downloaded within minutes and scanned by several independent detectors. Agent skills from ClawHub and SkillsMP get the same treatment.
- **Self-hosted and configurable while it runs.** Everything runs in Docker on your own machine. LLM providers, models, detection tools and schedules are changed from an admin page and take effect in about 30 seconds, with no rebuild.

## Features

### A threat database built from 30 sources

IntelliRadar crawls curated databases (OSV, GitHub Advisory, Snyk, Aikido, Socket, Phylum) and security research blogs. An LLM pulls the affected packages and versions out of each article. Records are merged by package and deduplicated by OSV ID, so the same campaign reported by five vendors becomes one entry. Search and filter by name, ecosystem, source, confidence and date.

![The IntelliRadar threat database](Docs/images/screenshots/intelliradar.png)

### Every threat, with its evidence

A threat page shows the affected versions, what the package does, and every source that reported it, with a link back to the original. Confidence comes from how many **distinct** sources agree: any curated database makes it high, two or more other sources make it medium, and a single blog post makes it low.

![A threat with affected versions, sources and attack description](Docs/images/screenshots/threat-detail.png)

### Vulnerabilities, kept apart

Public CVE advisories from OSV and Snyk have their own feed. A vulnerable package is not a malicious one, so the two databases never mix.

![The vulnerability feed](Docs/images/screenshots/vulnerabilities.png)

### Real-time package detection for npm and PyPI

PkgMonitor polls the npm and PyPI release feeds every minute and puts new releases in a queue, so nothing published during a long scan scrolls out of the feed unseen. Each release is downloaded and sent to PkgGuard, which runs all of its detectors in parallel.

![Live detections of new npm and PyPI releases](Docs/images/screenshots/pkgguard.png)

### A report for every package

The package report shows each tool's verdict and the files and code that triggered it. The main detector, `pyguard`, works in three tiers: static AST features and block rules, a LightGBM model, and an LLM + RAG analyst. Only the 2–3% of packages the static tiers flag ever reach the LLM, and the analyst reads just the files that carry the evidence, so the cost per package stays low.

![A package detection report with per-tool verdicts](Docs/images/screenshots/pkgguard-detail.png)

### Security scanning for AI agent skills

SkillMonitor collects skills from the ClawHub and SkillsMP marketplaces, both incrementally and in a weekly full scan. SkillGuard checks each one with static rules, an LLM classifier, and an agent-based deep scan. Each skill gets a risk score and a report that names the files and instructions that look dangerous.

| Skills | Skill report |
|---|---|
| ![Scanned agent skills](Docs/images/screenshots/skillguard.png) | ![A skill detection report](Docs/images/screenshots/skillguard-detail.png) |

### A whole marketplace at a glance

The ClawHub page shows how far scanning has got across the entire marketplace, the share of malicious skills, risk-score distribution, and the authors with the most flagged skills.

![Scan coverage and results for the ClawHub marketplace](Docs/images/screenshots/clawhub.png)

### Statistics and reports

The dashboard breaks the threat database down by confidence, ecosystem and source. A built-in editor publishes threat analyses and research write-ups on the same site.

| Statistics | Reports |
|---|---|
| ![Statistics dashboard](Docs/images/screenshots/statistics.png) | ![Reports and articles](Docs/images/screenshots/reports.png) |

### Upload your own

Signed-in users can upload a package or a skill and get the same full report. Uploads are limited by a quota that admins set per user.

### An admin console instead of config files

Users and quotas, LLM providers and keys (shared or per pipeline), models, which detection tools run for each pipeline, schedules, pricing and log retention are all stored in the database and edited at `/admin/config`. Token usage and cost are recorded for every LLM call and shown per service.

## How it works

![MaliVerse architecture](Docs/images/maliverse-architecture.png)

Each component runs in its own Docker container, and they all share one MongoDB database. Data flows one way: the collectors write to MongoDB, call the stateless detection APIs and store the verdicts, and the backend serves the results to the web UI.

| Module | Container | Port | What it does |
|---|---|---|---|
| `Frontend/` | MaliVerse-Frontend | 443 | React 18 + Ant Design UI, served by Nginx, which also proxies `/api` |
| `Backend/` | MaliVerse-Backend | 20001 | FastAPI gateway: authentication (JWT, Google Sign-In), queries, admin and config APIs |
| `IntelliRadar/` | MaliVerse-IntelliRadar | — | Intelligence crawlers, LLM extraction, the threat merger, and the OSV / Snyk vulnerability collector |
| `PkgMonitor/` | MaliVerse-PkgMonitor | — | npm / PyPI feed discovery, the download queue, and archive retention |
| `PkgGuard/` | MaliVerse-PkgGuard | 8001 | Stateless package detection API that runs every tool in parallel |
| `SkillMonitor/` | MaliVerse-SkillMonitor | — | ClawHub / SkillsMP collectors |
| `SkillGuard/` | MaliVerse-SkillGuard | 8004 | Stateless skill detection API |
| `UserDetect/` | MaliVerse-UserDetect | 8003 | User uploads and quotas |
| `LLMService/` | MaliVerse-LLMService | 8002 | Standalone LLM API (built, currently unused) |
| `Database/` | MaliVerse-Database | 27017 | MongoDB 7.0 (`intelliradar` database) |
| — | MaliVerse-FlareSolverr | — | Gets past the Cloudflare challenge in front of SkillsMP |

### Detection tools

Every tool reports `0` benign, `1` malicious, `2` timeout or `3` error, and each one can be switched on or off per pipeline from the admin console.

**PkgGuard (packages)**

| Tool | Method | Ecosystems |
|---|---|---|
| `pyguard` | AST features → block rules → LightGBM, plus review rules; flagged packages go to an LLM + RAG analyst that reads only the evidence-bearing files | npm, PyPI |
| `guarddog` | Datadog GuardDog heuristics | npm, PyPI |
| `bandit4mal` | Bandit adapted to malware patterns | PyPI |
| `pypiwarehouse` | YARA rules from the PyPI malware checks | PyPI |
| `ossgadget` | Microsoft OSSGadget backdoor detection (off by default, slow) | npm, PyPI |

**SkillGuard (skills)**

| Tool | Method |
|---|---|
| `skill_security_scan` | Static and heuristic rules over the skill's files |
| `llm_guard` | LLM classifier served from a GPU host (optional) |
| `skillguard_scan` | Agent-based deep scan (Claude Agent SDK); costly, so used for user uploads only |
| `clawdex` | External Clawdex API |

### Intelligence sources

- **Curated databases:** OSV (ossf/malicious-packages), GitHub Advisory, Snyk, Aikido, Socket.dev, Phylum.
- **Research blogs and news:** AdversaAI, Backslash, BleepingComputer, Checkmarx, Check Point, CyberSecurityNews, Datadog, Datadog Security Labs, Fortinet, Invariant Labs, JFrog, Koi Security, Medium, Qianxin, ReversingLabs, RH-ISAC, SecurityAffairs, Sonatype, The Hacker News, TuxCare, XMirror.

Each crawler is one file in `IntelliRadar/crawler/sources/`.

## Quick start

### Requirements

- Docker with Docker Compose v2
- 8 GB of RAM or more (MongoDB, headless Chrome and the detectors all run at once)
- 50 GB of free disk to start. Downloaded packages pile up over time; old benign archives are pruned automatically.
- An LLM API key: OpenAI or any OpenAI-compatible endpoint. Without one the platform still runs, but LLM-backed analysis returns errors.

### 1. Configure

```bash
git clone https://github.com/lxyeternal/MaliVerse.git
cd MaliVerse
cp .env.example .env
```

Set at least these in `.env`:

| Variable | Purpose |
|---|---|
| `SECRET_KEY` | JWT signing key. Generate one with `openssl rand -hex 32`. **Never deploy the default.** |
| `ADMIN_EMAILS` | Comma-separated email addresses that become admins once registered |
| `CORS_ORIGINS`, `PRODUCTION_ORIGIN` | Your public URL, if the UI is served from a domain |

### 2. Start

```bash
docker compose up -d --build
docker compose ps        # every MaliVerse-* container should be running
```

The first build takes a while: the images include Chrome, .NET (for OSSGadget), Node and YARA. A new deployment starts with an empty database. Collection starts by itself, and the UI fills up over the first few hours.

### 3. Create the admin account

1. Open `https://<your-host>/register` and register with one of the `ADMIN_EMAILS`.
2. Run `docker compose restart backend`. Admins are promoted at startup, and only accounts that already exist are promoted.

### 4. Set up the LLM and data sources

Sign in as the admin and open **`/admin/config`**:

- **Providers:** an OpenAI key, or the base URL and key of an OpenAI-compatible endpoint. Credentials can also be set per platform (IntelliRadar, PkgGuard, SkillGuard, user uploads), so one exhausted quota does not stop the others.
- **Models:** the model each pipeline uses.
- **Detection tools:** which tools run for npm, PyPI and each skill pipeline.
- **Secrets:** an optional GitHub token (raises the API rate limit for skill downloads) and an Aikido cookie.
- **Endpoints:** the optional GPU scanner URL for `llm_guard`.

These settings live in the MongoDB `settings` collection and take effect in about 30 seconds. The defaults are in `Backend/api/config_defaults.py`.

## Development

Code is edited on the host and runs in containers, so **a code change takes effect only after the service is rebuilt**:

```bash
docker compose up -d --build pkgguard          # rebuild one service
docker compose logs -f pkgguard                # follow its logs
docker exec -it MaliVerse-PkgGuard bash        # open a shell inside it
```

Every Python service has the same layout: code in `/app/<service>`, logs mounted from `./Logs/<Service>`, downloaded packages from `./Packages/<Service>`.

```
MaliVerse/
├── Backend/        FastAPI gateway
├── Frontend/       React UI + Nginx
├── IntelliRadar/   intelligence crawlers, LLM analysis, merger, vulnerability feed
├── PkgMonitor/     npm / PyPI monitoring and retention
├── PkgGuard/       package detection API and tools (tools/pkg_detector, guarddog, ...)
├── SkillMonitor/   skill marketplace collectors
├── SkillGuard/     skill detection API and tools
├── UserDetect/     user upload service
├── LLMService/     standalone LLM API (unused)
├── Database/       MongoDB init scripts and sync tooling
├── Docs/           architecture, API, schema, detector evaluation notes
└── docker-compose.yml
```

Further reading:

| Document | What it covers |
|---|---|
| [Docs/ARCHITECTURE.md](Docs/ARCHITECTURE.md) | Services, data flows, internal APIs |
| [Docs/API.md](Docs/API.md) | The public REST API |
| [Docs/DATABASE.md](Docs/DATABASE.md) | MongoDB collections |
| [Docs/DETECTOR_EVOLUTION_LOOP.md](Docs/DETECTOR_EVOLUTION_LOOP.md) | How detector recall and false positives are measured against OSV |
| [Changelogs/CHANGELOG.md](Changelogs/CHANGELOG.md) | Change history |

## Responsible use

MaliVerse downloads and stores **real malware** for analysis.

- Run it on an isolated host, and keep the detection containers off networks that hold sensitive data.
- Never install, import or run anything under `Packages/`.
- Some knowledge-base files in this repository (`PkgGuard/rag/`, `SkillGuard/tools/skillguard/KnowledgeStore/`) quote code from real malicious packages, including the attackers' own tokens and URLs. They are kept as research data.

## Third-party tools

MaliVerse bundles or builds on [GuardDog](https://github.com/DataDog/guarddog), [Bandit4Mal](https://github.com/lyvd/bandit4mal), [OSSGadget](https://github.com/microsoft/OSSGadget), [skill-security-scan](SkillGuard/tools/skill-security-scan/) and [OSV malicious-packages](https://github.com/ossf/malicious-packages). Each keeps its own license in its directory.

## Contributing

Issues and pull requests are welcome. New intelligence sources are especially useful: a crawler is a single file in `IntelliRadar/crawler/sources/`.

## License

To be decided before the public release.
