<p align="center">
  <img src="Docs/images/logo.svg" width="112" height="112" alt="MaliVerse logo">
</p>

<h1 align="center">MaliVerse</h1>

<p align="center">
  <b>Catch malicious open-source packages and AI agent skills — the reported ones and the ones nobody has reported yet.</b>
</p>

<p align="center">
  A self-hosted platform that merges 30 threat-intelligence sources into one malicious-package database,<br>
  scans every new npm and PyPI release within minutes, and audits AI agent skills from four public marketplaces.
</p>

<p align="center">
  <a href="https://www.maliverse.org"><img alt="Live platform" src="https://img.shields.io/badge/live-maliverse.org-0A0E1A?style=flat-square"></a>
  <a href="https://github.com/lxyeternal/MaliVerse/stargazers"><img alt="GitHub stars" src="https://img.shields.io/github/stars/lxyeternal/MaliVerse?style=flat-square&color=3D7BFD"></a>
  <img alt="Docker Compose" src="https://img.shields.io/badge/deploy-docker%20compose-2496ED?style=flat-square&logo=docker&logoColor=white">
  <img alt="Python" src="https://img.shields.io/badge/python-3.11-3776AB?style=flat-square&logo=python&logoColor=white">
  <img alt="React" src="https://img.shields.io/badge/react-18-61DAFB?style=flat-square&logo=react&logoColor=black">
  <a href="#research"><img alt="Papers" src="https://img.shields.io/badge/papers-USENIX%20Sec%20%C2%B7%20ICSE%20%C2%B7%20WWW%20%C2%B7%20FSE-C8322B?style=flat-square"></a>
  <a href="LICENSE"><img alt="License: PolyForm Noncommercial" src="https://img.shields.io/badge/license-PolyForm%20Noncommercial-6B7280?style=flat-square"></a>
</p>

<p align="center">
  <b>English</b> · <a href="README.zh-CN.md">简体中文</a>
  &nbsp;|&nbsp;
  <a href="https://www.maliverse.org">Live platform</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#research">Research</a> ·
  <a href="Docs/API.md">API</a>
</p>

![A tour of MaliVerse: home, threat database, threat detail, vulnerabilities, package detection, skill detection, ClawHub, statistics and reports](Docs/images/tour.gif)

## At a glance

Numbers from the public deployment at **[maliverse.org](https://www.maliverse.org)** (December 2026):

| 256,000+ | 13 | 30 | 2.7 million | 1.6 million |
|:---:|:---:|:---:|:---:|:---:|
| malicious packages in the threat database | ecosystems, from npm and PyPI to VS Code, Chrome and MCP | intelligence sources merged | npm and PyPI releases scanned on publication | agent skills scanned from 4 marketplaces |

## Why MaliVerse

Attackers publish malicious packages to npm and PyPI every day, and AI agent marketplaces have become a new way to ship them. What the security community knows is scattered across advisory databases, vendor blogs and news sites, and new releases arrive far faster than anyone can review them.

MaliVerse attacks both halves of the problem:

- 🗂️ **Everything already reported, in one place.** OSV, GitHub Advisories, Snyk, Aikido, Socket and two dozen research blogs each see part of the picture. MaliVerse merges them into **one record per package**, lists the affected versions, and tells you how many *independent* sources agree.
- ⚡ **Detection that does not wait for a report.** New npm and PyPI releases are queued within a minute of publication and scanned by several independent detectors in parallel — including **PyGuard**, our own detector from [USENIX Security 2026](#research).
- 🤖 **Security for the AI agent supply chain.** Skills from ClawHub, SkillsMP, SkillHub and skills.sh are downloaded, de-duplicated by content, and scanned for exfiltration, remote code execution and prompt-level abuse.
- 🛠️ **Self-hosted and tunable while it runs.** Eleven containers, one `docker compose up`. LLM providers, models, detectors and schedules are edited in an admin console and take effect in about 30 seconds — no rebuild, no config files.

## Features

### A threat database built from 30 sources

IntelliRadar crawls curated databases (OSV, GitHub Advisory, Snyk, Aikido, Socket, Phylum) and research blogs. An LLM extracts the affected packages and versions from each article, extracted names must pass the registry's naming rules, and records are merged per package — so one campaign reported by five vendors becomes one entry. Search by name, ecosystem, source, confidence and date.

![The IntelliRadar threat database](Docs/images/screenshots/intelliradar.png)

### Every threat, with its evidence

A threat page lists the affected versions, what the package does, and every source that reported it, linked back to the original. Confidence comes from **distinct** sources, not from how often something was repeated: any curated database makes it *high*, two or more other sources make it *medium*, a single blog post makes it *low*.

![A threat with affected versions, sources and attack description](Docs/images/screenshots/threat-detail.png)

### Real-time detection for npm and PyPI

PkgMonitor polls the npm and PyPI release feeds every minute into a persistent queue, so releases published during a long scan never scroll out of the feed unseen. Each release is downloaded and sent to PkgGuard, which runs all of its detectors in parallel and stores one verdict per tool.

![Live detections of new npm and PyPI releases](Docs/images/screenshots/pkgguard.png)

### A report for every package

The report shows each tool's verdict and the files, rules and code that triggered it. PyGuard works in tiers: AST features and block rules, a LightGBM model, review rules, and an optional LLM + RAG analyst that reads only the evidence-bearing files — so the expensive tier sees 2–3% of packages, not all of them.

![A package detection report with per-tool verdicts](Docs/images/screenshots/pkgguard-detail.png)

### Security scanning for AI agent skills

SkillMonitor collects skills from **ClawHub, SkillsMP, SkillHub and skills.sh**. Every skill is fingerprinted by content: identical skills published under different names or on several marketplaces are stored once and scanned once, while each listing keeps its own record. SkillGuard scans them with static rules and Cisco's offline skill-scanner, and runs a deeper agent-based review on user uploads.

| Skills | Skill report |
|---|---|
| ![Scanned agent skills](Docs/images/screenshots/skillguard.png) | ![A skill detection report](Docs/images/screenshots/skillguard-detail.png) |

### A whole marketplace at a glance

The ClawHub page shows scan coverage across the entire marketplace, the share of malicious skills, the risk-score distribution, and the authors with the most flagged skills.

![Scan coverage and results for the ClawHub marketplace](Docs/images/screenshots/clawhub.png)

### Statistics, vulnerabilities and reports

A statistics dashboard breaks every engine down by ecosystem, source, confidence and scanner. Public CVE advisories from OSV and Snyk live in their own feed — a vulnerable package is not a malicious one, so the two never mix. A built-in editor publishes threat analyses on the same site.

| Statistics | Vulnerabilities |
|---|---|
| ![Statistics dashboard](Docs/images/screenshots/statistics.png) | ![The vulnerability feed](Docs/images/screenshots/vulnerabilities.png) |

### Upload your own, run it your way

Signed-in users can upload a package or a skill and get the same full report, within a per-user quota. Admins manage users, quotas, LLM providers and keys (shared or per pipeline), models, which detectors run in each pipeline, schedules, pricing and log retention from `/admin/config`. Token usage and cost are recorded for every LLM call.

## How it works

![MaliVerse architecture](Docs/images/maliverse-architecture.png)

Every component runs in its own container and they share one MongoDB database. Collectors write to MongoDB and call the stateless detection APIs; the backend serves the results to the web UI. Collection and detection are decoupled, so a slow scanner never makes a collector miss new releases.

| Module | Port | What it does |
|---|---|---|
| `Frontend/` | 443 | React 18 + Ant Design UI, served by Nginx, which also proxies `/api` |
| `Backend/` | 20001 | FastAPI gateway: auth (JWT, Google Sign-In), queries, admin and config APIs, cached statistics |
| `IntelliRadar/` | — | Intelligence crawlers, LLM extraction, the threat merger, the OSV / Snyk vulnerability feed |
| `PkgMonitor/` | — | npm / PyPI feed discovery, the processing queue, archive retention |
| `PkgGuard/` | 8001 | Stateless package detection API; runs every enabled tool in parallel |
| `SkillMonitor/` | — | Skill collectors for four marketplaces, the content-addressed archive, the detection worker |
| `SkillGuard/` | 8004 | Stateless skill detection API with a killable worker pool (time and memory limits per scan) |
| `UserDetect/` | 8003 | User uploads and quotas |
| `LLMService/` | 8002 | Standalone LLM API |
| `Database/` | 27017 | MongoDB 7.0 |

### Detection tools

Every tool reports `0` benign, `1` malicious, `2` timeout or `3` error, and each one can be switched on or off per pipeline from the admin console.

| Engine | Tool | Method |
|---|---|---|
| PkgGuard | `pyguard` | AST features → block rules → LightGBM → review rules, with an optional LLM + RAG analyst (npm, PyPI) |
| PkgGuard | `guarddog` | Datadog GuardDog heuristics (npm, PyPI) |
| PkgGuard | `bandit4mal` | Bandit adapted to malware patterns (PyPI) |
| PkgGuard | `pypiwarehouse` | YARA rules from PyPI's malware checks (PyPI) |
| PkgGuard | `ossgadget` | Microsoft OSSGadget backdoor detection (off by default — slow) |
| SkillGuard | `skill_security_scan` | Static and heuristic rules over every file in a skill |
| SkillGuard | `cisco_skill_scanner` | [Cisco AI Defense skill-scanner](https://github.com/cisco-ai-defense/skill-scanner), static mode, fully offline |
| SkillGuard | `skillguard_scan` | Agent-based deep review (Claude Agent SDK) — user uploads only |
| SkillGuard | `clawdex` | External Clawdex API |

### Intelligence sources

- **Curated databases:** OSV (ossf/malicious-packages), GitHub Advisory, Snyk, Aikido, Socket.dev, Phylum.
- **Research blogs and news:** AdversaAI, Backslash, BleepingComputer, Checkmarx, Check Point, CyberSecurityNews, Datadog, Datadog Security Labs, Fortinet, Invariant Labs, JFrog, Koi Security, Medium, QiAnXin, ReversingLabs, RH-ISAC, SecurityAffairs, Sonatype, The Hacker News, TuxCare, XMirror.

Each crawler is a single file in `IntelliRadar/crawler/sources/` — the easiest place to contribute.

## Quick start

**You need:** Docker with Compose v2, 8 GB of RAM or more, 50 GB of free disk to start, and an OpenAI or OpenAI-compatible API key (without one the platform still runs, but LLM-backed analysis returns errors).

```bash
git clone https://github.com/lxyeternal/MaliVerse.git
cd MaliVerse
cp .env.example .env          # set SECRET_KEY (openssl rand -hex 32) and ADMIN_EMAILS
docker compose up -d --build
docker compose ps             # every MaliVerse-* container should be running
```

The first build takes a while: the images include Chrome, .NET (for OSSGadget), Node and YARA. A new deployment starts with an empty database; collection starts by itself and the UI fills up over the first few hours.

| `.env` variable | Purpose |
|---|---|
| `SECRET_KEY` | JWT signing key. **Never deploy the default.** |
| `ADMIN_EMAILS` | Comma-separated addresses that become admins once registered |
| `CORS_ORIGINS`, `PRODUCTION_ORIGIN` | Your public URL, if the UI is served from a domain |

**Then:**

1. Open `https://<your-host>/register` and register with one of the `ADMIN_EMAILS`, then run `docker compose restart backend` (admins are promoted at startup).
2. Sign in and open **`/admin/config`**: add an LLM provider and key, pick the model for each pipeline, choose which detectors run, and optionally add a GitHub token (higher rate limit for skill downloads).

Settings live in the MongoDB `settings` collection and apply in about 30 seconds. Defaults are in `Backend/api/config_defaults.py`.

## Development

Code is edited on the host and runs in containers, so **a code change takes effect only after its service is rebuilt**:

```bash
docker compose up -d --build pkgguard          # rebuild one service
docker compose logs -f pkgguard                # follow its logs
docker exec -it MaliVerse-PkgGuard bash        # shell inside it
```

```
MaliVerse/
├── Backend/        FastAPI gateway
├── Frontend/       React UI + Nginx
├── IntelliRadar/   intelligence crawlers, LLM analysis, merger, vulnerability feed
├── PkgMonitor/     npm / PyPI monitoring and retention
├── PkgGuard/       package detection API and tools (tools/pkg_detector, guarddog, ...)
├── SkillMonitor/   skill collectors, content archive, detection worker
├── SkillGuard/     skill detection API and tools
├── UserDetect/     user upload service
├── LLMService/     standalone LLM API
├── Database/       MongoDB init, backup and sync tooling
├── Docs/           architecture, API, schema, detector evaluation notes
└── docker-compose.yml
```

| Document | What it covers |
|---|---|
| [Docs/ARCHITECTURE.md](Docs/ARCHITECTURE.md) | Services, data flows, internal APIs |
| [Docs/API.md](Docs/API.md) | The public REST API |
| [Docs/DATABASE.md](Docs/DATABASE.md) | MongoDB collections |
| [Docs/DETECTOR_EVOLUTION_LOOP.md](Docs/DETECTOR_EVOLUTION_LOOP.md) | How detector recall and false positives are measured against OSV |
| [Changelogs/CHANGELOG.md](Changelogs/CHANGELOG.md) | Change history |

## Research

MaliVerse is the engineering home of a line of peer-reviewed research on malicious packages. If you use the platform, its data or its detectors, please cite the relevant paper.

| Venue | Paper |
|---|---|
| **USENIX Security 2026** | [Cutting the Gordian Knot: Detecting Malicious PyPI Packages via a Knowledge-Mining Framework](https://www.alphaxiv.org/abs/2601.16463) — *PyGuard* |
| **ICSE 2026** | [IntelliRadar: A Comprehensive Platform to Pinpoint Malicious Packages from Cyber Intelligence](https://www.alphaxiv.org/abs/2409.15049) |
| **WWW 2026** | [Bridging Expert Reasoning and LLM Detection: A Knowledge-Driven Framework for Malicious Packages](https://www.alphaxiv.org/abs/2601.16458) |
| **FSE 2025** | [Automated Environment Extraction for Malicious Package Validation: Leveraging Threat Intelligence](https://dl.acm.org/doi/pdf/10.1145/3696630.3730568) |
| **ICECCS 2025** | [Evolaris: A Roadmap to Self-evolving Software Intelligence Management](https://www.alphaxiv.org/abs/2510.04689) |
| **ASE 2023** | [An Empirical Study of Malicious Code in PyPI Ecosystem](https://www.alphaxiv.org/abs/2309.11021) |

<details>
<summary><b>BibTeX</b></summary>

```bibtex
@inproceedings{guo2026pyguard,
  title={Cutting the Gordian Knot: Detecting Malicious PyPI Packages via a Knowledge-Mining Framework},
  author={Guo, Wenbo and Liu, Chengwei and Kang, Ming and Zhang, Yiran and Wu, Jiahui and Xu, Zhengzi and Sachidananda, Vinay and Liu, Yang},
  booktitle={Proceedings of the 35th USENIX Security Symposium (USENIX Security)},
  year={2026},
  organization={USENIX Association}
}

@inproceedings{guo2026intelliradar,
  title={IntelliRadar: A Comprehensive Platform to Pinpoint Malicious Packages from Cyber Intelligence},
  author={Guo, Wenbo and Liu, Chengwei and Wang, Limin and Zhang, Yiran and Wu, Jiahui and Xu, Zhengzi and Liu, Yang},
  booktitle={Proceedings of the 48th IEEE/ACM International Conference on Software Engineering (ICSE)},
  year={2026},
  organization={IEEE/ACM}
}

@inproceedings{guo2026intelguard,
  title={Bridging Expert Reasoning and LLM Detection: A Knowledge-Driven Framework for Malicious Packages},
  author={Guo, Wenbo and Song, Shiwen and Guo, Jiaxun and Xu, Zhengzi and Liu, Chengwei and Ou, Haoran and Ge, Mengmeng and Liu, Yang},
  booktitle={Proceedings of the ACM Web Conference 2026 (WWW)},
  year={2026},
  organization={ACM}
}

@inproceedings{guo2025automated,
  title={Automated Environment Extraction for Malicious Package Validation: Leveraging Threat Intelligence},
  author={Guo, Wenbo and Wang, Limin and Zhang, Yiran and Xu, Zhengzi and Wu, Jiahui},
  booktitle={Proceedings of the 33rd ACM International Conference on the Foundations of Software Engineering},
  pages={1756--1759},
  year={2025}
}

@inproceedings{liu2025evolaris,
  title={Evolaris: A Roadmap to Self-evolving Software Intelligence Management},
  author={Liu, Chengwei and Guo, Wenbo and Zhang, Yuxin and Wang, Limin and Chen, Sen and Bu, Lei and Liu, Yang},
  booktitle={International Conference on Engineering of Complex Computer Systems},
  pages={515--520},
  year={2025},
  organization={Springer}
}

@inproceedings{guo2023empirical,
  title={An Empirical Study of Malicious Code in PyPI Ecosystem},
  author={Guo, Wenbo and Xu, Zhengzi and Liu, Chengwei and Huang, Cheng and Fang, Yong and Liu, Yang},
  booktitle={2023 38th IEEE/ACM International Conference on Automated Software Engineering (ASE)},
  pages={166--177},
  year={2023},
  organization={IEEE}
}
```

</details>

## Responsible use

MaliVerse downloads and stores **real malware** for analysis.

- Run it on an isolated host, and keep the detection containers off networks that hold sensitive data.
- Never install, import or run anything under `Packages/`.
- Some knowledge-base files in this repository (`PkgGuard/rag/`, `SkillGuard/tools/skillguard/KnowledgeStore/`) quote code from real malicious packages, including the attackers' own tokens and URLs. They are kept as research data.

## Contributing

Issues and pull requests are welcome. The most useful contributions:

- **A new intelligence source** — one file in `IntelliRadar/crawler/sources/`.
- **A new detector** — a tool wrapper in `PkgGuard/detect/` or `SkillGuard/detection/`, switched on per pipeline from the admin console.
- **False positives and misses** — open an issue with the package name and version; they feed straight into the detector evaluation loop.

If MaliVerse is useful to you, a ⭐ helps others find it.

## Acknowledgements

MaliVerse builds on [GuardDog](https://github.com/DataDog/guarddog), [Bandit4Mal](https://github.com/lyvd/bandit4mal), [OSSGadget](https://github.com/microsoft/OSSGadget), [Cisco AI Defense skill-scanner](https://github.com/cisco-ai-defense/skill-scanner), [skill-security-scan](SkillGuard/tools/skill-security-scan/) and [OSV malicious-packages](https://github.com/ossf/malicious-packages). Each keeps its own license in its directory.

## License

MaliVerse is released under the [PolyForm Noncommercial License 1.0.0](LICENSE): free for personal use, academic research, education and noncommercial organizations. **Commercial use is not permitted.** To ask about a commercial license, [open an issue](https://github.com/lxyeternal/MaliVerse/issues).

Bundled third-party tools keep their own licenses; see the LICENSE file in each tool's directory.
