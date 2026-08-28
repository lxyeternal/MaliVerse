# IntelliRadar Backend Crawler

Simple and clean threat intelligence data collection system.

## Features

- 🔄 **Concurrent Processing**: Multi-threaded crawler execution
- 📊 **Smart Stop Mechanism**: Automatically stops when duplicate URLs found (time-ordered crawling)
- 🎯 **Modular Design**: Easy to add new data sources
- 📋 **28 Sources**: Complete coverage of major security blogs and threat intel feeds
- 🧠 **LLM Analysis + Merge**: Extracts/normalizes threats and merges them into `intelliradar_threat`
- 🛡️ **Error Handling**: Robust error handling and logging
- 💡 **Intelligent Parsing**: requests-based sources + Selenium (pinned Chrome 142 baked into the image)

> **Runs inside Docker as part of MaliVerse** — the container's entrypoint is
> `python3 main.py schedule` (see below). LLM provider/model/keys, the aikido
> cookie, the GitHub token and the crawl schedule all come from the MongoDB
> `settings` collection (admin console `/admin/config`), **not** config files.
> There is no `llm_config.json` here.

## Quick Start

### Production entrypoint (how the container runs)
```bash
# Continuous scheduler: crawl + merge every cycle, then wait (default ~10 min,
# overridable live via settings.scheduler.intelliradar)
python3 main.py schedule
```

### Other subcommands (manual / debugging)
```bash
python3 main.py crawl                       # one crawl pass, all sources
python3 main.py crawl --sources snyk github sonatype   # specific sources
python3 main.py crawl --sources qianxin --workers 5    # tune concurrency
python3 main.py merge                        # merge analyzed results into intelliradar_threat
python3 main.py full                         # crawl + merge + source-code collect
python3 main.py collect                      # download source for pypi/npm threats
```

## Architecture

```
IntelliRadar/
├── crawler/
│   ├── base.py           # Base crawler classes
│   ├── content_extractor.py # Content extraction base  
│   ├── pipeline.py       # Main coordinator
│   └── sources/          # Source-specific crawlers (28 sources)
│       ├── snyk.py       # Snyk security blog
│       ├── github.py     # GitHub security advisories
│       ├── sonatype.py   # Sonatype main blog
│       ├── checkmarx.py  # Checkmarx research
│       ├── socketdev.py  # Socket security blog
│       ├── jfrog.py      # JFrog security research
│       ├── phylum.py     # Phylum research
│       ├── qianxin.py    # QianXin (Chinese)
│       └── ... (more sources)
├── database/
│   ├── mongodb_manager.py  # MongoDB storage manager
│   └── mongodb_schema.py   # Database schema definitions
├── configs/
│   ├── config.py         # General config (User-Agent, headers)
│   └── crawler_config.py # Crawler settings & source configs
├── main.py               # Entry point
└── requirements.txt      # Dependencies
```

## Adding New Sources

1. Create new crawler in `crawler/sources/`:
```python
from ..base import RequestsCrawler

class NewSourceCrawler(RequestsCrawler):
    def __init__(self):
        super().__init__("newsource")
    
    def collect_links(self) -> int:
        # Your crawling logic here
        return links_found
```

2. Register in `pipeline.py`:
```python
self.crawlers = {
    'snyk': SnykCrawler,
    'github': GitHubCrawler,
    'sonatype': SonatypeCrawler,
    'newsource': NewSourceCrawler,  # Add here
}
```

## Data Flow

1. **Link Collection**: Crawlers discover and save URLs → `intelliradar_links`
2. **Deduplication**: URLs checked against MongoDB (smart stop on duplicates)
3. **Content Extraction**: page content pulled → `intelliradar_content`
4. **LLM Analysis**: unified/legacy extract→relation→verify → `intelliradar_analysis` (structured sources like OSV/SnykDB/GitHub skip the LLM)
5. **Merge**: dedup/normalize/merge by package → `intelliradar_threat` (the public dataset)
6. **(optional) Source collection**: download pypi/npm source for threats (`collect`)

## Supported Sources

### 🔒 **Security Blogs & Research**
- **Snyk** - Open source security vulnerabilities
- **GitHub** - Security advisories (malware focus)
- **Checkmarx** - Application security research
- **Socket** - Supply chain security
- **JFrog** - DevOps and container security
- **Phylum** - Package security research

### 🏢 **Vendor Security**
- **Sonatype** - Main blog + OSS focus
- **ReversingLabs** - Threat intelligence
- **Fortinet** - Threat research
- **Check Point** - Intelligence reports
- **Datadog** - Security labs

### 📰 **Security News**
- **BleepingComputer** - PyPI/NPM focus
- **Security Affairs** - General security news
- **Cybersecurity News** - Package manager threats
- **TuxCare** - Linux security
- **RH-ISAC** - Healthcare security

### 🌐 **International**
- **QianXin** - Chinese threat intelligence
- **XMirror** - Chinese supply-chain intelligence
- **Medium** - Security community

### 🗂️ **Databases & Platforms**
- **OSV**, **SnykDB** - Structured advisory databases (bypass LLM, written directly as `verify`)
- **Aikido** - Malware feed (cookie-based; set the cookie in `settings.secrets.aikido_cookies`)
- **Socket.dev**, **Backslash**, **Koi Security**, **Invariant Labs**, **AdversaAI**, **Datadog Security Labs**, **The Hacker News**

> The authoritative source list is `crawler/pipeline.py` (28 crawlers registered in `self.crawlers`).

### 🧠 **Smart Features**
- **Intelligent Stop**: Stops crawling when duplicate URLs detected (time-ordered pages)
- **Dual Parsers**: requests for static content, Selenium (pinned Chrome 142) for dynamic sites
- **LLM analysis + merge**: `analysis/intelligence_analyzer.py` → `analysis/intelligence_merger.py`
- **Concurrent**: Runs multiple sources simultaneously

## Configuration

**Runtime config (no rebuild)** — LLM provider/model/keys, the aikido cookie, the
GitHub token, and the crawl schedule live in the MongoDB `settings` collection and
are edited from the admin console `/admin/config`. IntelliRadar reads them via
`runtime_config.py` and `utils/llm_client.py`. There is **no** `llm_config.json`.

**Static crawler tuning** — `configs/crawler_config.py` (request delays/timeouts,
per-source URLs/selectors, max pages). MongoDB connection defaults are in
`configs/config.py` (overridden by `MONGODB_URL` / `DATABASE_NAME` env in Docker).
