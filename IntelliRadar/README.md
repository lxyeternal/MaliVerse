# IntelliRadar Backend Crawler

Simple and clean threat intelligence data collection system.

## Features

- 🚀 **Simple Setup**: Uses `webdriver-manager` for automatic driver management
- 🔄 **Concurrent Processing**: Multi-threaded crawler execution  
- 📊 **Smart Stop Mechanism**: Automatically stops when duplicate URLs found (time-ordered crawling)
- 🎯 **Modular Design**: Easy to add new data sources
- 📋 **18+ Sources**: Complete coverage of major security blogs and threat intel feeds
- 🛡️ **Error Handling**: Robust error handling and logging
- 💡 **Intelligent Parsing**: Different parsers for requests vs Selenium-based sources

## Quick Start

### 1. Install Dependencies
```bash
cd Intelliradar
pip install -r requirements.txt
```

### 2. Run All Crawlers
```bash
python main.py
```

### 3. Run Specific Sources
```bash
# Run popular sources
python main.py --sources snyk github sonatype

# Run all medium sources
python main.py --sources medium medium_recommand

# Run Chinese sources
python main.py --sources qianxin
```

### 4. Adjust Concurrency
```bash
python main.py --workers 5
```

## Architecture

```
IntelliRadar/
├── crawler/
│   ├── base.py           # Base crawler classes
│   ├── content_extractor.py # Content extraction base  
│   ├── pipeline.py       # Main coordinator
│   └── sources/          # Source-specific crawlers (18+ sources)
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

1. **Link Collection**: Crawlers discover and save URLs to MongoDB
2. **Deduplication**: URLs are checked against MongoDB collections
3. **Content Extraction**: Content is extracted and processed in real-time
4. **Storage**: Data saved to MongoDB with structured analysis results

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
- **Medium** - Security community (2 sources)

### 🧠 **Smart Features**
- **Intelligent Stop**: Stops crawling when duplicate URLs detected (time-ordered pages)
- **Dual Parsers**: Uses requests for static content, Selenium for dynamic sites
- **Auto-retry**: Handles temporary failures gracefully
- **Concurrent**: Runs multiple sources simultaneously

## Configuration

Edit `configs/crawler_config.py` to customize:
- Request delays and timeouts
- Source-specific settings (URLs, selectors, etc.)
- Max pages per source

MongoDB connection settings are in `configs/config.py`
