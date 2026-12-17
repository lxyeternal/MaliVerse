<p align="center">
  <img src="Docs/images/logo.svg" width="112" height="112" alt="MaliVerse logo">
</p>

<h1 align="center">MaliVerse</h1>

<p align="center">
  <b>抓住开源生态和 AI Agent Skill 里的恶意代码——已经被报告的，和还没人发现的。</b>
</p>

<p align="center">
  一套可自行部署的平台：把 30 个威胁情报源合并成一个恶意包数据库，<br>
  npm 和 PyPI 的每个新版本发布后几分钟内完成扫描，并审计四个公开市场里的 AI Agent Skill。
</p>

<p align="center">
  <a href="https://www.maliverse.org"><img alt="Live platform" src="https://img.shields.io/badge/live-maliverse.org-0A0E1A?style=flat-square"></a>
  <a href="https://github.com/lxyeternal/MaliVerse/stargazers"><img alt="GitHub stars" src="https://img.shields.io/github/stars/lxyeternal/MaliVerse?style=flat-square&color=3D7BFD"></a>
  <img alt="Docker Compose" src="https://img.shields.io/badge/deploy-docker%20compose-2496ED?style=flat-square&logo=docker&logoColor=white">
  <img alt="Python" src="https://img.shields.io/badge/python-3.11-3776AB?style=flat-square&logo=python&logoColor=white">
  <img alt="React" src="https://img.shields.io/badge/react-18-61DAFB?style=flat-square&logo=react&logoColor=black">
  <a href="#研究成果"><img alt="Papers" src="https://img.shields.io/badge/papers-USENIX%20Sec%20%C2%B7%20ICSE%20%C2%B7%20WWW%20%C2%B7%20FSE-C8322B?style=flat-square"></a>
  <a href="LICENSE"><img alt="License: PolyForm Noncommercial" src="https://img.shields.io/badge/license-PolyForm%20Noncommercial-6B7280?style=flat-square"></a>
</p>

<p align="center">
  <a href="README.md">English</a> · <b>简体中文</b>
  &nbsp;|&nbsp;
  <a href="https://www.maliverse.org">在线平台</a> ·
  <a href="#快速开始">快速开始</a> ·
  <a href="#工作原理">工作原理</a> ·
  <a href="#研究成果">研究成果</a> ·
  <a href="Docs/API.md">API</a>
</p>

![MaliVerse 导览：首页、威胁库、威胁详情、漏洞库、包检测、Skill 检测、ClawHub、统计与报告](Docs/images/tour.gif)

## 一眼看懂

以下是公开部署 **[maliverse.org](https://www.maliverse.org)** 的数据（2026 年 12 月）：

| 25.6 万+ | 13 | 30 | 270 万 | 160 万 |
|:---:|:---:|:---:|:---:|:---:|
| 威胁库中的恶意包 | 个生态，从 npm、PyPI 到 VS Code、Chrome 和 MCP | 个情报源合并 | 个 npm / PyPI 新版本在发布时完成扫描 | 个 Agent Skill，来自 4 个市场 |

## 为什么是 MaliVerse

攻击者每天都在向 npm 和 PyPI 投放恶意包，AI Agent 的 Skill 市场也成了新的投放渠道。安全社区已知的信息分散在漏洞库、厂商博客和新闻网站里，而新版本发布的速度远远超过人工审查的速度。

MaliVerse 同时解决这两半问题：

- 🗂️ **已被报告的，全部汇总在一处。** OSV、GitHub Advisories、Snyk、Aikido、Socket 以及二十多个研究博客各自只看到一部分。MaliVerse 把它们合并成**每个包一条记录**，列出受影响版本，并告诉你有多少个*相互独立*的来源一致认定。
- ⚡ **检测不等别人报告。** npm 和 PyPI 的新版本在发布一分钟内进入队列，由多个独立检测器并行扫描，其中包括我们自己的检测器 **PyGuard**（[USENIX Security 2026](#研究成果)）。
- 🤖 **守住 AI Agent 的供应链。** 自动下载 ClawHub、SkillsMP、SkillHub 和 skills.sh 上的 Skill，按内容去重，扫描数据外传、远程代码执行和提示词层面的滥用。
- 🛠️ **自行部署，运行时可调。** 一条 `docker compose up` 启动全部 11 个容器。LLM 服务商、模型、检测器和调度都在管理后台修改，约 30 秒生效，不用重新构建，也没有配置文件。

## 功能

### 汇集 30 个来源的威胁库

IntelliRadar 抓取权威数据库（OSV、GitHub Advisory、Snyk、Aikido、Socket、Phylum）和研究博客。LLM 从每篇文章中提取受影响的包和版本，提取出的包名必须符合对应仓库的命名规则，再按包合并——五家厂商报告的同一起攻击只会成为一条记录。支持按名称、生态、来源、置信度和日期检索。

![IntelliRadar 威胁库](Docs/images/screenshots/intelliradar.png)

### 每条威胁都有证据

威胁详情页列出受影响版本、包的恶意行为，以及每一个报告过它的来源，并附原文链接。置信度看的是**不同来源**的数量，而不是被转载了多少次：任一权威数据库收录即为*高*，两个及以上其他来源为*中*，只有一篇博客为*低*。

![包含受影响版本、来源和攻击描述的威胁详情](Docs/images/screenshots/threat-detail.png)

### npm 与 PyPI 实时检测

PkgMonitor 每分钟轮询 npm 和 PyPI 的发布源，写入持久化队列，所以长时间扫描期间发布的新版本也不会从源里滚走而被漏掉。每个版本下载后交给 PkgGuard，所有检测器并行运行，每个工具单独保存判定结果。

![npm 与 PyPI 新版本的实时检测](Docs/images/screenshots/pkgguard.png)

### 每个包一份报告

报告展示每个工具的判定，以及触发判定的文件、规则和代码。PyGuard 分层工作：AST 特征与拦截规则、LightGBM 模型、复核规则，以及一个可选的 LLM + RAG 分析器。分析器只读取带有证据的文件，因此最昂贵的那一层只处理 2–3% 的包。

![包含各工具判定的包检测报告](Docs/images/screenshots/pkgguard-detail.png)

### AI Agent Skill 安全扫描

SkillMonitor 从 **ClawHub、SkillsMP、SkillHub 和 skills.sh** 采集 Skill。每个 Skill 按内容计算指纹：换了名字重新发布、或者同时出现在多个市场的相同 Skill 只存一份、只扫一次，同时每个上架记录各自保留。SkillGuard 用静态规则和 Cisco 的离线 skill-scanner 扫描，对用户上传的 Skill 还会运行基于 Agent 的深度审查。

| Skill 列表 | Skill 报告 |
|---|---|
| ![已扫描的 Agent Skill](Docs/images/screenshots/skillguard.png) | ![Skill 检测报告](Docs/images/screenshots/skillguard-detail.png) |

### 整个市场一目了然

ClawHub 页面展示整个市场的扫描覆盖率、恶意 Skill 占比、风险分数分布，以及被标记 Skill 最多的作者。

![ClawHub 市场的扫描覆盖与结果](Docs/images/screenshots/clawhub.png)

### 统计、漏洞与报告

统计页按生态、来源、置信度和扫描器拆解每个引擎的数据。来自 OSV 和 Snyk 的公开 CVE 漏洞单独成库——有漏洞的包不等于恶意包，两者从不混在一起。内置编辑器可以在同一站点发布威胁分析文章。

| 统计 | 漏洞库 |
|---|---|
| ![统计面板](Docs/images/screenshots/statistics.png) | ![漏洞库](Docs/images/screenshots/vulnerabilities.png) |

### 上传检测，按你的方式运行

登录用户可以上传包或 Skill，得到同样完整的报告，受每个用户的配额限制。管理员在 `/admin/config` 管理用户和配额、LLM 服务商和密钥（全局共用或按流水线单独设置）、模型、每条流水线运行哪些检测器、调度、价格和日志保留期。每次 LLM 调用的 token 用量和费用都会记录。

## 工作原理

![MaliVerse 架构](Docs/images/maliverse-architecture.png)

每个组件运行在独立容器中，共用一个 MongoDB 数据库。采集器写入 MongoDB 并调用无状态的检测 API，后端把结果提供给前端。采集与检测解耦，扫描器再慢也不会让采集器漏掉新版本。

| 模块 | 端口 | 作用 |
|---|---|---|
| `Frontend/` | 443 | React 18 + Ant Design 前端，由 Nginx 提供服务并代理 `/api` |
| `Backend/` | 20001 | FastAPI 网关：认证（JWT、Google 登录）、查询、管理与配置接口、统计缓存 |
| `IntelliRadar/` | — | 情报爬虫、LLM 提取、威胁合并、OSV / Snyk 漏洞库 |
| `PkgMonitor/` | — | npm / PyPI 发布源发现、处理队列、归档保留 |
| `PkgGuard/` | 8001 | 无状态包检测 API，并行运行所有启用的工具 |
| `SkillMonitor/` | — | 四个市场的 Skill 采集器、按内容寻址的归档、检测 worker |
| `SkillGuard/` | 8004 | 无状态 Skill 检测 API，worker 池可强制终止（每次扫描有时间和内存上限） |
| `UserDetect/` | 8003 | 用户上传与配额 |
| `LLMService/` | 8002 | 独立的 LLM API |
| `Database/` | 27017 | MongoDB 7.0 |

### 检测工具

每个工具返回 `0` 良性、`1` 恶意、`2` 超时或 `3` 出错，都可以在管理后台按流水线单独开关。

| 引擎 | 工具 | 方法 |
|---|---|---|
| PkgGuard | `pyguard` | AST 特征 → 拦截规则 → LightGBM → 复核规则，可选 LLM + RAG 分析器（npm、PyPI） |
| PkgGuard | `guarddog` | Datadog GuardDog 启发式规则（npm、PyPI） |
| PkgGuard | `bandit4mal` | 针对恶意代码改造的 Bandit（PyPI） |
| PkgGuard | `pypiwarehouse` | PyPI 官方恶意代码检查的 YARA 规则（PyPI） |
| PkgGuard | `ossgadget` | Microsoft OSSGadget 后门检测（默认关闭，较慢） |
| SkillGuard | `skill_security_scan` | 覆盖 Skill 所有文件的静态与启发式规则 |
| SkillGuard | `cisco_skill_scanner` | [Cisco AI Defense skill-scanner](https://github.com/cisco-ai-defense/skill-scanner)，静态模式，完全离线 |
| SkillGuard | `skillguard_scan` | 基于 Agent 的深度审查（Claude Agent SDK），仅用于用户上传 |
| SkillGuard | `clawdex` | 外部 Clawdex API |

### 情报来源

- **权威数据库：** OSV（ossf/malicious-packages）、GitHub Advisory、Snyk、Aikido、Socket.dev、Phylum。
- **研究博客与新闻：** AdversaAI、Backslash、BleepingComputer、Checkmarx、Check Point、CyberSecurityNews、Datadog、Datadog Security Labs、Fortinet、Invariant Labs、JFrog、Koi Security、Medium、奇安信、ReversingLabs、RH-ISAC、SecurityAffairs、Sonatype、The Hacker News、TuxCare、悬镜安全（XMirror）。

每个爬虫就是 `IntelliRadar/crawler/sources/` 下的一个文件——最容易上手贡献的地方。

## 快速开始

**需要：** Docker 及 Compose v2、8 GB 以上内存、起步 50 GB 可用磁盘，以及 OpenAI 或兼容 OpenAI 接口的 API 密钥（没有密钥平台也能运行，但依赖 LLM 的分析会报错）。

```bash
git clone https://github.com/lxyeternal/MaliVerse.git
cd MaliVerse
cp .env.example .env          # 设置 SECRET_KEY（openssl rand -hex 32）和 ADMIN_EMAILS
docker compose up -d --build
docker compose ps             # 所有 MaliVerse-* 容器都应处于运行状态
```

首次构建较慢：镜像里包含 Chrome、.NET（OSSGadget 需要）、Node 和 YARA。新部署从空数据库开始，采集会自动启动，前几个小时内界面逐渐填满数据。

| `.env` 变量 | 用途 |
|---|---|
| `SECRET_KEY` | JWT 签名密钥。**绝不要使用默认值部署。** |
| `ADMIN_EMAILS` | 逗号分隔的邮箱，注册后成为管理员 |
| `CORS_ORIGINS`、`PRODUCTION_ORIGIN` | 如果通过域名访问前端，填你的公网地址 |

**然后：**

1. 打开 `https://<你的主机>/register`，用 `ADMIN_EMAILS` 中的邮箱注册，再执行 `docker compose restart backend`（管理员在启动时授予）。
2. 登录后打开 **`/admin/config`**：添加 LLM 服务商和密钥，为每条流水线选择模型和检测器，可选填 GitHub token（提高下载 Skill 时的 API 限额）。

这些设置保存在 MongoDB 的 `settings` 集合中，约 30 秒生效。默认值见 `Backend/api/config_defaults.py`。

## 开发

代码在宿主机上修改、在容器中运行，因此**修改代码后必须重新构建对应服务才会生效**：

```bash
docker compose up -d --build pkgguard          # 重新构建单个服务
docker compose logs -f pkgguard                # 查看日志
docker exec -it MaliVerse-PkgGuard bash        # 进入容器
```

```
MaliVerse/
├── Backend/        FastAPI 网关
├── Frontend/       React 前端 + Nginx
├── IntelliRadar/   情报爬虫、LLM 分析、合并、漏洞库
├── PkgMonitor/     npm / PyPI 监控与归档保留
├── PkgGuard/       包检测 API 与工具（tools/pkg_detector、guarddog 等）
├── SkillMonitor/   Skill 采集器、内容归档、检测 worker
├── SkillGuard/     Skill 检测 API 与工具
├── UserDetect/     用户上传服务
├── LLMService/     独立 LLM API
├── Database/       MongoDB 初始化、备份与同步工具
├── Docs/           架构、API、数据库结构、检测器评估笔记
└── docker-compose.yml
```

| 文档 | 内容 |
|---|---|
| [Docs/ARCHITECTURE.md](Docs/ARCHITECTURE.md) | 服务、数据流、内部 API |
| [Docs/API.md](Docs/API.md) | 公开 REST API |
| [Docs/DATABASE.md](Docs/DATABASE.md) | MongoDB 集合 |
| [Docs/DETECTOR_EVOLUTION_LOOP.md](Docs/DETECTOR_EVOLUTION_LOOP.md) | 如何以 OSV 为基准衡量检测器的召回率与误报 |
| [Changelogs/CHANGELOG.md](Changelogs/CHANGELOG.md) | 变更历史 |

## 研究成果

MaliVerse 是一系列恶意包同行评审研究的工程落地。如果你使用了本平台、它的数据或检测器，请引用相应论文。

| 会议 | 论文 |
|---|---|
| **USENIX Security 2026** | [Cutting the Gordian Knot: Detecting Malicious PyPI Packages via a Knowledge-Mining Framework](https://www.alphaxiv.org/abs/2601.16463) —— *PyGuard* |
| **ICSE 2026** | [IntelliRadar: A Comprehensive Platform to Pinpoint Malicious Packages from Cyber Intelligence](https://www.alphaxiv.org/abs/2409.15049) |
| **WWW 2026** | [Bridging Expert Reasoning and LLM Detection: A Knowledge-Driven Framework for Malicious Packages](https://www.alphaxiv.org/abs/2601.16458) |
| **FSE 2025** | [Automated Environment Extraction for Malicious Package Validation: Leveraging Threat Intelligence](https://dl.acm.org/doi/pdf/10.1145/3696630.3730568) |
| **ICECCS 2025** | [Evolaris: A Roadmap to Self-evolving Software Intelligence Management](https://www.alphaxiv.org/abs/2510.04689) |
| **ASE 2023** | [An Empirical Study of Malicious Code in PyPI Ecosystem](https://www.alphaxiv.org/abs/2309.11021) |

BibTeX 见[英文版 README](README.md#research)。

## 负责任地使用

MaliVerse 会下载并保存**真实的恶意软件**用于分析。

- 请在隔离的主机上运行，检测容器不要接入存有敏感数据的网络。
- 绝不要安装、导入或运行 `Packages/` 下的任何内容。
- 仓库中部分知识库文件（`PkgGuard/rag/`、`SkillGuard/tools/skillguard/KnowledgeStore/`）引用了真实恶意包的代码，包括攻击者自己的 token 和 URL，作为研究数据保留。

## 参与贡献

欢迎提交 Issue 和 Pull Request。最有价值的贡献：

- **新的情报源**——`IntelliRadar/crawler/sources/` 下的一个文件。
- **新的检测器**——在 `PkgGuard/detect/` 或 `SkillGuard/detection/` 中加一个工具封装，再在管理后台按流水线开启。
- **误报与漏报**——提交 Issue 并附上包名和版本，它们会直接进入检测器评估流程。

如果 MaliVerse 对你有帮助，点一个 ⭐ 能让更多人看到它。

## 致谢

MaliVerse 基于 [GuardDog](https://github.com/DataDog/guarddog)、[Bandit4Mal](https://github.com/lyvd/bandit4mal)、[OSSGadget](https://github.com/microsoft/OSSGadget)、[Cisco AI Defense skill-scanner](https://github.com/cisco-ai-defense/skill-scanner)、[skill-security-scan](SkillGuard/tools/skill-security-scan/) 和 [OSV malicious-packages](https://github.com/ossf/malicious-packages) 构建，它们各自的许可证保留在对应目录中。

## 许可证

MaliVerse 采用 [PolyForm Noncommercial License 1.0.0](LICENSE) 发布：个人使用、学术研究、教学和非营利机构均可免费使用和修改，**不允许商业使用**。如需商业授权，请[提交 Issue](https://github.com/lxyeternal/MaliVerse/issues) 联系我们。

仓库中自带的第三方工具保留各自的许可证，见各工具目录下的 LICENSE 文件。
