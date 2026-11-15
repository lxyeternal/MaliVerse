<p align="center">
  <img src="Docs/images/logo.svg" width="128" height="128" alt="MaliVerse logo">
</p>

<h1 align="center">MaliVerse</h1>

<p align="center">
  知识驱动的软件供应链安全平台：恶意包威胁情报库、npm / PyPI 实时恶意包检测、AI Agent Skill 安全扫描，一套可自行部署的系统全部包含。
</p>

<p align="center">
  <a href="README.md">English</a> · <b>简体中文</b>
</p>

<p align="center">
  <a href="https://www.maliverse.org">在线平台</a> ·
  <a href="#功能">功能</a> ·
  <a href="#工作原理">工作原理</a> ·
  <a href="#快速开始">快速开始</a> ·
  <a href="Docs/ARCHITECTURE.md">架构文档</a> ·
  <a href="Docs/API.md">API</a>
</p>

![MaliVerse 一览：首页、威胁库、威胁详情、漏洞库、包检测、Skill 检测、ClawHub、统计与报告](Docs/images/tour.gif)

攻击者每天都在向 npm 和 PyPI 投放恶意包，AI Agent 的 Skill 市场也成了新的投毒渠道。关于这些攻击的信息散落在各家厂商的博客、安全公告和数据库里，而新版本发布的速度远超人工审查的速度。MaliVerse 从两头解决这个问题：把已经被报告过的恶意包汇总成一个去重后的数据库；同时在每个新版本发布时立即扫描，找出还没有人报告过的那些。

公开部署在 **[maliverse.org](https://www.maliverse.org)** 的实例目前收录约 **25.5 万个恶意包**，覆盖 **13 个生态**，来自 **30 个情报源**，另有 **6.2 万条漏洞公告**，并已扫描 **5.5 万多个 ClawHub Skill**。

## 为什么用 MaliVerse

- **"这个包是不是已知恶意包？"只需查一个地方。** OSV、GitHub Advisory、Snyk、Aikido、Socket 以及二十多个安全研究博客各自只掌握一部分信息。MaliVerse 把它们合并为每个包一条记录，列出受影响的版本，并标明有几个独立来源证实。
- **检测不必等别人报告。** npm 和 PyPI 的新版本在发布几分钟内就会被下载，并交给多个独立的检测器扫描。ClawHub 和 SkillsMP 上的 Skill 也一样。
- **自行部署，运行中即可调整配置。** 所有服务都以 Docker 运行在你自己的机器上。LLM 提供方、模型、检测工具和调度周期都在管理后台修改，约 30 秒生效，无需重新构建。

## 功能

### 汇总 30 个来源的威胁库

IntelliRadar 抓取权威数据库（OSV、GitHub Advisory、Snyk、Aikido、Socket、Phylum）和安全研究博客，由 LLM 从每篇文章中提取受影响的包名和版本。记录按包合并、按 OSV ID 去重，五家厂商报告的同一起投毒事件最终只是一条记录。可以按名称、生态、来源、可信度和日期搜索筛选。

![IntelliRadar 威胁库](Docs/images/screenshots/intelliradar.png)

### 每条威胁都附带证据

威胁详情页列出受影响版本、包的恶意行为，以及报告过它的每个来源和原文链接。可信度取决于有几个**不同的**来源证实：只要有权威数据库收录即为高；有两个及以上其他来源为中；仅有一篇博客为低。

![威胁详情：受影响版本、来源与攻击描述](Docs/images/screenshots/threat-detail.png)

### 漏洞单独存放

来自 OSV 和 Snyk 的公开 CVE 漏洞公告有独立的数据库。有漏洞的包不等于恶意包，两者不会混在一起。

![漏洞库](Docs/images/screenshots/vulnerabilities.png)

### npm 与 PyPI 实时检测

PkgMonitor 每分钟轮询一次 npm 和 PyPI 的发布订阅，把新版本放入队列，因此即使一轮扫描耗时较长，期间发布的包也不会因滚出订阅窗口而被漏掉。每个新版本都会被下载并交给 PkgGuard，所有检测器并行运行。

![npm 与 PyPI 新版本的实时检测结果](Docs/images/screenshots/pkgguard.png)

### 每个包都有检测报告

包检测报告展示每个工具的结论，以及触发结论的文件和代码。主检测器 `pyguard` 分三层：静态 AST 特征与拦截规则、LightGBM 模型、LLM + RAG 分析器。只有被静态层标记的 2–3% 的包才会进入 LLM，且分析器只读取带有证据的文件，所以单个包的成本很低。

![包检测报告：各工具的检测结论](Docs/images/screenshots/pkgguard-detail.png)

### AI Agent Skill 安全扫描

SkillMonitor 从 ClawHub 和 SkillsMP 两个市场采集 Skill，既有增量采集也有每周一次的全量扫描。SkillGuard 用静态规则、LLM 分类器和基于 Agent 的深度扫描逐一检查，每个 Skill 都会得到风险评分和一份报告，指出可疑的文件和指令。

| Skill 列表 | Skill 检测报告 |
|---|---|
| ![已扫描的 Skill](Docs/images/screenshots/skillguard.png) | ![Skill 检测报告](Docs/images/screenshots/skillguard-detail.png) |

### 整个市场一目了然

ClawHub 页面展示整个市场的扫描进度、恶意 Skill 占比、风险评分分布，以及被标记 Skill 最多的作者。

![ClawHub 市场的扫描覆盖率与结果](Docs/images/screenshots/clawhub.png)

### 统计与报告

统计面板按可信度、生态和来源拆分威胁库数据。内置编辑器可以在同一站点发布威胁分析和研究文章。

| 统计面板 | 报告与文章 |
|---|---|
| ![统计面板](Docs/images/screenshots/statistics.png) | ![报告与文章](Docs/images/screenshots/reports.png) |

### 上传自己的包

登录用户可以上传包或 Skill，获得同样完整的检测报告。上传次数受管理员为每个用户设置的配额限制。

### 用管理后台代替配置文件

用户与配额、LLM 提供方和密钥（可全局共享，也可按流水线单独设置）、模型、每条流水线启用哪些检测工具、调度周期、价格和日志保留期，全部存放在数据库中，在 `/admin/config` 修改。每次 LLM 调用的 token 用量和费用都会记录，并按服务展示。

## 工作原理

![MaliVerse 架构](Docs/images/maliverse-architecture.png)

每个组件运行在独立的 Docker 容器中，共用一个 MongoDB 数据库。数据单向流动：采集服务写入 MongoDB，调用无状态的检测 API 并保存结论，后端再把结果提供给前端。

| 模块 | 容器 | 端口 | 作用 |
|---|---|---|---|
| `Frontend/` | MaliVerse-Frontend | 443 | React 18 + Ant Design 前端，由 Nginx 提供服务并代理 `/api` |
| `Backend/` | MaliVerse-Backend | 20001 | FastAPI 网关：认证（JWT、Google 登录）、查询、管理与配置 API |
| `IntelliRadar/` | MaliVerse-IntelliRadar | — | 情报爬虫、LLM 提取、威胁合并，以及 OSV / Snyk 漏洞采集 |
| `PkgMonitor/` | MaliVerse-PkgMonitor | — | npm / PyPI 订阅发现、下载队列、压缩包保留策略 |
| `PkgGuard/` | MaliVerse-PkgGuard | 8001 | 无状态的包检测 API，所有工具并行运行 |
| `SkillMonitor/` | MaliVerse-SkillMonitor | — | ClawHub / SkillsMP 采集 |
| `SkillGuard/` | MaliVerse-SkillGuard | 8004 | 无状态的 Skill 检测 API |
| `UserDetect/` | MaliVerse-UserDetect | 8003 | 用户上传与配额 |
| `LLMService/` | MaliVerse-LLMService | 8002 | 独立的 LLM API（已构建，目前未使用） |
| `Database/` | MaliVerse-Database | 27017 | MongoDB 7.0（`intelliradar` 数据库） |
| — | MaliVerse-FlareSolverr | — | 通过 SkillsMP 前面的 Cloudflare 验证 |

### 检测工具

所有工具统一返回 `0` 良性、`1` 恶意、`2` 超时、`3` 错误，每个工具都可以在管理后台按流水线开关。

**PkgGuard（包）**

| 工具 | 方法 | 生态 |
|---|---|---|
| `pyguard` | AST 特征 → 拦截规则 → LightGBM，外加复查规则；被标记的包交给只读取证据文件的 LLM + RAG 分析器 | npm、PyPI |
| `guarddog` | Datadog GuardDog 启发式规则 | npm、PyPI |
| `bandit4mal` | 针对恶意代码改造的 Bandit | PyPI |
| `pypiwarehouse` | PyPI 恶意代码检查的 YARA 规则 | PyPI |
| `ossgadget` | 微软 OSSGadget 后门检测（较慢，默认关闭） | npm、PyPI |

**SkillGuard（Skill）**

| 工具 | 方法 |
|---|---|
| `skill_security_scan` | 针对 Skill 文件的静态与启发式规则 |
| `llm_guard` | 部署在 GPU 主机上的 LLM 分类器（可选） |
| `skillguard_scan` | 基于 Agent 的深度扫描（Claude Agent SDK），成本较高，仅用于用户上传 |
| `clawdex` | 外部 Clawdex API |

### 情报来源

- **权威数据库：** OSV（ossf/malicious-packages）、GitHub Advisory、Snyk、Aikido、Socket.dev、Phylum。
- **研究博客与新闻：** AdversaAI、Backslash、BleepingComputer、Checkmarx、Check Point、CyberSecurityNews、Datadog、Datadog Security Labs、Fortinet、Invariant Labs、JFrog、Koi Security、Medium、奇安信、ReversingLabs、RH-ISAC、SecurityAffairs、Sonatype、The Hacker News、TuxCare、悬镜（XMirror）。

每个爬虫是 `IntelliRadar/crawler/sources/` 下的一个文件。

## 快速开始

### 环境要求

- Docker 与 Docker Compose v2
- 8 GB 及以上内存（MongoDB、无头 Chrome 和各检测器会同时运行）
- 初始至少 50 GB 可用磁盘。下载的包会逐渐累积，过期的良性压缩包会被自动清理。
- 一个 LLM API Key：OpenAI 或任何兼容 OpenAI 的接口。没有的话平台也能运行，但依赖 LLM 的分析会返回错误。

### 1. 配置

```bash
git clone https://github.com/lxyeternal/MaliVerse.git
cd MaliVerse
cp .env.example .env
```

在 `.env` 中至少设置：

| 变量 | 用途 |
|---|---|
| `SECRET_KEY` | JWT 签名密钥，用 `openssl rand -hex 32` 生成。**切勿使用默认值部署。** |
| `ADMIN_EMAILS` | 注册后自动成为管理员的邮箱，逗号分隔 |
| `CORS_ORIGINS`、`PRODUCTION_ORIGIN` | 如果通过域名访问，填写你的公网地址 |

### 2. 启动

```bash
docker compose up -d --build
docker compose ps        # 所有 MaliVerse-* 容器都应处于运行状态
```

首次构建需要一些时间，镜像中包含 Chrome、.NET（OSSGadget 需要）、Node 和 YARA。新部署的数据库是空的，采集会自动开始，前几个小时内页面会逐渐充实。

### 3. 创建管理员账号

1. 打开 `https://<你的主机>/register`，用 `ADMIN_EMAILS` 中的某个邮箱注册。
2. 执行 `docker compose restart backend`。管理员权限在启动时授予，且只对已存在的账号生效。

### 4. 配置 LLM 与数据源

以管理员身份登录并打开 **`/admin/config`**：

- **Providers：** OpenAI Key，或兼容 OpenAI 接口的 base URL 与 Key。凭据也可以按平台（IntelliRadar、PkgGuard、SkillGuard、用户上传）分别设置，一个额度用完不会影响其他平台。
- **Models：** 每条流水线使用的模型。
- **Detection tools：** npm、PyPI 及各 Skill 流水线分别运行哪些工具。
- **Secrets：** 可选的 GitHub Token（提高下载 Skill 时的 API 限额）和 Aikido Cookie。
- **Endpoints：** `llm_guard` 的 GPU 扫描服务地址（可选）。

这些设置保存在 MongoDB 的 `settings` 集合中，约 30 秒生效。默认值见 `Backend/api/config_defaults.py`。

## 开发

代码在宿主机上修改、在容器中运行，因此**修改代码后必须重新构建对应服务才会生效**：

```bash
docker compose up -d --build pkgguard          # 重新构建单个服务
docker compose logs -f pkgguard                # 查看日志
docker exec -it MaliVerse-PkgGuard bash        # 进入容器
```

所有 Python 服务目录结构一致：代码在 `/app/<service>`，日志挂载自 `./Logs/<Service>`，下载的包挂载自 `./Packages/<Service>`。

```
MaliVerse/
├── Backend/        FastAPI 网关
├── Frontend/       React 前端 + Nginx
├── IntelliRadar/   情报爬虫、LLM 分析、合并、漏洞库
├── PkgMonitor/     npm / PyPI 监控与保留策略
├── PkgGuard/       包检测 API 与工具（tools/pkg_detector、guarddog 等）
├── SkillMonitor/   Skill 市场采集
├── SkillGuard/     Skill 检测 API 与工具
├── UserDetect/     用户上传服务
├── LLMService/     独立 LLM API（未使用）
├── Database/       MongoDB 初始化脚本与同步工具
├── Docs/           架构、API、数据库结构、检测器评估文档
└── docker-compose.yml
```

延伸阅读：

| 文档 | 内容 |
|---|---|
| [Docs/ARCHITECTURE.md](Docs/ARCHITECTURE.md) | 服务、数据流、内部 API |
| [Docs/API.md](Docs/API.md) | 公开 REST API |
| [Docs/DATABASE.md](Docs/DATABASE.md) | MongoDB 集合 |
| [Docs/DETECTOR_EVOLUTION_LOOP.md](Docs/DETECTOR_EVOLUTION_LOOP.md) | 如何以 OSV 为基准衡量检测器的召回率和误报 |
| [Changelogs/CHANGELOG.md](Changelogs/CHANGELOG.md) | 更新记录 |

## 安全使用须知

MaliVerse 会下载并保存**真实的恶意软件**用于分析。

- 请在隔离的主机上运行，检测容器不要接入存有敏感数据的网络。
- 切勿安装、导入或运行 `Packages/` 下的任何内容。
- 仓库中的部分知识库文件（`PkgGuard/rag/`、`SkillGuard/tools/skillguard/KnowledgeStore/`）引用了真实恶意包的代码，其中包括攻击者自己的 token 和 URL，作为研究数据保留。

## 第三方工具

MaliVerse 集成或基于以下项目：[GuardDog](https://github.com/DataDog/guarddog)、[Bandit4Mal](https://github.com/lyvd/bandit4mal)、[OSSGadget](https://github.com/microsoft/OSSGadget)、[skill-security-scan](SkillGuard/tools/skill-security-scan/) 和 [OSV malicious-packages](https://github.com/ossf/malicious-packages)。各自的许可证保留在其目录中。

## 参与贡献

欢迎提交 Issue 和 Pull Request。新的情报源尤其有价值：一个爬虫就是 `IntelliRadar/crawler/sources/` 下的一个文件。

## 许可证

将在公开发布前确定。
