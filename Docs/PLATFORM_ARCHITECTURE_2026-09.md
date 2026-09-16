# MaliVerse 平台架构全景梳理（2026-09-08）

> 基于对全部 10 个服务源码的逐文件阅读 + 线上 MongoDB 只读采样 + 宿主机进程核查。
> 目的：把"平台里到底有几个东西、各自是谁、数据长什么样、哪些定时任务在跑、Agent 怎么设计"一次讲清。
> 旧文档 `ARCHITECTURE.md` / `DATABASE.md`（8 月）仍可参考，但缺 vuln 流水线、线上真实配置值和大量不一致点，以本文为准。

---

## 1. 平台到底是几个东西

从**产品视角**看，MaliVerse 是 **4 个平台 + 1 个门户**的集成：

| # | 平台（产品名） | 干什么 | 由哪些服务组成 | 主数据集合 | 前端页面 |
|---|---|---|---|---|---|
| A | **IntelliRadar 恶意组件开源情报平台** | 从 27 个安全博客/厂商/数据库爬"哪个包是恶意的"，LLM 抽取实体后合并成结构化威胁情报 | `IntelliRadar` 容器（调度进程） | `intelliradar_links/content/analysis/threat/tasks` | `/database` `/threats/:id` `/search` `/statistics` |
| A' | **漏洞情报库（Vulnerability Feed）** | OSV 全量镜像 + Snyk 补充，是"漏洞"而非"恶意"，独立流水线 | 同一个 `IntelliRadar` 容器里的独立线程 | `vuln_advisories`、`vuln_tasks` | `/vulnerabilities` |
| B | **PkgGuard 恶意包检测平台**（代号 pyguard） | 实时监控 PyPI/npm 新发布和更新的包，下载后跑 5 个检测工具（含 LLM+RAG） | `PkgMonitor`（采集+调度+落库）→ `PkgGuard`（无状态检测 API :8001） | `pyguard_threats/details/tasks` | `/pyguard` `/pyguard/:name/:version` `/admin`（人工复核） |
| C | **SkillGuard 恶意 Skill 检测平台** | 采集 ClawHub / SkillsMP 上的 AI Agent Skill，跑 4 个检测工具（含 Claude Agent SDK 分析器） | `SkillMonitor`（采集+调度+落库）→ `SkillGuard`（无状态检测 API :8004）+ `FlareSolverr` 旁路 + 外部 GPU 扫描服务 | `skillguard_threats/details/tasks` | `/skillguard` `/skillguard/:sgId` `/clawhub` |
| D | **UserDetect 用户自助检测** | 登录用户上传包/skill，按配额调 B 或 C 的检测 API | `UserDetect` :8003（被 Backend 代理） | `userdetect_uploads/details` | `/userdetect` `/account` |
| 门户 | **Backend + Frontend** | 统一 API 网关（JWT/Google 登录、配额、管理后台、配置控制面、博客 CMS） | `Backend` :20001、`Frontend` nginx :443 | `users/login_history/articles/settings/llm_usage` | `/admin/*` `/reports` `/login` |

`LLMService` :8002 是**第 11 个容器但是孤儿**：镜像会构建、容器会启动、健康检查会跑，但全仓库没有任何代码向它发请求（详见 §10）。

### 1.1 容器与角色一览

| 容器 | 类型 | 端口(宿主→容器) | 是否有状态 | 启动命令/入口 |
|---|---|---|---|---|
| MaliVerse-Database | mongo 7.0 | 27017 | 唯一数据库 `intelliradar` | — |
| MaliVerse-Database-Init | 一次性 | — | 首次启动 mongorestore `Database/backups/` 后退出 | `init-db.sh` |
| MaliVerse-Backend | FastAPI | 20001→8000 | 读写几乎所有集合 | `Backend/api/main.py` |
| MaliVerse-Frontend | nginx+React SPA | 443→80 | 无 | `nginx.conf` 把 `/api/*` 反代到 backend:8000 |
| MaliVerse-IntelliRadar | 调度进程 | — | 写 intelliradar_* / vuln_* | `python3 main.py schedule` |
| MaliVerse-PkgMonitor | 调度进程 | — | 写 pyguard_* | `start_monitoring.py`（4 线程） |
| MaliVerse-PkgGuard | FastAPI | 8001 | **无状态，不写库** | `api_server.py` `/detect` |
| MaliVerse-SkillMonitor | 调度进程 | — | 写 skillguard_* | `start_monitoring.py` + `start_fullscan.py` |
| MaliVerse-SkillGuard | FastAPI | 8004 | **无状态，不写库**（但写 reports/ 文件） | `api_server.py` `/detect` |
| MaliVerse-UserDetect | FastAPI | 8003 | 写 userdetect_* | `api_server.py` |
| MaliVerse-FlareSolverr | 旁路 | 内网 8191 | 无 | 解 skillsmp.com 的 Cloudflare JS 挑战 |
| MaliVerse-LLMService | FastAPI | 8002 | 无 | **孤儿，无人调用** |

### 1.2 调用拓扑

```
浏览器 ──HTTPS(Cloudflare Tunnel / 公网 NAT)──▶ Frontend nginx :443
                                                    │ /api/*
                                                    ▼
                                             Backend :8000 ──▶ MongoDB (读所有集合；写 users/settings/articles/pyguard_details.verification)
                                                    │ /api/userdetect/* (多部分上传透传 + 配额)
                                                    ▼
                                             UserDetect :8003 ──▶ MongoDB (userdetect_*)
                                              │            │
                              package_manager=pypi/npm     package_manager=skill
                                              ▼            ▼
                                       PkgGuard :8001   SkillGuard :8004 ──▶ GPU 扫描服务(llm_guard, Tailscale IP)
                                              ▲            ▲             ──▶ clawdex.koi.security
                                              │            │             ──▶ Claude relay (skillguard_scan Agent)
                                       PkgMonitor      SkillMonitor ──▶ FlareSolverr ──▶ skillsmp.com
                                       (RSS: pypi/npm)  (clawhub.ai API)
                                              │            │
                                              └──写库──────┴──▶ MongoDB (pyguard_* / skillguard_*)

IntelliRadar ──▶ 27 个情报源 (requests/Selenium) ──▶ LLM(relay) ──▶ MongoDB (intelliradar_*)
             └─ vuln-osv 线程 ──▶ OSV all.zip ×10 生态 + Snyk ──▶ MongoDB (vuln_*)

所有 LLM 调用 ──▶ 中转站 https://api.umodelverse.ai/v1 (provider=custom) 或官方 OpenAI；凭据来自 settings.secrets
```

**关键设计原则**：检测 API（PkgGuard/SkillGuard）是无状态的"函数"，**谁调用谁落库**。所以 `pyguard_*` 由 PkgMonitor 写、`skillguard_*` 由 SkillMonitor 写、`userdetect_*` 由 UserDetect 写。文件通过共享挂载 `./Packages` 在容器间传递，各调用方把自己容器内的路径改写成检测容器内的路径（如 `/app/pkgmonitor/packages/...` → `/app/pkgguard/packages/PkgMonitor/...`）。

---

## 2. 数据库设计（`intelliradar` 库，20 个集合，线上实测）

### 2.1 集合总表

| 集合 | 写入者 | 读取者 | 条数 | 大小 | 主键/去重键 |
|---|---|---|---|---|---|
| `intelliradar_links` | IntelliRadar | Backend(统计) | 112k | 86MB | `url` 唯一；`timestamp` 贯穿三张表 |
| `intelliradar_content` | IntelliRadar | — | 9.9k | 67MB | `timestamp` 唯一 |
| `intelliradar_analysis` | IntelliRadar | IntelliRadar merger, PkgMonitor OSV 清理 | 771k | 490MB | `(timestamp, step)` |
| `intelliradar_threat` | IntelliRadar merger / collector | Backend `/api/threats` | 258k | 372MB | `id` 唯一；upsert 键 `(package_name, package_manager)` |
| `intelliradar_tasks` | IntelliRadar | Backend 流水线监控 | 9k | 54MB | `task_id` |
| `vuln_advisories` | IntelliRadar vuln 线程 | Backend `/api/vuln` | 53.5k | 166MB | `vuln_id` 唯一 |
| `vuln_tasks` | IntelliRadar vuln 线程 | Backend | 6 | — | `task_id` |
| `pyguard_threats` | PkgMonitor（含 rescan/osv_retention 回写） | Backend, PkgMonitor 去重 | 422k | 474MB | `(package_name, version, package_manager)` 唯一；`id` 唯一 |
| `pyguard_details` | PkgMonitor；Backend 写 verification 字段 | Backend | 1.79M | **24GB** | `(package_name, version, tool_name)`；`id` 指向 threats.id |
| `pyguard_tasks` | PkgMonitor | Backend | 18.6k | 285MB | `metadata.task_id`（顶层 task_id 不存在） |
| `skillguard_threats` | SkillMonitor | Backend | 1.27M | 2GB | `(id, updated_at_version)` 唯一；`sg_id` 唯一 |
| `skillguard_details` | SkillMonitor | Backend | 2.07M | **11GB** | `(sg_id, tool_name)`；`(id, updated_at_version)` |
| `skillguard_tasks` | SkillMonitor | Backend | 8.3k | 100MB | `metadata.task_id` |
| `userdetect_uploads` | UserDetect | Backend 代理 | 23 | — | `upload_id` 唯一；`file_hash` 去重 |
| `userdetect_details` | UserDetect | Backend 代理 | 89 | — | `upload_id` |
| `users` | Backend | 所有需要鉴权的路由 | 13 | — | `username`/`email`/`google_id` 唯一 |
| `login_history` | Backend | Backend admin | 124 | — | — |
| `articles` | Backend | Backend | 1 | — | `slug` 唯一 |
| `settings` | Backend seed + admin UI | **所有服务** 的 `runtime_config.py`（30s TTL 缓存） | 8 | — | `key`（每个 section 一个文档） |
| `llm_usage` | 所有走 `utils/llm_client.py` 的服务 | Backend Cost tab | 2.5M | 487MB | **仅 _id 索引** |

### 2.2 ID 规范与通用约定

- 业务 ID：`IR-YYYYMMDD-<pm>-<hex16>`（威胁情报）、`PG-YYYYMMDD-<pm>-<hex8>`（包）、`SG-YYYYMMDD-<hex8>`（skill）、`UD-YYYYMMDD-<pm>-<hex8>`（用户上传）。
- 任务 ID：`task_` / `pypi-release_` / `pypi-update_` / `npm-update_` / `skillguard_` / `vuln_` + `YYYYMMDD_HHMMSS_<hex6>`。
- **工具结果码**：`0=benign, 1=malicious, 2=timeout, 3=error`。三套检测集合的 `detection_results.{tool}` 和 `*_details.result` 都用它。
- **聚合规则（三条流水线一致）**：任一工具=1 → `malicious`；否则任一=3 → `error`；否则任一=2 → `timeout`；否则 `benign`。`risk_score = round(malicious_tool_count / total_tool_count × 100)`，**是命中工具占比，不是语义风险分**。
- 时间字段类型不统一：`*_tasks.start_time/end_time`、`llm_usage.ts`、`users.*` 是 BSON date；`pyguard_*/skillguard_*/intelliradar_threat.metadata.*/vuln_advisories.*` 的绝大多数时间是 **ISO 字符串**。

### 2.3 各集合字段要点

**IntelliRadar 三段式**（`timestamp` 是贯穿主键）
- `intelliradar_links`：`timestamp, source, url, post_date, collected_at, status(pending|processed), has_content, has_analysis, structured_data(仅 aikido)`。source 分布：aikido 51k、github 41k、snykdb 9.3k，其余博客类几百条。OSV **不经过** links/content，直接写 analysis。
- `intelliradar_content`：`timestamp, source, url, content(纯文本 ~9KB), post_date, extracted_at`。只有博客/新闻类源有正文。
- `intelliradar_analysis`：`timestamp, source, url, step(verify|extract|relation|error), result{...}, created_at`。**merger 只消费 `step="verify"`**（767k 条，其中 osv 632k）。`result` 的键是自然语言（`Package Name`, `Package Manager`, `Package Version`, `Attack Method`, `Discoverer`, `Indicators of Compromise`...），按 source 略有差异。
- `intelliradar_threat`：`id, package_name, package_manager, package_versions[], version_ranges[{introduced,last_affected}], repository_url[], credit{sources[{discoverer,data_source,discovery_date,source_link}]}, references[{url,type}], threat_info{attack_methods,attack_vectors,targets}, patch_info{fix_method}, indicators_of_compromise[], metadata{created_at,last_updated,data_quality_score,confidence_level}, source_collected, source_code{versions{ver:path}}`。confidence：high 219k / low 23k / medium 16k。package_manager **未归一化**（npm 228k、pypi 15k、unknown 6k、同时存在 pip/pypi、Go/go、rubygem/rubygems/RubyGems、`"['npm', 'pypi']"`）。
- `intelliradar_tasks`：`task_id, task_type(scheduled|manual), trigger_source, start/end_time, status(running|completed|failed), source_results[{source,status,links_discovered,content_saved,duration}], merger_result{merged_count,confidence_stats}, collector_result, download_logs[]`。

**漏洞库**
- `vuln_advisories`：OSV 原生 schema 直存：`vuln_id, osv_id|snyk_id, aliases[], summary, details, ecosystems[], package_names[], affected[{name,ecosystem,purl,ranges[{type,events[]}],versions[]}], severity[{type:CVSS_V3|V4,score}], references[], published, modified, withdrawn, source(osv 49k|snyk 4.4k)`。**snyk 的 `published/modified` 是 `"3 Sept 2026"` 这种人类可读串**，无法与 OSV 混排。
- `vuln_tasks`：每次采集一条，`osv{by_ecosystem[]}`、`snyk{by_slug[]}`、`total_new_vulns`。

**PkgGuard / PkgMonitor**
- `pyguard_threats`：`id, package_name, version, package_manager(pypi 261k|npm 160k), download_link, author, description, publish_time, local_path, unzip_path, detection_flag(malicious 263k|benign 156k|timeout 2.2k|error 260), detection_source(monitor_update|monitor_release), detection_results{tool:code}, execution_times{}, *_tool_count, risk_score, retention_state/retention_reason(OSV 清理回写), unzip_deleted, sample_deleted`。
- `pyguard_details`：每包×每工具一行：`id, package_name, version, package_manager, tool_name, result, report(原始文本), detection_time, metadata{execution_time}, verification_status(pending|confirmed|false_positive|false_negative), verified_by/at, verification_note, actual_label`。**24GB 的主因**：bandit4mal 平均 233KB/条（最大 10.6MB）、ossgadget 平均 86KB（含 ANSI 颜色码）。
- `pyguard_tasks`：`task_type(pypi-release|npm-update|pypi-update), status(started|success|error|failed), metadata{task_id, start_time, end_time, total/success/failed/skipped_packages, tool_statistics{tool:{malicious_count,benign_count,...}}, package_results[≤500], errors[≤200]}`。`$push+$slice` 限界是 9 月刚修的（曾撑到 23MB 超 BSON 上限）。

**SkillGuard / SkillMonitor**（**没有独立的 skills 元数据表**，采集到的 skill 直接以"威胁记录"形态进 `skillguard_threats`，附带下载/检测状态字段）
- `skillguard_threats`：`sg_id, id(clawhub-<owner>-<slug> 或 skillsmp 的 <owner>-<repo>-...-skill-md), updated_at_version(**字符串**：ClawHub=semver，SkillsMP=epoch 秒), name, author, description, github_url, path, branch, stars, forks, file_count, total_size, platform(SkillsMP 1.15M|ClawHub 113k|其余厂商名), category, download_status(completed|failed), local_path, detection_status(completed|skipped|pending|running|failed), detection_flag(benign 752k|malicious 362k|download_failed 73k|timeout 58k|error), detection_results{skill_security_scan,llm_guard,clawdex,skillguard_scan}, risk_score, discovered_at, detected_at, downloads/installs/version_history(仅 ClawHub)`。
- `skillguard_details`：`sg_id, id, updated_at_version, tool_name, result, report, execution_time, detection_time, verification_*`。11GB 主因：llm_guard 平均 58KB、skill_security_scan 平均 29KB（最大 11MB）。
- `skillguard_tasks`：结构与 pyguard_tasks 同构，`task_type` 全部 `skill_monitor`，**metadata 里没有 platform/pipeline 字段**，无法区分 clawhub / skillsmp_inc / skillsmp_full。

**UserDetect / 门户**
- `userdetect_uploads`：`upload_id, user_id, username, original_filename, file_type, file_size, file_hash(sha256), package_name, package_version, package_manager(pypi|npm|skill), compressed_path, unzip_path, status(pending→processing→completed|failed), detection_flag, detection_results, risk_score, *_tool_count, is_duplicate, original_upload_id, uploaded_at, completed_at`。同 hash+同 pm 的再次上传直接复制结果（`is_duplicate=true`），不重新检测。
- `userdetect_details`：`upload_id, file_hash, tool_name, result, report, execution_time`。**与 pyguard_*/skillguard_* 无任何外键**，是结果快照。
- `users`：`username(=email 小写), email, full_name, hashed_password(Google 账号为空串), is_active, role(user|admin), view_limit(500), detection_quota(10), auth_provider(local|google|both), google_id, avatar_url, created_at, last_login`。
- `settings`：`{key, value, updated_at, updated_by}`，8 个 section（见 §3）。
- `llm_usage`：`service, tool(来自 LLM_TOOL 环境变量), provider, model, prompt_tokens, completion_tokens, cached_tokens, total_tokens, ts`。无 cost 字段，成本由 Backend 按 `settings.pricing` 事后计算。

### 2.4 跨集合关系

```
intelliradar_links.timestamp ═1:1═ intelliradar_content.timestamp ═1:N═ intelliradar_analysis.timestamp
intelliradar_analysis(step=verify).result["Package Name"/"Package Manager"] ──merge──▶ intelliradar_threat(package_name, package_manager)
intelliradar_threat.references[].url / credit.sources[].source_link ──▶ intelliradar_links.url
intelliradar_analysis(source=osv, step=verify) ──▶ PkgMonitor osv_retention 用来判断"OSV 是否引用了该包版本"

pyguard_threats.id ═1:N(3~5)═ pyguard_details.id
pyguard_tasks.metadata.package_results[].{package,version} ⇢ pyguard_threats（无索引引用）

skillguard_threats.(id, updated_at_version) ═1:N(3~4)═ skillguard_details.(id, updated_at_version)
skillguard_threats.sg_id ═1:N═ skillguard_details.sg_id
skillguard_tasks.metadata.skill_results[].{skill_id,version} ⇢ skillguard_threats.(id, updated_at_version)

userdetect_uploads.upload_id ═1:N═ userdetect_details.upload_id；file_hash 用于去重
users.username ═ login_history.username；users._id(str) ═ articles.author_id
settings.detection_tools.<pipeline>.<tool> ⇢ 决定 *_threats.detection_results 的键集
settings.pricing.models[model] ⇢ llm_usage.model
```

### 2.5 索引层面的问题（线上实测）

- `pyguard_tasks` / `skillguard_tasks` 的 `task_id_1`、`start_time_-1` 索引指向**不存在的顶层字段**（真实字段在 `metadata.*`）；`pyguard_tasks.metadata.task_id` 无索引。
- `skillguard_details.name_1`、`intelliradar_content.created_at/collected_at` 索引同样引用不存在的字段（content 实际字段是 `extracted_at`）。
- `llm_usage` 250 万条只有 `_id` 索引，Cost tab 的时间范围聚合是全表扫。
- `login_history` 上 `login_time_1` 和 `login_time_-1` 正反两个重复索引。

---

## 3. 运行时配置控制面（`settings` 集合）

代码默认值在 `Backend/api/config_defaults.py`，Backend 启动时 `ensure_default_settings` 只补**缺失的顶层 section**，从不覆盖。管理员在 `/admin/config`（7 个 Tab：Models / Providers / Pipelines / Detection tools / Cost / Logs / Secrets）编辑；每个服务用自己的 `runtime_config.py`（pymongo + 30s TTL 缓存，失败回退默认）读取，**改配置无需重建**。

| section | 内容 | 线上实际值（2026-09-08） | 与默认差异 |
|---|---|---|---|
| `llm` | 每个调用场景一个 `{provider, model, reasoning_mode}` + `embedding` | pkgguard/skillguard = `custom/deepseek-v4-flash-0731`；intelliradar = `custom/gpt-5.5`；userdetect = `custom/gpt-5.4-mini`；embedding = `custom/text-embedding-3-large` | 默认是 `deepseek-v4-flash`（无 -0731 后缀）、userdetect 默认 gpt-5.5 |
| `scheduler` | 每条流水线 `{enabled, interval_sec}` | 见 §5 表 | `pkgmonitor_osv_cleanup.dry_run` 仍是 **true**（从未真删） |
| `sources` | `skillmonitor.{clawhub, skillsmp}` | 都 true | — |
| `detection_tools` | 每条流水线的工具开关 | `skillguard`（UserDetect）全开；`pkgguard_pypi/npm` 全开；**`skillguard_clawhub/skillsmp_inc/skillsmp_full` = skill_security_scan+llm_guard+clawdex 开，skillguard_scan 关** | 默认里 clawhub 只开 security_scan+clawdex，skillsmp 只开 security_scan；线上把 llm_guard 和 clawdex 都打开了 |
| `pricing` | `usd_per_cny=7.2` + 每模型 `{input, output, cache, currency}` /1M tokens | 9 个模型 | **没有 `deepseek-v4-flash-0731` 条目**，而 llm_usage 里 86.6 万条用的是这个名字，Cost tab 会漏算 |
| `endpoints` | `gpu_scanner_url` | `http://100.72.237.121:8000` | 默认/compose 兜底是 `100.103.66.1`，以 DB 为准 |
| `logs` | `retention_days=30, auto_cleanup=true` | 同默认 | — |
| `secrets` | `providers.relay{base_url,api_key}`、`providers.openai{api_key}`、`aikido_cookies`、`github_token(s)`、`llm_api_keys` | relay = `https://api.umodelverse.ai/v1` | API 响应中被 mask，`PUT /api/admin/config/secret/{name}` 深合并 |

模型解析顺序（PkgGuard/SkillGuard/IntelliRadar 三个 `llm_client.py` 一致）：`settings.secrets.providers` 覆盖凭据 → `settings.llm.embedding` 覆盖向量模型 → `settings.llm.<LLM_CONTEXT 或 LLM_SERVICE_NAME>` 覆盖聊天模型。`/detect` 请求里的 `llm_context="userdetect"` 会临时把 `LLM_CONTEXT` 环境变量改写，使 UserDetect 触发的检测走 `settings.llm.userdetect`。gpt-5.x / o 系列自动用 `max_completion_tokens`（`_needs_completion_tokens`）。

---

## 4. 六条流水线逐条拆解

### 4.1 IntelliRadar 恶意组件情报（容器主循环）

```
每 interval_sec(600s) 一轮，先 reap_stale_chrome()（杀 >1800s 的 Chrome 僵尸）
  Step 1 crawler：ThreadPoolExecutor(3) 并发跑 27 个 source 的 run()
     每个 source 内部串行：翻页发现链接 → is_duplicate(url) 判重 →
        (a) 博客/新闻类：Selenium 抓正文 → 正则粗筛 threat_indicators → 一次 LLM 调用(unified prompt) → 写 links+content+analysis(step=verify)
        (b) 结构化直采：github(Advisory REST API) / snykdb(页面结构化) / aikido(Cookie 鉴权分页 API) → 直接拼成与 LLM 输出同形的 dict → 写 links+analysis
        (c) osv：git pull ossf/malicious-packages → 遍历 JSON → 直接写 analysis
  Step 2 merger：取 intelliradar_threat.metadata.last_updated 的 MAX 作为水位 → 拉此后新增的 verify 记录 → 找出受影响的 (package_manager, package_name) → 对这些包重新拉全部历史 verify 做完整再聚合 → 版本优先级 osv>github>snykdb → version_spec.parse_specs 生成 version_ranges → 置信度 = 高可信源占比×0.7 + min(源数/5,1)×0.3 → upsert intelliradar_threat
  写 intelliradar_tasks 一条（source_results[] + merger_result）
```

- **不包含源码下载（有意停用）**：定时任务原本是 3 步（crawl → merge → collect），2026-04-05 的提交 e766562 主动去掉了第 3 步，因为按情报回下恶意包源码没有必要。`SourceCodeCollector`/`DownloadManager`/`download_packages.py` 代码保留，只能手动 `main.py collect|full` 触发。存量：235,985 条情报带源码（全部是 2026-03-22 前采集的），14,441 条 pypi/npm 情报无源码，这是预期状态。
- 27 个源：奇安信、Datadog(两份重复实现)、RH-ISAC、CheckPoint、Fortinet、ReversingLabs、TuxCare(标注 need to be fixed)、Socket、Checkmarx、Sonatype、Medium、JFrog、Phylum(现 Veracode)、InvariantLabs、Backslash、Koi、Adversa、BleepingComputer、SecurityAffairs、CyberSecurityNews、TheHackerNews(硬编码截止日 2026-02-26)、xmirror、GitHub Advisory、SnykDB、Aikido、OSV。

### 4.2 漏洞情报（IntelliRadar 容器内独立线程 `vuln-osv`）

`settings.scheduler.vuln_osv`（每 86400s）→ `osv_vuln_collector.py` 下载 10 个生态的 `all.zip`（PyPI/npm/Maven/Go/crates.io/RubyGems/NuGet/Packagist/Hex/Pub），跳过 `MAL-*`（那是恶意包，归 4.1），其余按 `vuln_id` upsert → `snyk_vuln_collector.py` 补充 → 写 `vuln_tasks`。Backend 的 `/api/vuln/*` 只读。无清理策略（全量镜像天然去重）。

### 4.3 PkgMonitor → PkgGuard（恶意包检测）

```
4 个线程：pypi-release(pypi.org/rss/packages.xml) / pypi-update(rss/updates.xml) / npm-update(registry.npmjs.org/-/rss) / osv-cleanup
每线程每 interval_sec(600s)：
  解析 RSS → 查 pyguard_threats(name,version,pm) 已存在则 skipped（去重就靠这张表的唯一索引）
  → 下载(requests.get，无超时) → 解压 → 读 settings.detection_tools.pkgguard_<pm> 剔除被关闭的工具
  → 一次调用 PkgGuard /detect，5 个工具并行、互不依赖（2026-09-08 起；此前 pyguard 被 guarddog 门控）
     pypi: bandit4mal + pypiwarehouse + ossgadget + guarddog + pyguard；npm: ossgadget + guarddog + pyguard
  → 写 pyguard_threats + pyguard_details（每工具一行）→ cleanup：删解压树，保留压缩包
  → pyguard_tasks 累计统计（$inc / $push+$slice）
osv-cleanup 线程每 86400s：对 created_at 早于 grace_days=10 的包，若 pyguard≠malicious 且 OSV(intelliradar_analysis source=osv) 未引用 → 删压缩包并回写 retention_state；**当前 dry_run=true，只记不删**
```

PkgGuard 侧：每个工具一个 `multiprocessing.Process` + `os.setsid()`，超时 600s 后杀整棵进程树。工具：`bandit4mal`(bandit CLI)、`pypiwarehouse`(YARA setup_py 规则)、`ossgadget`(detect-backdoor v0.2.38)、`guarddog`(3.1.0 JSON，verdict 看 `issues`/`risk_score.score`)、`pyguard`(PyGuard v2，见 §6.2)。

**PyGuard v2**（2026-09-08 上线，`detect/pyguard_detector.py`）= pkg-detector 静态三层 + 旧 PyGuard LLM+RAG 作第三层：
```
压缩包 → ① AST 特征(Python ast / Node acorn) → ② BLOCK 规则 → ③ LightGBM ≥0.9 或 REVIEW 规则
        → ALLOW：flag 0，不碰大模型（约 97%）
        → BLOCK / REVIEW：把可疑文件（按证据命中数排序 + setup.py/package.json/index.js + package.json main/bin 入口，最多 10 个，+README）交给旧 PackageAnalyzer
             旧 pyguard 判良性 → BLOCK / REVIEW 都降为 FILTERED(flag 0)，记 llm_disagrees（2026-09-09 起）
             旧 pyguard 判恶意 → flag 1
             分析没完成（LLM 失败 / 可疑文件超 200KB）→ REVIEW 记 3 error（analysis_incomplete），BLOCK 保持 1
```
报告 JSON 顶层仍是旧 `PackageAnalysisResult` 全部字段（前端不改），附加 `static_detector`（verdict/score/detected_by/evidence/filtered_reason）。

失败包**没有自动重试**，靠手动跑 `pyguard_rescan.py`。

### 4.4 SkillMonitor → SkillGuard（恶意 Skill 检测）

**增量循环**（`start_monitoring.py`，`settings.scheduler.skillmonitor_incremental` 每 7200s）：
1. ClawHub：`GET clawhub.ai/api/v1/skills?limit&cursor`（updatedAt 降序，`nextCursor` 原样回传），水位存本地 `.clawhub_state.json`，遇 `updatedAt<=last` 停 → 按 `(platform, slug, version)` 查重（`updated_at_version` 统一 `_norm_ver` 成字符串）→ 下载 zip（zip-slip 防护）→ `/detect` `tool_profile=skillguard_clawhub` → 写 threats+details。
2. SkillsMP：FlareSolverr 拿 `cf_clearance` cookie → curl_cffi 伪装 Chrome 请求 `?page&limit=48&sortBy=recent`（limit 上限 48，超过 400）→ 整页 0 新增才停 → `tool_profile=skillguard_skillsmp_inc`。

**全量扫描**（`start_fullscan.py` 独立常驻进程，`skillmonitor_fullscan` 每 7 天）：Phase 1 抓 `/occupations` 得 ~988 个职业 slug，每个 slug 分页拉最多 11 页×48 → 落盘 `SkillMonitor/skillsmp_data/{日期}/`；Phase 2 `batch_process.py` 查重后下载线程池 → 检测线程池，`tool_profile=skillguard_skillsmp_full`，支持断点续跑。

SkillGuard 侧：`ProcessPoolExecutor(spawn, max_tasks_per_child 回收)`，每工具超时 600s。工具门控三级优先：有 `tool_profile` → 只看 `settings.detection_tools.<profile>`；否则显式 `detect_tools` → **不做任何开关过滤**（UserDetect 和 rescan 脚本走这条）；否则 ENABLE_* 环境变量 + `settings.detection_tools.skillguard`。

**注意与 PkgGuard 的不对称**：PkgGuard 无论调用方是谁都会用 `settings.detection_tools.pkgguard_*` 二次过滤；SkillGuard 对显式 `detect_tools` 完全放行。这是有意为之（skillguard_scan 只给 UserDetect），但两边策略不同。

运维脚本（手动触发，非常驻）：`retry_failed_detections.py`、`retry_timeout_tools.py`、`clawhub_batch.py`（全量补录）、`backfill_skillguard_scan.py`（按目录内容 SHA-256 去重，兄弟版本已有 skillguard_scan 结果就直接复制）、`skillguard_rescan.py`（分片并行补跑 3 个工具，带 Claude 限流探测和自动暂停）。

### 4.5 UserDetect（用户自助）

Backend `/api/userdetect/upload`：鉴权 → 查 `users.detection_quota` → httpx 透传到 UserDetect `/detect` → 成功后原子 `$inc -1`。UserDetect：白名单后缀 `.tar.gz/.tgz/.zip/.whl/.py`，≤50MB → sha256 → 同 hash+pm 已完成则复制结果返回 → 否则落盘 `Packages/UserDetect/{pm}/{uploads,unzip}/` → `threading.Thread` 后台调 PkgGuard（`llm_context=userdetect`，超时 900s）或 SkillGuard（固定 4 工具含 skillguard_scan，超时 1800s）→ 写 uploads+details。前端轮询 `GET /uploads/{id}`。**UserDetect 自身不校验配额和身份**，且 8003 映射到宿主机端口。无磁盘清理。

### 4.6 Backend 进程内

只有一个后台循环：`_log_retention_loop`，硬编码每 86400s 读 `settings.logs`，删 `Logs/<service>/` 下超过 30 天的文件。**Backend 里没有任何业务调度器**，所有流水线的 `while True` 都在各自容器里。

---

## 5. 定时任务总表（谁在跑、在哪跑、多久一次）

| 任务 | 运行位置 | 周期（线上值） | 配置键 | 状态 |
|---|---|---|---|---|
| 情报爬取+合并 | IntelliRadar 主循环 | 600s | `scheduler.intelliradar` | 运行中（有 2 条 8/30、9/3 遗留的僵尸 running 任务） |
| 漏洞库 OSV+Snyk | IntelliRadar `vuln-osv` 线程 | 86400s | `scheduler.vuln_osv` | 运行中，最近一次 464s |
| 情报源码下载 | IntelliRadar `collect/full` 子命令 | 无调度 | — | **有意停用**（2026-04-05 移除，仅手动） |
| PyPI 新包 | PkgMonitor 线程 | 600s | `scheduler.pkgmonitor_pypi_release` | 运行中 |
| PyPI 更新 | PkgMonitor 线程 | 600s | `scheduler.pkgmonitor_pypi_update` | 运行中 |
| npm 更新 | PkgMonitor 线程 | 600s | `scheduler.pkgmonitor_npm` | 运行中 |
| OSV 保留期清理 | PkgMonitor 线程 | 86400s，grace 10 天 | `scheduler.pkgmonitor_osv_cleanup` | **dry_run=true，只记录不删** |
| Skill 增量（ClawHub+SkillsMP） | SkillMonitor `start_monitoring.py` | 7200s | `scheduler.skillmonitor_incremental` + `sources.skillmonitor.*` | 运行中 |
| SkillsMP 全量 | SkillMonitor `start_fullscan.py` | 7 天 | `scheduler.skillmonitor_fullscan` | 运行中 |
| 日志保留清理 | Backend asyncio task | 86400s（硬编码） | `logs.{auto_cleanup,retention_days}` | 运行中 |
| **本地→远程 DB 增量同步** | **宿主机 tmux `sync`** `Database/scripts/sync/daily_sync.sh` | 每天 03:00 | `sync.conf` | 运行中（今晨 upsert 42.6 万条，0 失败） |
| 远程每周整库重灌 | 宿主机 `weekly_reconcile.sh` | 每周日 04:00 | 同上 | **未运行**（无进程） |
| 本地全量 dump（gzip） | 宿主机 tmux `dbbackup` `Database/backups/local_backup.sh` | 每天 04:00 | `RUN_AT` 环境变量 | 运行中（2026-09-09 起） |
| Cloudflare Tunnel | 宿主机 systemd `cloudflared` | 常驻 | `~/.cloudflared/config-new.yml` | 运行 83 天 |

Skill 侧的补录/重试脚本（`skillguard_rescan.py` 等）和 PkgGuard 的 `pyguard_rescan.py` 都**不是定时任务**，需要人工 `docker exec -d` 触发。

---

## 6. Agent / LLM 设计

### 6.1 全景：谁在调哪个模型

| 服务 | 角色 | 模型（线上） | 调用方式 | 记账到 llm_usage |
|---|---|---|---|---|
| IntelliRadar | 统一抽取（Extract+Relation+Verify 合一） | gpt-5.5 via relay | 单轮 chat，无工具 | 是（provider=`custom_openai`，tool 为空） |
| PkgGuard pyguard | 包理解 / 代码切片 / API 三元组建模 / RAG 终审（4 个角色共用同一配置；仅 BLOCK/REVIEW 包触发） | glm-5.3-flash via relay（2026-09-08 起） | 单轮 chat，无工具 | 是（tool=`pyguard`，248 万条，占总量 99.7%） |
| PkgGuard embedding | RAG 向量化 | text-embedding-3-large via relay | embeddings API | 是 |
| SkillGuard skillguard_scan | **自主 Agent**（Claude Agent SDK） | 默认 `claude-haiku-4-5`，可被 `settings.llm.skillguard/userdetect` 覆盖；走 relay 的 Anthropic `/v1/messages` 兼容端 | 多轮 agentic loop，9 个 MCP 工具，无 Bash/Write | **否**（不经 `llm_client.py`，Cost tab 完全看不到这项成本） |
| SkillGuard llm_guard | 非 LLM，ONNX 分类器 | GPU 服务上的 `llm_guard` 库（PromptInjection/Secrets/Toxicity/InvisibleText/BanSubstrings） | HTTP | 否 |
| UserDetect | 无自己的 LLM，透传 `llm_context=userdetect` | gpt-5.4-mini | — | 记在 pkgguard/skillguard 名下 |
| LLMService | 有完整 LLMAgent 实现 | 配置指向内网 Qwen3-32B | **无人调用** | — |

### 6.2 PkgGuard `pyguard`：4 段式 LLM + RAG（`core/` + `rag/`）

> 2026-09-08 起这套流水线只作为 PyGuard v2 的第三层，输入是 pkg-detector 选出的可疑文件而非全包（见 §4.3）。以下描述其内部逻辑，未变。


```
PackageAnalyzer.analyze_package(unzip_path)
 1. PackageUnderstanding：最浅层 README(≤20k tokens) → LLM → {purpose, features}   [prompt: package_understand_prompt.txt]
 2. 文件发现：pypi 优先 setup.py/__init__.py + *.py/*.sh；npm 优先 index.js/package.json + *.js/*.json
 3. 每文件（ProcessPoolExecutor 5 并行）：
    a. CodeSlicer：LLM 把代码切成语义片段 slices[]                    [code_slicing_prompt.txt]
    b. APISequenceExtractor：按预定义分类体系(action/object/intention JSON) 输出三元组序列  [triple_analysis_prompt_predefined.txt]
    c. MaliceDetector → RAGQueryEngine.query_with_context：
         action_sequence 向量 ⋅ pattern 向量 → top-5 pattern（faiss IndexFlatIP）
         code_context 向量 ⋅ case 向量 → top-5 case
         + purpose/features → LLM 终审 → {is_malicious, explanation, reasoning, recommendation, matched_pattern_analysis}
       置信度 = 0.3·pattern相似 + 0.3·case相似 + 0.4·case标签一致率；risk_level：命中高危 pattern 或 ≥0.8 → high，≥0.6 → medium
 4. 聚合：任一文件 is_malicious → 整包 malicious（无阈值）
```

RAG 知识库在命名卷 `pkgguard_rag_db`（`pattern_knowledge.pkl / case_knowledge.pkl / *.faiss`），由 `rag/knowledge_builder.py` 离线用 LLM 对每个 pattern/case 生成语义摘要后建索引，支持 checkpoint 续跑。所有 JSON 解析走 `LLMAgent.loads_lenient`（容忍 fence、前置思考、裸列表），避免解析失败被当成 benign。

### 6.3 SkillGuard `skillguard_scan`：Claude Agent SDK 自主分析器

- `claude_agent_sdk.query()` + `ClaudeAgentOptions`，系统提示固定工作流：列文件 → 读 SKILL.md → 跑 5 个扫描 + 查知识库 → 交叉分析 → 输出 ```json```。
- **白名单 9 个 MCP 工具**（`tools/skillguard/Pipeline/tools.py`）：`semgrep_scan`、`ast_scan`(tree-sitter)、`pipeline_scan`(Shell 管道污点)、`structural_scan`(供应链/字节码比对)、`instruction_scan`(自然语言指令行为抽取，显式不调 LLM)、`read_skill_md`、`list_skill_files`、`read_skill_file`、`query_attack_knowledge`(读 `KnowledgeStore/kb_categories/*.md` 14 类)。无 Bash/Write → 纯静态，不执行 skill 代码。
- 输出 `{risk_level, risk_score, is_safe, summary, verdict, findings, reasoning}`；`suspicious` 以 `risk_score>=45` 二值化；**`verdict=error` 或 `risk_score=-1` 必定 flag=3，绝不判恶意**。
- 凭据：若 `settings.secrets.providers.relay` 有值则把 `ANTHROPIC_BASE_URL/AUTH_TOKEN` 指向中转站；容器挂 `claude-credentials` 卷。
- 线上只在 UserDetect（4 个工具全开）和人工补录脚本里跑；三条监控流水线默认关闭。

### 6.4 IntelliRadar：单次统一抽取

正则粗筛候选包名（过滤 `archive/words.txt` 常用词）→ 为空直接 error → 否则 `prompts/LtM_prompts/unified_analysis`（三阶段合一 + 3 个 few-shot，输出纯 JSON 数组，字段由 `prompts/EntityRules/entity-1` 定义，Package Manager 枚举 13 种生态含 mcp/skill/vscode/chrome）。仍保留三步 legacy prompt 作为 fallback。**输出不经宽容解析**：`json.loads` 失败会把字符串原样存进 `analysis.result`，merger 只处理 dict/list → 这条情报静默丢失。

### 6.5 已退役的 Claude 路径（三处，均为死代码）

- PkgGuard `tools/claude_detector/agent.py` + `.claude/skills/pyguard-detector`（SKILL.md 自述 LEGACY）+ compose 卷 `pkgguard_claude_auth`：`cascade_tools.py` 工具字典里没有注册。
- IntelliRadar `utils/claudequery.py::ClaudeLLMAgent` + Dockerfile 里安装的 Claude Code CLI：无调用方。
- SkillGuard `tools/skillguard/skillguard_detector.py`（旧版两阶段"静态评分 + LLM 一致性验证"流水线，唯一引用 `utils/llm_client.py` 的地方）：未被 `api_server.py` 接入。

---

## 7. 前端与后端路由速查

Backend 13 个路由模块：`auth`(/api/auth)、`intelliradar`(/api/threats, /api/statistics, /api/public/package/check)、`intelliradar_task`、`pkgguard`、`pkgmonitor_task`、`skillguard`、`skillmonitor_task`、`vuln`、`vuln_task`、`user_detect`(代理)、`admin`(仅 PyGuard 人工复核 + 用户管理)、`config`(/api/admin/config)、`log`(/api/admin/logs)、`article`。游客可读威胁库但 `view_limit` 固定 200；登录用户默认 500。

前端 `App.jsx` 路由：`/`、`/database`、`/vulnerabilities`、`/search`、`/statistics`、`/pipeline-monitor`（4 个 Tab 对应 4 张 tasks 表）、`/threats/:id`、`/pyguard(/…)`、`/skillguard(/…)`、`/clawhub`、`/userdetect(/…)`、`/account`、`/reports(/…)`、`/admin`、`/admin/users`、`/admin/config`、`/admin/articles`、`/about`、`/login`、`/register`。

---

## 8. 磁盘与卷

- `./Packages/{IntelliRadar,PkgMonitor,SkillMonitor,UserDetect}` 共享挂载给对应检测容器；PkgMonitor 检测后删解压树、压缩包留到 OSV 清理期（但 dry_run）；SkillMonitor 不删；UserDetect 不删。
- 命名卷：`pkgguard_rag_db`、`pkgguard_rag_patterns`（RAG 知识库，重建不丢）、`intelliradar_temp`、`skillmonitor_clawhub_repo`、`claude-credentials`、`pkgguard_claude_auth`（死）。
- SkillGuard 每次检测 **4 个工具各写一份 JSON** 到 `Logs/SkillGuard/reports/<tool>/`，无清理逻辑，靠 Backend 30 天日志保留兜底。
- 库内 35GB 的 90% 是 `pyguard_details.report`（bandit4mal/ossgadget 原文）和 `skillguard_details.report`（llm_guard/skill_security_scan 原文）。

---

## 9. 宿主机层

- `cloudflared` systemd 常驻（tunnel `maliverse-new`，http2），4 个域名 → `http://localhost:443`。
- tmux `sync` 会话里 `sudo ./daily_sync.sh` 每天 03:00 增量推到远程 Mongo `4.5.0.250`（`vuln_*` 自 2026-09-09 起同步；`settings`/`llm_usage` 不同步）；tmux `dbbackup` 里 `local_backup.sh` 每天 04:00 做本地 gzip dump 到 `Database/backups/intelliradar/`；`weekly_reconcile.sh` 没在跑。旧的 `sync_to_remote.sh` + `backup_database.sh`（dump + rsync 到 `100.106.19.87`）已于 2026-09-09 删除。
- `project.env` 里仍有 `PYGUARD_*`/`MONITOR_*` 旧命名（SSH 密码和远程备份配置已于 2026-09-09 清除）。

---

## 10. 不一致 / 死代码 / 风险清单（按影响排序）

**数据正确性**
1. `intelliradar_threat.package_manager` 未归一化（pip/pypi、Go/go、rubygem(s)/RubyGems、`"['npm', 'pypi']"`、unknown 6k），影响 `/api/threats` 过滤和与 pyguard 的关联。
2. IntelliRadar LLM 输出解析不宽容（§6.4），非法 JSON 静默丢情报；PkgGuard/SkillGuard 已用 `loads_lenient` 修过同类问题。
3. merger 水位取 `metadata.last_updated` 全局 MAX，任何一条被人工改到未来时间会让后续增量全部漏合并。
4. `settings.pricing` 缺 `deepseek-v4-flash-0731`，Cost tab 漏算 86.6 万次调用；`skillguard_scan` 的 Claude 花费完全不进 `llm_usage`。
5. `pyguard.detection_results.pyguard=0` 大多是"没跑"的占位，前端/统计若当作 LLM 判定会误导。
6. `skillguard_threats` 有约 3.4 万条 `detection_status=pending` 却带 malicious/timeout flag；`intelliradar_tasks` 3 条、`pyguard_tasks` 3 条僵尸 running/started。
7. Admin 复核 `detection_flag=timeout` 和 `error` 都映射成 `{$in:[2,3]}`，分不开；`/admin/pending` 的 total 按二元组去重、items 按三元组，分页对不上。
8. UserDetect 首次上传的 `upload_id` 不带时间戳，同日同 hash 并发上传撞唯一索引 → 500。
9. PyGuardClient 与 SkillGuardClient 的"部分工具失败"整体判定语义相反（全部失败才 error vs 任一失败即 error）。

**运维/停滞**
10. OSV 清理 `dry_run=true` 从未真删；`weekly_reconcile`、36h 备份未运行。
11. PkgMonitor 下载无超时（`DOWNLOAD_TIMEOUT` 定义了没用），失败包无自动重试；`pypi-release` 串行而另两个并行。
12. SkillGuard reports/ 四倍写入无清理；`skillguard_tasks` 无 platform 字段无法分流水线看统计。
13. 索引问题见 §2.5（尤其 `llm_usage` 无索引、tasks 表索引指向不存在字段）。

**安全**
14. UserDetect :8003、PkgGuard :8001、SkillGuard :8004、LLMService :8002 都映射到宿主机端口，且自身无鉴权/配额校验。
15. `SkillMonitor/configs/config.py` 硬编码 3 个 `ghp_` GitHub token；`auth_routes.py` 硬编码 Google Client ID 兜底；`project.env` 明文 SSH 密码。
16. nginx 和 Backend 两层都加 CORS 头，可能重复。

**死代码**
17. LLMService 整个容器 + compose 里两处 `LLM_SERVICE_URL`。
18. 三处退役 Claude 路径（§6.5）+ `pkgguard_claude_auth` 卷 + IntelliRadar Dockerfile 装的 Claude CLI。
19. IntelliRadar `SeleniumCrawler` 基类无人继承，27 个 source 各自重复 driver 清理代码；`datadoghq` 与 `datadogseclabs` 同域重复；`tuxcare` 标注 need to be fixed 仍在跑；`securityaffairs/cybersecuritynews` 的 `enable_analysis:false` 疑似未生效。
20. PkgMonitor `mongo_client.insert_threat/get_threat/process_detection_results`（旧 versions[] schema）、UserDetect `find_by_hash`、SkillGuard `detection/detection_tools.py`（与 SkillMonitor 重复的聚合器）。
21. IntelliRadar `nuget_downloader.py`、`prompts/Exoutput/*`、`archive/common_word.txt` 未引用。

---

## 11. 按主题的必读文件索引

| 想弄清 | 去读 |
|---|---|
| 服务编排/卷/端口 | `docker-compose.yml` |
| 运行时配置 schema | `Backend/api/config_defaults.py`；各服务 `runtime_config.py` |
| Backend 启动与索引 | `Backend/api/main.py`、`database.py`（`ensure_indexes`、`ensure_default_settings`、`get_llm_usage`） |
| 情报流水线 | `IntelliRadar/main.py`、`crawler/pipeline.py`、`crawler/base.py`、`crawler/sources/{qianxin,github,aikido,osv}.py`（四种范式）、`analysis/intelligence_analyzer.py`、`analysis/intelligence_merger.py`、`database/mongodb_manager.py` |
| 漏洞库 | `IntelliRadar/osv_vuln_collector.py`、`snyk_vuln_collector.py`、`vuln_task_logger.py`；`Backend/api/routes/vuln_routes.py` |
| 包检测 | `PkgMonitor/start_monitoring.py`、`detection_tools.py`（条件式 pyguard）、`database/mongo_client.py`、`osv_retention.py`；`PkgGuard/api_server.py`、`detect/cascade_tools.py`、`core/package_analyzer.py`、`rag/query_engine.py`、`utils/llm_client.py` |
| Skill 检测 | `SkillMonitor/start_monitoring.py`、`crawler/clawhub_collector.py`、`crawler/skill_collector.py`、`skillsmp_fullscan.py`+`batch_process.py`、`database/mongo_client.py`（`_norm_ver`）；`SkillGuard/api_server.py`（工具门控）、`detection/skillguard_scan.py`、`tools/skillguard/Pipeline/tools.py`、`server/llm_guard_api.py` |
| 用户上传 | `Backend/api/routes/user_detect_routes.py`、`UserDetect/api_server.py`、`pyguard_client.py`、`skillguard_client.py` |
| 前端 | `Frontend/src/App.jsx`、`services/*.js`、`pages/ConfigManagement.jsx`、`pages/PipelineMonitor.jsx`、`nginx.conf` |
| 远程同步 | `Database/scripts/sync/README.md`、`sync_to_remote.js` |
