# NTU 数据评估第 6 节问题修复说明（2026-12-17）

NTU 在《2026-11-13｜NTU MongoDB 新格式抽样评估》第 6 节中，对我们 `intelliradar` 库里的三个集合（`intelliradar_threat`、`pyguard_threats`、`skillguard_threats`）提出了 5 个问题。本文说明每个问题的原因、改了什么、数据怎么修复，以及如何回退。

| 编号 | 问题 | 处理方式 | 影响的数据 |
|---|---|---|---|
| 6.1 | PyPI 的 `version` 字段里混进了文件名 | 改代码，并修复历史数据 | 3,466 条记录，另有 17,243 条明细 |
| 6.2 | `completed` 和 `malicious` 被混用 | 不用改代码，补充字段说明（见下文） | 无 |
| 6.3 | `risk_score` 被当成严重等级；包的结论由"任意工具报恶意"决定 | 包的结论改为**只看 pyguard**，并补充 `risk_score` 的说明 | 2,308,064 条记录 |
| 6.4 | IOC 数组里混着参考链接、文件名和文字说明 | 新增分类字段 `ioc_classified`，原数组不动 | 2,987 条威胁记录 |
| 6.5 | 普通漏洞（如 Spring4Shell）被当成 maven 恶意包 | 收紧 maven 包名规则，并移出不合规的记录 | 90 条记录 |

---

## 6.1 版本号里混进了文件名

**问题**：例如 `pyguard_threats` 中的 `PG-20251027-pypi-bad1846c`，它的 `version` 是 `odoo_addon_account_oss_report-18.0.1.0.0-py3-none-any`，正确值应为 `18.0.1.0.0`。

**原因**：2025 年 10 至 11 月的旧采集代码在 PyPI 接口没有返回版本时，会改用文件名推测版本，但没有去掉包名和 wheel 标签。全库共有 3,466 条这样的记录，**全部集中在 2025-10 和 2025-11**，之后的数据都正常。

**代码修改**（`PkgMonitor/crawler/pypi_release.py::_infer_version_from_filename`）：
- 首选仍是 PyPI 官方 JSON 接口返回的版本号。采集时本来就要调用这个接口来获取下载地址，所以不增加任何请求。
- 只有官方接口没有返回版本时，才改用 Python 官方 `packaging` 库，按 PEP 427（wheel）和 PEP 625（sdist）规范解析文件名。
- 解析出的项目名必须和包名一致，否则返回空值，不再猜测。

**数据修复**（`PkgMonitor/scripts/fix_filename_versions.py`）：
- 修复过程只做本地解析，不调用 PyPI 接口，没有网络成本。
- 3,466 条全部能解析出版本：
  - 3,449 条直接改正，同时修正了它们对应的 17,243 条 `pyguard_details` 明细。
  - 17 条改正后会和库里已有的正确记录重复（同一个包后来又被检测过一次），所以保留原值，并加上 `duplicate_of` 指向那条正确记录。
- 每条修改过的记录新增两个字段：
  - `raw_version`：保存原来的值。
  - `version_source: "parsed_filename"`：说明版本是从文件名解析出来的。

## 6.2 `detection_status` 和 `detection_flag` 是两个独立的字段

我们的数据本来就把这两件事分开存储，问题出在 NTU 的转换器：它在 `detection_flag` 缺失时会改读 `detection_status`。两个字段的含义如下：

| 字段 | 含义 | 取值 |
|---|---|---|
| `detection_status` | 检测**任务**的状态，只出现在 skillguard_threats | `pending` / `running` / `completed` / `failed` |
| `detection_flag` | 检测**结论** | `malicious` / `benign` / `timeout` / `error` |

- `completed` 只表示任务跑完了，结论可能是恶意，也可能是良性。
- `failed`、`timeout` 和 `error` 表示没有得到结论，**不能**当作良性处理。
- 下游读取时应该**只看 `detection_flag`**。`detection_flag` 缺失时视为"未知"，不要改读 `detection_status`。

## 6.3 包的结论由 pyguard 决定；`risk_score` 不是严重等级

**原来的问题**：
- `pyguard_threats.detection_flag` 原来的规则是：5 个检测工具里**只要有一个报恶意，整个包就算恶意**。
- guarddog 等工具误报很多，所以自 2026-09-08 PyGuard v2 上线以来，有 **166 万个包被标成恶意，而 pyguard 的结论其实是良性**。

**新规则**（`PkgMonitor/detection_tools.py::DetectionTools.final_verdict`）：

| pyguard 结果 | 包的 `detection_flag` |
|---|---|
| 1（恶意） | `malicious` |
| 0（良性） | `benign` |
| 2（超时） | `timeout` |
| 3（出错） | `error` |
| 没有运行（被关闭） | 沿用原来的"任意工具报恶意"规则 |

- 其他工具（guarddog、bandit4mal 等）的结果仍保存在 `detection_results` 里，可以查看，但不再参与最终结论。
- 新字段 `flag_rule` 记录这条结论用的是哪条规则：`pyguard` 或 `any_tool`。
- 同一条规则也用在了 pyguard 重扫脚本（`PkgMonitor/pyguard_rescan.py`）和用户上传检测（`UserDetect/pyguard_client.py`）中。

**历史数据**：
- **重新计算的范围**：只重算 2026-09-08 之后检测的记录。从这天起，pyguard 对每个包都会真正运行。
- **重算前后对比**：
  - pyguard 判良性：2,218,665 条，其中原来标为恶意的有 1,662,300 条。
  - pyguard 判恶意：36,964 条。
  - pyguard 超时：3,634 条。
  - pyguard 出错：48,801 条。这些原来被标成恶意，现在如实标为"出错"，可以用 `pyguard_rescan.py` 重扫。
- **原结论保留**：每条记录原来的结论保存在 `flag_any_tool` 字段中。
- **2026-09-08 之前的记录不动**：那时 pyguard 只在 guarddog 报警时才运行，其余记录里的 `pyguard=0` 是占位值，不是真正的检测结论。这些记录没有 `flag_rule` 字段，表示仍按旧规则得出。

**`risk_score` 的含义**：
- 计算方法是"报恶意的工具数 ÷ 参与检测的工具数 × 100"，范围 0 到 100。例如 5 个工具中有 2 个报恶意，就是 40 分。
- 它只是**工具命中比例**，不是 CVSS 分数，也不是严重等级，不能换算成 medium、critical 这类等级。

## 6.4 IOC 分类

**问题**：`intelliradar_threat.indicators_of_compromise` 是一个字符串数组，各来源报上来什么就存什么，里面混着三类内容：
- 参考链接，例如 Snyk 的漏洞页面。
- 文件名，例如 `tomcatwar.jsp`，曾被 NTU 的程序识别成域名。
- 整句的文字描述。

**修改方式**：原数组**保持不变**，另外新增一个字段 `ioc_classified`，数组中每个值对应一项分类结果：

```json
{"value": "tomcatwar.jsp", "type": "file_name", "role": "detection_clue"}
```

- **`type`（形式）**：`file_hash` / `ip` / `url` / `email` / `domain` / `file_path` / `file_name` / `other`
  - 带常见文件扩展名的值（`.py` `.jsp` `.sh` `.zip` 等）一律算作文件名。即使这个后缀同时也是一个顶级域名，也不会再被当成域名。
- **`role`（用途）**：
  - `reference`：指向漏洞公告或研究文章的参考链接。
  - `detection_clue`：可以拿来排查的线索，比如哈希、主机、URL 或文件，但还需要结合上下文才能确认是否恶意。
  - `unknown`：文字描述等无法判断的内容。
- 只凭一个字符串，无法证明它一定是恶意指标，所以没有任何一项会被直接标为 `malicious_indicator`。

**涉及的文件**：
- 分类逻辑：`IntelliRadar/analysis/ioc.py`。
- 合并新情报时自动生成分类：`IntelliRadar/analysis/intelligence_merger.py`。
- 历史数据补全：`IntelliRadar/scripts/backfill_ioc_classified.py`。

**补全结果**：共补全 2,987 条威胁记录，分类后各类数量如下：

| type | role | 数量 |
|---|---|---|
| other（文字描述） | unknown | 11,779 |
| file_name | detection_clue | 约 4,150 |
| url | detection_clue | 3,638 |
| file_path | detection_clue | 2,504 |
| ip | detection_clue | 1,927 |
| domain | detection_clue | 约 1,150 |
| file_hash | detection_clue | 1,159 |
| url | reference | 129 |
| email | detection_clue | 65 |

补全时只写入 `ioc_classified` 字段，不改动任何时间戳，因此首页"最新威胁"的排序和合并器的增量水位都不受影响。

## 6.5 普通漏洞被当成 maven 恶意包

**问题**：例如 `IR-20240829-maven-466b427d`，包名是 `Spring4Shell`。这是一个普通漏洞的名字，不是 maven 包。

**原因**：maven 包名的校验规则允许单个词通过（`IntelliRadar/analysis/ecosystem.py`）。合法的 maven 坐标必须是 `groupId:artifactId` 这种格式。

**修改**：
- **规则**：maven 包名必须是 `groupId:artifactId[:version]`。像 `Spring4Shell`、`log4j`、`Netty` 这样的单个词会被拒绝。
- **数据处理**：maven 下原有 152 条记录，其中 90 条不符合规则。
  - 这些记录没有删除，而是**移到**新集合 `intelliradar_threat_excluded`，并标注 `excluded_reason`，需要时可以恢复。
  - 其中 84 条来自 2024 年的旧博客导入，没有可追溯的来源。
  - 现在 maven 下还剩 62 条。

---

## 远程库同步（2026-12-18）

NTU 读的是远程 MongoDB（4.5.0.250），所以修复后的数据也要推到远程。完整说明见 `Docs/REMOTE_DB_SYNC_FIX.md`。

- **改过的记录原样拷过去**：每天 03:00 的同步按 `_id` 把本地记录整条覆盖到远程，远程不会多出本地没有的字段。2026-12-18 这一轮推了 2,949,599 条，0 失败，其中 `pyguard_threats` 2,342,403 条、`intelliradar_threat` 整表 256,298 条。
- **让同步能找到改过的记录**：
  - 修复时改过的 `pyguard_threats` 更新了 `updated_at`。
  - 改过版本号或重扫过的 `pyguard_details` 补了 `updated_at`（ISO 格式），共 49,145 条。
  - `sync_to_remote.js` 对 `pyguard_details` 增加了第二遍推送：除了新增记录，也推送 `updated_at` 不早于远程最新值的记录。
  - 两边的 `pyguard_details` 各建了部分索引 `updated_at_edits`，只覆盖带 `updated_at` 的记录。
- **远程多出来的旧数据已删除**（同步本身只新增和覆盖，从不删除）。删之前都导出了备份：

  | 集合 | 删除条数 | 来源 | 备份 |
  |---|---|---|---|
  | `intelliradar_threat` | 90 | 6.5 移走的 maven 记录 | 本地 `intelliradar_threat_excluded` |
  | `intelliradar_threat` | 10,949 | 2026-09-28 本地按 13 个生态清理掉的旧情报 | `Database/migration_backups/remote_intelliradar_threat_remote_only_20261218.json.gz` |
  | `intelliradar_analysis` | 866,646 | 2026-09-28 本地去重删掉的 OSV 重复记录 | `Database/migration_backups/remote_intelliradar_analysis_remote_only_20261218.jsonl.gz` |

- **核对结果**：删除后，远程 `intelliradar_threat` 和本地一致（各 256,298 条）。抽查了 pyguard 结论、修过的版本号和 IOC 分类，远程与本地逐条相同。
- **`skillguard_details`**：2026-11-22 之前，每周全量扫描会删掉超时 skill 的明细再重测，远程却一直保留旧明细，因此远程比本地多 1,149,118 条。
  - 其中 833,232 条在本地有同一 skill、同一版本、同一工具的新结果，属于重复记录，已从远程删除（未备份，本地新结果仍在）。
  - 另外 315,886 条在本地没有对应记录（几乎都是已下线的 `llm_guard` 历史结果），按决定保留在远程。

---

## 部署与回退

- **重新构建的服务**：`pkgmonitor`、`userdetect`、`intelliradar`。修改前的镜像都保留为 `maliverse_<服务名>:pre-ntufix`。
- **6.3 的回退方法**：

  ```js
  db.pyguard_threats.updateMany({flag_rule: "pyguard", flag_any_tool: {$exists: true}},
    [{$set: {detection_flag: "$flag_any_tool"}}, {$unset: ["flag_rule", "flag_any_tool"]}])
  ```

- **6.5 的回退方法**：把 `intelliradar_threat_excluded` 中的文档插回 `intelliradar_threat`。
- **6.1 的回退方法**：用 `raw_version` 的值覆盖回 `version` 字段。
