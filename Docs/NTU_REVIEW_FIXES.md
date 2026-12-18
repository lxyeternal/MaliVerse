# 《NTU MongoDB 新格式抽样评估》第 6 节问题处理说明

日期：2026-12-18

评估报告第 6 节对 `intelliradar` 库的三个集合（`intelliradar_threat`、`pyguard_threats`、`skillguard_threats`）提出了 5 个问题。下面逐条说明问题是什么，以及我们怎么处理的。所有修改都已同步到公司的远程数据库（4.5.0.250）。

| 编号 | 问题 | 处理 | 涉及数据 |
|---|---|---|---|
| 6.1 | `version` 里混进了文件名 | 修正版本号，原值另存 | 3,466 条 |
| 6.2 | `completed` 和 `malicious` 被混用 | 数据本身已分开，补充字段说明 | 无 |
| 6.3 | `risk_score` 被当成严重等级 | 包的结论改为以 pyguard 为准，说明 `risk_score` 的含义 | 2,308,064 条 |
| 6.4 | IOC 里混着参考链接、文件名和文字 | 新增分类字段 `ioc_classified` | 2,987 条 |
| 6.5 | 普通漏洞被当成 maven 恶意包 | 收紧 maven 包名规则，移出不合规记录 | 90 条 |

---

## 6.1 `version` 里放的是文件名

**问题**：例如 `PG-20251027-pypi-bad1846c`，`version` 是 `odoo_addon_account_oss_report-18.0.1.0.0-py3-none-any`，正确值应为 `18.0.1.0.0`。

**原因**：2025 年 10 至 11 月的采集代码在 PyPI 接口没有返回版本时，用文件名代替版本，没有去掉包名和 wheel 标签。全库共 3,466 条，都集中在这两个月。

**处理**：
- **采集代码**：优先使用 PyPI 官方接口返回的版本；接口没有时，按 Python 官方的文件名规范（PEP 427 / PEP 625）解析，解析不出就留空，不再猜测。
- **已有数据**：3,466 条全部修正。
  - 其中 3,449 条直接改正。
  - 17 条改正后会和库里已有的正确记录重复，所以保留原值，并用 `duplicate_of` 指向那条正确记录。
- **新增字段**：
  - `raw_version`：原来的值。
  - `version_source: "parsed_filename"`：表示版本是从文件名解析出来的。

## 6.2 `completed` 是任务状态，`malicious` 是检测结论

数据里这两件事本来就分两个字段存，不需要改数据。问题出在平台的转换代码：`detection_flag` 缺失时，它会改读 `detection_status`。

| 字段 | 含义 | 取值 |
|---|---|---|
| `detection_status` | 检测任务的状态（仅 skillguard_threats 有） | `pending` / `running` / `completed` / `failed` |
| `detection_flag` | 检测结论 | `malicious` / `benign` / `timeout` / `error` |

**读取建议**：
- 结论**只看 `detection_flag`**。
- `completed` 只表示任务跑完，结论可能是恶意，也可能是良性。
- `timeout`、`error`、`failed` 表示没有得到结论，不能当作良性。
- `detection_flag` 缺失时按"未知"处理，不要改读 `detection_status`。

## 6.3 包的结论与 `risk_score`

**问题**：
- `risk_score` 被转换成严重等级，例如 40 分变成 medium，100 分变成 critical。
- 此外我们发现，包的结论原来是"5 个检测工具中任意一个报恶意就算恶意"。其他工具误报很多，导致 2026-09-08 以来有 166 万个包被标成恶意，而我们的主检测工具 pyguard 的结论其实是良性。

**处理**：包的结论改为**以 pyguard 为准**。

| pyguard 结果 | `detection_flag` |
|---|---|
| 恶意 | `malicious` |
| 良性 | `benign` |
| 超时 | `timeout` |
| 出错 | `error` |

- **其他工具的结果**：仍保存在 `detection_results` 中，可以查看，但不再决定结论。
- **新增字段**：
  - `flag_rule`：这条结论用的规则，值为 `pyguard`。少数 pyguard 没有运行的记录为 `any_tool`，沿用旧规则。
  - `flag_any_tool`：重算前的原结论。
- **已有数据**：2026-09-08 之后的记录全部按新规则重算：

  | 重算后结论 | 条数 |
  |---|---|
  | 良性 | 2,218,665（其中 1,662,300 条原来标为恶意） |
  | 恶意 | 36,964 |
  | 超时 | 3,634 |
  | 出错 | 48,801 |

  标为"出错"的包是 pyguard 当时没能给出结论（主要是早期的 LLM 分析步骤失败），读取时按"未知"处理。pyguard 现在只用静态分析，不再经过这一步，所以不会再产生这类错误。
- **2026-09-08 之前的记录未改动**：那时 pyguard 并不对每个包都运行。这些记录没有 `flag_rule` 字段，可据此区分。

**`risk_score` 的含义**：报恶意的工具数 ÷ 参与检测的工具数 × 100，范围 0 到 100。例如 5 个工具中有 2 个报恶意，就是 40 分。它只是工具命中比例，**不是严重等级，不能换算成 medium、critical**。

## 6.4 IOC 分类

**问题**：`indicators_of_compromise` 是一个字符串数组，里面混着参考链接（如 Snyk 漏洞页面）、文件名（如 `tomcatwar.jsp` 被识别成域名）和整句文字。

**处理**：原数组保持不变，新增字段 `ioc_classified`，对数组中的每个值给出分类：

```json
{"value": "tomcatwar.jsp", "type": "file_name", "role": "detection_clue"}
```

- **`type`**：可取以下值：
  - `file_hash`、`ip`、`url`、`email`、`domain`、`file_path`、`file_name`、`other`。
  - 带常见文件扩展名的值（`.py`、`.jsp`、`.zip` 等）一律算作文件名，不再当成域名。
- **`role`**：可取以下值：
  - `reference`：参考链接，指向漏洞公告或研究文章。
  - `detection_clue`：可用于排查的线索（哈希、主机、URL、文件等），是否恶意还需结合上下文确认。
  - `unknown`：文字描述等无法判断的内容。
- 仅凭一个字符串无法证明它是恶意指标，所以没有任何一项被直接标为恶意指标。

已有的 2,987 条威胁记录全部补上了该字段，新记录会自动生成。

## 6.5 普通漏洞被当成 maven 恶意包

**问题**：例如 `IR-20240829-maven-466b427d`，包名是 `Spring4Shell`，这是漏洞名称，不是 maven 包。

**处理**：
- **规则**：maven 包名必须是 `groupId:artifactId` 格式。`Spring4Shell`、`log4j` 这类单个词会被拒绝。
- **已有数据**：maven 下原有 152 条，其中 90 条不合规，已从威胁表移出，另存到 `intelliradar_threat_excluded`。这 90 条大多来自 2024 年的旧博客导入。现在 maven 下剩 62 条。

---

## 远程数据库的清理

除了上面的修改，远程数据库里还有本地早已删除的过时数据和重复数据，这次一并清理，使远程与本地一致。

| 集合 | 问题 | 处理 |
|---|---|---|
| `intelliradar_threat` | 10,949 条旧情报在本地已清理（不属于 13 个生态，如 unknown、N/A），远程仍在。评估中的 `IR-20241020-unknown-d89be269` 即属此类 | 已删除，远程和本地现在都是 256,298 条 |
| `intelliradar_analysis` | 866,646 条 OSV 重复记录，本地已去重，远程仍在 | 已删除 |
| `skillguard_details` | 833,232 条旧检测结果，本地已有同一 skill、同一版本、同一工具的新结果 | 已删除 |

`skillguard_details` 中另有 315,886 条已下线工具（llm_guard）的历史检测结果，只存在于远程，予以保留。

此后远程每天从本地同步一次，新数据和后续修正会自动更新。
