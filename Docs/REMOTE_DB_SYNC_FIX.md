# 远程数据库与本地保持一致（2026-12-18）

NTU 团队读取的是远程 MongoDB（`4.5.0.250:27017`，库名 `intelliradar`）。本地按 NTU 审查意见修复数据后（见 `Docs/NTU_REVIEW_FIXES.md`），远程也必须变成修复后的样子。本文说明当时远程和本地有哪些不一致、原因是什么、怎么解决的，以及解决后的状态。

---

## 背景：远程同步是怎么工作的

- 脚本：`Database/scripts/sync/sync_to_remote.js`，由 `daily_sync.sh` 在 tmux 会话 `remote-sync` 中每天 03:00 运行。日志在 `Logs/DBSync/`。
- 写法：把本地记录按 `_id` **整条覆盖**到远程（`replaceOne` + `upsert`）。远程有这条就覆盖，没有就新增。远程不会多出本地没有的字段。
- 每张表的同步方式：

  | 方式 | 推送范围 | 用于 |
  |---|---|---|
  | `id` | 只推 `_id` 比远程最大值更大的记录（只追加） | `pyguard_details`、`skillguard_details`、`intelliradar_analysis` 等 |
  | `ts` | 只推 `updated_at`（或 `timestamp`）不早于远程最大值的记录 | `pyguard_threats`、`skillguard_threats`、任务表 |
  | `full` | 每次整表推送 | `intelliradar_threat`、`intelliradar_links`、`vuln_advisories` 等小表 |

- **同步只会新增和覆盖，从不删除。**

这个设计本身没问题，但遇到下面三种情况就会让远程和本地不一致。

---

## 问题一：本地修改过的记录，同步发现不了

**问题**：NTU 修复改动了大量已有记录，例如按 pyguard 改结论、修正版本号、重扫出错的包。但：
- `pyguard_threats` 按 `updated_at` 判断哪些记录改过。修复脚本如果不更新这个时间，同步就认为没变。
- `pyguard_details` 用 `id` 方式，只推新增记录。原地修改过的旧记录**永远不会再推**。
- `pyguard_rescan.py` 写入的时间格式是 `2026-12-17 11:00:00`（中间是空格）。同步按字符串比较时间，空格排在 `T` 之前，所以 `2026-12-17 11:00` 会被当成早于 `2026-12-17T03:00`，被漏掉。

**解决**：
1. 修复改过的 `pyguard_threats` 统一更新 `updated_at`，约 231 万条。
2. 改过版本号或重扫过的 `pyguard_details` 补上 `updated_at`，用 ISO 格式，共 49,145 条。
3. `sync_to_remote.js` 给 `pyguard_details` 加了第二遍推送（PLAN 中的 `edits: "updated_at"`）：除新增记录外，再推 `updated_at` 不早于远程最新值的记录。
4. 本地和远程的 `pyguard_details` 各建了一个部分索引 `updated_at_edits`（`{updated_at: 1}`），只覆盖带 `updated_at` 的记录，这样第二遍推送不用扫全表。
5. `pyguard_rescan.py` 改为写 ISO 时间（`datetime.now().isoformat()`），明细记录也写 `updated_at`。以后重扫的结果会自动同步。

**结果**：2026-12-18 03:00 那一轮同步推送 2,949,599 条，0 失败，用时 30 分钟。

| 集合 | 推送条数 |
|---|---|
| `pyguard_threats` | 2,342,403 |
| `intelliradar_threat`（整表） | 256,298 |
| `pyguard_details` | 新增 89,610 + 修改过的 49,145 |
| `vuln_advisories`（整表） | 68,793 |

推送后抽查结果：

| 检查项 | 结果 |
|---|---|
| 一条被改结论的 `pyguard_threats` | 远程与本地完全一致（结论为良性，`flag_rule: pyguard`，原结论"恶意"保存在 `flag_any_tool`） |
| 带 `flag_rule` 的记录数 | 远程 2,338,937，本地 2,338,951（差的 14 条是同步后新产生的） |
| 版本号修复的记录数 | 远程 3,466，本地 3,466 |
| 带 `ioc_classified` 的情报数 | 远程 3,094，本地 3,094 |
| `pyguard_details` 带 `updated_at` 的记录数 | 远程 49,145，本地 49,145，最新一条逐字段一致 |

---

## 问题二：本地删掉的数据，远程一直留着

**问题**：同步从不删除，所以本地清理过的数据在远程永远存在。NTU 举的例子 `IR-20241020-unknown-d89be269` 在本地早已删除，但远程还在，NTU 看到的就是这些过时数据。

逐个比对 `_id` 后发现：

| 集合 | 本地 | 远程 | 远程独有 | 来源 |
|---|---|---|---|---|
| `intelliradar_threat` | 256,298 | 267,247 | 10,949 | 2026-09-28 本地只保留 13 个生态，清理掉 unknown、N/A 等旧情报 |
| `intelliradar_threat` | | | 90 | NTU 6.5：不符合 `groupId:artifactId` 的 maven 记录，本地已移到 `intelliradar_threat_excluded` |
| `intelliradar_analysis` | 404,969 | 1,271,615 | 866,646 | 2026-09-28 本地对 OSV 去重时删掉的重复记录，全部是 `source: osv` |
| `intelliradar_links` / `intelliradar_content` / `pyguard_threats` / `skillguard_threats` / `vuln_advisories` | | | 0 | 已一致 |

**解决**：从远程删除这些记录，删除前都完整导出了备份。

| 集合 | 删除条数 | 备份 |
|---|---|---|
| `intelliradar_threat` | 90 | 本地 `intelliradar_threat_excluded` |
| `intelliradar_threat` | 10,949 | `Database/migration_backups/remote_intelliradar_threat_remote_only_20261218.json.gz`（2.3 MB） |
| `intelliradar_analysis` | 866,646 | `Database/migration_backups/remote_intelliradar_analysis_remote_only_20261218.jsonl.gz`（47 MB） |

每次删除前都核对了条数（不符就中止），备份文件也检查过能完整读出、条数正确。

**结果**：
- `intelliradar_threat`：远程和本地都是 256,298 条。
- `intelliradar_analysis`：远程 404,969 条，本地 404,970 条，差的 1 条是新产生的记录，下一轮同步会推过去。

---

## 问题三：skill 检测明细在远程重复了很多代

**问题**：远程 `skillguard_details` 有 3,734,011 条，本地只有 2,584,992 条，远程多出 1,149,118 条。

**原因**：
1. 2026-11-22 之前，每周全量扫描（`SkillMonitor/batch_process.py`）会把某个工具结果超时或出错的 skill 的检测明细**全部删掉**，再重新检测，写入新记录（新的 `_id`）。
2. `llm_guard` 依赖的 GPU 服务器 2026-08-30 起掉线，几乎所有 skill 的 llm_guard 都超时，于是每周都有大量 skill 被删明细、重测。
3. 远程对 `skillguard_details` 用 `id` 方式，只追加新记录，不删旧记录。结果本地只有最新一代，远程每一代都有。

数据和这个经过对得上：

| 多出的记录产生于 | 条数 |
|---|---|
| 2026-07 | 54,451 |
| 2026-08 | 583,464 |
| 2026-09 | 356,143 |
| 2026-10 | 130,594 |
| 2026-11 | 24,466 |

按工具分：`skill_security_scan` 412,385、`llm_guard` 412,295、`clawdex` 324,438，三个工具接近，符合"整套删、整套重写"。2026-11-22 起扫描不再删明细，`llm_guard` 也下线了，所以之后没有再产生多余记录。

**解决**：每条远程独有的记录都和本地比对（同一 skill `id`、同一 `updated_at_version`、同一 `tool_name`）：

| 类别 | 条数 | 处理 |
|---|---|---|
| 本地已有同一 skill、同一版本、同一工具的新结果，即被取代的重复记录 | 833,232 | **从远程删除**，未备份：本地新结果仍在，不丢任何检测信息 |
| 本地没有对应记录，几乎都是已下线的 `llm_guard` 历史结果 | 315,886 | **保留在远程**：这是唯一一份，删了就彻底没有了 |

**结果**：远程 2,900,779 条，本地 2,585,881 条。差额基本就是保留的 315,886 条历史结果。

---

## 现在的状态

- NTU 修复后的数据（pyguard 结论、版本号、IOC 分类、maven 规则）已全部在远程，抽查和本地逐条相同。
- 远程多出来的过时数据和重复数据已删除。
- 每天 03:00 同步继续运行。本地新检测的数据、以后重扫改过的记录都会自动推过去，远程最多比本地晚一天。

**仍然不一致的地方**（都属正常）：

| 项目 | 说明 |
|---|---|
| 当天新产生的数据 | 次日 03:00 推送 |
| `skillguard_details` 315,886 条历史结果 | 只在远程，按决定保留 |
| 任务记录表 | 远程比本地多十几条（如 `intelliradar_tasks` +13、`vuln_tasks` +8），可能是本地清理过的旧任务记录，与检测结果无关，未处理 |
| `pyguard_threats` 约 4.7 万条 pyguard 出错记录 | 重扫暂停中。重扫完成后，新结论会随每日同步自动推到远程 |

---

## 相关提交

| 提交 | 内容 |
|---|---|
| `94978e8` | NTU 审查的数据修复 |
| `2365c32` | 同步推送 `pyguard_details` 的原地修改；重扫写 ISO 时间 |
| `f1756cc` | 记录远程 skill 明细的清理 |

## 如何恢复

- **删掉的 10,949 条情报或 866,646 条 OSV 记录**：从对应备份文件读出，插回远程同名集合。备份是 MongoDB Extended JSON，用 `EJSON.parse` 可以还原 `_id` 和日期类型。
- **90 条 maven 记录**：从本地 `intelliradar_threat_excluded` 插回。
- **833,232 条 skill 重复明细**：未备份。它们被本地的新结果取代，不需要恢复。
