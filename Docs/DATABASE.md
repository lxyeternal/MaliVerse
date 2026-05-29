# MaliVerse Database Schema

MaliVerse uses a single **MongoDB 7.0** database named **`intelliradar`** (the
user database defaults to the same database). Collections are created/restored
from `Database/backups/intelliradar/` on first boot; the Backend also ensures
indexes at startup (`Backend/api/database.py → ensure_indexes`).

Connection: `mongodb://mongodb:27017` · DB: `intelliradar` · app user:
`intelliradar_app` (created by `Database/scripts/init-mongo.js`).

## Collection Overview

| Collection | Owner service(s) | Purpose |
|------------|------------------|---------|
| `intelliradar_links` | IntelliRadar | Discovered article/advisory URLs |
| `intelliradar_content` | IntelliRadar | Extracted page content |
| `intelliradar_analysis` | IntelliRadar | Per-step LLM analysis output |
| `intelliradar_threat` | IntelliRadar | Merged threat-intelligence records (main dataset) |
| `intelliradar_tasks` | IntelliRadar | Crawl+merge pipeline task logs |
| `pyguard_threats` | PkgGuard / PkgMonitor | Per-package detection summary |
| `pyguard_details` | PkgGuard / PkgMonitor / Admin | Per-tool detection detail + verification |
| `pyguard_tasks` | PkgMonitor | Package-monitor pipeline task logs |
| `skillguard_threats` | SkillGuard / SkillMonitor | Per-skill detection summary |
| `skillguard_details` | SkillGuard / SkillMonitor | Per-tool skill detection detail |
| `skillguard_tasks` | SkillMonitor | Skill-monitor pipeline task logs |
| `userdetect_uploads` | UserDetect | User-uploaded file detection records |
| `userdetect_details` | UserDetect | Per-tool results for user uploads |
| `users` | Backend | Accounts, roles, quotas |
| `login_history` | Backend | Login audit trail |
| `articles` | Backend | Blog / article CMS |

> **Result codes** used across all detection collections:
> `0 = benign`, `1 = malicious`, `2 = timeout`, `3 = error`.

---

## IntelliRadar Collections

### `intelliradar_links`
Discovered URLs from threat-intel sources.

| Field | Type | Notes |
|-------|------|-------|
| `timestamp` | str | Unique-ish capture timestamp |
| `source` | str | Source key (e.g. `snyk`, `aikido`) |
| `url` | str | **unique** |
| `post_date` | str | Article publish date |
| `collected_at` | datetime | |
| `status` | str | `pending` / `processed` / `failed` |
| `has_content` | bool | |
| `has_analysis` | bool | |

Indexes: `url` (unique), `(source, collected_at desc)`, `post_date desc`, `timestamp`.

### `intelliradar_content`
| Field | Type | Notes |
|-------|------|-------|
| `timestamp` | str | **unique** |
| `source`, `url`, `post_date` | str | |
| `content` | str | Extracted page text |
| `collected_at` | datetime | |

### `intelliradar_analysis`
Per-step LLM output (`step` ∈ `extract` / `relation` / `verify`).

| Field | Type | Notes |
|-------|------|-------|
| `timestamp`, `source`, `url`, `post_date` | str | |
| `step` | str | Analysis stage |
| `result` | dict | Structured LLM result |
| `created_at` | datetime | |

### `intelliradar_threat` — main dataset
The threat-intelligence records served by `/api/threats`.

| Field | Type | Notes |
|-------|------|-------|
| `id` | str | Business id, **unique** (sparse) |
| `package_name` | str | indexed |
| `package_manager` | str | `pypi`, `npm`, `maven`, `skill`, … (indexed) |
| `package_versions` | list \| str | affected versions; wildcard tokens (`*`, `>=0`, …) mean "all" |
| `repository_url` | list | |
| `credit` | obj | `{ sources: [{discoverer, data_source, discovery_date, source_link}], collected_at }` |
| `references` | list | `[{url, type}]` |
| `threat_info` | obj | `{ attack_methods[], attack_vectors[], targets[] }` |
| `patch_info` | obj | `{ fix_method, patch_available, patch_url }` |
| `indicators_of_compromise` | list | |
| `source_code` | obj | optional; `versions` map → fuels source-coverage stats |
| `metadata` | obj | `{ created_at, last_updated, data_quality_score, confidence_level }` |

Indexes: `id` (unique sparse), `package_name`, `package_manager`,
`metadata.last_updated desc`, `metadata.created_at desc`, `metadata.confidence_level`.

### `intelliradar_tasks`
Crawl + merge pipeline execution log.

| Field | Type | Notes |
|-------|------|-------|
| `task_id` | str | **unique** |
| `task_type` | str | e.g. `scheduled`, `crawl`, `full` |
| `trigger_source` | str | |
| `start_time` / `end_time` | datetime | indexed |
| `status` | str | `running` / `completed` / `failed` (indexed) |
| `workers`, `total_sources`, `success_sources`, `failed_sources` | int | |
| `sources_to_run` | list | |
| `total_duration` | float | |
| `source_results` | list | per-source `{source, status, links_discovered, content_saved, duration}` |
| `merger_result` | dict | `{ merged_count, … }` |
| `created_at` / `updated_at` | datetime | |

---

## PkgGuard / PkgMonitor Collections

### `pyguard_threats` — per-package summary
| Field | Type | Notes |
|-------|------|-------|
| `id` | str | `PG-YYYYMMDD-pm-hash8` |
| `package_name`, `version`, `package_manager` | str | indexed (compound `name+version+manager`) |
| `detection_flag` | str | `malicious` / `benign` / `timeout` / `error` (indexed) |
| `risk_score` | int | 0–100 |
| `detection_results` | obj | `{tool_name: code}` e.g. `{pyguard:1, bandit4mal:0, …}` |
| `malicious_tool_count` / `benign_tool_count` / `total_tool_count` | int | |
| `detection_time` | str (ISO) | indexed desc |
| `detection_source` | str | e.g. `pkgmonitor`, `rescan` |
| `download_link`, `author`, `description`, `publish_time`, `download_time` | str | metadata |
| `execution_times` | obj | `{tool_name: seconds}` |

Tools: `pyguard, bandit4mal, pypiwarehouse, ossgadget, guarddog`
(bandit4mal & pypiwarehouse are PyPI-only).

### `pyguard_details` — per-tool detail + verification
One row per (package, version, tool).

| Field | Type | Notes |
|-------|------|-------|
| `id` | str | Links to `pyguard_threats.id` (indexed) |
| `package_name`, `version`, `package_manager` | str | indexed |
| `tool_name` | str | indexed |
| `result` | int | 0/1/2/3 |
| `report` | str | Full tool output |
| `detection_time` | str (ISO) | |
| `verification_status` | str | `pending` / `confirmed` / `false_positive` / `false_negative` (set by Admin) |
| `actual_label` | str | `malicious` / `benign` (optional) |
| `verified_by`, `verified_at`, `verification_note` | str | review audit |

### `pyguard_tasks` — monitor pipeline log
PkgMonitor writes one task per cycle/package. Keyed by `metadata.task_id`.

| Field | Type | Notes |
|-------|------|-------|
| `task_id` | str | unique sparse |
| `task_type` | str | `release` / `update` / … |
| `timestamp` | str (ISO) | |
| `status` | str | `started` / `success` / `completed` / `failed` / `error` |
| `metadata` | obj | `{ task_id, start_time, end_time, total_packages, success_packages, tool_statistics: {tool: {malicious_count, benign_count}} }` |

---

## SkillGuard / SkillMonitor Collections

### `skillguard_threats` — per-skill summary
| Field | Type | Notes |
|-------|------|-------|
| `sg_id` | str | `SG-YYYYMMDD-hash8` |
| `id` | str | Stable skill id (e.g. `clawhub-<owner>-<slug>`) |
| `name`, `author` | str | indexed (`name`) |
| `platform` | str | `SkillsMP` / `ClawHub` |
| `github_url` | str | |
| `stars`, `forks` | int | |
| `detection_flag` | str | `malicious` / `benign` / `timeout` / `error` (indexed) |
| `risk_score` | int | 0–100 |
| `detection_results` | obj | `{tool_name: code}` |
| `malicious_tool_count` / `benign_tool_count` / `total_tool_count` | int | |
| `discovered_at`, `detected_at` | str (ISO) | |
| `updated_at_version` | any | used for ClawHub dedup (latest per `id`) |
| `download_status` | str | `failed` when the skill could not be downloaded |

Tools: `skill_security_scan, llm_guard, skillguard_scan, clawdex`.

### `skillguard_details` — per-tool skill detail
| Field | Type | Notes |
|-------|------|-------|
| `sg_id` | str | indexed |
| `id` | str | skill id (e.g. `clawhub-…`) |
| `name` | str | indexed |
| `tool_name` | str | indexed |
| `result` | int | 0/1/2/3 |
| `report` | str | Full tool output |
| `execution_time` | float | |

### `skillguard_tasks` — monitor pipeline log
Keyed by `task_type: "skill_monitor"` + `metadata.task_id`.

| Field | Type | Notes |
|-------|------|-------|
| `task_id` | str | unique sparse |
| `task_type` | str | `skill_monitor` |
| `timestamp` | str (ISO) | |
| `status` | str | `started` / `success` / `completed` / `failed` / `error` |
| `metadata` | obj | `{ task_id, start_time, total_skills, success_skills, total_malicious_detected }` |

---

## UserDetect Collections

### `userdetect_uploads`
| Field | Type | Notes |
|-------|------|-------|
| `upload_id` | str | **unique** |
| `user_id`, `username` | str | indexed `(user_id, uploaded_at desc)` |
| `file_hash` | str | indexed (dedup) |
| `original_filename`, `package_name`, `package_version`, `package_manager` | str | |
| `status` | str | `pending` / `processing` / `completed` / `failed` (indexed) |
| `detection_flag` | str | `malicious` / `benign` / `error` |
| `detection_results` | obj | `{tool_name: code}` |
| `risk_score` | int | |
| `malicious_tool_count` / `benign_tool_count` / `timeout_tool_count` / `error_tool_count` / `total_tool_count` | int | |
| `uploaded_at` | datetime | |

### `userdetect_details`
| Field | Type | Notes |
|-------|------|-------|
| `upload_id` | str | indexed |
| `file_hash` | str | indexed |
| `tool_name` | str | indexed |
| `result` | int | 0/1/2/3 |
| `report` | str | |
| `execution_time` | float | |

---

## Backend Collections

### `users`
| Field | Type | Notes |
|-------|------|-------|
| `username` | str | **unique** (lowercased = email) |
| `email` | str | **unique** (lowercased) |
| `full_name` | str | |
| `hashed_password` | str | bcrypt; empty for Google-only accounts |
| `is_active` | bool | |
| `role` | str | `user` / `admin` |
| `view_limit` | int | max threat rows the user may page through (default 500) |
| `detection_quota` | int | remaining UserDetect uploads (default 10) |
| `auth_provider` | str | `local` / `google` / `both` |
| `google_id` | str | **unique sparse** |
| `avatar_url` | str | |
| `created_at`, `last_login` | datetime | |

### `login_history`
| Field | Type | Notes |
|-------|------|-------|
| `username` | str | indexed |
| `login_time` | datetime | indexed desc |
| `ip_address`, `user_agent` | str | |

### `articles`
| Field | Type | Notes |
|-------|------|-------|
| `title` | str | |
| `slug` | str | **unique** (auto from title) |
| `content`, `excerpt`, `cover_image` | str | |
| `category` | str | `threat-analysis` / `ai-security` / `research` / `release` / `tutorial` (indexed) |
| `tags` | list | |
| `author_id`, `author_name` | str | |
| `status` | str | `draft` / `published` (indexed) |
| `view_count` | int | |
| `created_at` | datetime | indexed desc |
| `updated_at`, `published_at` | datetime | |

---

**Last Updated**: May 29, 2026
</content>
