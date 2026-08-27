# PkgGuard — 软件包恶意代码检测服务

无状态检测 API（FastAPI，容器 `MaliVerse-PkgGuard`，端口 8001）。接收 PkgMonitor / UserDetect 的 `POST /detect` 请求，对 PyPI/npm 包并行运行多个检测工具，返回逐工具结果；**检测结果不落库**，由调用方写入 `pyguard_threats` / `pyguard_details`。

## 架构概述

```
┌───────────────────────────────────────────────────────────────────────┐
│                        PkgGuard /detect Flow                          │
├───────────────────────────────────────────────────────────────────────┤
│                                                                       │
│  POST /detect ──► 生态过滤(npm 剔除 pypi-only 工具)                    │
│                ──► settings.detection_tools.pkgguard_{pypi|npm} 过滤   │
│                ──► 每个工具一个独立进程，600s 超时，进程树级 kill        │
│                                                                       │
│   bandit4mal   pypiwarehouse   ossgadget   guarddog      pyguard      │
│   (bandit魔改)  (YARA规则)     (.NET后门)   (semgrep)    (LLM+RAG)     │
│                                                                       │
│  返回 {tool: {flag, report, execution_time}}                          │
│  flag: 0=benign, 1=malicious, 2=timeout, 3=error                      │
└───────────────────────────────────────────────────────────────────────┘
```

## 五个检测工具（`detect/cascade_tools.py`）

| 工具 | 实现 | 输入 | 恶意判定 |
|------|------|------|----------|
| `bandit4mal` | vendored bandit 魔改版（`tools/bandit4mal`，恶意导向插件：eval/exec/base64/IP/ctypes 等） | 解压目录 | 有任何 issue 输出 |
| `pypiwarehouse` | YARA 规则（`tools/PyPIWarehouse/setup_py_rules.yara`，仅 PyPI） | 解压目录 | stdout 非空 |
| `ossgadget` | 微软 OSS Detect Backdoor（.NET 8 二进制） | 解压目录 | 有匹配输出 |
| `guarddog` | guarddog 3.1.0，`--output-format json` | **压缩包** | JSON 的 `issues > 0` 或 `risk_score.score > 0`（不看 stdout 措辞） |
| `pyguard` | 自研 LLM + RAG 流水线（见下） | 解压目录 | `is_package_malicious` |

调用方（PkgMonitor）采用两阶段策略控制成本：先跑前四个静态工具，**只有 guarddog 报恶意/超时/出错时才触发 pyguard**（LLM 阶段），guarddog 良性则直接合成良性 pyguard 结果。

## pyguard：LLM + RAG 检测流水线（`core/`）

入口 `core/package_analyzer.py::PackageAnalyzer.analyze_package`：

1. **包理解**（`core/package_understanding.py`）— 找最浅层 README，tiktoken 截断到 20k token，LLM 总结出 `package_purpose` / `package_features`，供下游对比"声明用途 vs 实际行为"。
2. **文件发现与排序** — PyPI 取 `.py`/`.sh`（`setup.py`、`__init__.py` 高优先级）；npm 取 `.js`/`.json`（`index.js`、`package.json` 高优先级），按路径深度排序。
3. **逐文件三步分析**（`ProcessPoolExecutor`，`MAX_WORKERS=5`）：
   - **切片**（`core/code_slicer.py`）— LLM 将文件切成行为内聚的代码片段；解析刻意宽松（`loads_lenient`），避免严格解析静默丢弃切片导致假良性。
   - **API 建模**（`core/api_extractor.py`）— 逐片段提取三元组序列，映射到 `resources/api_categories/` 预定义的 action/object/intension 分类，产出 4 条序列（api/action/object/intention）。
   - **RAG 检测**（`core/malice_detector.py` → `rag/query_engine.py`）— action 序列 embedding（`text-embedding-3-large`）与预计算模式库余弦匹配取 **top-5 patterns**；代码上下文 embedding 与案例库匹配取 **top-5 cases**（带 benign/malware 标注）；构建双相似度 prompt（附包用途，要求标记偏离声明用途的行为），LLM 返回严格 JSON 判定。
4. **评分汇总** — `confidence = 0.3×模式相似度 + 0.3×案例相似度 + 0.4×案例一致性`；任一文件恶意 ⇒ 包恶意；`risk_level` 按高危模式命中和置信度分档（benign/low/medium/high）。

**RAG 知识库**：`rag/database/rag_knowledge_base/`（FAISS 索引 + pkl，挂载在命名卷 `maliverse-pkgguard-rag-db`），由 `rag/knowledge_builder.py` 离线构建（304 个恶意行为模式 + 典型案例，含预计算 embedding）。

**LLM 配置**：无本地配置文件。`utils/llm_client.py::LLMAgent` 从 MongoDB `settings` 读取 —— 模型来自 `settings.llm.pkgguard`（UserDetect 调用时经 `LLM_CONTEXT` 切到 `settings.llm.userdetect`），凭据来自 `settings.secrets.providers`；gpt-5.x/o 系列自动切 `max_completion_tokens`。每次调用的 token/缓存用量写入 `llm_usage` 集合（`LLM_TOOL` 环境变量标记归属工具），供管理端 Cost 页计价。

## API

```bash
curl -X POST http://localhost:8001/detect \
  -H "Content-Type: application/json" \
  -d '{
    "package_path": "/app/pkgguard/packages/PkgMonitor/pypi/unzip/adm3/1.8.0",
    "compressed_path": "/app/pkgguard/packages/PkgMonitor/pypi/updatepkgs/adm3/1.8.0/adm3-1.8.0.tar.gz",
    "package_name": "adm3",
    "version": "1.8.0",
    "package_manager": "pypi",
    "detect_tools": ["bandit4mal", "pypiwarehouse", "ossgadget", "guarddog"]
  }'
```

- `detect_tools` 缺省 = 全部可用工具；npm 自动剔除 `bandit4mal`/`pypiwarehouse`。
- 管理端 `settings.detection_tools.pkgguard_pypi` / `pkgguard_npm` 是最终过滤器：被关闭的工具即使请求了也会被丢弃（约 30 秒生效，无需重建）。
- `GET /health` 报告各工具可用性。

## 配置

- 工具超时：`configs/config.py::TOOL_TIMEOUT = 600`（秒/工具）。超时后按进程树 kill（覆盖 semgrep 逃逸的孙进程）。
- 运行时开关/模型/密钥：全部走 DB `settings`（管理端 `/admin/config`），详见根目录 CLAUDE.md。

## 部署

```bash
docker-compose up -d --build pkgguard
curl http://localhost:8001/health
```

## 历史版本：Claude-Agent 检测器（已退役）

`tools/claude_detector/`（Working Memory + Long-term Memory 架构，Claude Agent SDK + `pattern_match.py` 精确子序列匹配）是 pyguard 的**上一代实现**，已切回 OpenAI 兼容路径（即上面的 `core/PackageAnalyzer`），整目录原样保留仅作回滚分支，当前未接线。对应的 `.claude/skills/pyguard-detector/` skill 也仅属于该退役路径。详见 `Changelogs/CHANGELOG.md`。
