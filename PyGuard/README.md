# PyGuard Agent-Based Malware Detector

基于 Agent SDK 的软件包恶意代码检测工具，使用 **Working Memory + Long-term Memory** 架构替代传统的 RAG + Embedding 方案。

## 架构概述

```
┌─────────────────────────────────────────────────────────────────────────┐
│                           PyGuard Detection Flow                         │
├─────────────────────────────────────────────────────────────────────────┤
│                                                                          │
│  ┌──────────────┐    ┌──────────────┐    ┌──────────────────────────┐   │
│  │   Package    │───>│  Pre-filter  │───>│     Agent Analysis       │   │
│  │   Input      │    │  (Python)    │    │   (Working Memory)       │   │
│  └──────────────┘    └──────────────┘    └──────────────────────────┘   │
│                             │                        │                   │
│                             │                        ▼                   │
│                             │            ┌──────────────────────────┐   │
│                             │            │   Pattern Matching       │   │
│                             │            │  (Long-term Memory)      │   │
│                             │            └──────────────────────────┘   │
│                             │                        │                   │
│                             ▼                        ▼                   │
│                      ┌─────────────────────────────────────────────┐    │
│                      │              Final Verdict (JSON)            │    │
│                      └─────────────────────────────────────────────┘    │
│                                                                          │
└─────────────────────────────────────────────────────────────────────────┘
```

## 核心概念

### Working Memory（工作记忆）

Agent 在分析过程中动态累积的上下文信息，包括：

- **包声明用途**：从 README、package.json、setup.py 提取的包描述
- **文件分析结果**：每个文件的行为序列、可疑代码片段
- **跨文件关联**：import 依赖、函数调用链
- **行为偏离**：实际行为与声明用途的差异

Working Memory 存在于 Agent 的上下文窗口中，随着分析过程实时更新。

### Long-term Memory（长期记忆）

预先构建的知识库，以 JSON 文件形式存储：

| 文件 | 大小 | 内容 |
|------|------|------|
| `pattern_catalog.json` | 1.1MB | 304 个恶意行为模式的语义描述、安全评估、区分规则 |
| `representative_cases.json` | 1.6MB | 每个模式的 2-4 个典型案例（benign + malware 对比） |
| `subsequence_index.json` | 22KB | 行为序列到模式 ID 的映射索引 |

Agent 通过 `pattern_match.py` 脚本查询 Long-term Memory，获取与当前包行为匹配的已知恶意模式。

## 检测流程

### Phase 1: Pre-filter（预过滤）

**执行者**：`file_filter.py`（纯 Python，无 LLM 调用）
**耗时**：约 0.1 秒

三层过滤策略：

1. **Layer 1 - 跳过非代码文件**
   - 文档：`.md`, `.txt`, `.rst`, `.html`
   - 图片：`.png`, `.jpg`, `.svg`
   - 编译产物：`.pyc`, `node_modules/`, `__pycache__/`
   - 元数据：`LICENSE`, `PKG-INFO`, `.egg-info/`

2. **Layer 2 - 标记必分析入口点**
   - PyPI：`setup.py`, `__init__.py`, `pyproject.toml`
   - NPM：`package.json`, `index.js`, `preinstall.js`, `postinstall.js`

3. **Layer 3 - 可疑度评分**
   - 关键词匹配：`eval()`, `exec()`, `subprocess`, `os.system()`
   - 网络行为：`requests.post()`, `urllib`, `socket.connect()`
   - 敏感数据：`os.environ`, `~/.ssh/`, `AWS_SECRET`
   - 混淆特征：高熵字符串、hex escape 密度、JSFuck、`_0x` 变量名
   - 可疑域名：`discord webhook`, `ngrok.io`, `pastebin.com`

评分 ≥ 2 的文件标记为 suspicious，进入分析队列。

### Phase 2: Agent Analysis（智能分析）

**执行者**：Agent SDK（调用 LLM）
**耗时**：30-90 秒（取决于文件数量）

Agent 执行以下步骤：

1. **读取 README** → 理解包声明用途，存入 Working Memory
2. **逐文件分析** → 读取代码，提取行为序列：
   ```
   action_sequence: ["download_file_url", "basic_write_operations", "execute_shell_command"]
   api_sequence: ["requests.get()", "open()", "os.system()"]
   intention_sequence: ["payload_download", "remote_code_execution"]
   ```
3. **对比声明用途** → 标记偏离行为（如：声明是 "admin check"，实际执行网络下载）
4. **跨文件追踪** → 如果文件 A import 了文件 B，继续分析 B

### Phase 3: Pattern Matching（模式匹配）

**执行者**：`pattern_match.py`（Agent 通过 Bash 调用）

将提取的 action sequence 与 Long-term Memory 中的 304 个已知模式进行精确子序列匹配：

```bash
python3 pattern_match.py '["download_file_url", "basic_write_operations", "execute_shell_command"]'
```

匹配类型：
- **exact**：完全匹配
- **contains_input**：输入序列是模式的子序列
- **contained_by_input**：模式是输入序列的子序列

匹配到的模式提供：
- `semantic_summary`：模式的语义描述
- `security_assessment`：安全风险评估
- `distinction_rules`：区分 benign/malware 的规则
- `representative_cases`：典型案例对比

### Phase 4: Final Verdict（最终裁决）

Agent 综合以下信息生成判决：

- Working Memory 中的文件分析结果
- Long-term Memory 中匹配的恶意模式
- 行为与声明用途的偏离程度

输出结构化 JSON 报告：

```json
{
  "is_malicious": true,
  "confidence": 0.99,
  "risk_level": "high",
  "package_purpose": "basic package to check if user has admin",
  "reasoning": "...",
  "matched_patterns": ["257", "295"],
  "file_analyses": [
    {
      "file": "main.py",
      "is_malicious": true,
      "action_sequence": ["download_file_url", "execute_shell_command"],
      "llm_reasoning": "Downloads and executes remote executable...",
      "code_snippet": "os.system('start cmd.exe /c start C://Kingston//server.exe')"
    }
  ]
}
```

## 文件结构

```
tools/claude_detector/
├── __init__.py              # 模块入口
├── agent.py                 # Agent 封装，构建 prompt，解析结果
├── file_filter.py           # 三层预过滤器
├── pattern_match.py         # 精确子序列匹配（CLI 工具）
├── knowledge_exporter.py    # 知识库导出脚本（pkl → JSON）
│
├── knowledge/               # Long-term Memory
│   ├── pattern_catalog.json       # 304 个模式描述
│   ├── representative_cases.json  # 典型案例库
│   ├── subsequence_index.json     # 行为序列索引
│   └── detection_heuristics.md    # 检测方法论
│
└── action_categories/       # 行为分类体系
    └── action_classification.json  # 1190 个 API 行为分类
```

## API 接口

### 内部调用

```python
from tools.claude_detector import run_analysis

flag, report, execution_time = run_analysis(
    package_path="/path/to/unzipped/package",
    package_manager="pypi"  # or "npm"
)

# flag: 0=benign, 1=malicious, 3=error
# report: JSON string (legacy format for Frontend compatibility)
# execution_time: seconds
```

### HTTP API

```bash
curl -X POST http://localhost:8001/detect \
  -H "Content-Type: application/json" \
  -d '{
    "package_path": "/app/pyguard/packages/PyGuard/adm3-1.8.0",
    "compressed_path": "/app/pyguard/packages/PyGuard/adm3-1.8.0.zip",
    "package_name": "adm3",
    "version": "1.8.0",
    "package_manager": "pypi",
    "detect_tools": ["pyguard"]
  }'
```

## 配置

### 超时设置

`configs/config.py`:
```python
TOOL_TIMEOUT = 600  # 10 分钟
```

### 并行执行

每个包的检测在独立进程中运行，多个包可以并行分析。共享同一个 Max 账号认证。

## 部署

### Docker 容器启动

```bash
# 1. 构建镜像
docker-compose up -d --build pyguard

# 2. 登录 CLI（只需一次，token 持久化在 volume 中）
docker exec -it MaliVerse-PyGuard claude login

# 3. 启动 API server
docker exec -d MaliVerse-PyGuard python /app/pyguard/api_server.py

# 4. 验证健康状态
curl http://localhost:8001/health
```

## 与传统 RAG 方案的对比

| 方面 | RAG + Embedding | Agent + Memory |
|------|-----------------|----------------|
| 知识存储 | 向量数据库 | JSON 文件 |
| 查询方式 | 相似度检索 | 精确子序列匹配 |
| 上下文理解 | 静态 chunk | 动态累积 Working Memory |
| 推理能力 | 依赖检索质量 | Agent 主动分析 + 跨文件关联 |
| 部署依赖 | 需要 embedding API | 仅需 Agent SDK |
| 可解释性 | 中等 | 高（完整推理链） |

## 示例检测报告

检测 `adm3-1.8.0`（已知恶意包，DDoS dropper）：

```
Pre-filter: 8 files → 4 skipped, 4 analyzed
Detection: malicious (confidence: 0.99, risk: high)
Malicious files: adm3/main.py, adm3/__init__.py
Matched patterns: 257, 293, 295, 297, 301

main.py analysis:
  - Downloads server.exe from GitHub "RoDDoS" repository
  - Creates directory C:\Kingston
  - Executes via os.system("start cmd.exe /c start C://Kingston//server.exe")
  - Function named "close()" to disguise malicious intent
  - Silent exception handling to hide errors
```
