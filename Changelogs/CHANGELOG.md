# MaliVerse Changelog

按日期倒序记录每一次迭代。格式说明见 [README.md](./README.md)。

**Current version: V2.0.0**

---

## [V2.0.0] - 2026-05-15

### IntelliRadar
- LLM 后端从 Claude Agent SDK 切回 OpenAI gpt-5.5 (reasoning_mode)，理由：Claude 凭证失效，统一回 OpenAI 路径 (analysis/intelliradar_analyzer.py 的 import 改回 utils.llmquery.LLMAgent)
- 4 个 LtM prompt + entity-1 共享定义都加上 13 项 ecosystem 白名单：pypi/npm/maven/nuget/rubygem/go/vscode/mcp/skill/chrome/crates/packagist/wordpress (prompts/EntityRules/entity-1, prompts/LtM_prompts/{unified_analysis,entityextract_cot_fewshot,entityrelation_cot_fewshot,infoverify_cot_fewshot})
- 每个 prompt 加 STRICT RULE：不在 13 项内的 Package Manager 一律 drop；infoverify 阶段额外做大小写归一化（PyPI→pypi、NPM→npm 等）
- 调度从 `schedule.every(6).hours` 改成"完成后等 10 分钟再下一轮"的简单循环 (main.py)
- 新增补量脚本 reanalyze_missing.py：扫出 6859 条 content 存在但缺 verify 的历史记录全部重跑；最终 6827 成功 / 31 失败 (新文件: reanalyze_missing.py)
- 历史数据库里 4 条 status=running 的僵尸 task 已识别但保留（与本次代码改动无关）

### PkgGuard
- pyguard 工具切回 OpenAI 路径：调用 core.PackageAnalyzer 而非 tools.claude_detector (detect/cascade_tools.py:236 函数体重写)
- tools/claude_detector/ 整目录原样保留作为可回滚分支，未删任何文件
- api_server.py 工具 worker 进程 daemon=True → daemon=False，根因：daemon 进程不允许 fork 子进程，导致 PackageAnalyzer 内部 ProcessPoolExecutor 全部抛 "daemonic processes are not allowed to have children" (api_server.py:233)
- file_analysis_workers: 3 → 1 → 3：先调 1 紧急止血，daemon=False 修好后调回 3，恢复每包内 3 文件并行分析 (configs/llm_config.json)
- 内存生命周期回归正确：每个 worker 子进程跑完文件后死掉 → OS 立即回收，容器 RSS 从 12.94 GB 降到 1-2 GB
- 2 个最终判定 prompt 加 IoC 启发式：loopback/RFC1918/官方 registry 标 BENIGN 信号；公网裸 IP/随机域名/动态 DNS/exfil 服务（telegram/discord webhook/pastebin）标 MALICIOUS 信号；GitHub 单独标"非天然良性"避免被滥用为 dropper 主机 (resources/prompts/rag_prompts/{malware_detection,basic_detection}_prompt.txt)
- llm_config.json：query_type=openai, openai_api_model=gpt-5.4-mini, reasoning_mode=true, embedding_backend=openai (configs/llm_config.json)

### PkgMonitor
- guarddog gating 修复：`if guarddog_flag == 1` → `if guarddog_flag in (1, 2, 3)`。原逻辑下 guarddog timeout/error 会让 pyguard 直接被打成良性兜底；正确语义是 timeout/error 时 pyguard 应该独立检测 (detection_tools.py:107)
- pyguard_tasks 表清理 19 条历史 status=started 的僵尸记录（每次容器 restart 都会留 1 条），统一改为 success（不影响 rescan，rescan 扫的是 threats 表）

### 历史数据决定
- 29649 条 pyguard=3 的历史记录不做 rescan：26539 条已被其他工具判 malicious 不影响业务展示；剩 3110 条 detection_flag=error 量小可放任。新流量已修，未来数据干净

---
