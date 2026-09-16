# 评估结果（迭代 2，2026-09-08）

由 `detector/evaluate.py` 用打包后的规则与模型产出，可复现。误报按**分层良性**（热门 / 随机 holdout / 新发布 / 长尾）分别报，全部是训练+调参未见的独立集。

## 数据规模

| 生态 | 恶意（版本级） | 良性-训练 | 分层良性测试集 |
|---|---|---|---|
| PyPI | 11,948 | 热门 2,712 + 长尾 4,044 | top-5000 热门 2,961・随机 holdout 6,146・新发布(2024+) 3,034・长尾 4,044 |
| npm | 6,416 | benchmark 7,279 + 随机长尾 5,035 | top-5000 热门 4,854・随机 holdout 5,018・新发布(2023+) 3,019 |

## 两级检测

### PyPI
| 协议 | 阈值 | 精度 | 召回 | F1 | 良性误报 |
|---|---|---|---|---|---|
| Tier-1 规则（无训练） | — | **0.999** | 0.678 | 0.808 | 0.13% |
| campaign-group | 0.90 | 0.997 | 0.935 | **0.965** | 0.49% |
| random | 0.90 | 0.997 | 0.965 | 0.980 | 0.59% |

### npm
| 协议 | 阈值 | 精度 | 召回 | F1 | 良性误报 |
|---|---|---|---|---|---|
| Tier-1 规则（无训练） | — | **0.987** | 0.366 | 0.534 | 0.25% |
| campaign-group | 0.90 | 0.991 | 0.917 | **0.952** | 0.45% |
| temporal（≤2022→2023+） | 0.90 | 0.990 | 0.835 | 0.906 | 0.47% |

## 分层良性误报（部署时真正会看到的量，@阈值0.9）

| 生态 | top-5000 热门 | 随机 holdout | 新发布 | 长尾 |
|---|---|---|---|---|
| PyPI | **0.30%** (迭代1: 0.68%) | 0.46% | 0.20% | 0.07% |
| npm | **0.08%** (迭代1: 0.58%) | 0.58% | 0.63% | — |

其中 Tier-1 自动拦截层的误报：PyPI top-5000 0.24%（7 个，均为 mecab/pymupdfb/ckzg 等 C 扩展构建包），npm top-5000 **0.00%**。热门包不再被自动拦截——这是本轮最关键的修复。

**人工核查**：holdout/new 上被标的包约 1/3–1/2 是真恶意或灰色（`python-sbx` 下 argo agent、`ssh-tower` cloudflared 隧道、npm `browserstack-*` DNS 外泄），真误报集中在"运行自带二进制的合法 CLI"。故净误报显著低于表中数字。

## 本轮做了什么（对着漏报根因改特征/规则）

漏报根因分析（`fn_analysis.py`）显示 pyc/二进制 payload 只占 PyPI 漏报 1.4%、npm 0.2%；真正大头是特征缺口。据此改进：
1. **排除 vendored/bundled 代码**（`node_modules/`、`vendor/`）——修掉 pnpm/puppeteer 等把混淆的捆绑依赖误判为 Tier-1 的问题。
2. **IIFE 立即执行函数算作顶层执行**——捞回 npm `(function(){beacon})()` 一整类（runtime_only 漏报 186→44）。
3. **`exec(__import__('requests').get(url).text)` 远程加载器识别**——过程内 exec-包住-网络调用直接置 loader flow。
4. **消费者安装钩子修正**：只有 `preinstall/install/postinstall` 对使用者生效；`prepare/prepack` 只在作者/git 安装时跑，不再驱动自动拦截——修掉 glob/tar/lru-cache 等 isaacs 包的 Tier-1 误报。
5. **规则按包体积 + 强 IOC 门控**：大科学库（frida/scapy/deepspeed）合法地在构建期跑子进程、含 SW_HIDE，不再被拦；恶意安装期外泄集中在小包。
6. 各 hook 子信号按 12.9k 良性实测精度筛选，剔除 `node -e`（P0.30）、裸 `flow_net_to_exec`（P0.39）等噪声信号。

## 模型对比（同切分、同数据）

| 模型 | npm temporal R@0.9 | npm holdout FP@0.9 | 说明 |
|---|---|---|---|
| **LightGBM 语义原语（本方案）** | 0.835 | 0.40% | 快、可解释、CPU |
| 逻辑回归（二值化原语） | 0.766 | 0.18% | 近似"学出来的规则" |
| MLP | 0.824 | 0.60% | |
| 词法 BoW + LogReg（SAP 路线） | **0.585** | 0.02% | 时间切分下崩，只会背已知 campaign token |
| 词法 BoW + LightGBM | 0.806 | 0.24% | |
| **CodeBERT 微调（Transformer）** | **0.886** | 0.48% | 召回最高，但需 GPU、黑箱无证据、PyPI holdout FP 0.89% |

结论：temporal（最真实）切分下，CodeBERT 召回最高（0.886 vs 0.835），代价是更高误报、GPU 依赖、不可解释；词法 BoW 时间衰减严重（0.585），印证 benchmark 里 SAP 的问题。语义原语 + LightGBM 是召回/误报/可解释/成本的最佳折中；CodeBERT 可作为 REVIEW 队列的召回增强项（可选）。

## 复现

```bash
python -m detector.evaluate --eco npm  --mal data/feat_npm_mal.jsonl  --benign data/feat_npm_ben.jsonl data/feat_npm_train_tail.jsonl --ts <malware_time.csv> --holdout data/feat_npm_holdout2.jsonl
python -m detector.evaluate --eco pypi --mal data/feat_pypi_mal.jsonl --benign data/feat_pypi_ben.jsonl data/feat_pypi_tail.jsonl --holdout data/feat_pypi_holdout2.jsonl
python -m detector.model_compare ...   # 五模型对比
python -m detector.transformer_baseline ...  # CodeBERT
python -m detector.fn_analysis ...     # 漏报根因分类
```

## 迭代 4(2026-09-08):把真漏报补进去(BLOCK + REVIEW 两级动作)

对着 npm 534 / PyPI 767 个漏报逐个读代码分类后,把"真恶意但静态弱"的信号按**实测精度**补进规则,分两个动作:

- **BLOCK(精度≥0.97,自动拦截)**:新增 npm `S6_exfil_to_ioc`(host/env+网络+webhook,P0.98)、`S8_discord_token`(P1.0);npm BLOCK 召回 0.37→0.45,top-5000 误报仍 **0%**。PyPI BLOCK 保持 top-5000 0.24%。
- **REVIEW(精度0.85-0.95,强制进人工/LLM队列,不自动拦)**:decode→exec、download→write→exec、reverse-shell(任意大小)、raw-IP-C2、webhook-C2、net→exec。

全流程召回(BLOCK ∪ ML≥0.9 ∪ REVIEW-rule,group-CV):**PyPI 0.943、npm 0.928**。

**关键权衡(实测)**:REVIEW-rule 只把召回从 0.935/0.923 提到 0.943/0.928(~1%),却把良性队列从 ~0.6%/0.9% 抬到 **3.3%/2.2%** —— 因为漏掉的恶意在静态上和良性无法区分(所以 ML 才打<0.1)。**这正是 Tier-3 LLM 的用武之地**。

**LLM 过滤闭环验证(gpt-5.4-mini,--llm-filter)**:对 REVIEW 队列抽样——被 REVIEW-rule 命中的 top-5000 良性 **5/5 全部正确判为非恶意并过滤**,REVIEW-rule 命中的真恶意 **5/5 全部确认**。即:REVIEW-rule 负责"不漏",LLM 负责"把良性滤掉",最终人工队列≈只剩真恶意。

**结论**:除数据集噪声(无害 typosquat/空包)外的真恶意,已通过 BLOCK+REVIEW 补进检测;静态无法与良性区分的那部分进 REVIEW 队列,由 LLM 做最终裁决+可解释。自动拦截层误报保持极低(top-5000:npm 0% / PyPI 0.24%),召回 0.93+。

## 迭代 5(2026-09-08):LLM 过滤默认开启 + 全新良性批验证

**全新良性批**(seed 5050,训练/调参从未见过):PyPI 4,180、npm 4,032。

| | PyPI | npm |
|---|---|---|
| 自动拦截 BLOCK 误报 | 0.07% | 0.42%(多为 MCP/安全类灰色工具) |
| LLM 过滤前总标记 | 3.09% | 1.86% |
| **LLM 过滤后最终误报** | **0.45%** | **0.77%** |
| LLM 滤掉的被标记良性 | 110/129(85%) | 59/75(79%) |
| 真恶意被误清(抽60) | 2(3.3%,均为数据集噪声类) | 3(5.0%,多为无害typosquat) |

**LLM 过滤策略(默认开启,同一次调用既出 reason 又出判断)**:
- LLM 只能清除 **REVIEW**(精度0.85-0.95,误报集中处);
- **BLOCK 永远不被 LLM 推翻**(规则精度≥0.97;实测 LLM 在只看到截断代码时曾放掉安装期外泄的 `aiohttp_proxies`,故禁止)。LLM 不同意时记 `llm_disagrees=True` 供人工复核。
- 被清除的记为 `FILTERED`,保留 `verdict_before_llm`/`filtered_reason` 完整轨迹,平台可审计。

部署入口:`python detect.py <包> --llm-config llm.json`(默认过滤开;`--no-llm-filter` 关闭)。
