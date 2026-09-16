# Tier-1 阻断规则(全部整理)

规则是纯函数 `feature_dict -> bool`,评估与线上扫描逐字共用(`detector/rules.py`)。设计原则:**高精度、可自动拦截**,召回交给 Tier-2 ML + Tier-3 LLM。每条规则的门控依据是在 12.9k(npm)/13k(PyPI)独立良性上实测的精度。

## PyPI(6 条)

| 规则 | 触发条件(要点) | 目标行为 |
|---|---|---|
| S1_obfuscated_and_exec | 混淆(`getattr(__builtins__)` / `chr`拼接+位运算 / 非ASCII标识符)+ 执行能力 + **小包(≤3 .py)** + (解码payload 或 强IOC 或 多次getattr) | 混淆安装器 |
| S2_packed_payload_is_code | 解码/解压常量的内容是 payload(下载执行/webhook)或被 eval + 小包(≤8) | 加载器 |
| S3_code_string_dropped | 安装期把代码字符串写文件并执行/隐藏 + 小包 + (隐藏窗口/强IOC/payload) | dropper |
| S4_install_time_network_ioc | 安装期网络/执行 + IOC(webhook/IP/隐藏窗口/下载执行)+ **小包(≤8)** | 安装期外联(含 esquelesquad powershell 隐藏窗口大批量) |
| S5_install_time_sysinfo_exfil | 安装期 sysinfo/env → 网络的数据流 + (强IOC 或 小包) | 数据外泄 |
| S6_reverse_shell_or_persist | 反弹shell / (持久化+隐藏窗口+强IOC) + 执行/网络 + 小包 | 反弹shell/持久化 |

**关键门控**:所有网络/混淆类规则按**包体积**门控。大科学库(frida/scapy/deepspeed 数百个 .py)合法地在构建期跑子进程、含 `SW_HIDE`/URL,加体积门后不再误拦——这把 PyPI top-5000 热门包的 Tier-1 误报从 0.61% 降到 0.24%。

## npm(5 条)

| 规则 | 触发条件(要点) | 目标行为 | 实测精度 |
|---|---|---|---|
| S1_hook_cmd_malicious | 消费者安装钩子命令含 shell/裸IP/base64/管道执行/反弹shell/webhook/URL,且非已知构建工具 | 钩子命令恶意 | 各子信号 P≥0.97 |
| S2_exfil_flow | host/env 信息 → 网络调用,且目标是可疑endpoint | 数据外泄 | P=0.988,recall 25% |
| S3_packed_payload_is_code | 解码内容是 payload(下载执行/webhook)或被 eval + 小包 | 加载器 | 高 |
| S4_reverse_shell | 反弹shell字符串 + 执行/网络能力 + 小包 | 反弹shell | P=0.97 |
| S5_obfuscated_payload | `_0x` 混淆 + 解码payload + 小包(非vendored) | 混淆载荷 | P=1.0 |

**关键修复**(把 npm top-5000 热门包 Tier-1 误报从 0.58% 降到 **0.00%**):
1. **只算消费者钩子** `preinstall/install/postinstall`;`prepare/prepack` 只在作者/git安装时跑,不驱动自动拦截 —— 修掉 glob/tar/lru-cache 等 isaacs 包的误报。
2. **排除 vendored/bundled 代码**(`node_modules/`、`vendor/`)—— 修掉 pnpm/puppeteer 把捆绑依赖的混淆误判。
3. 剔除噪声子信号:`node -e`(P0.30,funding 提示)、裸 `flow_net_to_exec`(P0.39)。
4. **解析 shell 钩子脚本**(install.sh/.bat 被消费者钩子引用时,读其内容)—— 捞回 dot-environment 等 payload 在 .sh 里的一批。

## 三级检测架构

```
包 → 特征提取(能力/上下文/数据流/解码回收/混淆/IOC)
      │
   Tier-1 规则(上表, 无训练) ──命中──→ BLOCK
      │未命中
   Tier-2 语义 LightGBM 打分
      ├─ <0.1 ──────→ ALLOW
      ├─ 0.1–0.9 ───→ 灰色地带
      └─ ≥0.9 ──────→ REVIEW
      │
   Tier-3 LLM(对 BLOCK/REVIEW/灰色, 或 --llm-all 对全部)
      → 产出:哪个文件、哪几行、什么行为、为什么(可解释)
      → --llm-filter:LLM 高置信判良性可把 BLOCK/REVIEW 降级为 FILTERED(降误报)
```
