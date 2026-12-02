# AI 协查漏洞挖掘工作流 · AI-Assisted Vulnerability Discovery Workflow

> **⚠️ 边界声明（请先读完再使用）**
>
> 本仓库是一套**标准化工作流**，让 AI 作为你的**协查员**参与代码审计。
> AI **不具备漏洞确认权**。漏洞真实性校验、风险等级判定、PoC 编写——这些始终由人类研究员负责。
>
> - ✅ AI 负责：辅助阅读长代码、梳理调用链、标记可疑点、生成 CodeQL 规则草稿、提供攻击面猜想
> - 👤 你负责：漏洞真伪验证、风险判定、PoC 编写、最终报告
>
> 本仓库**不提供"AI 一键挖出漏洞"的解决方案**。行业反感此类表述，请理解为"让 AI 帮你省一遍初筛时间"。

---

## 目录结构

```
repo/
├── README.md                         ← 你现在看的文件
├── .gitignore                        ← 安全结界
├── requirements.txt                  ← Python 依赖
├── config/
│   └── config.example.yaml           ← 配置模板（复制为 config.yaml 后填写）
├── prompts/
│   ├── code_audit_v5f.md             ← 默认审计 Prompt（英文，~1560 token，适配 5120 ctx）
│   ├── code_audit_v5e.md             ← 上一版英文 Prompt（v5 + 负向 few-shot）
│   ├── code_audit_v5.md              ← 中文 v5（需更大 num_ctx）
│   ├── code_audit_v6.md              ← 实验版 Prompt（负例抽象化；实测召回退化，未采用）
│   ├── code_audit.md                 ← 通用代码审计 Prompt（扫一遍标疑点）
│   ├── vulnerability_conjecture.md   ← 漏洞猜想 Prompt（盯住一块猜怎么打）
│   ├── codeql_rule_gen.md            ← CodeQL 规则生成 Prompt
│   └── prescreen_rules.yaml          ← 高危调用预筛规则（命中才送模型）
├── scripts/
│   ├── slice_source.py               ← 源码切片器
│   ├── run_audit.py                  ← 把切片喂给 AI（Ollama / Claude / DeepSeek / mock）
│   ├── export_findings.py            ← 导出可疑点清单（JSON + Markdown）
│   ├── export_reviews.py             ← 按复核状态导出（派生视图，可随时重算）
│   ├── benchmark.py                  ← 质量度量基线（Recall / Precision / F1 / 分类别指标）
│   └── run_all.py                    ← 一键入口：slice → audit → export → benchmark 全链路编排
├── webapp/                           ← 可视化平台（本地 FastAPI + 原生单页）
│   ├── app.py                        ← 后端 API
│   └── static/index.html · app.js · style.css  ← 前端
├── tests/
│   ├── test_audit_core.py            ← 核心逻辑（缓存、校验、预筛）
│   ├── test_export_and_benchmark.py  ← 导出与 benchmark
│   ├── test_slice_and_pipeline.py    ← 切片与全链路 mock
│   ├── test_webapp.py                ← 可视化平台 API 与安全
│   ├── test_review_export.py         ← 复核结果导出
│   └── test_live_providers.py        ← 真实 Provider 冒烟测试（默认跳过）
└── experiments/
    ├── template.md                   ← 单次实验日志模板
    └── runs/                         ← 每次实验的运行数据（.gitignore 已忽略）
```

---

## 快速上手

### 1. 安装依赖

```bash
pip install -r requirements.txt
```

### 2. 准备本地模型（默认 provider = ollama）

```bash
winget install Ollama.Ollama.Portable   # Windows；macOS/Linux 见 ollama.com
ollama serve                            # 启动服务，保持该终端运行
ollama pull qwen2.5-coder:7b            # 默认推荐，约 4.7GB
# 内存充足、追求更高召回：ollama pull codellama:13b   # 约 7.4GB
```

> 纯 CPU 环境：`config.yaml` 里 `runtime.max_workers` 设 `1`、`ollama.timeout_seconds` 设 `1200`。
> 13B 单切片约 1-5 分钟；内存不足 12GB 时用默认 7B，或更小的 `qwen2.5:3b`，或把 `slice.max_lines_per_chunk` 调小。
> `run_audit.py` 启动时会先请求 `/api/tags` 做预检：服务未启动或模型未安装会立即退出并给出修复命令，不会等切片逐个超时。

### 3. 准备配置

```bash
cp config/config.example.yaml config/config.yaml

# 如果用 Claude API，设置环境变量
export ANTHROPIC_API_KEY=sk-ant-xxxx

# 如果用 DeepSeek 官方 API，设置环境变量
export DEEPSEEK_API_KEY=sk-xxxx
```

> **数据边界与隐私**
> - `ollama` / `mock`：全程本地，源码不出机器。
> - `claude`：会把源码切片和 Prompt 发送到 `https://api.anthropic.com`。涉密或不允许外传的代码请勿使用该模式。
> - `deepseek`：会把源码切片和 Prompt 发送到 `https://api.deepseek.com`（或配置的 `base_url`），按 token 计费。同样不适合涉密代码。
> - 密钥只放环境变量（`ANTHROPIC_API_KEY` / `DEEPSEEK_API_KEY`）；`config.yaml` 里写明文 key 会触发警告，且不要把 key 提交到仓库。
> - `claude` / `deepseek` 对 429、5xx 和连接/超时错误自动指数退避重试（默认 2 次，见各自配置段的 `retry_times` / `retry_backoff_seconds`）；重试用尽仍失败会明确报错，不会静默返回空结果。空响应同样会给出明确错误。
> - 真实 Provider 冒烟测试默认跳过；需要时设置 `RUN_LIVE_PROVIDER_TESTS=1` 和对应 API Key，运行 `pytest tests/test_live_providers.py -q`（会产生真实 API 调用与费用）。

### 4. 对一个项目跑一遍

#### 4.1 一键入口（推荐）

`run_all.py` 串联 **slice → audit → export → benchmark** 全链路，自动做门控校验，产出完整 artefact 集合到 `experiments/runs/<timestamp>/`。

```bash
# 最简（默认 Ollama + code_audit_v5 prompt + demo_target）
python scripts/run_all.py

# 自定义目标 + 跳过 benchmark（benchmark 测速会额外请求一次模型）
python scripts/run_all.py \
  --target ./path/to/target_repo/ \
  --prompt code_audit_v5 \
  --provider ollama \
  --skip-benchmark

# 无 LLM 依赖的 mock 跑通（秒级，用于验证工作流编排是否正常）
python scripts/run_all.py --provider mock

# 10 分钟快速验证：真实 Ollama 但只审前 3 个切片（避免等完整扫描）
python scripts/run_all.py --target ./target_repo --max-slices 3 --skip-benchmark

# 指定输出目录
python scripts/run_all.py -o experiments/runs/my_experiment/

# 审计步骤整体超时（默认按 ollama.timeout_seconds × 切片数 + 300 自动推算）
python scripts/run_all.py --target ./target_repo --audit-timeout 3600

# audit 部分切片失败后补齐：重跑同一个 run_dir（-o 指向它），已成功的切片自动跳过
python scripts/run_all.py --target ./target_repo -o experiments/runs/<timestamp>
```

**断点续跑**：`run_audit.py` 默认续跑，每条结果写完立即落盘。复用条件不是简单的“文件+行号”，而是完整指纹：**文件范围 + 源码 SHA256 + Prompt 哈希 + 模型 digest + 生成参数**。源码、Prompt、模型或参数任一变化都会自动重跑；没有 `cache_key` 的旧格式结果也会安全失效，不会混入新报告。要强制全部重跑加 `--overwrite`。

**snippet 源码校验**：每条 finding 在审计阶段就与对应源码切片比对，支持逐字和空白归一化两种严格匹配。找不到的标记 `snippet_verified=false`，导出时进入独立的“已隔离”清单，不计入正常可疑点，也不参与 benchmark 的 TP/FP；报告会保留它们用于排查模型幻觉。其中"照抄 Prompt 示例"的会再单独归为「已忽略」，只在概览里给数量与类别统计，不再逐条干扰审阅（详见 `findings_summary.json` 的 `example_copy_findings`）。

**产出文件（全在 run_dir 下）**：
| 文件 | 说明 |
|------|------|
| `slices.jsonl` | 切片结果 |
| `audit_results.jsonl` | AI 审计原始输出 |
| `findings_summary.json` | 结构化可疑点清单 |
| `findings_report.md` | 人工可读报告（绝对行号；伪造 snippet 单独隔离，不计入可疑点） |
| `benchmark_report.txt` | 质量度量（Recall / Precision / F1 / 分语言 / 置信区间；分难度与负例仅当真值含对应字段时才有意义） |
| `run_manifest.json` | 运行元数据（含 Prompt/模型/参数指纹、各步骤退出码与耗时） |

**返回协议**：
- exit code `0`：全链路成功（status=ok）
- exit code `1`：audit 部分切片失败但后续步骤跑完（status=partial），重跑同一 run_dir 可续跑补齐
- exit code `2`：target 不存在、slice/audit 门控失败，或 export/benchmark 步骤失败（status=failed）

#### 4.2 手动分步（需要精细控制时）

```bash
# Step 1: 切片
python scripts/slice_source.py \
  --target ./path/to/target_repo/ \
  --max-lines 150 \
  --overlap 20

# Step 2: 审计（默认 Ollama 本地模型，prompt 默认 code_audit_v5）
python scripts/run_audit.py \
  --config config/config.yaml \
  --slices ./experiments/runs/<timestamp>/slices.jsonl \
  --prompt code_audit_v5 \
  --output ./experiments/runs/<timestamp>/audit_results.jsonl

# （可选）用漏洞猜想 prompt 针对特定逻辑跑
python scripts/run_audit.py \
  --config config/config.yaml \
  --slices ./experiments/runs/<timestamp>/slices.jsonl \
  --prompt vulnerability_conjecture \
  --output ./experiments/runs/<timestamp>/conjecture_results.jsonl

# Step 3: 导出清单
python scripts/export_findings.py \
  --results ./experiments/runs/<timestamp>/audit_results.jsonl \
  --output-dir ./experiments/runs/<timestamp>/

# Step 3.5（可选）：质量度量（默认 v2 匹配口径）
python scripts/benchmark.py \
  --results ./experiments/runs/<timestamp>/audit_results.jsonl

# 对真实项目使用自己维护的真值集（JSON/YAML）
python scripts/benchmark.py \
  --results ./experiments/runs/<timestamp>/audit_results.jsonl \
  --ground-truth ./my_ground_truth.yaml

# Step 4: 人工复核 findings_report.md，在实验日志里记录结论
```

#### benchmark.py 参数与指标（v2）

**CLI 参数**

| 参数 | 默认 | 说明 |
|------|------|------|
| `--results` / `-r` | 必填 | `run_audit.py` 输出的 `audit_results.jsonl` |
| `--match-policy` | `v2` | 真值匹配口径。`v2`：anchor + category_set + 负例；`v1`：历史基线，仅用于对账 |
| `--split` | 全部 | 只评测真值 `split` 字段等于该值的样本。内置真值全部为 `dev`，`holdout` 仅对自定义真值有效；无匹配样本时直接报错 |
| `--json-out` | 关闭 | 将完整指标写入 JSON 文件，供流水线消费 |
| `--bootstrap` | `0` | 自助重采样次数；`>=200` 时给出 Recall / Precision 的 bootstrap 区间 |
| `--group-adjacent` | 关闭 | 额外输出相邻真值的组口径召回；严格口径 Recall 仍为主 |
| `--ground-truth` | 内置真值 | 外部真值 JSON/YAML 路径 |
| `--truth-only` | 关闭 | 只打印真值清单（仍需传 `-r`） |
| `--measure-speed` | 关闭 | 额外发一次请求测 TTFT 与 tokens/s |
| `--host` / `--model` | `http://localhost:11434` / `codellama:13b` | 仅 `--measure-speed` 测速时使用，与流水线默认模型无关 |

**常用组合**

```bash
# 默认 v2 口径
py -3.11 scripts/benchmark.py -r experiments/runs/<ts>/audit_results.jsonl

# 与历史基线对账（切换口径会改变基线，务必显式带上）
py -3.11 scripts/benchmark.py -r experiments/runs/<ts>/audit_results.jsonl --match-policy v1

# 指标落盘 + 置信区间
py -3.11 scripts/benchmark.py -r experiments/runs/<ts>/audit_results.jsonl \
  --json-out experiments/runs/<ts>/benchmark_metrics.json --bootstrap 500

# 自定义真值含 holdout 时只评留出集，并查看相邻真值组口径
py -3.11 scripts/benchmark.py -r experiments/runs/<ts>/audit_results.jsonl \
  --split holdout --group-adjacent

# 检查真值清单
py -3.11 scripts/benchmark.py -r experiments/runs/<ts>/audit_results.jsonl --truth-only
```

**匹配口径差异**

- `v2`（默认）：`anchor` 命中即 TP，行号仅兜底；`category_set` 取交集；同文件同片段的多条标记聚合为一条（类别取并集）；`expected=silent` 只统计误报，不进召回分母。
- `v1`：类别严格相等 + `LINE_WINDOW=10` + 摘录覆盖真值行，保留历史行为。
- 报告首行打印 `匹配口径 / 真值版本 / 切分`；`truth_version` 是真值集指纹。跨版本对比必须保证口径与真值版本一致。

**报告字段**

`recall` / `precision` / `f1`、`total_chunks` / `prescreened_chunks` / `model_audited_chunks` / `coverage_rate`、`per_category`、`per_language`、`per_difficulty`、`cross_file`、`negatives`（负例误报）、`shadow_hits`（相邻真值挤占）、`group_recall`（仅 `--group-adjacent`）、`recall_ci` / `precision_ci`（Wilson 95%）、`bootstrap`（可选）、`quarantined_excluded`（snippet 未校验被隔离的标记数）。

**真值文件格式**

数组或 `{"ground_truth": [...]}`。最小字段为 `file` + 正整数 `line` + `category`（可选 `desc`）；v2 可选字段如下：

| 字段 | 默认 | 说明 |
|------|------|------|
| `id` | `T001`… | 稳定标识，便于报告对账 |
| `anchor` | 无 | 规范化片段或正则；命中即 TP，此时 `line` 可省略 |
| `category_set` | `[category]` | 该位置允许的类别集合，命中任一即可 |
| `expected` | `vuln` | `silent` 表示安全负例，参与误报统计、不进召回分母 |
| `difficulty` | `unspecified` | `L1`–`L4` |
| `cross_file` | `false` | 跨文件漏洞 |
| `tolerance` | `10` | 行号兜底容差 |
| `group_id` | 无 | 相邻真值分组，配合 `--group-adjacent` |
| `lang` | 按后缀推断 | 分语言统计 |
| `split` | `dev` | 训练 / 留出集划分 |

### 自动化测试

```bash
# 不需要 Ollama；覆盖缓存失效、snippet 校验、JSON 抢救、预检、导出、benchmark 和 mock 全链路
py -3.11 -m pytest tests -q
```

> **CI**：`.github/workflows/test.yml` 在 push / PR 时用 Python 3.11 执行同一套 `pytest tests -q`，只使用 mock provider，不拉 Ollama、不调用真实 API；真实 Provider 冒烟测试仍默认跳过。

> **样本量说明**：下表所有指标均基于 `demo_target` 基准集——7 个文件、45 条真值（35 条漏洞正例 + 10 条 `safe/safe_patterns.py` 的 `expected=silent` 安全负例；`difficulty` 仅粗分 `L1`/`L2`，未覆盖 `L3`/`L4`）。**小样本波动大**，负例只有 10 条，误报率估计同样不稳定；不同运行间 TP 能差 ±2，F1 波动 ±5% 正常。切勿把这些数字理解为"通用评估结果"，它仅用于对比同一模型在同一集合上 Prompt/参数的相对优劣。对真实项目，请以 snippet 可定位、报告可读、人工复核能闭环为验收标准，benchmark 跳过不跑。

### Prompt 版本对比（同切片 / codellama:7b / benchmark.py LINE_WINDOW=10）

| 版本 | 策略 | Recall | Precision | F1 | TP | FP | 备注 |
|------|------|--------|-----------|-----|-----|-----|------|
| v1 | 初始版，类别粗、无反例 | 25.0% | 16.0% | 19.5% | 4 | 21 | baseline |
| v2 | 强化类别定义 + 反例 | **56.2%** | 25.0% | 34.6% | 9 | 27 | 召回暴涨但"凑类别"幻觉、精确率掉 |
| v3 | 禁凑类别 / 禁抄正例 / 自查清单 | 43.8% | 35.0% | 38.9% | 7 | 13 | FP 砍半，v2→v3 最干净改进 |
| v4 | 正例去字面化（抽象描述） | 25.0% | 13.8% | 17.8% | 4 | 25 | 回退——7B 模型失去识别锚点，放弃 |
| **v5（当前默认）** | v3 + 负向 few-shot 错误示例 | **50.0%** | **44.4%** | **47.1%** | **8** | **10** | TP↑ FP↓，两指标同涨，正例幻觉清零 |
| v6 | v5 负例抽象化（去掉可抄代码）+ CWE 映射 + 同一行单类别 | - | - | - | 0 | 2 | ❌ 13B 在 CVE-2025-6101 上漏报真实 eval 注入、报 2 条误报，召回退化，不采用 |

详见 `SKILL.md`：`.trae/skills/prompt-opt-compare/`。每个版本的完整 artefact 在 `experiments/runs/20261126_121707/` 下（同切片，可直接 benchmark 对比）。

> 注：以下三张表为历史实验数据，当时内置真值为 16 条（4 文件）；当前内置真值为 45 条（7 文件：35 正例 + 10 负例，难度仅 L1–L2），旧数字不可与新结果直接对比。

#### 模型对比（同切片 / 同 `code_audit_v5` / 当时 16 条真值；历史数据）

| 模型 | Recall | Precision | F1 | TP | FP | 解析成功率 | 单切片耗时 |
|------|--------|-----------|-----|----|----|-----------|-----------|
| codellama:7b (Q4_0) | 50.0% | 44.4% | 47.1% | 8 | 10 | 75~100%（偶发 JSON 截断） | ~30s |
| codellama:13b (Q4_0) | 50.0% | 36.4% | 42.1% | 8 | 14 | 100% | ~3min |

13B 的收益主要在**稳定性**（JSON 不再截断、真实项目上不再整片瞎凑），代价是慢约 4 倍、FP 略多。若追求 demo_target 上的 F1 峰值，7B + v5 仍是当前最优；若跑真实项目、要求输出可用，13B 更稳。

#### 上下文预算修正后的复测（num_ctx 5120 / num_predict 1024 / max_lines 150，当时 16 条真值；历史数据）

证据目录：`experiments/runs/20261126_ab_v5e/`（同一切片文件，四组输出 + benchmark 报告）

| 模型 | Prompt | Recall | Precision | F1 | TP | FP | 解析成功率 |
|------|--------|--------|-----------|-----|----|----|-----------|
| codellama:7b | v5（中文） | 56.2% | 50.0% | **52.9%** | 9 | 9 | 100% |
| codellama:7b | v5e（英文） | 56.2% | 42.9% | 48.6% | 9 | 12 | 100% |
| codellama:13b | v5（中文） | 31.2% | 26.3% | 28.6% | 5 | 14 | 100% |
| codellama:13b | v5e（英文） | 25.0% | 23.5% | 24.2% | 4 | 13 | 100% |

结论：
- **7B + v5 仍是默认最优**：上下文不再截断后 TP 8→9、FP 10→9，F1 47.1%→52.9%，纯配置修正带来的收益。
- **v5e（英文版）两个模型 F1 都更低**，不采纳为默认（详见"已否决的实验"）。
- 13B 在 demo_target 上反而从 TP8 掉到 TP5：该集合只有 4 切片/当时 16 条真值，13B 单次运行波动大，不宜据此改默认；真实项目仍以"snippet 可定位 + 报告可读"验收。


#### 上下文预算（实测，决定报告质量的上限）

16GB 机器上 13B 的 `num_ctx` 上限实测是 **5120**（6144 直接 kv cache OOM；7B 可以到 6144）。而 prompt 本身会吃掉大量 token：

| 组成 | 实测 token |
|------|-----------|
| v5 System + User 模板（中文） | 3562 |
| v5e System + User 模板（英文） | 2101 |
| 每行 Python 源码 | ~13 |
| 切片 150 行 | ~1950 |

约束公式：`prompt 基础 token + 13 × max_lines_per_chunk + num_predict ≤ num_ctx`。

超过时 Ollama **不报错**，而是静默截断 prompt——模型会边生成边"忘掉"规则，表现就是类别轮转、误报类型离谱、CWE 乱填。`run_audit.py` 收尾会打印实测 prompt token 与预算，超预算直接 `[WARN]`。默认 13B 配置（num_ctx 5120 / num_predict 1024 / max_lines 150）下：

- v5e：2101 + 1950 + 1024 = 5075 ✓
- v5：3562 + 1950 + 1024 = 6536 ✗（长文件会被截断 1400+ token；demo_target 因文件只有 32-41 行不受影响）

> 默认 prompt 为 v5：v5e 虽然省 1461 token，但 F1 在两个模型上都更低，不采纳为默认；v6 负例抽象化后 13B 漏报真实漏洞，同样不采用。长文件真实项目可把 `max_lines_per_chunk` 降到 60-80 换上下文空间。

#### 已否决的实验（勿重复）

| 版本 | 改法 | 结果 | 结论 |
|------|------|------|------|
| v6-intent | 新增「框架安全写法」负向清单（固定模板名 / 参数化 SQL / 单纯取参一律不报） | 13B F1 42.1% → 18.1%，类别轮转（`pickle.loads`→sql_injection、`sha1`→xss），且抄 prompt 正例 | ❌ 清单式负向说明会诱导逐行配对，7B/13B 同样中招 |
| v5e | v5 逐段英文化（3562→2101 token，解决长切片上下文截断） | 7B F1 52.9%→48.6%（FP 9→12）、13B F1 28.6%→24.2%（TP 5→4） | ❌ 省 token 但召回/精确率都吃亏，不采纳为默认；文件保留作实验证据 |
| v6 | v5 负例去掉可抄代码 + CWE 映射 + 同一行单类别 | 13B 在 CVE-2025-6101 上：0 命中真实 eval 注入（v5 命中）、2 条误报（`print(fstr.format())`→xss、`if dump:`→DoS） | ❌ 负例具体化才是 v5 的召回锚点，抽象化后漏报；文件保留作实验证据 |

### 5. 跑 CodeQL 规则生成

```bash
# 手动把漏洞模式描述 + 示例源码粘进 prompts/codeql_rule_gen.md 的 User Prompt 格式
# 然后用 run_audit.py --prompt codeql_rule_gen 喂给模型
python scripts/run_audit.py \
  --config config/config.yaml \
  --slices experiments/runs/<manual_slices>.jsonl \
  --prompt codeql_rule_gen \
  --output experiments/runs/codeql_rule_raw.jsonl

# 人工检查生成的 .ql 文件是否能编译，质量门槛见 prompts/codeql_rule_gen.md
codeql query compile CustomQuery.ql
```

---

## 工作流设计理念

| 阶段 | 输入 | AI 做什么 | 人做什么 |
|------|------|-----------|----------|
| **切片** | 源码目录 | — | （自动化脚本）按行数 + 重叠切分 |
| **初筛** | 切片 + code_audit.md | 标记可疑点（无判定） | 复核 JSON 结构是否正常 |
| **定向猜想** | 关键函数 + vulnerability_conjecture.md | 猜可能的漏洞类型 | 按优先级验证猜想 |
| **规则固化** | 已验证的真实漏洞 + codeql_rule_gen.md | 生成 CodeQL 规则草稿 | 编译验证 + 过滤误报 + 入库 |
| **实验记录** | 每次实验 | — | 填写 experiments/template.md |

---

## 已实现 vs 规划中

| 能力 | 状态 | 备注 |
|------|------|------|
| 源码按行数切片 + 重叠 | ✅ 已实现 | scripts/slice_source.py |
| Ollama 本地模型调用 | ✅ 已实现 | scripts/run_audit.py |
| Claude API 远程调用 | ✅ 已实现 | scripts/run_audit.py |
| DeepSeek 官方 API 远程调用 | ✅ 已实现 | scripts/run_audit.py（OpenAI 兼容 `chat/completions`） |
| 并发审计 + 重试 | ✅ 已实现 | ThreadPoolExecutor；网络错误/超时/429/5xx 指数退避重试，JSON 解析失败走 repair + salvage，不再重复请求 |
| 断点续跑 | ✅ 已实现 | 复用已有成功切片，只补失败/新增（`--overwrite` 强制重跑） |
| 高危调用预筛 | ✅ 已实现 | 切片里没有任何 sink（eval/exec、os.system、pickle、md5、SQL 拼接、open、硬编码密钥等）就不送模型，省 token 并消除该切片上的示例幻觉 |
| 上下文预算自检 | ✅ 已实现 | 打印实测 prompt token，超预算时告警提示调小切片/调大 num_ctx |
| 可疑点去重 + 分组 | ✅ 已实现 | scripts/export_findings.py |
| 导出 Markdown 报告 + 人工复核表 | ✅ 已实现 | findings_report.md |
| 质量度量基线（召回/精确/速度） | ✅ 已实现 | scripts/benchmark.py |
| 按函数/类边界切片（LSP） | 🚧 规划中 | 需 tree-sitter 或 LSP 协议 |
| 多模型对比（同一个切片喂 2 个模型取交集） | 🚧 规划中 | 减少漏报 |
| 实验误报自动统计 + 趋势 | 🚧 规划中 | 需要积累 5+ 次实验数据 |
| 与 CodeQL 数据库联动（AI 建议的 sink 自动跑 ql） | 💡 可扩展 | 见 Roadmap |

---

## 实验日志规范

每一次跑实验都应该在 `experiments/` 目录下新建一个 markdown，使用 `template.md` 作为起点。模板里要求填写：

- **输入**：目标项目、分支、切片参数、模型参数
- **AI 输出摘要**：多少切片、多少可疑点、置信度分布
- **你的验证结论**：每条可疑点是 / 不是漏洞，原因
- **误报统计**：false positive 数量 / 类型分布
- **本次学到的**：下次 prompt 该怎么调

---

## 可视化平台（webapp/）

`webapp/` 是本地 FastAPI + 原生 HTML/JS 单页，提供：
- 历史运行列表 + 概览统计卡片（总切片、预筛跳过、原始标记、去重后可疑点、隔离幻觉等）
- 漏洞筛选表格（类别 / CWE / 文件名 / 置信度 / 复核状态）+ 源码定位（点击漏洞 → 真实源码对应行高亮）
- 人工复核 6 态（待复核 / 已确认 / 误报 / 需补上下文 / 重复 / 已修复），写入各 run 独立的 `reviews.json`——重新导出报告不会覆盖
- 页面一键发起新扫描 + 进度条（2 秒轮询），可随时停止

**启动**（只允许本机访问，已内置 TrustedHostMiddleware）：
```bash
py -3.11 -m uvicorn app:app --app-dir webapp --host 127.0.0.1 --port 8000
# 浏览器打开 http://127.0.0.1:8000
```

**拖拽上传**：新建扫描对话框支持直接把源码文件（.py / .js / .ts / .go / .java / .sql 等）拖到上传区，浏览器沙箱限制不能直接读你电脑上的绝对路径，走后端临时目录存储。单个文件 20MB / 累计 50MB / 单次最多 30 个，扫描完成后自动清理上传目录。

**安全边界**：
- 强制 `--host 127.0.0.1` 或 `--host localhost`。不要用 `0.0.0.0`，否则 webapp 暴露到所有网卡
- Host header 不在白名单（127.0.0.1 / localhost / *.localhost / testserver）的请求会被拒绝（400）
- 源码读取以 run_manifest.json 的 target 为唯一根目录，`resolve → relative_to → is_file` 三重校验，拒绝 `..` 穿越、跨盘、符号链接逃逸
- 错误信息不回显本地绝对路径片段

**并发与写入约束**（单机工具定位，不做分布式）：
- 按单进程 / 单 uvicorn worker 使用；`--workers` 大于 1 时进程内锁不再覆盖所有写者，虽然还有文件锁兜底，但不应依赖
- 同一 run 的 `reviews.json` 写入串行化：进程内 `_review_lock` + 跨进程文件锁（Windows `msvcrt` / POSIX `flock`）
- 锁文件优先放在 run 目录；目录不可写时降级到系统临时目录下按 run 路径哈希命名的锁文件；两级都失败返回 503
- 写回采用临时文件 + `fsync` + `os.replace` 原子替换；并发修改通过 `revision` 校验，不匹配返回 409

**发布边界**：`webapp/` 与 `experiments/` 均为本地开发资产。发布 / 开源时需显式排除 `experiments/runs/`、`webapp/`、`.uploaded/`、`.screenshots/`、`downloads/`、`.ollama_home/`、`.trae/`，避免误带本地实验数据、上传缓存或密钥。

**实验产物归档**：`experiments/runs/` 已加入 `.gitignore`，只保留在本地。建议按版本或日期把需要留档的 run 打包到 `experiments/archive/` 后再删除原目录；发布或迁移前先清理 `experiments/runs/`，避免历史 raw 输出（可能含源码片段）和无关大文件被一并带走。

---

## 避坑指南

- ❌ 不要写"AI 一键挖出漏洞"当 README 标题
- ❌ 不要让 AI 输出"确认存在 XX 漏洞"的结论
- ❌ 不要把 `.env`、API Key、真实 Token 提交到仓库
- ❌ 不要在实验日志里粘贴完整密钥或生产数据库连接串
- ✅ 实验日志只记录结论和统计，原始输出放 `runs/` 下被 `.gitignore` 忽略
- ✅ 每次改 prompt 后先小样本（5-10 个切片）验证再全量跑

---

## 本地模型的实测坑（codellama:7b / 13b）

| 现象 | 原因 | 脚本里的处理 |
|------|------|-------------|
| 500 `token repeat limit reached` | 开启 `format: json` 后小模型陷入重复 token | `OllamaProvider.chat()` 捕获异常后自动降级为普通模式重试 |
| 500 `Internal Server Error` | `prompt tokens + num_predict` 超过模型 `n_ctx` | `num_predict` 默认 1024（config），给上下文留余量 |
| 500 `failed to allocate buffer for kv cache` | `num_ctx` 调大后 KV cache 超出可用内存（16GB 机器 8192 需额外 ~3.9GB） | 默认 `num_ctx: 5120`（13B 在 16GB 机器上的实测上限）；内存充足再调大 |
| 模型丢规则、类别乱归类（无报错） | prompt + 源码 token 超过 `num_ctx - num_predict`，超出部分被静默截断 | `run_audit.py` 收尾打印实测 prompt token 和预算，超预算时 `[WARN]`；调小 `slice.max_lines_per_chunk` 或加大 `num_ctx` |
| JSON 解析失败（裸换行 / 裸引号） | 小模型把源码原样贴进 `snippet` 字段 | `extract_json()` 用 `strict=False` + `_repair_json()` 修复；全失败时 `_salvage_findings()` 正则抢救 |
| CWE 编号乱填（CWE-000 / CWE-250） | 模型领域知识不足 | **这正是必须人工复核的原因**，不要直接采信 AI 给的 CWE |
| `ollama serve` 进程崩溃（exit 0xC0000005） | 沙箱/受限环境拦截了 NVIDIA GPU 相关文件的读写，Ollama 初始化 GPU 检测时触发访问冲突 | 启动时加 `OLLAMA_NUM_GPU=0` 强制纯 CPU，完全跳过 GPU 路径 |

> **沙箱 / 受限环境启动方式**：如果 `~/.ollama` 目录不可写、或 GPU 文件被沙箱拦截，用下面这行启动：
> ```powershell
> $env:USERPROFILE = "<可写目录>\.ollama_home"; $env:OLLAMA_NUM_GPU = "0"; ollama serve
> ```

> 实测环境：16 核 CPU + 16GB 内存。
> - `codellama:7b`（Q4_0，约 3.8GB）：4 个 demo 切片 1.5~3 分钟，但幻觉明显——会把 prompt 正例逐字抄进 snippet、凭空凑类别。
> - `codellama:13b`（Q4_0，约 7.4GB）：单切片 1~5 分钟，幻觉基本消失。同一份 `crypto.py` 切片：7B 报 12 条（8 条幻觉、Precision 33%），13B 报 4 条全对（Precision 100%）。
>
> 印证了仓库的边界声明：**模型只能做初筛，不能替代人工判定**；13B 只是把噪音降到可接受范围。

---

## 真实项目（无真值）跑法

`benchmark.py` 的真值只覆盖 `demo_target`。`run_all.py` 在 target 不是内置 `demo_target` 时会自动跳过 benchmark（manifest 里标记 `skipped` 并给出说明），避免用 demo 真值给真实项目打出无意义指标：

```bash
python scripts/run_all.py --target ./downloads/hackable-master
```

若你为真实项目维护了自己的真值集，可显式传入：

```bash
python scripts/run_all.py --target ./downloads/hackable-master --ground-truth ./my_ground_truth.yaml
```

此时验收标准不是 Recall/Precision，而是：全链路 `status=ok`、`findings_report.md` 里每条可疑点都能人工定位到源码行号。

---

## License

MIT —— 见仓库根目录 `LICENSE`。仅供研究使用。不得用于未经授权的渗透测试。
