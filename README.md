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
>
> **⚠️ 先跑确定性基线再看模型**：`python scripts/run_all.py --provider mock --with-baseline` 会输出
> 一张「模型 vs 规则」同台对比表。当前真值集全是单行模式型漏洞，11 条正则的 F1（91.7%）
> 明显高于 mock provider（71.4%）——这说明这类漏洞根本不需要 LLM。LLM 的价值只能由
> 规则引擎表达不了的语义类漏洞来证明，而这类真值目前**还没有**。

---

## 目录结构

```
repo/
├── README.md                         ← 你现在看的文件
├── pyproject.toml                    ← 打包元数据与 audit-* 命令行入口（pip install -e .）
├── SECURITY.md                       ← 安全问题报告渠道与已知限制
├── CHANGELOG.md                      ← 变更记录（0.4.0 起的口径变更都记在这里）
├── .gitignore                        ← 安全结界
├── requirements.txt                  ← Python 依赖
├── config/
│   └── config.example.yaml           ← 配置模板（复制为 config.yaml 后填写）
├── prompts/
│   ├── code_audit_v5f.md             ← 默认审计 Prompt（英文，~1640 token，适配 5120 ctx）
│   ├── code_audit_v5e.md             ← 上一版英文 Prompt（v5 + 负向 few-shot）
│   ├── code_audit_v5.md              ← 中文 v5（需更大 num_ctx）
│   ├── code_audit_v6.md              ← 实验版 Prompt（负例抽象化；实测召回退化，未采用）
│   ├── code_audit.md                 ← 通用代码审计 Prompt（扫一遍标疑点）
│   ├── vulnerability_conjecture.md   ← 漏洞猜想 Prompt（盯住一块猜怎么打）
│   ├── codeql_rule_gen.md            ← CodeQL 规则生成 Prompt
│   └── prescreen_rules.yaml          ← 高危调用预筛规则（命中才送模型）
├── baseline/                         ← 确定性规则基线（回答"这些洞需不需要 LLM"）
│   ├── rules.yaml                    ← 11 条正则规则，输出与 audit_results.jsonl 同构
│   └── semgrep/                      ← 可选的 Semgrep 规则集（语义 pattern，需本机 semgrep）
├── scripts/
│   ├── slice_source.py               ← 源码切片器
│   ├── run_audit.py                  ← 把切片喂给 AI（Ollama / Claude / DeepSeek / mock）
│   ├── run_baseline.py               ← 确定性规则基线（正则 / semgrep JSON 转换）
│   ├── taint.py                      ← 轻量污点分析（整文件；reachable/config/sanitized/unknown）
│   ├── run_triage.py                 ← 对规则 lead 做单条研判（默认只研判 unknown）
│   ├── export_sarif.py               ← SARIF 2.1.0 导出（接 GitHub Code Scanning / DefectDojo）
│   ├── export_findings.py            ← 导出可疑点清单（JSON + Markdown）
│   ├── export_reviews.py             ← 按复核状态导出（派生视图，可随时重算）
│   ├── benchmark.py                  ← 质量度量基线（Recall / Precision / F1 / 分类别指标）
│   ├── run_all.py                    ← 一键入口：slice → audit → export → benchmark（可选 baseline）
│   └── _console.py                   ← 控制台编码兜底（中文 Windows 的 GBK 不会让 emoji 崩掉流水线）
├── webapp/                           ← 可视化平台（本地 FastAPI + 原生单页）
│   ├── app.py                        ← 后端 API
│   └── static/index.html · app.js · style.css  ← 前端
├── tests/
│   ├── test_audit_core.py            ← 核心逻辑（缓存、校验、预筛）
│   ├── test_export_and_benchmark.py  ← 导出与 benchmark
│   ├── test_slice_and_pipeline.py    ← 切片、全链路 mock、GBK 控制台回归
│   ├── test_webapp.py                ← 可视化平台 API 与安全
│   ├── test_baseline.py              ← 规则基线（含 semgrep JSON 转换）
│   ├── test_taint.py                 ← 污点分析：常量/参数/净化/配置/未知 五档
│   ├── test_triage.py                ← 研判通道契约（三态、过滤、降级、围栏）
│   ├── test_prompt_hygiene.py        ← prompt 不得复用被测代码/字面量/文件名
│   ├── test_packaging.py             ← pyproject/版本号/命令行入口/两种调用方式
│   ├── test_sarif.py                 ← SARIF 结构与相对路径、跨 run 指纹稳定性
│   ├── test_robustness.py            ← 解析器性质测试、历史 raw 回放、跨进程锁
│   ├── test_review_export.py         ← 复核结果导出
│   └── test_live_providers.py        ← 真实 Provider 冒烟测试（默认跳过）
├── examples/
│   └── github-actions-audit.yml      ← 接入 GitHub Code Scanning 的最小工作流
└── experiments/
    ├── template.md                   ← 单次实验日志模板
    └── runs/                         ← 每次实验的运行数据（.gitignore 已忽略）
```

---

## 快速上手

### 1. 安装

```bash
# 方式 A（推荐）：以可编辑包安装，之后可以直接用命令行入口
pip install -e ".[web,dev]"
audit-pipeline --provider mock --with-baseline     # 等价于 python scripts/run_all.py ...

# 方式 B：只用依赖，不装包（脚本模式）
pip install -r requirements.txt
python scripts/run_all.py --provider mock
```

> 数据文件（`prompts/`、`baseline/`、`config/`）留在仓库根目录，因此当前只支持 **editable 安装**；
> 打 wheel 还需要把这些资源打进包（见 `CHANGELOG.md` 的 Known limitations）。
> CI 会真跑一次 `pip install -e . --no-deps` 并检查 `audit-*` 入口；本机缺 `wheel` 时那条集成测试会显式跳过，
> 不会假装通过。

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
# 最简（默认 Ollama + code_audit_v5f prompt + demo_target）
python scripts/run_all.py

# 自定义目标 + 跳过 benchmark（benchmark 测速会额外请求一次模型）
python scripts/run_all.py \
  --target ./path/to/target_repo/ \
  --prompt code_audit_v5f \
  --provider ollama \
  --skip-benchmark

# 无 LLM 依赖的 mock 跑通（秒级，用于验证工作流编排是否正常）
python scripts/run_all.py --provider mock

# 规则基线默认随扫描产出；只想跑模型时加 --no-baseline
python scripts/run_all.py --provider mock --no-baseline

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
| `baseline_results.jsonl` | 确定性规则基线结果（**默认产出**；与 audit 结果同构，可直接打分） |
| `benchmark_baseline_report.txt` | 基线的同口径评分报告（`--with-baseline` + benchmark 同时启用时） |
| `run_manifest.json` | 运行元数据（含 Prompt/模型/参数指纹、各步骤退出码与耗时） |
| `findings.sarif` | SARIF 2.1.0（每次 run 必产出；`partialFingerprints` 让同一问题跨 run 保持同一 ID） |
| `slices_meta.json` | 切片旁路清单：被跳过的文件（大小/读取失败）、解码异常的文件与替换字符数 |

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

# Step 2: 审计（默认 Ollama 本地模型，prompt 默认 code_audit_v5f）
python scripts/run_audit.py \
  --config config/config.yaml \
  --slices ./experiments/runs/<timestamp>/slices.jsonl \
  --prompt code_audit_v5f \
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

`recall` / `precision` / `f1`、`total_chunks` / `prescreened_chunks` / `model_audited_chunks` / `coverage_rate`、`per_category`、`per_language`、`per_difficulty`、`cross_file`、`negatives`（负例误报）、`shadow_hits`（相邻真值挤占）、`group_recall`（仅 `--group-adjacent`）、`recall_ci` / `precision_ci`（Wilson 95%）、`bootstrap`（可选，含 **`f1` 区间**）、`quarantined_excluded`（snippet 未校验被隔离的标记数）、**`fabrication_rate`**（隔离占比）、**`precision_with_quarantine`**（把隔离也算误报的敏感性精确率）。

报告头会打印 `provider / model / prompt / prompt_sha256`，并对 `mock` 明确标注"不是 LLM"——没有这一步，一份 mock 结果很容易被当成模型成绩引用。

**新增的关键字段（用于区分"模型没找到"和"流程没给机会"）**：

| 字段 | 含义 |
|---|---|
| `truth_audited` | 真值所在切片**真的送过模型**的条数 |
| `truth_prescreened_only` | 真值所在切片被预筛跳过（从未送审）的条数 |
| `truth_no_chunk` | 真值不在任何切片里（切片参数/边界问题）的条数 |
| `recall_ceiling` | 当前预筛+切片允许的召回上限。它 < 100% 时，Recall 低不是模型的错 |
| `recall_at_audited` | 只在"真被审过"的真值上算的召回 |
| `fabrication_rate` / `precision_with_quarantine` | 隔离标记占比；把隔离也算误报时的精确率 |

**成对比较**（判断两个版本/两个模型的差异是否显著，而不是看两个百分点）：

```bash
python scripts/benchmark.py -r new.jsonl --compare-with old.jsonl
# 输出：都命中/仅A/仅B/都不中 + McNemar 精确检验 p 值
# p >= 0.05 时正确表述是"差异不显著"，不是"A 比 B 高 5 个点"
```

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

> **样本量说明（适用于本节之后的所有表格）**：所有指标基于 `demo_target` —— 7 个文件、45 条真值（35 条漏洞正例 + 10 条 `expected=silent` 负例；`difficulty` 仅 L1/L2）。2026-12-02 已把真值源码里的**答案注释中性化**，prompt 也不再复用 demo 字面量，但三条结构性缺陷没变：样本只有 45 条、无 holdout、全是单行 sink。Wilson CI 约 ±16pp，同配置重复跑 F1 极差 5–10pp。**切勿把这些数字理解为"通用评估结果"**，它只用于同集回归对比；对真实项目，请以 snippet 可定位、报告可读、人工复核能闭环为验收标准，benchmark 跳过不跑。

### 评测口径与当前结果（2026-12-02 重置）

> **⚠️ 历史数字已失效，不要再引用。** 2026-12-02 修了三处"会改变分数"的问题：
>
> 1. **demo_target 的答案注释被中性化**。原来每条漏洞上方直接写着 `# ⚠️ 故意 SQL 拼接`、
>    `// --- command_injection (强 sink S07) ---`，模型读注释就能命中——那不是检测能力。
> 2. **prompt 的 few-shot 不再复用被测代码的字面量**。旧 v5f 的 `DB_PASSWORD = "supersecret"`、
>    `open("./uploads/" + user_path)` 与 demo 同形，"Wrong type 2" 甚至点名 `file_io.py` 并给出
>    标准答案；模型照抄 prompt 就能拿分。现在由 `tests/test_prompt_hygiene.py` 在 CI 里守住。
> 3. **报告头开始打印 provider/model/prompt 指纹**，mock 结果显式标注"不是 LLM"。
>
> 旧表（v1–v6 的 F1 爬坡、7B vs 13B）保留在 `experiments/runs/2026*/` 与 git 历史里作为实验记录，
> 但**不能再当成"当前能力"**：那批数字是在"带答案的考题 + 抄得到的示例"上测出来的。

#### 当前可复现的口径（demo_target：7 切片 / 45 条真值 / 同机同参）

| 被测系统 | Recall | Precision | F1 | 成本 | 说明 |
|----------|--------|-----------|-----|------|------|
| **确定性规则基线**（`baseline/rules.yaml`） | **94.3%** | **89.2%** | **91.7%** | 0 token | 11 条正则，可复现、无幻觉 |
| mock provider（正则启发式，仅演示） | 57.1% | 95.2% | 71.4% | 0 token | 只用来验证流水线，不代表模型 |
| 本地 LLM（7B / 13B） | 待重测 | 待重测 | 待重测 | 1–5 min/切片 | 旧数字已作废 |

复现（秒级，不需要模型）：

```bash
python scripts/run_all.py --provider mock --with-baseline
# 产出：[H2H] 同切片 / 同真值：模型 vs 确定性规则
```

真实模型重测（需要 Ollama）：

```bash
python scripts/run_all.py --provider ollama --with-baseline
```

#### 这条结论必须先读

**规则基线在当前真值集上大幅领先。** 这不奇怪：45 条真值全是"单行 sink"——`eval`、拼接 SQL、
`md5`、硬编码密钥、`http://`、`open(变量)`——正好是确定性规则的舒适区。

于是：

- 对**模式型漏洞**，正确架构是 `Semgrep/Bandit 先跑 → LLM 只做研判（降误报）`，成本能降一个数量级；
- LLM 值得付钱的地方只剩规则引擎**表达不了**的：跨函数污点、鉴权/越权、业务逻辑、竞态。
  这几类当前真值集**一条都没有**，所以"LLM 更强"这个结论现在**无法证明**，只能是下一步的实验。

这也是本仓库现在的自我定位：不是"AI 审计平台"，而是
**一套可复现的评测装置 + 一条把规则与模型放在同一张表上的流水线**。

#### 基线怎么跑（两种引擎）

```bash
# 1) 内置正则规则（默认，无外部依赖）
python scripts/run_baseline.py --slices experiments/runs/<ts>/slices.jsonl \
    --output experiments/runs/<ts>/baseline_results.jsonl
python scripts/benchmark.py -r experiments/runs/<ts>/baseline_results.jsonl --bootstrap 200

# 2) 用真实的 Semgrep 规则（需要本机 semgrep 可用）
semgrep --config baseline/semgrep --json --quiet ./target > semgrep.json
python scripts/run_baseline.py --slices ... --output ... --engine semgrep --semgrep-json semgrep.json
```

> 为什么 semgrep 走"先导出 JSON 再转换"：CI / 受限沙箱里 semgrep 二进制经常起不来
> （读不到系统证书库会直接 abort）。把"执行"和"结果转换"解耦，转换逻辑就能单测
> （`tests/test_baseline.py`），执行失败也只影响一次实验，不影响仓库。

#### 真实代码基线（2026-12-02，CVE-2025-6101）

demo 上的数字不能外推——用真实 letta 仓库验证过：

| 臂 | 召回 | 精确率 | 输出可用性 |
|---|---|---|---|
| 规则基线（出货的 11 条） | **0/2** | 0% | 2 条标记，人工 5 秒可排除 |
| 规则基线（补 `eval(` 规则 + 回环例外后） | **2/2** | 66.7% | 2 TP + 1 灰区 |
| codellama:7b（`num_ctx=6144`，本机 CPU） | **0/2** | 0% | 59 条标记中 45 条被隔离（76%） |
| codellama:13b（历史 run，旧 prompt） | **0/2** | — | `interface.py` 8 个切片全部 0 标记 |

同时测得：**真实仓库的预筛放行率只有 31%**（96/310 切片），模型从未看到另外 214 个切片；规则基线全仓输出 81 条 leads（可人工承担）。

**真实代码 holdout（letta 0.4.1，39 条真值：11 漏洞 / 28 安全负例）**：规则基线 TP 11 / FP 0 / FN 0，
Recall ceiling 100%；但**只复核 `reachable` 只能覆盖 2/11 个真值**——所以不要把 reachable 当门槛，
复核队列应取 `reachable ∪ unknown`。详见 [docs/studies/letta-holdout/](docs/studies/letta-holdout/README.md)。

**路径穿越 / SSRF 的单独判读**：53 条 lead 里可人工判定的 14 条，**14 条全部是误报**
（常量路径、CLI 参数、provider 配置 URL）。这两类 regex 只产出线索，必须接数据流才能用。

结论：demo 的 94.3% 度量的是"规则与 demo 同构程度"，不是真实检测能力；模型在一个已知 CVE 上、上下文未被截断的条件下也没有找到它。
完整设计与局限见 [docs/studies/2026-12-02-cve-real-code.md](docs/studies/2026-12-02-cve-real-code.md)，真值与复现脚本在 [docs/studies/cve-2025-6101/](docs/studies/cve-2025-6101/)。

#### 已知的口径缺陷（别假装没有）

| 缺陷 | 现状 | 影响 |
|------|------|------|
| 真值只有 45 条、7 个文件，19 条挤在 2 个文件 | 未变 | 置信区间约 ±16pp，同配置重复跑 F1 极差 5–10pp |
| 无 holdout，prompt 在同一个集合上调 | 未变 | 只能做**同集回归对比**，不能当通用准确率 |
| 真值钉在"构造行"，模型报"sink 行" | 未修 | 相邻行会被算成 1 TP + 1 FP（当前 mock/基线各吃 3–4 条这种误差） |
| 全部是单行 sink，无跨函数/鉴权/逻辑 | 未修 | 结论不能外推到真实项目 |

要修前三条，得先把真值扩到 150+ 条、按文件切 dev/holdout，并在比较时用**配对检验**而不是看两个
百分点的差。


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

> 默认 prompt 是 **v5f**（英文，约 1640 token，见 `run_audit.py --prompt` 默认值）：v5e 更省 token 但旧实验里 F1 更低，v6 负例抽象化后 13B 漏报真实漏洞，都不采用。长文件真实项目可把 `max_lines_per_chunk` 降到 60-80 换上下文空间。

#### 已否决的实验（勿重复）

> 下表是 2026-11 的实验，当时真值只有 16 条且带答案注释，数字只能看"方向性结论"（哪种 prompt 结构会诱发类别轮转），不能用来判断当前版本强弱。

| 版本 | 改法 | 结果 | 结论 |
|------|------|------|------|
| v6-intent | 新增「框架安全写法」负向清单（固定模板名 / 参数化 SQL / 单纯取参一律不报） | 13B F1 42.1% → 18.1%，类别轮转（`pickle.loads`→sql_injection、`sha1`→xss），且抄 prompt 正例 | ❌ 清单式负向说明会诱导逐行配对，7B/13B 同样中招 |
| v5e | v5 逐段英文化（3562→2101 token，解决长切片上下文截断） | 7B F1 52.9%→48.6%（FP 9→12）、13B F1 28.6%→24.2%（TP 5→4） | ❌ 省 token 但召回/精确率都吃亏，不采纳为默认；文件保留作实验证据 |
| v6 | v5 负例去掉可抄代码 + CWE 映射 + 同一行单类别 | 13B 在 CVE-2025-6101 上：0 命中真实 eval 注入（v5 命中）、2 条误报（`print(fstr.format())`→xss、`if dump:`→DoS） | ❌ 负例具体化才是 v5 的召回锚点，抽象化后漏报；文件保留作实验证据 |

### 4.3 接入 CI（SARIF）

每次 run 都会产出 `findings.sarif`（SARIF 2.1.0，带 `partialFingerprints`，同一问题跨 run 同一 ID）。
GitHub Code Scanning 的最小接入方式见 `examples/github-actions-audit.yml`：跑一次
`audit-pipeline`，把 `out/findings.sarif` 交给 `github/codeql-action/upload-sarif`。

> 注意：自托管 runner 用 ollama；云端 provider 会把源码切片发出去，接 CI 前先确认合规。
> mock provider 只验证链路，不要用它的结果当漏洞结论。

### 4.4 污点分析与 lead 研判（降噪）

规则只回答"这里有个 sink"，不回答"值是否可控"。两步补齐：

```bash
# 1) 确定性污点分析（默认随基线启用）：给每条 lead 挂 reachable / config / sanitized / unknown
python scripts/run_baseline.py --slices <slices.jsonl> --output baseline.jsonl

# 2) 只把 unknown 交给模型研判（reachable/config 已由静态分析定档，不需要模型转述）
python scripts/run_triage.py -b baseline.jsonl -s <slices.jsonl> \
    -o triage.jsonl --provider ollama --config config/config.yaml
```

- 污点分析在**整文件**上做：切片常从函数中间开始，只看切片会把参数/赋值链切断。
- 状态含义：`reachable`=攻击者输入、`config`=环境变量/启动参数、`sanitized`=经过 realpath/转义/整数化、`unknown`=文件内追不到来源、`n/a`=该类别不依赖数据流（硬编码密钥/弱算法/明文传输）。
- 默认 `--only-states unknown`：真实代码实验里，7B 对 `config` 的 lead 仍然答 yes，等于没做区分（见研究文档）。
- **研判通道已关闭当门槛**（21 条标注 lead 上 7B / 13B / qwen 三代模型均未达到良性 no ≥80%）：
  见 [docs/studies/triage-decision/](docs/studies/triage-decision/README.md)。它只用于人工查看模型如何读上下文。
- 复核队列 = `reachable ∪ unknown`；`config` / `sanitized` / `n/a` 可以跳过。**不要只看 reachable**：
  在 39 条真实 holdout 上它只覆盖 2/11 个真值（`exec(tool.source_code)` 这类值来自对象属性，静态分析给 unknown）。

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
| **确定性规则基线 + 模型同台对比** | ✅ 已实现 | `scripts/run_baseline.py` + `--with-baseline`，产出 `[H2H]` 对比表；semgrep JSON 可转换接入 |
| **轻量污点分析** | ✅ 已实现 | `scripts/taint.py`：整文件数据流，输出 reachable/config/sanitized/unknown，附来源与传播路径 |
| **Lead 研判通道** | ✅ 已实现 | `scripts/run_triage.py` + `prompts/lead_triage.md`；默认只研判 `unknown`，结论仅作建议 |
| **prompt 卫生检查**（示例不得复用被测代码） | ✅ 已实现 | `tests/test_prompt_hygiene.py`，CI 拦截"prompt 里出现 demo 代码/字面量/文件名" |
| **F1 区间 + 编造率敏感性** | ✅ 已实现 | `--bootstrap` 同时给 R/P/F1 区间；报告单列 `fabrication_rate` 与"隔离也算误报"的 Precision |
| **SARIF 导出 + CI 示例** | ✅ 已实现 | 每次 run 产出 `findings.sarif`；`examples/github-actions-audit.yml` 可直接接 Code Scanning |
| **成对比较（McNemar 精确检验）** | ✅ 已实现 | `benchmark.py --compare-with`，回答"这 5 个百分点是不是噪声" |
| **编码探测与旁路清单** | ✅ 已实现 | BOM/utf-8/gb18030 探测；跳过文件与替换字符写入 `slices_meta.json` 与 manifest |
| **可安装包** | ✅ 已实现 | `pyproject.toml` + `audit-*` 命令行入口；`SECURITY.md` / `CHANGELOG.md` |
| **Windows 默认代码页 CI** | ✅ 已实现 | `.github/workflows/test.yml` 增加 windows-latest job，不设 PYTHONUTF8，专门复现 GBK 编码问题 |
| 按函数/类边界切片 | ✅ 已实现（Python AST；Go/Java 括号启发式） | 实测**未提升召回**（模型 TP 仍 0，path/ssrf FP 37→41），默认关闭；见 `eval/BOUNDARY.md` |
| 真值扩到 150+ 条 + holdout | 🟡 部分完成 | holdout 机制已落地（lock + CI 校验）：letta 39 + path/ssrf 35 + semantic 17 = **91**；150+ 待人工标注 |
| 多模型对比（并集补漏 / 交集降噪） | ✅ 已实现（一次实验） | codellama+qwen 并集 TP 仍 **0**、交集为空；qwen 25 条标记中 flow 类 0 条 → 无互补性；见 `eval/MULTIMODEL.md` |
| 实验误报自动统计 + 趋势 | ✅ 工具+5 次数据 | `eval_trend.py` 已落地；5 次 run 的模型 FP 0–37、TP 恒 0；趋势图未画 |
| 与 CodeQL 数据库联动 | 🟡 部分完成 | sink→`.ql` 已验证（12 个）；Docker 内建库成功；`analyze` 走 `.github/workflows/codeql.yml`（待 GitHub 触发）；见 `docs/codeql-run.md` |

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
- **模型 / 规则双视图**：run 目录里的 `baseline_results.jsonl` 由扫描**默认自动生成**（`--no-baseline` 可关闭），
  页面出现「模型 N / 规则 M」切换；两者不一致时在运行头部直接提示（规则命中更多 = 模型视图不代表无漏洞）
- 人工复核 6 态（待复核 / 已确认 / 误报 / 需补上下文 / 重复 / 已修复），写入各 run 独立的 `reviews.json`——重新导出报告不会覆盖
- 页面一键发起新扫描 + 进度条（2 秒轮询），可随时停止

**启动**（只允许本机访问，已内置 TrustedHostMiddleware）：
```bash
py -3.11 -m uvicorn app:app --app-dir webapp --host 127.0.0.1 --port 8000
# 浏览器打开 http://127.0.0.1:8000
```

**拖拽上传**：新建扫描对话框支持直接把源码文件（.py / .js / .ts / .go / .java / .sql 等）拖到上传区，浏览器沙箱限制不能直接读你电脑上的绝对路径，走后端临时目录存储。单个文件 20MB / 累计 50MB / 单次最多 30 个。

**上传目录保留策略**：扫描结束后**不立即删除**，默认保留 **24 小时**（`AUDIT_UPLOAD_TTL_HOURS` 可调，设 0 关闭自动清理），以便复核时还能点击定位源码；超过 TTL 由启动/上传/列表接口顺带回收，也可 `DELETE /api/upload/{upload_id}` 手动删除。

**安全边界**：
- 强制 `--host 127.0.0.1` 或 `--host localhost`。不要用 `0.0.0.0`，否则 webapp 暴露到所有网卡
- **扫描根目录白名单**：`/api/scans` 的 target 默认只允许 `demo_target/` 与 `.uploaded/`；
  要扫描自己的仓库必须显式设置 `AUDIT_ALLOWED_TARGETS=D:\work\repo`（`os.pathsep` 分隔）。
  这条是为了阻断"任意目录当 target → `/source` 回读任意文件"的链式利用
- **`/source` 只回读源码/配置扩展名**：拒绝私钥、凭据等任意文件
- Host header 不在白名单（127.0.0.1 / localhost / *.localhost / testserver）的请求会被拒绝（400）
- 源码读取以 run_manifest.json 的 target 为唯一根目录，`resolve → relative_to → is_file` 三重校验，拒绝 `..` 穿越、跨盘、符号链接逃逸
- 错误信息不回显本地绝对路径片段

**并发与写入约束**（单机工具定位，不做分布式）：
- 按单进程 / 单 uvicorn worker 使用；`--workers` 大于 1 时进程内锁不再覆盖所有写者，虽然还有文件锁兜底，但不应依赖
- 同一 run 的 `reviews.json` 写入串行化：进程内 `_review_lock` + 跨进程文件锁（Windows `msvcrt` / POSIX `flock`）
- 锁文件优先放在 run 目录；目录不可写时降级到系统临时目录下按 run 路径哈希命名的锁文件；两级都失败返回 503
- 写回采用临时文件 + `fsync` + `os.replace` 原子替换；并发修改通过 `revision` 校验，不匹配返回 409

**发布边界**：`webapp/` 的源码随仓库发布（它是产品的一部分），但它产生的**运行数据**不发布——
发布 / 开源时需显式排除 `experiments/runs/`、`.uploaded/`、`.screenshots/`、`downloads/`、`.ollama_home/`、`.trae/`、`.memsearch/`，避免误带本地实验数据、上传缓存或密钥。

**实验产物归档**：`experiments/runs/` 已加入 `.gitignore`，只保留在本地。建议按版本或日期把需要留档的 run 打包到 `experiments/archive/` 后再删除原目录；发布或迁移前先清理 `experiments/runs/`，避免历史 raw 输出（可能含源码片段）和无关大文件被一并带走。

---

## 避坑指南

- ❌ 不要写"AI 一键挖出漏洞"当 README 标题
- ❌ 不要让 AI 输出"确认存在 XX 漏洞"的结论
- ❌ 不要把 `.env`、API Key、真实 Token 提交到仓库
- ❌ 不要在实验日志里粘贴完整密钥或生产数据库连接串
- ❌ **不要把 prompt 示例写成被测代码**：few-shot 里出现 demo 的变量名/字面量/文件名，模型照抄
  就能得分，benchmark 立刻失真。`pytest tests/test_prompt_hygiene.py` 会拦住这种改动。
- ❌ **不要在真值源码里写答案注释**（`# ⚠️ 故意 SQL 拼接`、`// --- command_injection ---`）。
  需要标注就外置到独立 label 文件；注释留在代码里等于把答案递给模型。
- ❌ **不要在没跑确定性基线的情况下宣称"AI 更强"**：先 `--with-baseline`，再谈模型价值。
- ✅ 实验日志只记录结论和统计，原始输出放 `runs/` 下被 `.gitignore` 忽略
- ✅ 每次改 prompt 后先小样本（5-10 个切片）验证再全量跑
- ✅ 比较两个版本时看**区间与配对差**，不要用两个 F1 点值差几个百分点下结论（45 条真值的 CI 约 ±16pp）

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

## 评测图（可复跑）

三张图全部由 `scripts/plot_eval.py` 从 `eval/results.json` 生成，无手填数字：

![消融对比](docs/figures/ablation-precision.svg)

![复核负担](docs/figures/review-burden.svg)

![可达性覆盖](docs/figures/reachability-coverage.svg)

![误报趋势](docs/figures/fp-trend.svg)

> 图 1 省略了尚未测的配置（矩阵里显示为 n/a）；图 2 的 Leads/真值 = 每确认 1 条真值需看的线索数；
> 图 3 的口径是 "只取 reachable 会漏 9/11"。
> 复跑：`py -3.11 scripts/plot_eval.py`
