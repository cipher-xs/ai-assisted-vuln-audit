# 真实代码 holdout：letta 0.4.1（39 条真值）

> 冻结日期：2026-12-02 · 代码：letta 0.4.1（150 个 Python 文件 / 337 切片）
> 用途：给规则基线一个**可复现的回归集**，并回答"只复核 reachable 够不够"。
> 它不是能力测试集——标注语义和规则语义同源，这一点必须先说清楚（见 §3）。

## 1. 组成

| 类别 | vuln | silent |
|---|---|---|
| command_injection（eval/exec/os.system/shell=True） | 7 | 3（subprocess 列表参数） |
| insecure_deserialization | 0 | 16（json.loads / yaml.safe_load） |
| hardcoded_secret | 3 | 0 |
| weak_transport | 1 | 9（回环地址） |
| **合计** | **11** | **28** |

## 2. 结果（2026-12-02，规则基线 v2）

| 指标 | 值 |
|---|---|
| TP / FP / FN | 11 / 0 / 0 |
| Recall | 100% |
| Precision | 100% |
| Recall ceiling（切片+预筛） | 100%（无真值落在未审切片） |
| 复核队列 | 12 条 lead，其中 reachable 3 条（25%） |
| **只看 reachable 的覆盖** | **TP 2 / 11（18.2%）** |

结论只有一条是新的、且和上一轮相反：
**不要把 `reachable` 当复核门槛。** 在 CVE 子集（2 条真值）上 reachable 恰好覆盖了全部，
但在 39 条 holdout 上只覆盖 2/11——`exec(tool.source_code)` 这类真值的值来自对象属性，
静态分析给的是 `unknown`，不是 `reachable`。
复核队列应当取 `reachable ∪ unknown`；`config` / `n/a` / `sanitized` 才是不必看的。

## 3. 这个集合能证明什么、不能证明什么

**能**：规则在真实代码上对这些**单行 sink 类别**不漏（11/11）、不误报（28 个安全位置 0 误报）；
以及"reachable 过滤会丢真值"这个反直觉结论。

**不能**：
- 不能证明"检测能力强"：真值的标注语义就是规则在找的那几种 sink，Recall 100% 是同义反复；
- 不能证明路径穿越/SSRF 的精确率：这两类需要判断"变量是否外部可控"，标注它们等于把自己的分析当答案，所以没标；
- 39 条里 28 条是负例，正例仅 11 条，任何百分比都只能看方向。

## 4. 复现

```bash
# 1) 生成真值（只读源码，按 build_holdout.py 里写死的语义规则）
python docs/studies/letta-holdout/build_holdout.py --repo <letta-0.4.1>/letta

# 2) 切片（与主流水线同参数）
python scripts/slice_source.py --target <letta>/letta --output slices.jsonl --config config/config.yaml

# 3) 跑基线 + 评估
python scripts/run_baseline.py --slices slices.jsonl --output baseline.jsonl
python docs/studies/letta-holdout/evaluate.py \
    --baseline baseline.jsonl --ground-truth docs/studies/letta-holdout/ground_truth.json
```

> 说明：`ground_truth.json` 的 `desc` 字段含被测行的代码片段（letta 0.4.1，MIT License），
> 仅用于定位；如需再分发请保留 letta 的许可证与出处。


## 6. 第二份标注：path_traversal / SSRF 的可判定站点（14 条，全部误报）

第一份 holdout 只覆盖"单行 sink"类别；路径穿越/SSRF 需要判断"变量是否外部可控"，
所以单独做了一份**人工判读**（`ground_truth_exploitability.json`），规则：
逐条读 sink 前 4–6 行与调用方，区分"常量/配置"与"外部输入"；公共 API 参数若仓库内
无法证明调用方，标为 silent 并在 evidence 里写明（不假装是漏洞）。

| 结果 | 值 |
|---|---|
| 可判定站点 | 14 条 |
| 规则命中其中 | **14 / 14** |
| 判定为真实问题的 | **0 条** |
| 结论 | 在这个仓库里，path_traversal / SSRF 的 regex lead **全部是误报** |

典型误报形态（都已写进 `evidence`）：

- `open(backup_config_path)`：路径由 `os.path.dirname(__file__)` 常量拼成；
- `open(filename)`：`filename` 是 typer CLI 参数——CLI 用户本来就有本机读权限，不构成越权；
- `requests.post(url)`：`url` 来自 Azure/OpenAI provider 配置，或来自 `self.base_url`；
- `url = "https://raw.githubusercontent.com/..."`：上一行是字面量常量。

**这条结论的适用范围要说清楚**：它证明的是"在该仓库、这些站点上，regex 对路径/URL 变量
一律报警，没有区分度"；不能推广成"这些规则永远无用"。正确的修法是接数据流（本仓库
`taint.py` 已能做到"追到 config 就降级"），而不是继续加正则黑名单。

评估命令（抽样真值必须限制在已标注站点，否则未标注位置会被算成 FP）：

```bash
python docs/studies/letta-holdout/evaluate.py --baseline baseline.jsonl \
  --ground-truth docs/studies/letta-holdout/ground_truth_exploitability.json \
  --restrict-to-truth-sites
```


## 7. 研判提示词验证（8 条 lead，4 真 4 假）

取 4 条已确认真值（`interface.py` 190/216、`agent.py` 349/351 的 eval/exec）与 4 条已判定误报
（`cli/cli.py:162` 常量路径、`cli_config.py:1165` CLI 参数、`azure_openai.py:101` 与
`openai.py:420` 的配置 URL），用 `codellama:7b` 各跑两版提示词：

| 提示词 | 真值判 yes | 误报判 yes | 误报正确判 no | 区分度 |
|---|---|---|---|---|
| v0（无负例） | 4/4 | 4/4 | **0/4** | 无 |
| v1（加两条负例） | 4/4 | 4/4 | **0/4** | 无 |

两版 8 条全部答 `yes`。理由还是编的：把常量路径说成"来自 CLI 输入"、把 `self.base_url`
说成"provided by an HTTP request"。**加负例没有改变行为。**

结论：小模型不适合判断"值从哪来"（这正是静态分析能确定的事）。`run_triage` 保留，但：
- 默认只送 `unknown`，且结论仅作"建议"；
- 当所有判定相同时打印 `[WARN] 没有区分度`，防止被当成门槛使用；
- 想让它真正有用，需要换更强的模型，并且用本节的 8 条 + 扩充样本做验证，而不是加提示词。


### 7.1 扩到 21 条 + 换 13B（2026-12-02）

| 模型 | 样本 | 真值 yes | 良性 no |
|---|---|---|---|
| codellama:7b | 8（4/4） | 4/4 | **0/4** |
| codellama:13b | 21（6 真 / 15 良） | 5/6 | **0/15** |

13B 的判定分布 20 yes / 1 no，唯一 no 是一条硬编码密钥（本就不该用"输入可控"提问）。
全答 yes 在良性上零分，AUC=0.5。决策与复现见
[triage-decision/README.md](../triage-decision/README.md)：**关闭当门槛**，只保留为调试工具。


## 8. 第二批标注：35 条 path/ssrf 站点（覆盖全部候选）

第一版只抽样了 14 条；这次对 53 条 lead 去重后的 **35 个站点全覆盖标注**（`ground_truth_exploitability2.json`），
逐条读 sink 上下文与调用方。

| expected | 数量 | 说明 |
|---|---|---|
| vuln | **4** | `v1/sources.py:196` 上传文件名拼接 → 写型路径穿越（Snyk 已记录，0.6.8 修复）；`function_sets/extras.py:64/98/120` 三个 agent 工具参数（模型 `function_call.arguments` 直达 filename/url） |
| silent | 31 | CLI 选项、模块目录常量、`list_*_files()` 枚举结果、provider 配置 endpoint |

规则在这 35 个站点上的表现：**TP 4 / FP 31 / FN 0 → Recall 100%、Precision 11.4%**。

两个重要结论：

1. **path/ssrf 规则是"线索级"精度（约 11%）**，不能当结论；但确实能捞到真问题——`sources.py:196` 就是真实的
   上传路径穿越（已被 Snyk 记录）。
2. **4 条真值全部落在 `unknown` 桶，不在 `reachable`**（53 条 lead 里只有 2 条 reachable，覆盖 0/4 TP）。
   这再次证明复核队列必须是 `reachable ∪ unknown`，不能用 reachable 过滤。

> 注：`server.py:769` 允许 API 用户设置 `llm_config.model_endpoint`；若把"能调 API 的人"也当攻击者，
> `llm_api` 的 5 个配置 URL 站点应重判为 SSRF。本批按下"配置可信"口径判 silent，重判条件写在
> `exploitability-batch2-notes.md`。

## 5. 已知问题

- 第一版标注把 `startswith(("http://", ...))` 这类**协议判断**误标成 weak_transport（10 条），
  修正后 weak_transport vuln 从 10 降到 1。标注脚本里保留了 `_is_protocol_check` 这个修正。
- 负例里 `json.loads` 占 16 条，门槛偏低（任何规则都不会标它）；下一版应补"看起来像 sink 但安全"的负例
  （如 `yaml.load(x, Loader=SafeLoader)`、`subprocess.run([...], shell=False)`）。
- 真值只覆盖 150 文件中的少数文件，不是抽样设计。