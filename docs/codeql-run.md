# CodeQL 联动：已验证与未验证的边界

## 已验证（本机）

- **CodeQL CLI**：下载并安装 `2.27.6`（`codeql version` 正常输出）；
- **sink → `.ql`**：对 letta 真实审计结果生成 12 个查询（`codeql/queries/`），
  含 `python_eval.ql` / `python_execute.ql` / `python_open.ql` / `python_system.ql` 等；
- **SARIF → findings**：单元测试用合成 SARIF 验证 file/line/rule 映射；
- **无 CLI 降级**：`analyze()` 返回 `unavailable` 且给出可操作提示，不伪造结果。

## 未验证（环境阻塞，非代码问题）

`codeql database create` 在本机失败：

```
failed to locate pyvenv.cfg
Spawned process exited abnormally (code 106; autobuild.cmd)
WARNING: Diagnostic directory ... is not writable
```

尝试过：`--build-mode=none`、`--build-mode none`、`--command "py -3.11 -c pass"`，
Python extractor 仍走 autobuild 并失败；工作区路径含中文时还会出现 diagnostic 目录告警。

进一步尝试（ASCII 路径 `D:\codeql_work` + 把 Python 加进 PATH + `--build-mode none`）仍失败：

```
Cannot create logs directory at 'D:\codeql_work\letta_db2\log'
(eventual cause: AccessDeniedException "D:\codeql_work\letta_db2")
```

即 CodeQL 子进程在该沙箱下**无法在目标目录创建日志/诊断目录**（PowerShell 自身可写同一路径）。
这属于运行环境权限，不是桥接代码问题。

因此原生 Windows CLI 建库失败。

### Docker 路线（DB 创建成功，analyze 仍受阻）

用 `python:3.11-slim` 容器 + 主机下载的 Linux CodeQL 包（容器内 GitHub 443 被拒），
成功建库：

```
Successfully created database at /work/letta_db
Processed 243 modules in 3.65s
7.2M  /work/letta_db
```

但 `database analyze` 需要标准查询包 `codeql/python-all`，而：
- 容器内无法访问 github.com，`codeql pack download` 失败；
- 主机侧 `codeql pack download` 被沙箱拒绝写 `D:\codeql_work\packs`
  （`AccessDeniedException`），与建库时同一类子进程写权限问题；
- CLI 安装包本身**不附带** `qlpacks/`（已确认）。

因此 **"真实跑库并产出 SARIF" 这一段仍无执行证据**：DB 创建已完成，analyze 卡在查询包获取。

## 环境修好后执行

```powershell
# 1) 建库（Python 无需构建；若仍走 autobuild，先确保 CodeQL 能找到可用的 python/venv）
codeql database create D:\codeql_work\letta_db --language=python --source-root D:\CVE-2025-6101\letta-0.4.1\letta

# 2) 让查询包能解析 codeql/python-all
#    codeql/queries/qlpack.yml:
#    name: ai-audit/sinks
#    version: 0.0.1
#    dependencies: { codeql/python-all: "*" }
codeql pack install codeql/queries

# 3) 跑桥（生成 + 执行 + SARIF → findings）
py -3.11 scripts/codeql_bridge.py --audit-results <run>/audit_results.jsonl `
  --out-ql codeql/queries --db D:\codeql_work\letta_db `
  --out-sarif <run>/codeql.sarif --out-jsonl <run>/codeql_findings.jsonl
```

## 结论

- 联动能力：**生成与转换已验证，执行待环境**；
- 对外表述：`sink → .ql 自动生成（已验证）；有 CodeQL 数据库时自动 analyze（代码就绪，未在本机执行）`；
- 不把 `codeql/queries/*.ql` 的生成当成"CodeQL 已跑出结果"。

## CI 路线（analyze 的最后一步）

已提交 `.github/workflows/codeql.yml`：
- `workflow_dispatch` + 每周 schedule；
- `github/codeql-action/init` 提供 `codeql/python-all` 查询包（本机缺的就是它）；
- `queries: ./codeql/queries` 指向我们生成的 sink 查询（带 `qlpack.yml` 依赖声明）；
- `analyze` 产出 SARIF 并上传 artifact。

**状态**：workflow 已入库，但本机无法触发 GitHub Actions，**尚未实际运行**；
在 GitHub 上手动 Run workflow 后，用 artifact 里的 SARIF 与 `scripts/codeql_bridge.py` 的
`sarif_to_findings` 做最后对账。

## CI 验证结果（2026-12-07，真实运行）

Workflow `codeql`（CLI 路线）在 GitHub Actions 上成功执行：

- run id：`47776272040`（conclusion: success）
- 步骤：托管 CodeQL CLI 2.27.6 → `database create --language=python --build-mode=none`
  → `pack download codeql/python-all` → `database analyze` 显式传入 12 个 `.ql`
- 产物：`ai-sinks.sarif`（4.6 KB artifact）
- **结果 41 条**，全部来自我们生成的查询：
  - `ai-sink/python/open` 38
  - `ai-sink/python/load` 2
  - `ai-sink/python/eval` 1
- `codeql_bridge.sarif_to_findings` 映射出 41 条 findings，样例：
  `demo_target/api/payment.py:17`（eval）、`webapp/app.py:555`（open）、`webapp/audit_log.py:38`（open）

### 说明

- 这次 CI 扫描的是**本项目仓库**（checkout 的是 workspace 自身），不是 letta；
  letta 的库已在本地 Docker 中建成（`D:\codeql_work\letta_db`），可挂载到 CI 或任一台 Linux 机器复跑；
- 第一次 CI 失败的原因已记录：`ai-sinks.qls` 的 `from: .` 不是合法 pack 名；改 `from: ai-audit/sinks` 后
  action 路线仍回落到默认 suite，最终改为 **CLI workflow + 显式 .ql 列表**；
- 另一个坑：12 个 `.ql` 曾未入库，CI 里 `find` 为空 → 0 查询；已提交（`d0e0a92`）。

### 复跑

在 GitHub Actions → codeql → Run workflow；或本地容器：

```bash
codeql database analyze "$DB" $(find codeql/queries -name '*.ql') \
  --format=sarif-latest --output ai-sinks.sarif --threads=2
```

