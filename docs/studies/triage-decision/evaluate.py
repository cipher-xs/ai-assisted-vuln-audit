"""评估研判通道：真值是否判 yes、良性是否判 no，以及"能否当门槛"的判定。

判定标准（写死，避免事后找理由）：
- 真值 yes 率 >= 80%
- 良性 no 率 >= 80%
两条同时满足才算"可当门槛"；只满足一条只能当"辅助排序"；都不满足就关掉。
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--triage", required=True)
    parser.add_argument("--labels", required=True)
    args = parser.parse_args()

    labels = json.loads(Path(args.labels).read_text(encoding="utf-8"))
    verdicts = {}
    for line in Path(args.triage).read_text(encoding="utf-8").splitlines():
        if not line:
            continue
        row = json.loads(line)
        key = (row["file"].split("/letta/")[-1], row["line"], row["category"])
        verdicts[key] = row["verdict"].get("untrusted_input", "unknown")

    stats = {"vuln": {"yes": 0, "no": 0, "unknown": 0, "missing": 0},
             "silent": {"yes": 0, "no": 0, "unknown": 0, "missing": 0}}
    details = []
    for item in labels:
        key = (item["file"], item["line"], item["category"])
        verdict = verdicts.get(key)
        if verdict is None:
            stats[item["expected"]]["missing"] += 1
            verdict = "missing"
        else:
            stats[item["expected"]][verdict] = stats[item["expected"]].get(verdict, 0) + 1
        details.append((item["expected"], item["file"], item["line"], item["category"], verdict))

    vuln_n = sum(stats["vuln"][k] for k in ("yes", "no", "unknown"))
    silent_n = sum(stats["silent"][k] for k in ("yes", "no", "unknown"))
    yes_rate = stats["vuln"]["yes"] / vuln_n if vuln_n else 0.0
    no_rate = stats["silent"]["no"] / silent_n if silent_n else 0.0

    print(f"研判结果（{args.triage}）")
    print(f"  真值：yes {stats['vuln']['yes']} / no {stats['vuln']['no']} / "
          f"unknown {stats['vuln']['unknown']} / missing {stats['vuln']['missing']}"
          f"  → yes 率 {yes_rate * 100:.0f}%")
    print(f"  良性：no {stats['silent']['no']} / yes {stats['silent']['yes']} / "
          f"unknown {stats['silent']['unknown']} / missing {stats['silent']['missing']}"
          f"  → no 率 {no_rate * 100:.0f}%")
    if yes_rate >= 0.8 and no_rate >= 0.8:
        print("  判定：可当门槛（两条阈值同时满足）")
    elif max(yes_rate, no_rate) >= 0.8:
        print("  判定：只能当辅助排序（只满足一条阈值）")
    else:
        print("  判定：关闭该通道（两条阈值都未满足）")
    print("\n明细：")
    for expected, file, line, category, verdict in details:
        print(f"  {expected:<6} {file}:{line} {category:<22} -> {verdict}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())