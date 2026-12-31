# 研究点一递进消融实验脚本（ablation）

> 适用范围：三行递进消融（Base 单边直判 → +多级束聚合 → +双向规则引擎）的批量运行与汇总。｜ 权威级别：L1 契约。｜ 何时读：跑消融实验或核对产物时。

实验口径与正式执行计划见 `docs/design/研究点一完整与消融实验计划.md`；评分与汇总口径见 `docs/agents/evaluation-protocol.md`。

| 脚本 | 对应组 | 行为 | 默认输出目录 |
|---|---|---|---|
| `run_no_bundling.py` | Base 单边直判 | 复用因果图抽取候选边与后处理，跳过三级束聚合与规则引擎，按 `--batch-size`（默认 100）直接分批判定 | `output/runs/ablation/wo_bundling/` |
| `run_no_rules.py` | +多级束聚合 | 保留束聚合与后处理，以 `--no-rules` 关闭规则引擎四个控制点 | `output/runs/ablation/wo_rules/` |
| `run_full.py` | +双向规则引擎（完整系统） | 调用 `attack_graph/main.py --kb-mode full` 跑完整系统 | `output/runs/ablation/full/` |
| `summarize.py` | 三行汇总 | 读取三组 `summary.json`（或含 `<场景>/report.json` 的目录），输出合并平均 + 最小/中位/最大分布 + 逐场景配对差值；不把 F1 作为总成绩（协议要求召回、查准分开报，F1 仅在论文表格按需辅助展示） | `output/runs/ablation/OVERVIEW.md` 与 `summary.json` |

共同参数：`--scenario`（可重复，省略为全部 10 个 Sysdig 场景）、`--out-dir`、`--skip-existing`、`--request-limit`、`--preflight`（零 LLM 调用预检）。
`run_full.py` 与 `run_no_rules.py` 另有 `--workers`；`run_no_bundling.py` 另有 `--batch-size`、`--concurrency`；`summarize.py` 另有 `--full`、`--wo-rules`、`--wo-bundling`、`--use-frozen-baseline`（默认禁用，防止新旧结果混拼）。

产物：`run_full.py` 与 `run_no_rules.py` 每场景生成 `report.json`、`report.events.json.gz`、`report.trace.jsonl`，并在输出目录写 `summary.json`；
`run_no_bundling.py` 每场景生成 `report.json`、`calls.jsonl` 与 `batches/batch_XXXX.json` 断点缓存。默认目录位于 `output/runs/ablation/`，不得覆盖 `output/archives/attack-graph-baseline-legacy/`；正式实验用 `--out-dir` 指向独立目录（如 `output/experiment-runs/final-v1/` 下的子目录）。
