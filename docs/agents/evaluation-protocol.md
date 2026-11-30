# 评分与汇总口径

**适用范围**：要出召回率、查准率、确认边数等数字，写评测报告，或固化、对比基线时读本文件。执行命令见 `docs/agents/test-runbook.md`。

## 基线产物落盘位置

- 当前主线 `attack_graph/` 的唯一正式基线存放目录为 `output/attack-graph-baseline/`：基于零 Neo4j 环境（`output/parser-v2/*.tsg` 单文件 `tsg-v2` 索引 + `output/rule-kg/v1` 本地规则快照），固化 10 场景聚合报告（`reports_v2/*.json.gz`）、伴生单事件明细与去重实体属性表（`events_v2/*.events.json.gz`，供研究点二 `attack_path/loader.py` 零查库直读）、逐批判定重放轨迹（`traces/*.trace.jsonl`，供 `--replay-trace` 免模型调用复现）、`summary_v2.json`、输入与代码指纹（`input-fingerprints.json`、`code-fingerprints.json`）以及 `OVERVIEW.md`；在未经过全 10 场景完整实测并显式晋升前，不得将中间实验写入该目录。
- 既有 `provenance/` 模块的冻结基线/备份留在 `output/provenance-baseline/`：包含 10 份压缩报告、`summary_v2.json`、代码指纹与 `OVERVIEW.md`（由 `tools/promote_v2_baseline.py` 生成），作为历史对照组参照，严禁擅自覆盖。
- 调查引擎（DEPIMPACT，位于 `experiments/DEPIMPACT`）的基线一律写 `output/engine-baseline/<场景名>/`：`baseline.json` 是引擎交付的最终图，`groundtruth-eval.txt` 是 `tools/score_graph_product.py` 对同一份产物的完整评分输出；汇总与口径写在 `output/engine-baseline/OVERVIEW.md`。
- 当次用的运行时测试与消融产物分别写 `output/attack-graph-runs/`、`output/provenance-runs/`、`output/engine-runs/`、`output/plain-llm-runs/`；这些目录不得当作正式基线。
- 引擎批跑必须向 `tools/run_all_engine_v2.py` 显式传入 `--output-root`；当次评测使用独立目录。
- 历史基线的输入与代码指纹使用当次运行记录的路径。复核历史归档时，在对应代码版本和归档所记录的路径下核对文件内容，新运行使用当前目录和重新生成的指纹。

## 多场景汇总口径（合并平均）

- 跨场景汇总一律用合并平均（又称加权平均、微平均）：先把所有场景的命中数相加、所有场景的判定对象数相加，再相除；禁止先算每个场景的比率再取算术平均（每个场景一票）当总成绩。
  - 召回 = Σ命中步骤 / Σ标注步骤；每个必须条目算 1 步，每条可能集合规则算 1 步。
  - 查准 = Σ命中三元组数 / Σ报告去重三元组数。三元组为 `(源, 系统调用, 目标)`。同一关系的多次发生及不同成败合并计数，命中必标条目或任一评测规则可计一次。
  - 成败用于单事件事实核验。评分忽略必标条目和评测规则的成败条件。数值条件在同一条单事件记录上核对。缺失所需属性的记录不能确认命中，并在评分中披露。
  - 机器可读结果以 `scoring_protocol: triplet-v1` 标记。
- 合并值必须与逐场景表同时给出，并披露三项分布：最小值、中位数、最大值；以及合并分母中各场景的占比（避免合并值被单一大输出场景主导而不被发现）。
- 禁止用调和平均当总成绩（它只反映最差场景的严重度，不是任何量的估计）；需要表达严重度时直接报最差场景。
- 召回与查准的分母不同，禁止合成单一的 F1 或「综合分」。
- 两套系统对比时，两侧必须使用同一汇总口径与同一分母，并额外给出逐场景配对差值（新方法减基线），不得只比合并值。

## DARPA 原始事件评测

`tools/score_event_product.py` 使用 `event-v1` 按同一张图内的原始事件编号评分。
每场 GT 必须有且只有一个已入图的调查起点（POI）。评分器将 POI 固定计入必选事件和它所属的步骤。
只有实际输出的事件或最终图边包含该编号才得分。报告头部的调查起点信息只用于核对输入。
相同编号重复输出只计一次。每步要求命中全部必选事件和每个活动组的至少一条成员。
证据未确认的动作、辅助记录和单列的失败尝试保留在原始标注中。

三个离线基线可以用同一个入口汇总。单场评分使用 `case`，指定 `--scenario`、`--method`、
`--run` 和 `--out`。研究点一的 DARPA 报告同样使用 `case --method tracesage`。

```powershell
python tools/score_event_product.py --scope output/darpa-e3-final-evidence/scoring-scope.json batch `
  --runs-dir output/darpa-e3-offline-baselines --out-dir output/darpa-e3-offline-baselines/event-v1
```

## 研究点二路径级双阶段评测口径

- 研究点二（`attack_path/`）面向路径推理与排序，评测实现于 `attack_path/eval_paths.py`，不适用上述研究点一三元组微平均公式，两组口径不得混用：
  - **真值标准答案来源**：`groundtruth/<场景名>.path_gt.json`（由 `attack_path/path_gt_validator.py` 执行 6 项门禁校验）。
  - **阶段一指标（候选路径生成覆盖率）**：`cov(P)` 与 `cov(A)`，分别表示候选路径集合中至少存在一条完整命中主路径（`role="primary"`）或任一真值路径（全部 key steps 与 `poi` 精确对齐）的场景比例。
  - **阶段二指标（Top-K 排序质量）**：按模型最终分数降序排列，统计 `Hit@1 / @3 / @5 / @10`、`MRR`（首个命中真值路径名次倒数的全场景均值）、`FP@5 / @10`（前 5 / 10 名候选里未命中任何真值路径的比例）与单场景推理平均耗时，并按物理断链及 DAG 可达性输出 `all`、`complete_no_break` 等 5 子集分层汇总及 `>=80%` 关键步辅助观测口径。
