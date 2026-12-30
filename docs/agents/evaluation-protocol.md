# 评分与汇总口径

**适用范围**：要出召回率、查准率、确认边数等数字，写评测报告，或固化、对比基线时读本文件。执行命令见 `docs/agents/test-runbook.md`。

## 基线产物落盘位置

- 当前主线 `attack_graph/` 的唯一正式基线存放目录为 `output/attack-graph-baseline/`：基于零 Neo4j 环境（`output/parser-v2/*.tsg` 单文件 `tsg-v2` 索引；该基线由规则快照 `output/rule-kg/v1` 生成，现行统一规则库为 `output/rule-kg/v2/knowledge_base.json`，零留一折）。
  固化内容：10 场景聚合报告（`reports_v2/*.json.gz`）、伴生单事件明细与去重实体属性表（`events_v2/*.events.json.gz`，供研究点二 `attack_path/loader.py` 零查库直读）、逐批判定重放轨迹（`traces/*.trace.jsonl`，供 `--replay-trace` 免模型调用复现）、`summary_v2.json`、输入与代码指纹（`input-fingerprints.json`、`code-fingerprints.json`）以及 `OVERVIEW.md`。
  在未经过全 10 场景完整实测并显式晋升前，不得将中间实验写入该目录。
- 历史冻结基线归档保留在 `output/provenance-baseline/`：包含 10 份压缩报告、`summary_v2.json`、代码指纹、`tested-source.zip` 与 `OVERVIEW.md`，作为历史对照组只读留档，严禁擅自覆盖。
- 对比实验基线统一写 `output/experiment-runs/final-v1/` 下的对应子目录：DEPIMPACT 写 `depimpact-baseline/<场景名>/`（`baseline.json` 是引擎交付的最终图，`groundtruth-eval.txt` 是 `tools/score_graph_product.py` 完整评分输出，`score.json` 是同一份产物的机器可读评分）；DEPCOMM 写 `depcomm-baseline/<场景名>/`（`mode_a_poi_connected/`、`mode_b_infopaths_top3/`、`meta/`、`run.json`，`score.json` 为口径 A、`score_mode_b.json` 为口径 B）。汇总写在各目录 `summary.json` 与 `output/experiment-runs/final-v1/README.md`。DEPIMPACT 入口规则为仓库适配版（非论文 4.3.2 原样），偏离项见 `experiments/DEPIMPACT/baseline/README.md`；`output/engine-baseline/` 旧 Neo4j 产物已删除。
- 当次运行时测试与消融产物统一写 `output/runs/` 对应子目录（`output/runs/attack-graph/`、`output/runs/attack-path/`、`output/runs/ablation/`、`output/runs/depcomm/`、`output/runs/engine/`、`output/runs/plain-llm/`）；这些目录不得当作正式基线。
- 引擎批跑必须向 `tools/run_all_engine_v2.py` 显式传入 `--output-root`；当次评测使用独立目录。
- 历史基线的输入与代码指纹使用当次运行记录的路径。复核历史归档时，在对应代码版本和归档所记录的路径下核对文件内容，新运行使用当前目录和重新生成的指纹。

## 多场景汇总口径（合并平均）

- 跨场景汇总一律用合并平均（又称加权平均、微平均）：先把所有场景的命中数相加、所有场景的判定对象数相加，再相除；禁止先算每个场景的比率再取算术平均（每个场景一票）当总成绩。
  - 召回 = Σ命中步骤 / Σ标注步骤；每个必须条目算 1 步，每条可能集合规则算 1 步。
  - 查准 = Σ命中三元组数 / Σ报告去重三元组数。三元组为 `(源, 系统调用, 目标)`。同一关系的多次发生及不同成败合并计数，命中必标条目或任一评测规则可计一次。
  - 成败用于单事件事实核验。评分忽略必标条目和评测规则的成败条件。数值条件在同一条单事件记录上核对。缺失所需属性的记录不能确认命中，并在评分中披露。
  - 报告边源或目标内容为 `<NA>` 时，使用该边唯一身份键（`src_identities` / `dst_identities`，如进程实例编号）参与三元组比对；多身份或无身份时保持原值。
  - 文件路径端点先剥离 overlay `.(...)` 段与末尾重复自身路径的 `(path)` 段再比对；`(deleted)` 等括号内容与前面不同的写法保持原值。
  - 机器可读结果以 `scoring_protocol: triplet-v1` 标记。
- 合并值必须与逐场景表同时给出，并披露三项分布：最小值、中位数、最大值；以及合并分母中各场景的占比（避免合并值被单一大输出场景主导而不被发现）。
- 禁止用调和平均当总成绩（它只反映最差场景的严重度，不是任何量的估计）；需要表达严重度时直接报最差场景。
- 召回与查准的分母不同，不得用单一的 F1 或「综合分」替代分开报；论文表格如确需补充 F1，只能按 `2 × 召回 × 查准 / (召回 + 查准)` 由微平均召回、查准计算，并注明仅作辅助展示。
- 两套系统对比时，两侧必须使用同一汇总口径与同一分母，并额外给出逐场景配对差值（新方法减基线），不得只比合并值。

## DARPA E3/E5 召回与查准

DARPA E3（5 场）与 E5（4 场）的 GT 已冻结为自包含的图事件三元组版，分别放在
`groundtruth/darpa-e3/` 与 `groundtruth/darpa-e5/`，字段为 `scenario`、`poi`、`graph`、
`attack_path`。sysdig 自建场景的 10 份 GT 在 `groundtruth/sysdig/`：子图级在 `subgraph/`（`*.groundtruth.json`），
路径级在 `path/`（`*.path_gt.json`）。评分与其他场景共用 `triplet-v1` 口径，
直接使用 GT 三元组，不经过 raw GT 与 `gt-to-tsg` 映射转换：必标边自带 `event_ids` 与 `role`，POI 边带 `required_event_id`，活动组展开为
`rules`；`graph` 指向 `output/parser-v2/<场景>.tsg`，评分器按场景名自动加载顶点种类。

```bash
python tools/score_report_product.py --report <report.json> --gt groundtruth/darpa-e3/<场景>.groundtruth.json
python tools/score_graph_product.py <baseline.json> --gt groundtruth/darpa-e5/<场景>.groundtruth.json
```

- 召回按步骤：必标条目（含 POI）与规则各算 1 步；POI 固定计入分母，只有输出边携带
  原始 POI 事件编号才算命中。查准按 `(源, 系统调用, 目标)` 去重三元组。
- 归档对比产物仅保留 tracesage 旧归档在 `output/archives/experiment-archives/darpa-e{3,5}/triplet-v1/`；
  DEPIMPACT/DEPCOMM 对比基线已迁至 `output/experiment-runs/final-v1/{depimpact-baseline,depcomm-baseline}/`（旧归档方法产物已删除）。
  `output/archives/e3e5-gt-freeze-verification.json` 记录 9 份 GT 与 32 组历史归档报告（E3 5×4、E5 4×3，含已删除的旧方法报告）的重评结果，为历史验证记录。
- 原始标注与审计证据留档在 `output/archives/darpa-e{3,5}-final-evidence/raw-groundtruth/`。

## 研究点二路径级双阶段评测口径

- 研究点二（`attack_path/`）面向路径推理与排序，评测实现于 `attack_path/eval_paths.py`，不适用上述研究点一三元组微平均公式，两组口径不得混用：
  - **真值标准答案来源**：`groundtruth/sysdig/path/<场景名>.path_gt.json`（由 `attack_path/path_gt_validator.py` 执行 6 项门禁校验）。
  - **阶段一指标（候选路径生成覆盖率）**：`cov(P)` 与 `cov(A)`，分别表示候选路径集合中至少存在一条完整命中主路径（`role="primary"`）或任一真值路径（全部 key steps 与 `poi` 精确对齐）的场景比例。
  - **阶段二指标（Top-K 排序质量）**：按模型最终分数降序排列，统计 `Hit@1 / @3 / @5 / @10`、`MRR`（首个命中真值路径名次倒数的全场景均值）、`FP@5 / @10`（前 5 / 10 名候选里未命中任何真值路径的比例）与单场景推理平均耗时，并按物理断链及 DAG 可达性输出 `all`、`complete_no_break` 等 5 子集分层汇总及 `>=80%` 关键步辅助观测口径。
