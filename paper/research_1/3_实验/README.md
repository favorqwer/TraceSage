# 研究点一实验数据

写论文直接读本目录。全部数字由脚本从 `output/experiment-runs/final-v1/` 生成，不手抄。

## 文件清单

| 文件 | 内容 | 粒度 |
|---|---|---|
| `数据表/数据集_场景.csv` | 19 个场景的起始事件、顶点数、边数、标注步骤数、GT 规则数 | 19 行 |
| `数据表/主实验_逐场.csv` | 完整系统逐场：召回、查准、F1、边判定统计、调用、token、耗时 | 19 行 |
| `数据表/对比实验_逐场.csv` | TraceSage、DEPIMPACT、DEPCOMM 口径 A 与 B 的逐场成绩与配对差值 | 19 行 |
| `数据表/消融实验_逐场.csv` | 三档配置在 5 个场景的成绩、判定统计与成本 | 15 行（5 场 × 3 配置） |
| `数据表/汇总指标.csv` | 主实验、消融、对比的合并值与逐场最小/中位/最大分布 | 23 行 |
| `数据表/全部数据.json` | 上面五张表的全部内容，一份 JSON 读完 | — |

`汇总指标.csv` 的 `section` 列区分三块：`main`（主实验）、`ablation`（消融）、`comparison`（对比实验）。

## 指标口径

- **召回率** `recall_pct`：命中标注步骤数 ÷ 标注步骤总数 × 100（`steps_hit / steps_total`）。
- **查准率** `precision_pct`：命中三元组数 ÷ 报告去重三元组数 × 100（`correct_triples / reported_triples`）。三元组为（源对象、系统调用、目标对象）。
- **合并值**：先分别合计所有场景的分子和分母，再相除。不要对逐场百分比取平均。
- **F1** `f1_pct`：`2 × 召回 × 查准 ÷ (召回 + 查准)`，由合并召回、合并查准计算，仅作辅助。
- **差值** `*_pp`：百分点，两个百分数直接相减（新方法减基线）。
- **边判定统计**（主实验与消融逐场）：
  - `confirmed_edges` 确认边：判定为攻击、确认保留的边数。
  - `unexcluded_edges` 待复核保留边：未确认但按保守策略保留的边数。
  - `retained_edges` 保留边：最终写入报告的去重关系数，与 `reported_triples` 相等。
  - `excluded_edges` 排除边：被排除的边数。
  - `rule_pruned_edges` 规则直剪边：分束前由良性快通道直接排除的边数。
  - `guard_recall_downgraded` / `guard_precision_downgraded` 守卫改判：判定后被复核降级的边数（分别偏向召回、查准两类）。
  - `residual_pruned_edges` 残余剔除：残余未决边经裁决被剔除的边数。
- **成本**：`llm_calls` 模型调用次数，`llm_requests` 实际请求次数（含重试），`tokens_in` 输入 token，`tokens_out` 输出 token，`tokens` 为两者合计，`seconds` 耗时（秒）。对比实验的两个基线没有成本数据，对应列为空。
- **消融三档配置**：`base` 单边直判（无分组、无规则）；`bundling` 多级束聚合、关闭规则；`rules` 分组与规则都启用（完整系统）。只跑场景 1、2、5、6、7，分母为 437 个标注步骤。
- **对比方法**：`ts_*` 为 TraceSage，`depimpact_*` 为 DEPIMPACT，`depcomm_*` 为 DEPCOMM 口径 A（`mode_a_poi_connected`），`depcomm_b_*` 为 DEPCOMM 口径 B（`mode_b_infopaths_top3`）。`*_steps_hit`、`*_steps_total`、`*_correct_triples`、`*_reported_triples` 为对应方法的原始分子分母。
- **数据集**：Sysdig 10 场、DARPA E3 5 场、DARPA E5 4 场，分开汇总。

## 原始产物位置

每个数字都能回溯到 `output/experiment-runs/final-v1/` 下对应场景目录，目录内 `score.json` 为评分、`report.json` 为报告、`metrics.md` 为单场记录：

| 实验组 | 目录 | 场数 |
|---|---|---:|
| 完整系统 Sysdig | `sysdig-full/<场景>/` | 10 |
| 完整系统 DARPA E3 | `darpa-e3-full/<场景>/` | 5 |
| 完整系统 DARPA E5 | `darpa-e5-full/<场景>/` | 4 |
| 消融：逐边判定 | `ablation-wo-bundling/<场景>/` | 5 |
| 消融：关闭规则 | `ablation-wo-rules/<场景>/` | 5 |
| 对比基线 DEPIMPACT | `depimpact-baseline/<场景>/` | 19 |
| 对比基线 DEPCOMM | `depcomm-baseline/<场景>/` | 19 |

各组汇总见同目录 `summary.json`；消融总表见 `ablation-summary/`。总说明见 `output/experiment-runs/final-v1/README.md`。

## 来源与复现

- 每行末尾的 `source_path` 列指向该行数字的来源文件。
- `数据集_场景.csv` 的顶点数、边数取自 `output/parser-v2/<场景>.tsg` 文件头，起始事件取自 `attack_graph/config/scenarios*.json`，标注步骤与规则数取自各场 `score.json`。
- 生成命令：`.venv/Scripts/python.exe experiments/paper_scripts/build_experiment_data_pack.py`
- 生成脚本内置校验：三数据集逐场加总等于对应 `summary.json` 的合并值；合计 19 场为 897/924、80,406/96,319；对比合计（含口径 B 8.44%/3.53%）与消融三档合并值、规则直剪 147、守卫改判 10/11 均与已发布汇总一致。任一项不符脚本直接报错，不会写出文件。
