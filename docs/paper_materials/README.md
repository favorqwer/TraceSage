# 论文与开题答辩核心材料交付物归档清单

> **【已过期 · 仅历史留档】** 本目录中的 `paper_core_contributions.md`、`paper_experimental_results.md`、`mechanism_supporting_metrics.md` 基于 2026-11-27 的旧正式基线（`output/attack-graph-baseline/`，规则快照 `output/rule-kg/v1`）与旧留一折流程撰写；其中“留一折规则检索”“机制 B 15/15”等口径已废弃，数字与当前 `attack_graph/` 四模块主线（统一单文件规则库 `output/rule-kg/v2/knowledge_base.json`，零留一折，主实验全部 `--kb-mode full`）不对应。当前实验口径见 `docs/design/研究点一完整与消融实验计划.md` 与 `docs/agents/test-runbook.md`。以下材料不得用于论文数据引用，待新实验完成后重写。

> **目录说明**：本目录专门归档硕士学位论文（大论文核心章节）与高水平学术小论文撰写所需的核心学术成果、实测评测数据表以及案例拓扑矢量图。所有材料均严格遵循国际顶级系统安全会议（IEEE S&P, USENIX Security, ACM CCS, NDSS）的学术术语规范与论文实验设计标准。

## 目录文件清单

| 文件名 | 文件类型 | 用途与内容说明 |
| :--- | :--- | :--- |
| `paper_core_contributions.md` | Markdown 文档 | **【已过期 · 仅历史留档】核心方法与创新点体系**：<br>1. 6 个顶会标准论文题目候选（机制陈述型与代号型）；<br>2. 顶会标准摘要范本（5 句式 Abstract Blueprint）；<br>3. 创新点一：受拓扑硬约束的神经-符号协同调查架构（分层行为抽象 + 确定性拓扑剪枝闸门 + 符号引用守卫）；<br>4. 创新点二：基于轻量状态重放的增量式因果基模同化机制（动态基模挖掘 + 零图重查增量同化 + 贪心准入）；<br>5. 创新点内在逻辑咬合架构；<br>6. 答辩与同行评审高频质询防御手册。 |
| `paper_experimental_results.md` | Markdown 文档 | **【已过期 · 仅历史留档】核心实验评测数据与 LaTeX 源码（四方法主表）**：<br>1. **实验一（Table 1）**：10 个 APT 场景四方法端到端效果对比（含 Micro/Macro R/P/F1、高完整度复原场景数、残留误报边 FP 与噪音削减率 NRR；TraceSage Micro-F1 `62.11%` vs DEPIMPACT `29.64%` / DEPCOMM `20.43%` / 后向闭包 `13.89%`，9/10 场景 F1 第一，含 Markdown 与 LaTeX 源码）；<br>2. **实验二（Table 2）**：四方法运行耗时与 TraceSage 大模型推理开销（全流程 `663` 次大模型调用 / `677` 次请求含重试，Markdown 表格与 LaTeX 源码）；<br>3. **实验三**：场景 8 实测指标说明与案例拓扑图说明；<br>4. **分布统计**：四方法逐场景 Min/Median/Max 分布；<br>5. **消融实验（Table 4）**：机制 A 确定性剪枝与机制 C 因果补全/安全降级完整 10 场景与汇总消融表（含 Markdown 与 LaTeX 源码）。 |
| `case_study_scenario_8.svg` | 矢量图 (SVG) | **实验三案例高保真因果拓扑图**：<br>1. 采用场景 8（FTP 弱口令入侵与 WebShell 渗漏）；<br>2. 严格 100% 弱连通 DAG，长宽比 16:9；<br>3. 去除无意义标签，对高频扫描连接和同类数据文件执行同态折叠；<br>4. 高亮真实攻击主干（实线加粗），同时保留灰色虚线剪枝背景噪音，直观体现去噪能力。支持直接插入 LaTeX 论文或 PPT。 |
| `case_study_scenario_8.dot` | Graphviz 源码 | **矢量图渲染源文件**：<br>可随时通过 `dot -Tsvg case_study_scenario_8.dot -o case_study_scenario_8.svg` 重新编译，或根据审稿人修改意见调整布局与节点样式。 |
| `mechanism_supporting_metrics.md` | Markdown 文档 | **【已过期 · 仅历史留档】三大核心机制物理支撑测量报告（旧正式基线 `output/attack-graph-baseline/`）**：<br>1. 机制 A：相对后向闭包宏观压缩率（`79.58%`）、前置零 Token 闸门剪枝量（`69,133` 条）、总排除量（`235,012` 条）、弱连通主干集中度（`100.0%`）；<br>2. 机制 B：留一折微观因果基模命中率（`15/15 = 100.0%`）；<br>3. 机制 C：最终保留构成（确认 `37,218` / 保守安全降级 `2,952`）、零虚假跳链物理验证（`False Hops = 0`）；<br>4. 包含完整 Table 3 LaTeX 排版代码与英文正文写作范式。 |

## 快速使用指引

1. **写小论文正文**：
   - 题目与摘要直接参考 `paper_core_contributions.md` 的第一、二节；
   - 核心方法章节（Design/Methodology）直接对应第三、四、五、六节；
   - 实验章节（Evaluation）直接复制 `paper_experimental_results.md`（Table 1 & Table 2）与 `mechanism_supporting_metrics.md`（Table 3）中的 LaTeX 表格代码与分析；
   - 案例分析（Case Study）直接插入 `case_study_scenario_8.svg`。
2. **准备开题答辩 PPT**：
   - PPT 结构建议：“研究背景与痛点” $\rightarrow$ “两个核心创新点（逻辑咬合架构）” $\rightarrow$ “三组核心实验验证（四方法对比表 + 开销表 + 机制支撑与案例图）” $\rightarrow$ “原型系统展示”；
   - 答辩问答环节直接套用 `paper_core_contributions.md` 第十节的《答辩与同行评审高频质询防御手册》。
