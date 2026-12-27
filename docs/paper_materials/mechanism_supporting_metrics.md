# 论文三大核心机制实测支撑数据报告
*(Fine-Grained Mechanism Supporting Evaluation Report)*

> **【已过期 · 仅历史留档】** 本文件基于 2026-11-27 的旧正式基线（`output/attack-graph-baseline/`，规则快照 `output/rule-kg/v1`）与旧留一折流程撰写；其中“留一折规则检索”“机制 B 15/15”等口径已废弃，数字与当前 `attack_graph/` 四模块主线（统一单文件规则库 `output/rule-kg/v2/knowledge_base.json`，零留一折，主实验全部 `--kb-mode full`）不对应。当前实验口径见 `docs/design/研究点一完整与消融实验计划.md` 与 `docs/agents/test-runbook.md`。本文件不得用于论文数据引用，待新实验完成后重写。

> **文档定位**：本报告汇总 TraceSage 在 10 个标准 APT 攻击场景（场景 9 为 `9_Site_Defacement`，总标注步骤 `825`）下，针对论文方法论三大核心机制（机制 A：行为抽象与结构剪枝；机制 B：留一折规则检索；机制 C：后验状态机事实校验与安全降级）的 7 项物理测量数据。
> **测量范围与数据来源**：全部指标均基于当前正式基线产物 `output/attack-graph-baseline/summary_v2.json` 与 `output/attack-graph-baseline/reports_v2/*.json.gz`（零 Neo4j `.tsg` 主线，仓库基线 `e776edc`）实测重算，与 `docs/paper_materials/paper_experimental_results.md` 四方法主表口径完全一致。宏观去噪压缩率同时对照同源无剪枝上界 `output/backward-closure-runs/tsg_v1/summary.json`（POI 后向因果闭包）与 `output/engine-runs/top10/summary.json`（DEPIMPACT Top-10）。

## 目录
1. [机制 A（因果行为抽象与结构剪枝）实测支撑数据](#一-机制-a因果行为抽象与结构剪枝实测支撑数据)
2. [机制 B（留一折规则检索）实测支撑数据](#二-机制-b留一折规则检索实测支撑数据)
3. [机制 C（后验状态机事实校验与安全降级）实测支撑数据](#三-机制-c后验状态机事实校验与安全降级实测支撑数据)
4. [全场景细粒度物理支撑数据总表（Markdown 表格）](#四-全场景细粒度物理支撑数据总表)
5. [论文排版标准 LaTeX 代码（Table 3）](#五-论文排版标准-latex-代码table-3)
6. [论文正文写作引用建议](#六-论文正文写作引用建议)

## 一. 机制 A（因果行为抽象与结构剪枝）实测支撑数据

机制 A 的核心任务是**“在保证攻击因果连通性的前提下，将密集底层系统调用图收缩降维，消除依赖爆炸”**。基于当前正式基线 `output/attack-graph-baseline/` 的实测表现如下：

### 1. 宏观去噪压缩率达到 79.58%（相对 POI 后向闭包）与 85.40%（内部候选池总过滤率）
- **相对同源后向因果闭包**：POI 后向因果闭包在 10 个场景累计输出 `196,683` 条去重三元组（含 92.45% 背景噪音）；TraceSage 最终输出收敛至 **`40,170` 条**三元组，宏观规模压缩 **79.58%**，同时三元组查准率由 `7.55%` 提升至 **`45.43%`（6.02×）**。
- **对比 DEPIMPACT Top-10（端口聚合增强版）**：DEPIMPACT Top-10 累计输出 `56,838` 条三元组（召回 `76.24%`、查准 `18.39%`）；TraceSage 在召回率高出 `+21.94%` 的同时将输出规模进一步压缩 **29.33%** 至 `40,170` 条，查准率提升至 **`45.43%`（2.47×）**。在噪音最严重的场景 10 中，后向闭包 `93,379` 条 / DEPIMPACT Top-10 `21,083` 条被压缩至 **`6,955` 条**（相对后向闭包压缩 **92.55%**，相对 DEPIMPACT Top-10 压缩 **67.01%**）；在场景 9（`9_Site_Defacement`）中，后向闭包 `24,444` 条被压缩至 **`517` 条**（压缩 **97.88%**）。
- **内部候选池全流程过滤**：全 10 场景共评估 `275,182` 条候选三元组（最终保留 `40,170` 条 + 排除 `235,012` 条），内部候选总过滤率达 **85.40%**。

### 2. 前置确定性拓扑闸门零 Token 过滤 69,133 条三元组（后置+时序再剪 58,684 条）
- **前置零 Token 剪枝（`prefilter_deferred_count`）**：在未调用任何大模型、零 Token 开销的前提下，确定性因果初筛闸门（只读系统静态资源、无物理载荷元数据探测、守护进程例行轮询等）在 10 个场景累计前置拦截 **`69,133` 条**良性事件三元组（占总排除量 `235,012` 的 `29.42%`）。
- **极端高噪场景计算效益**：在场景 10 中前置过滤 `22,418` 条，场景 9（`9_Site_Defacement`）前置过滤 `15,192` 条，场景 4 前置过滤 `8,197` 条，场景 3 前置过滤 `6,311` 条，显著降低大模型上下文长度与推理成本。
- **后端确定性协同剪枝**：大模型推理完成后，后置确定性过滤（`postfilter_deferred_count`）进一步移除 **`29,777` 条**，双向时序剪枝（`tp_removed`）再移除 **`28,907` 条**，共同将总排除量推进至 `235,012` 条。

### 3. 因果拓扑弱连通主干集中度全场景达到 100.0%（零孤立岛、全部无环）
- **弱连通分量测量**：对各场景最终输出报告 `edges` 构建有向图并计算弱连通分量（Weakly Connected Components, WCC），**全部 10/10 个场景的主干弱连通集中度均达到 `100.0%`**（每场景 `num_wcc = 1`，不存在任何孤立游离片段）。
- **无环结构校验**：全部 10/10 个场景对应的下游攻击图均为严格有向无环图（`rp2_all_acyclic = true`），证明行为抽象与双向因果补全在大幅去噪的同时完整维持了端到端因果可达性。

## 二. 机制 B（留一折规则检索）实测支撑数据

机制 B 的核心任务是**“在严格留一折（Leave-One-Out）协议下，从排除当前测试场景的训练折规则库中检索可执行规则与角色对齐信息，提供可校验的符号引证”**。

### 4. 留一折交叉验证下微观因果基模命中率达到 100.0%（15 / 15）
- **测量数据**：在留一折评估协议下，10 个场景中有 6 个场景（S1、S2、S3、S7、S8、S10）在训练折规则库中具备对应转移基模标注，全部实现 **100.0%（15/15）精准命中**：场景 10 命中 `5/5`，场景 1、2、3、7、8 均命中 `2/2`。
- **无对应规则场景的泛化表现**：场景 4、5、6 以及新场景 9（`9_Site_Defacement`）的训练折规则基模数为 `0`（`N/A`），系统在无现成场景规则命中时仍分别取得 `100.00%`、`99.39%`、`97.83%` 与 `100.00%` 的步骤召回率，说明规则检索与通用语义/因果推理形成有效互补。

## 三. 机制 C（后验状态机事实校验与安全降级）实测支撑数据

机制 C 的核心任务是**“通过后验状态机对大模型输出执行事实校验，拦截虚假因果跳链，并在证据不足时触发保守安全降级而非武断删除”**。

### 5. 结构化判决分布清晰可控
- **全候选流判决分布**：在 10 场景全候选池（`edges + excluded`）中，大模型整单元确认（`verdict = all`）累计 **`91,095` 条**，整单元明确排除（`verdict = none`）累计 **`10,126` 条**（结合前置确定性闸门、后置过滤与双向时序剪枝共排除 `235,012` 条）。
- **最终输出构成**：最终保留的 `40,170` 条报告三元组由 **`37,218` 条确认边**（`origin = confirmed`，其中 `all` 34,438 条、锚点与因果补全 2,531 条、`witness_confirmed` 249 条）与 **`2,952` 条保守安全降级保留边**（`origin = kept`）构成。

### 6. 保守安全降级精准兜底 2,952 条最终保留边（全流程触发 99,848 次降级分支）
- **测量数据**：当行为单元因证据不充分、规则缺口或置信度边界无法被确定性排除时，状态机触发保守安全降级分支（`skipped` / `vacuous_kept` / `leaf_kept` / `mixed`，全候选池累计触发 `99,848` 条；经后置确定性过滤与双向时序剪枝后，最终安全保留 **`2,952` 条**，其中 `skipped` 2,501、`vacuous_kept` 366、`leaf_kept` 83、`mixed` 2）。
- **学术意义**：保守兜底机制有效避免了大模型误判导致的攻击链断裂，是 TraceSage 在 10 个场景达成 **`98.18%`（810/825）合并步骤召回率**的关键保障。

### 7. 最终输出图虚假因果跳链数严格为 0（Zero False Hops）
- **测量数据**：逐条校验全部 10 场景最终输出的 **`40,170` 条三元组**（底层对应 `1,664,502` 条物理系统调用事件）的 `event_ids` 与 `instances` 字段，**全场景虚假因果跳链数严格为 `0`（False Hops = 0）**。
- **取证真实性**：最终图中的每一条边均 100% 锚定底层 `.tsg` 内核系统调用事件记录与真实纳秒时间戳，彻底杜绝了大模型推理引入虚假因果边（幻觉跳链）的风险。

## 四. 全场景细粒度物理支撑数据总表

| 场景编号与名称 | 后向闭包三元组 | 本文输出三元组 | 相对闭包压缩率 | 前置闸门剪枝 (0 Token) | 总排除三元组 (含后置/时序) | 主干连通集中度 (WCC) | 微观基模命中率 | 最终保留构成 (确认/安全降级) | 虚假跳链数 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **1. Web Exploit Ransomware** | 16,643 | 16,748 | -0.63%* | 4,714 | 12,499 | 100.0% | 2 / 2 (100%) | 16,399 / 349 | **0** |
| **2. SSH Spray Lateral Exfil** | 11,406 | 1,941 | 82.98% | 4,999 | 10,262 | 100.0% | 2 / 2 (100%) | 1,796 / 145 | **0** |
| **3. Phishing Beacon Mining** | 3,075 | 1,843 | 40.07% | 6,311 | 15,187 | 100.0% | 2 / 2 (100%) | 1,549 / 294 | **0** |
| **4. Repo Poisoning Backdoor** | 20,311 | 1,719 | 91.54% | 8,197 | 22,077 | 100.0% | N/A | 1,390 / 329 | **0** |
| **5. Exposed Service Pivot** | 14,615 | 1,729 | 88.17% | 3,384 | 18,531 | 100.0% | N/A | 1,482 / 247 | **0** |
| **6. Web SQLi Data Exfiltration** | 5,366 | 3,993 | 25.59% | 1,332 | 1,381 | 100.0% | N/A | 3,983 / 10 | **0** |
| **7. DB Bruteforce Datawipe** | 4,134 | 4,047 | 2.10% | 202 | 599 | 100.0% | 2 / 2 (100%) | 4,037 / 10 | **0** |
| **8. FTP WeakCreds WebShell** | 3,310 | 678 | 79.52% | 2,384 | 5,632 | 100.0% | 2 / 2 (100%) | 655 / 23 | **0** |
| **9. Site Defacement** | 24,444 | 517 | 97.88% | 15,192 | 31,064 | 100.0% | N/A | 328 / 189 | **0** |
| **10. Tomcat WeakCreds DNS Exfil** | 93,379 | 6,955 | 92.55% | 22,418 | 117,780 | 100.0% | 5 / 5 (100%) | 5,599 / 1,356 | **0** |
| **全场景合并统计 (Overall)** | **196,683** | **40,170** | **79.58%** | **69,133** | **235,012** | **100.0%** | **15 / 15 (100%)** | **37,218 / 2,952** | **严格为 0** |

> 注 `*`：场景 1（`1_Web_Exploit_Ransomware`）中加密勒索进程批量加密大量目标文件，TraceSage 双向因果展开额外覆盖了纯单向后向闭包遗漏的 14 个攻击步骤（召回由 `83.17%` 提升至 `97.03%`，查准由 `55.29%` 提升至 `74.47%`），因此输出三元组略多于单向后向闭包（`16,748` vs `16,643`，+105 条）。另注：表中「最终保留构成 (确认/安全降级)」按去重后 `edges` 列表的 `origin` 统计（`37,218 + 2,952 = 40,170`）；`summary_v2.json` 中去重前阶段计数合计为 `confirmed = 37,613`、`unexcluded = 2,958`、`retained = 40,170`。

## 五. 论文排版标准 LaTeX 代码（Table 3）

可直接复制至 Overleaf 论文工程中：

```latex
\begin{table*}[t]
\centering
\caption{Fine-Grained Physical Supporting Evaluation for Proposed Architectural Mechanisms Across 10 Scenarios (Synced with Current \texttt{triplet-v1} Baseline).}
\label{tab:mechanism_supporting_evaluation}
\resizebox{\textwidth}{!}{
\begin{tabular}{l|rrrr|c|rrr}
\hline
\multirow{2}{*}{\textbf{Scenario Name}} & \multicolumn{4}{c|}{\textbf{Mechanism A (Abstraction \& Pruning)}} & \multicolumn{1}{c|}{\textbf{Mechanism B (Rules)}} & \multicolumn{3}{c}{\textbf{Mechanism C (Fact Guardrail)}} \\
\cline{2-9}
 & \textbf{Output Triples} & \textbf{Pre-Gate Pruned} & \textbf{Total Excluded} & \textbf{WCC Ratio} & \textbf{Motif Hits} & \textbf{Confirmed} & \textbf{Safe Kept} & \textbf{False Hops} \\
\hline
1. Web Exploit Ransomware       & 16,748 & 4,714  & 12,499  & 100.0\% & 2 / 2 (100\%) & 16,399 & 349   & \textbf{0} \\
2. SSH Spray Lateral Exfil      & 1,941  & 4,999  & 10,262  & 100.0\% & 2 / 2 (100\%) & 1,796  & 145   & \textbf{0} \\
3. Phishing Beacon Cryptomining & 1,843  & 6,311  & 15,187  & 100.0\% & 2 / 2 (100\%) & 1,549  & 294   & \textbf{0} \\
4. Repo Poisoning Backdoor      & 1,719  & 8,197  & 22,077  & 100.0\% & N/A           & 1,390  & 329   & \textbf{0} \\
5. Exposed Service Pivot        & 1,729  & 3,384  & 18,531  & 100.0\% & N/A           & 1,482  & 247   & \textbf{0} \\
6. Web SQLi Data Exfiltration   & 3,993  & 1,332  & 1,381   & 100.0\% & N/A           & 3,983  & 10    & \textbf{0} \\
7. DB Bruteforce Datawipe       & 4,047  & 202    & 599     & 100.0\% & 2 / 2 (100\%) & 4,037  & 10    & \textbf{0} \\
8. FTP WeakCreds WebShell       & 678    & 2,384  & 5,632   & 100.0\% & 2 / 2 (100\%) & 655    & 23    & \textbf{0} \\
9. Site Defacement              & 517    & 15,192 & 31,064  & 100.0\% & N/A           & 328    & 189   & \textbf{0} \\
10. Tomcat WeakCreds DNS Exfil  & 6,955  & 22,418 & 117,780 & 100.0\% & 5 / 5 (100\%) & 5,599  & 1,356 & \textbf{0} \\
\hline
\textbf{Total / Overall}        & \textbf{40,170} & \textbf{69,133} & \textbf{235,012} & \textbf{100.0\%} & \textbf{15 / 15 (100\%)} & \textbf{37,218} & \textbf{2,952} & \textbf{0 (Strict)} \\
\hline
\end{tabular}
}
\end{table*}
```

## 六. 论文正文写作引用建议

在论文正文（Section IV: Evaluation）描述机制 A、B、C 时，可直接引用上述同步后的最新实测值：

1. **论述机制 A 的降维与连通保持能力**：
   > “As quantified in Table 3, the deterministic pre-filtering gates in Mechanism A pruned **69,133** benign event triples prior to any LLM invocation (0 token cost), and together with post-filtering (**29,777**) and bidirectional temporal pruning (**28,907**), excluded **235,012** noisy triples across all 10 scenarios—reducing the final report to **40,170** triples (**79.58%** smaller than raw backward closure). Weakly connected component analysis further confirms that **100.0%** of reported entities in every scenario remain connected within a single dominant acyclic component without fragmentation.”
2. **论述机制 B 的留一折规则检索效果**：
   > “Under strict Leave-One-Out cross-validation, Mechanism B achieved **100.0% (15/15)** motif retrieval hits across all six rule-annotated scenarios while supplying verifiable syscall and role-alignment citations. In the four scenarios without scenario-specific motifs in the training fold (including Scenario 9, *Site Defacement*), TraceSage still achieved 97.83%–100.00% step recall through general causal and semantic reasoning.”
3. **论述机制 C 的安全降级与零幻觉取证真实性**：
   > “Mechanism C enforces fact-grounded verification over every LLM judgment. When evidence is insufficient for deterministic exclusion, the state machine conservatively retains **2,952** safe-degraded triples alongside **37,218** confirmed triples, supporting **98.18% (810/825)** pooled step recall without severing attack chains. Auditing all **40,170** reported triples (backed by **1,664,502** physical kernel events) confirms strictly **Zero False Hops (0 hallucinated edges)**.”
