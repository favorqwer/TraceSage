# 论文核心实验实测数据表

> **【已过期 · 仅历史留档】** 本文件基于 2026-11-27 的旧正式基线（`output/attack-graph-baseline/`，规则快照 `output/rule-kg/v1`）与旧留一折流程撰写；其中“留一折规则检索”“机制 B 15/15”等口径已废弃，数字与当前 `attack_graph/` 四模块主线（统一单文件规则库 `output/rule-kg/v2/knowledge_base.json`，零留一折，主实验全部 `--kb-mode full`）不对应。当前实验口径见 `docs/design/研究点一完整与消融实验计划.md` 与 `docs/agents/test-runbook.md`。本文件不得用于论文数据引用，待新实验完成后重写。

- **统一基线与评分口径**：10 个标准 APT 攻击场景（仓库基线 `e776edc`，场景 9 为 `9_Site_Defacement`，总标注步骤 `825`），全部在零 Neo4j 环境下基于同一份 `graphs/*.tsg` 单文件图索引实测，统一采用 `triplet-v1` 口径（`tools/score_report_product.py` / `tools/score_graph_product.py`）：召回率 `R` 按标注攻击步骤计算，查准率 `P` 按去重 `(源, 系统调用, 目标)` 三元组计算，`F1 = 2RP/(R+P)`，残留误报三元组 `FP = Reported Triples - Correct Triples`，噪音削减率 `NRR = (1 - FP / FP_BC) × 100%`。
- **四套对比方法数据源**：
  1. **POI 后向因果闭包（基础对照）**：`output/backward-closure-runs/tsg_v1/summary.json`（严格按 $e_1.\text{start\_ns} \le e_2.\text{end\_ns}$ 从 POI 反向展开，不做任何剪枝，代表单向后向回溯的召回上界）。
  2. **DEPIMPACT（Top-10，临时端口聚合增强版）**：`output/engine-runs/top10/summary.json`（`--entry-limit 10`，已修复 `eventId` 键冲突导致的声誉传播溢出与前向单次入队漏扫，并按 `(src_ip, dst_ip, dst_port)` 聚合临时源端口、排除通用只读系统环境目录，10 场景声誉严格收敛在 `[0, 1]`）。
  3. **DEPCOMM（口径 A）**：`output/depcomm-runs/tsg_v2_gensim/summary.json`（按 IEEE S&P 2022 论文在 `.tsg` 上复现：`gensim` Word2Vec Skip-Gram `dim=20, window=20` + k-means++ FCM `m=2` + InfoPath 端点对齐口径 A）。
  4. **TraceSage（本系统正式基线）**：`output/attack-graph-baseline/summary_v2.json`（零 Neo4j 主线 `.tsg` + 本地规则库 `output/rule-kg/v1`，全部 10 场景完成实时大模型运行）。

## 一、四方法十场景主实验效果（Table 1）

### 1.1 四方法跨场景综合汇总（含 Micro/Macro F1、完整复原率与误报削减）

| 方法 | Micro R / P / **F1** | Macro R / P / **F1** | 高完整度场景数 ($\ge 95\%$ / 100%) | 报告三元组 (压缩倍数) | 残留误报边 FP (噪音削减率 NRR) | 总耗时 (s) |
|---|---:|---:|---:|---:|---:|---:|
| 1. POI 后向因果闭包 | 86.30% / 7.55% / 13.89% | 86.06% / 17.74% / 20.25% | 1/10 (0/10) | 196,683 (1.00×) | 181,827 (0.00%) | 20.8 |
| 2. DEPIMPACT（Top-10 增强） | 76.24% / 18.39% / 29.64% | 77.26% / 27.50% / 30.01% | 0/10 (0/10) | 56,838 (3.46×) | 46,383 (74.49%) | 120.8 |
| 3. DEPCOMM（口径 A） | 81.94% / 11.67% / 20.43% | 80.16% / 24.07% / 26.55% | 1/10 (0/10) | 121,395 (1.62×) | 107,225 (41.03%) | 864.6 |
| 4. **TraceSage（本系统）** | **98.18% / 45.43% / 62.11%** | **98.07% / 32.58% / 39.04%** | **9/10 (4/10)** | **40,170 (4.90×)** | **21,922 (87.94%)** | 1,785.0 |

> **核心结论与审稿人防质询口径**：
> 1. **综合性能碾压**：TraceSage 合并 Micro-F1 达 **`62.11%`**，是增强版 DEPIMPACT（`29.64%`）的 **2.10×**、DEPCOMM（`20.43%`）的 **3.04×**、POI 后向闭包（`13.89%`）的 **4.47×**；等权 Macro-R / Macro-P / Macro-F1（`98.07% / 32.58% / 39.04%`）同样三项全第一，并在 **9/10 个场景中取得最高单场景 F1**。
> 2. **完整攻击链复原能力**：TraceSage 在 **9/10 个场景**达到 $\ge 96.8\%$ 召回（其中 **4/10 个场景 100.00% 零漏报**）；而另外三套方法 **0 个场景达成 100%**，增强版 DEPIMPACT 甚至 **0/10 个场景达到 95%**。
> 3. **单调性解释**：POI 后向闭包、DEPIMPACT 与 DEPCOMM 均以同源单向后向因果图（$e_1.\text{start\_ns} \le e_2.\text{end\_ns}$，10 场景合计 `4,860,259` 条原始事件）为底座。由于 DEPIMPACT 与 DEPCOMM 仅在后向闭包内做减法剪枝（$E_{\text{out}} \subseteq E_{\text{raw}}$），其召回率必然不超过单向后向上界（`86.30%`）；TraceSage 通过进程级双向关联突破单向上界（`98.18%`），同时将残留误报边（FP）压至 **`21,922` 条**（比后向闭包削减 **87.94%**，不到增强版 DEPIMPACT `46,383` 的一半、不到 DEPCOMM `107,225` 的四分之一）。

### 1.2 十场景逐项对比明细（R / P / F1 / 三元组）

| 场景 | 后向闭包 R / P / F1 (三元组) | DEPIMPACT Top-10 R / P / F1 (三元组) | DEPCOMM 口径 A R / P / F1 (三元组) | **TraceSage R / P / F1 (三元组)** | TraceSage 命中步骤 / 命中三元组 |
|---|---:|---:|---:|---:|---:|
| 1_Web_Exploit_Ransomware | 83.17% / 55.29% / 66.42% (16,643) | 82.18% / 80.33% / 81.25% (7,714) | 82.18% / 80.80% / 81.48% (11,385) | **97.03% / 74.47% / 84.27% (16,748)** | 98/101 \| 12,472/16,748 |
| 2_SSH_Spray_Lateral_Exfiltration | 87.04% / 5.56% / 10.45% (11,406) | 75.93% / 10.37% / 18.24% (3,666) | 81.48% / 8.67% / 15.68% (4,911) | **100.00% / 32.82% / 49.42% (1,941)** | 54/54 \| 637/1,941 |
| 3_Phishing_Beacon_Cryptomining | 90.28% / 4.33% / 8.25% (3,075) | 91.67% / 38.95% / **54.67%** (344) | 90.28% / 30.37% / 45.44% (438) | **100.00%** / 7.65% / 14.21% (1,843) | 72/72 \| 141/1,843 |
| 4_Repo_Poisoning_Backdoor | 96.43% / 0.40% / 0.79% (20,311) | 85.71% / 1.88% / 3.67% (3,839) | 96.43% / 0.84% / 1.67% (9,645) | **100.00% / 4.89% / 9.32% (1,719)** | 84/84 \| 84/1,719 |
| 5_Exposed_Service_Pivot | 87.73% / 0.98% / 1.94% (14,615) | 65.03% / 1.09% / 2.14% (9,763) | 86.50% / 1.33% / 2.61% (10,635) | **99.39% / 9.37% / 17.12% (1,729)** | 162/163 \| 162/1,729 |
| 6_Web_SQLi_Data_Exfiltration | 86.96% / 0.75% / 1.48% (5,366) | 76.09% / 0.92% / 1.81% (3,822) | 63.04% / 1.04% / 2.06% (2,776) | **97.83% / 1.13% / 2.23% (3,993)** | 45/46 \| 45/3,993 |
| 7_DB_Bruteforce_Datawipe | 76.71% / 92.84% / 84.01% (4,134) | 64.38% / 97.65% / 77.60% (2,976) | 75.34% / 98.23% / 85.28% (3,906) | **91.78% / 95.26% / 93.49% (4,047)** | 67/73 \| 3,855/4,047 |
| 8_FTP_WeakCreds_WebShell_Exfiltration | 90.48% / 16.83% / 28.38% (3,310) | 85.71% / 41.25% / 55.70% (1,023) | 73.02% / 18.68% / 29.75% (605) | **96.83% / 82.74% / 89.23% (678)** | 61/63 \| 561/678 |
| 9_Site_Defacement | 70.27% / 0.21% / 0.42% (24,444) | 64.86% / 1.84% / 3.58% (2,608) | 64.86% / 0.54% / 1.08% (8,813) | **100.00% / 14.31% / 25.04% (517)** | 74/74 \| 74/517 |
| 10_Tomcat_Weakcreds_DNS_Exfiltration | 91.58% / 0.19% / 0.38% (93,379) | 81.05% / 0.74% / 1.46% (21,083) | 88.42% / 0.24% / 0.48% (68,281) | **97.89% / 3.12% / 6.05% (6,955)** | 93/95 \| 217/6,955 |
| **合并微平均 (Micro-Avg)** | 86.30% / 7.55% / 13.89% (196,683) | 76.24% / 18.39% / 29.64% (56,838) | 81.94% / 11.67% / 20.43% (121,395) | **98.18% / 45.43% / 62.11% (40,170)** | **810/825 \| 18,248/40,170** |
| **等权宏平均 (Macro-Avg)** | 86.06% / 17.74% / 20.25% | 77.26% / 27.50% / 30.01% | 80.16% / 24.07% / 26.55% | **98.07% / 32.58% / 39.04%** | — |

### 1.3 十场景残留误报边（FP）与噪音削减率（NRR）对比

| 场景 | 后向闭包 FP | DEPIMPACT Top-10 FP (NRR) | DEPCOMM 口径 A FP (NRR) | **TraceSage FP (NRR)** | TraceSage 相对闭包压缩倍数 |
|---|---:|---:|---:|---:|---:|
| 1_Web_Exploit_Ransomware | 7,441 | 1,517 (79.61%) | 2,186 (70.62%) | 4,276 (42.53%) | 0.99× |
| 2_SSH_Spray_Lateral_Exfiltration | 10,772 | 3,286 (69.50%) | 4,485 (58.36%) | **1,304 (87.89%)** | **5.88×** |
| 3_Phishing_Beacon_Cryptomining | 2,942 | 210 (92.86%) | 305 (89.63%) | 1,702 (42.15%) | 1.67× |
| 4_Repo_Poisoning_Backdoor | 20,230 | 3,767 (81.38%) | 9,564 (52.72%) | **1,635 (91.92%)** | **11.82×** |
| 5_Exposed_Service_Pivot | 14,472 | 9,657 (33.27%) | 10,494 (27.49%) | **1,567 (89.17%)** | **8.45×** |
| 6_Web_SQLi_Data_Exfiltration | 5,326 | 3,787 (28.90%) | 2,747 (48.42%) | 3,948 (25.87%) | 1.34× |
| 7_DB_Bruteforce_Datawipe | 296 | 70 (76.35%) | 69 (76.69%) | 192 (35.14%) | 1.02× |
| 8_FTP_WeakCreds_WebShell_Exfiltration | 2,753 | 601 (78.17%) | 492 (82.13%) | **117 (95.75%)** | **4.88×** |
| 9_Site_Defacement | 24,392 | 2,560 (89.50%) | 8,765 (64.07%) | **443 (98.18%)** | **47.28×** |
| 10_Tomcat_Weakcreds_DNS_Exfiltration | 93,203 | 20,928 (77.55%) | 68,118 (26.91%) | **6,738 (92.77%)** | **13.43×** |
| **合计 (Total)** | **181,827** | **46,383 (74.49%)** | **107,225 (41.03%)** | **21,922 (87.94%)** | **4.90×** |

### 1.4 LaTeX 主表源码（Table 1a 综合汇总 + Table 1b 逐场景明细）

```latex
\begin{table*}[t]
\centering
\caption{Overall comparison across ten APT scenarios under the unified \texttt{triplet-v1} protocol (825 annotated steps). DEPIMPACT (Top-10) is enhanced with ephemeral-port aggregation and system directory exclusion. NRR: false-positive noise reduction rate relative to raw backward closure.}
\label{tab:overall_summary}
\resizebox{\textwidth}{!}{
\begin{tabular}{l|rrr|rrr|c|rr|r}
\hline
\multirow{2}{*}{\textbf{Method}} & \multicolumn{3}{c|}{\textbf{Micro-Avg (\%)}} & \multicolumn{3}{c|}{\textbf{Macro-Avg (\%)}} & \textbf{High-Recall} & \textbf{Reported} & \textbf{FP Triples} & \textbf{Time} \\
\cline{2-7}
 & R & P & F1 & R & P & F1 & ($\ge 95\%$ / 100\%) & \textbf{Triples (Comp.)} & \textbf{(NRR)} & (s) \\
\hline
Backward Closure & 86.30 & 7.55  & 13.89 & 86.06 & 17.74 & 20.25 & 1/10 (0/10) & 196,683 (1.00$\times$) & 181,827 (0.00\%)  & 20.8 \\
DEPCOMM (Mode A) & 81.94 & 11.67 & 20.43 & 80.16 & 24.07 & 26.55 & 1/10 (0/10) & 121,395 (1.62$\times$) & 107,225 (41.03\%) & 864.6 \\
DEPIMPACT (Top-10) & 76.24 & 18.39 & 29.64 & 77.26 & 27.50 & 30.01 & 0/10 (0/10) & 56,838 (3.46$\times$)  & 46,383 (74.49\%)  & 120.8 \\
\textbf{TraceSage (Ours)} & \textbf{98.18} & \textbf{45.43} & \textbf{62.11} & \textbf{98.07} & \textbf{32.58} & \textbf{39.04} & \textbf{9/10 (4/10)} & \textbf{40,170 (4.90$\times$)} & \textbf{21,922 (87.94\%)} & 1,785.0 \\
\hline
\end{tabular}
}
\end{table*}
```

```latex
\begin{table*}[t]
\centering
\caption{Per-scenario investigation results across ten scenarios (\texttt{triplet-v1}). R: step recall (\%); P: triple precision (\%); F1: harmonic mean of R and P (\%).}
\label{tab:main_comparison}
\resizebox{\textwidth}{!}{
\begin{tabular}{l|rrr|rrr|rrr|rrrr}
\hline
\multirow{2}{*}{\textbf{Scenario}} & \multicolumn{3}{c|}{\textbf{Backward Closure}} & \multicolumn{3}{c|}{\textbf{DEPIMPACT (Top-10)}} & \multicolumn{3}{c|}{\textbf{DEPCOMM (Mode A)}} & \multicolumn{4}{c}{\textbf{TraceSage (Ours)}} \\
\cline{2-14}
 & R & P & F1 & R & P & F1 & R & P & F1 & R & P & F1 & FP (NRR) \\
\hline
1. Web Exploit Ransomware       & 83.17 & 55.29 & 66.42 & 82.18 & 80.33 & 81.25 & 82.18 & \textbf{80.80} & 81.48 & \textbf{97.03} & 74.47 & \textbf{84.27} & 4,276 (42.5\%) \\
2. SSH Spray Lateral Exfil      & 87.04 & 5.56  & 10.45 & 75.93 & 10.37 & 18.24 & 81.48 & 8.67  & 15.68 & \textbf{100.00} & \textbf{32.82} & \textbf{49.42} & 1,304 (87.9\%) \\
3. Phishing Beacon Cryptomining & 90.28 & 4.33  & 8.25  & 91.67 & \textbf{38.95} & \textbf{54.67} & 90.28 & 30.37 & 45.44 & \textbf{100.00} & 7.65  & 14.21 & 1,702 (42.1\%) \\
4. Repo Poisoning Backdoor      & 96.43 & 0.40  & 0.79  & 85.71 & 1.88  & 3.67  & 96.43 & 0.84  & 1.67  & \textbf{100.00} & \textbf{4.89}  & \textbf{9.32}  & 1,635 (91.9\%) \\
5. Exposed Service Pivot        & 87.73 & 0.98  & 1.94  & 65.03 & 1.09  & 2.14  & 86.50 & 1.33  & 2.61  & \textbf{99.39} & \textbf{9.37}  & \textbf{17.12} & 1,567 (89.2\%) \\
6. Web SQLi Data Exfiltration   & 86.96 & 0.75  & 1.48  & 76.09 & 0.92  & 1.81  & 63.04 & 1.04  & 2.06  & \textbf{97.83} & \textbf{1.13}  & \textbf{2.23}  & 3,948 (25.9\%) \\
7. DB Bruteforce Datawipe       & 76.71 & 92.84 & 84.01 & 64.38 & 97.65 & 77.60 & 75.34 & \textbf{98.23} & 85.28 & \textbf{91.78} & 95.26 & \textbf{93.49} & 192 (35.1\%) \\
8. FTP WeakCreds WebShell       & 90.48 & 16.83 & 28.38 & 85.71 & 41.25 & 55.70 & 73.02 & 18.68 & 29.75 & \textbf{96.83} & \textbf{82.74} & \textbf{89.23} & 117 (95.8\%) \\
9. Site Defacement              & 70.27 & 0.21  & 0.42  & 64.86 & 1.84  & 3.58  & 64.86 & 0.54  & 1.08  & \textbf{100.00} & \textbf{14.31} & \textbf{25.04} & 443 (98.2\%) \\
10. Tomcat WeakCreds DNS Exfil  & 91.58 & 0.19  & 0.38  & 81.05 & 0.74  & 1.46  & 88.42 & 0.24  & 0.48  & \textbf{97.89} & \textbf{3.12}  & \textbf{6.05}  & 6,738 (92.8\%) \\
\hline
\textbf{Micro-Avg}              & 86.30 & 7.55  & 13.89 & 76.24 & 18.39 & 29.64 & 81.94 & 11.67 & 20.43 & \textbf{98.18} & \textbf{45.43} & \textbf{62.11} & \textbf{21,922 (87.9\%)} \\
\textbf{Macro-Avg}              & 86.06 & 17.74 & 20.25 & 77.26 & 27.50 & 30.01 & 80.16 & 24.07 & 26.55 & \textbf{98.07} & \textbf{32.58} & \textbf{39.04} & -- \\
\hline
\end{tabular}
}
\end{table*}
```

## 二、运行耗时与大模型调用开销（Table 2）

- **POI 后向因果闭包**：`output/backward-closure-runs/tsg_v1/summary.json` 逐场景墙钟耗时（总计 `20.75s`）。
- **DEPIMPACT（Top-10，端口聚合增强）**：`output/engine-runs/top10/summary.json` 逐场景 Java 进程墙钟耗时（全部 10 场景完整计时，总计 `120.82s`）。
- **DEPCOMM（口径 A）**：`output/depcomm-runs/tsg_v2_gensim/summary.json` 各场景总耗时（含后向图构建、Word2Vec 训练、FCM 聚类与 InfoPath 生成，合计 `864.63s`）。
- **TraceSage（本系统）**：`output/attack-graph-baseline/summary_v2.json` 各场景 `elapsed_seconds`（含图检索、大模型分批推理与后置剪枝；全 10 场景合计实时调用 `663` 次 / `677` 次请求含重试，累计输入 `17,545,328` tokens、输出 `1,202,274` tokens）。

| 场景 | 后向闭包 (s) | DEPIMPACT Top-10 (s) | DEPCOMM (s) | TraceSage (s) | 模型调用/请求 | TraceSage 保留边 (确认/未排除) |
|---|---:|---:|---:|---:|---:|---:|
| 1_Web_Exploit_Ransomware | 1.85 | 24.61 | 281.44 | 175.38 | 68/68 | 16,748 (16,406/349) |
| 2_SSH_Spray_Lateral_Exfiltration | 1.81 | 7.19 | 45.75 | 170.28 | 54/61 | 1,941 (1,800/145) |
| 3_Phishing_Beacon_Cryptomining | 0.10 | 1.57 | 6.82 | 213.09 | 114/120 | 1,843 (1,768/294) |
| 4_Repo_Poisoning_Backdoor | 0.94 | 6.39 | 40.81 | 187.35 | 92/92 | 1,719 (1,398/330) |
| 5_Exposed_Service_Pivot | 0.38 | 3.83 | 18.10 | 100.56 | 38/38 | 1,729 (1,482/247) |
| 6_Web_SQLi_Data_Exfiltration | 2.22 | 6.39 | 2.08 | 31.16 | 2/2 | 3,993 (3,983/10) |
| 7_DB_Bruteforce_Datawipe | 0.14 | 2.42 | 32.43 | 52.72 | 7/7 | 4,047 (4,037/10) |
| 8_FTP_WeakCreds_WebShell_Exfiltration | 1.63 | 5.14 | 13.41 | 93.37 | 33/33 | 678 (655/23) |
| 9_Site_Defacement | 0.79 | 7.44 | 68.21 | 353.76 | 73/73 | 517 (328/189) |
| 10_Tomcat_Weakcreds_DNS_Exfiltration | 10.88 | 55.84 | 355.59 | 407.34 | 182/183 | 6,955 (5,756/1,361) |
| **合计** | **20.75** | **120.82** | **864.63** | **1,785.01** | **663/677** | **40,170 (37,613/2,958)** |

```latex
\begin{table}[t]
\centering
\caption{Runtime (seconds) across four methods and LLM invocation overhead of TraceSage.}
\label{tab:runtime_overhead}
\resizebox{\columnwidth}{!}{
\begin{tabular}{lrrrrr}
\hline
Scenario & Bwd. Closure (s) & DEPIMPACT-10 (s) & DEPCOMM (s) & TraceSage (s) & LLM Calls \\
\hline
1  & 1.85  & 24.61  & 281.44 & 175.38 & 68  \\
2  & 1.81  & 7.19   & 45.75  & 170.28 & 54  \\
3  & 0.10  & 1.57   & 6.82   & 213.09 & 114 \\
4  & 0.94  & 6.39   & 40.81  & 187.35 & 92  \\
5  & 0.38  & 3.83   & 18.10  & 100.56 & 38  \\
6  & 2.22  & 6.39   & 2.08   & 31.16  & 2   \\
7  & 0.14  & 2.42   & 32.43  & 52.72  & 7   \\
8  & 1.63  & 5.14   & 13.41  & 93.37  & 33  \\
9  & 0.79  & 7.44   & 68.21  & 353.76 & 73  \\
10 & 10.88 & 55.84  & 355.59 & 407.34 & 182 \\
\hline
Total & 20.75 & 120.82 & 864.63 & 1,785.01 & 663 \\
\hline
\end{tabular}
}
\end{table}
```

## 三、场景 8 案例说明

当前正式基线实测：召回 `61/63`（`96.83%`），查准 `561/678`（`82.74%`），F1 `89.23%`，残留误报边仅 `117` 条（噪音削减率 `95.75%`），模型调用 `33` 次（请求 `33` 次），主流程耗时 `93.37` 秒。

现有 `case_study_scenario_8.svg` 与 `.dot` 是早期手工示意材料，未由当前正式基线报告自动重建，不能作为当前输出物理边数的直接校验依据。

## 四、逐场景分布统计（Min / Median / Max）

| 方法 | 召回率 (Min / Median / Max) | 查准率 (Min / Median / Max) | 原始汇总文件 |
|---|---:|---:|---|
| POI 后向因果闭包 | 70.27% / 87.38% / 96.43% | 0.19% / 2.65% / 92.84% | `output/backward-closure-runs/tsg_v1/summary.json` |
| DEPIMPACT（Top-10，端口聚合增强） | 64.38% / 78.57% / 91.67% | 0.74% / 6.12% / 97.65% | `output/engine-runs/top10/summary.json` |
| DEPCOMM（口径 A） | 63.04% / 81.83% / 96.43% | 0.24% / 5.00% / 98.23% | `output/depcomm-runs/tsg_v2_gensim/summary.json` |
| **TraceSage（本系统）** | **91.78% / 98.64% / 100.00%** | **1.13% / 11.84% / 95.26%** | `output/attack-graph-baseline/summary_v2.json` |

## 五、核心模块消融实验（Table 4，零 LLM 轨迹重放）

- **实验口径**：基于正式基线轨迹 `output/attack-graph-baseline/traces/*.trace.jsonl` 执行零 LLM 确定性重放（`OPENAI_MODEL=deepseek-v4.1-flash TRACESAGE_REPLAY_WIN_DIRNAME=1`），统一按 `triplet-v1` 口径评分，原始汇总见 `output/ablation-runs/wo_det_pruning/summary.json` 与 `output/ablation-runs/wo_heal_and_degrade/summary.json`。
- **消融变体定义**：
  1. **`w/o 确定性剪枝`（机制 A）**：关闭阶段 6 后置碎片/未决过滤（`s6_pruning`）与阶段 6.5 双向时序连通剪枝（`temporal_pruning.run_bidirectional`），保留所有经 LLM 未明确排除的候选边。
  2. **`w/o 因果补全与安全降级`（机制 C）**：关闭阶段 5 因果公理闭环补全（`s5_causal_heal`），并丢弃后验状态机安全降级兜底保留边（`origin = kept` 的 `final_unexcluded`），仅输出直接确认边。

### 5.1 消融实验跨场景汇总对比

| 系统变体 | Micro-R (命中/825) | Micro-P | Micro-F1 | Macro R / P / F1 | 高完整度场景 ($\ge 95\%$ / 100%) | 报告三元组 | 残留误报 FP (NRR) |
|---|---:|---:|---:|---:|---:|---:|---:|
| **TraceSage（完整系统）** | **98.18% (810/825)** | **45.43%** | **62.11%** | **98.07% / 32.58% / 39.04%** | **9/10 (4/10)** | **40,170** | **21,922 (87.94%)** |
| `w/o 确定性剪枝`（机制 A） | 98.30% (811/825) | **10.59%** (-34.84%) | **19.11%** (-43.00%) | 98.29% / 18.83% / 23.43% | 9/10 (5/10) | **172,385** | **154,136 (15.23%)** |
| `w/o 因果补全与安全降级`（机制 C） | **85.94% (709/825)** (-12.24%) | 50.47% (+5.04%) | 63.60% | 87.31% / 35.72% / 41.76% | **1/10 (0/10)** | 35,954 | 17,807 (90.21%) |

> **机制分工结论**：
> 1. **机制 A（确定性剪枝）主导去噪**：关闭后仅多换回 1 个步骤（`810 -> 811`），但残留误报边从 `21,922` 暴涨 **7.03×** 至 `154,136` 条，Micro-P 崩跌 `-34.84%`（`45.43% -> 10.59%`），Micro-F1 暴跌 `-43.00%`（`62.11% -> 19.11%`），证明机制 A 以几乎零召回代价削减了 `132,214` 条误报边。
> 2. **机制 C（因果补全与安全降级）主导高召回防断链**：关闭后直接丢掉 **101 个攻击步骤**（Micro-R 从 `98.18%` 跌至 `85.94%`，跌破纯后向闭包上界 `86.30%`），高完整度复原场景数从 **9/10 崩塌至 1/10**（100% 零漏报场景从 **4/10 归零为 0/10**），证明机制 C 是保证攻击链不断链的核心保障。

### 5.2 完整 10 场景逐项消融明细（Markdown）

| 场景 | Full R / P / F1 (三元组, FP) | `w/o 确定性剪枝` R / P / F1 (三元组, FP) | `w/o 因果补全与安全降级` R / P / F1 (三元组, FP) |
|---|---:|---:|---:|
| 1_Web_Exploit_Ransomware | 97.03% / 74.47% / 84.27% (16,748, 4,276) | 97.03% / 55.38% / 70.52% (22,520, 10,048) | 85.15% / 75.88% / 80.25% (16,420, 3,960) |
| 2_SSH_Spray_Lateral_Exfiltration | 100.00% / 32.82% / 49.42% (1,941, 1,304) | 100.00% / 11.57% / 20.74% (5,505, 4,868) | 92.59% / 35.07% / 50.87% (1,805, 1,172) |
| 3_Phishing_Beacon_Cryptomining | 100.00% / 7.65% / 14.21% (1,843, 1,702) | 100.00% / 1.85% / 3.62% (7,642, 7,501) | 87.50% / 6.01% / 11.25% (2,195, 2,063) |
| 4_Repo_Poisoning_Backdoor | 100.00% / 4.89% / 9.32% (1,719, 1,635) | 100.00% / 0.77% / 1.53% (10,923, 10,839) | 71.43% / 2.85% / 5.47% (2,108, 2,048) |
| 5_Exposed_Service_Pivot | 99.39% / 9.37% / 17.12% (1,729, 1,567) | 99.39% / 1.01% / 2.00% (16,038, 15,876) | 82.82% / 9.36% / 16.81% (1,443, 1,308) |
| 6_Web_SQLi_Data_Exfiltration | 97.83% / 1.13% / 2.23% (3,993, 3,948) | 100.00% / 1.14% / 2.25% (4,042, 3,996) | 97.83% / 1.13% / 2.23% (3,983, 3,938) |
| 7_DB_Bruteforce_Datawipe | 91.78% / 95.26% / 93.49% (4,047, 192) | 91.78% / 89.48% / 90.62% (4,308, 453) | 89.04% / 95.09% / 91.97% (4,052, 199) |
| 8_FTP_WeakCreds_WebShell_Exfiltration | 96.83% / 82.74% / 89.23% (678, 117) | 96.83% / 26.25% / 41.30% (2,137, 1,576) | 93.65% / 78.07% / 85.16% (716, 157) |
| 9_Site_Defacement | 100.00% / 14.31% / 25.04% (517, 443) | 100.00% / 0.60% / 1.20% (12,257, 12,183) | 87.84% / 47.10% / 61.32% (138, 73) |
| 10_Tomcat_Weakcreds_DNS_Exfiltration | 97.89% / 3.12% / 6.05% (6,955, 6,738) | 97.89% / 0.25% / 0.50% (87,013, 86,796) | 85.26% / 6.63% / 12.30% (3,094, 2,889) |
| **合并微平均 (Micro-Avg)** | **98.18% / 45.43% / 62.11% (40,170, 21,922)** | **98.30% / 10.59% / 19.11% (172,385, 154,136)** | **85.94% / 50.47% / 63.60% (35,954, 17,807)** |
| **等权宏平均 (Macro-Avg)** | **98.07% / 32.58% / 39.04%** | **98.29% / 18.83% / 23.43%** | **87.31% / 35.72% / 41.76%** |

### 5.3 LaTeX 消融表源码（Table 4a 汇总 + Table 4b 十场景明细）

```latex
\begin{table*}[t]
\centering
\caption{Ablation study across ten scenarios via deterministic trace replay (\texttt{triplet-v1}, 0 additional LLM calls).}
\label{tab:ablation_summary}
\resizebox{\textwidth}{!}{
\begin{tabular}{l|rrr|rrr|c|rr}
\hline
\multirow{2}{*}{\textbf{Variant}} & \multicolumn{3}{c|}{\textbf{Micro-Avg (\%)}} & \multicolumn{3}{c|}{\textbf{Macro-Avg (\%)}} & \textbf{High-Recall} & \textbf{Reported} & \textbf{FP Triples} \\
\cline{2-7}
 & R & P & F1 & R & P & F1 & ($\ge 95\%$ / 100\%) & \textbf{Triples} & \textbf{(NRR)} \\
\hline
\textbf{TraceSage (Full)} & \textbf{98.18} & 45.43 & 62.11 & \textbf{98.07} & 32.58 & 39.04 & \textbf{9/10 (4/10)} & 40,170 & 21,922 (87.94\%) \\
w/o Det. Pruning (Mech. A) & 98.30 & \textbf{10.59} & \textbf{19.11} & 98.29 & 18.83 & 23.43 & 9/10 (5/10) & 172,385 & 154,136 (15.23\%) \\
w/o Heal \& Safe Degrade (Mech. C) & \textbf{85.94} & 50.47 & 63.60 & 87.31 & 35.72 & 41.76 & \textbf{1/10 (0/10)} & 35,954 & 17,807 (90.21\%) \\
\hline
\end{tabular}
}
\end{table*}
```

```latex
\begin{table*}[t]
\centering
\caption{Per-scenario ablation breakdown across ten scenarios (\texttt{triplet-v1}). R: step recall (\%); P: triple precision (\%); FP: false-positive triples.}
\label{tab:ablation_per_scenario}
\resizebox{\textwidth}{!}{
\begin{tabular}{l|rrr|rrr|rrr}
\hline
\multirow{2}{*}{\textbf{Scenario}} & \multicolumn{3}{c|}{\textbf{TraceSage (Full)}} & \multicolumn{3}{c|}{\textbf{w/o Det. Pruning (Mech. A)}} & \multicolumn{3}{c}{\textbf{w/o Heal \& Safe Degrade (Mech. C)}} \\
\cline{2-10}
 & R & P & FP & R & P & FP & R & P & FP \\
\hline
1. Web Exploit Ransomware       &  97.03 & 74.47 &  4,276 &  97.03 & 55.38 & 10,048 &  85.15 & 75.88 &  3,960 \\
2. SSH Spray Lateral Exfil      & 100.00 & 32.82 &  1,304 & 100.00 & 11.57 &  4,868 &  92.59 & 35.07 &  1,172 \\
3. Phishing Beacon Cryptomining & 100.00 &  7.65 &  1,702 & 100.00 &  1.85 &  7,501 &  87.50 &  6.01 &  2,063 \\
4. Repo Poisoning Backdoor      & 100.00 &  4.89 &  1,635 & 100.00 &  0.77 & 10,839 &  71.43 &  2.85 &  2,048 \\
5. Exposed Service Pivot        &  99.39 &  9.37 &  1,567 &  99.39 &  1.01 & 15,876 &  82.82 &  9.36 &  1,308 \\
6. Web SQLi Data Exfiltration   &  97.83 &  1.13 &  3,948 & 100.00 &  1.14 &  3,996 &  97.83 &  1.13 &  3,938 \\
7. DB Bruteforce Datawipe       &  91.78 & 95.26 &    192 &  91.78 & 89.48 &    453 &  89.04 & 95.09 &    199 \\
8. FTP WeakCreds WebShell       &  96.83 & 82.74 &    117 &  96.83 & 26.25 &  1,576 &  93.65 & 78.07 &    157 \\
9. Site Defacement              & 100.00 & 14.31 &    443 & 100.00 &  0.60 & 12,183 &  87.84 & 47.10 &     73 \\
10. Tomcat WeakCreds DNS Exfil  &  97.89 &  3.12 &  6,738 &  97.89 &  0.25 & 86,796 &  85.26 &  6.63 &  2,889 \\
\hline
\textbf{Micro-Avg} & \textbf{98.18} & \textbf{45.43} & \textbf{21,922} & 98.30 & 10.59 & 154,136 & 85.94 & 50.47 & 17,807 \\
\textbf{Macro-Avg} & \textbf{98.07} & \textbf{32.58} & -- & 98.29 & 18.83 & -- & 87.31 & 35.72 & -- \\
\hline
\end{tabular}
}
\end{table*}
```
