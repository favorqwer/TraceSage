# DEPCOMM (IEEE S&P 2022) 在 TraceSage `.tsg` 上的复现

> 适用范围：DEPCOMM 图摘要基线复现。｜ 权威级别：L1 契约（依赖、运行与产物）。｜ 何时读：跑或核对 DEPCOMM 基线时。

本目录位于 `experiments/DEPCOMM/`，按 IEEE S&P 2022 论文 *DEPCOMM: Graph Summarization on System Audit Logs for Attack Investigation*（Xu et al., pp. 540–557）在 TraceSage 单文件全属性溯源图索引 `output/parser-v2/<场景名>.tsg`（零 Neo4j）上无侵入复现。

## 一、运行依赖

除项目主 `requirements.txt` 外，阶段 3 向量化依赖 `numpy` 与 `gensim`（已使用 `gensim 4.4.0` 的标准 `Word2Vec` Skip-Gram 负采样实现）。

## 二、模块与论文对应关系

| 文件 | 对应论文小节 | 核心内容 |
|---|---|---|
| `graph_builder.py` | Section IV-A | 基于 `parser.tsg_format.TSGReader` 从 POI 起点执行反向因果回溯（$e_1.\text{st} \le e_2.\text{et}$）构建依赖图 $G(V, E)$ |
| `preprocess.py` | Section IV-B | 平行边合并（按 `(src, dst, rel, syscall)` 合并并保留起止时间与计数）+ 过滤入度为 0 的只读文件节点（保护 POI 文件） |
| `community.py` | Section IV-C / Fig. 5 | 8 种层次随机游走规则 S1–S8（`walk_length=200`）+ `gensim` Word2Vec Skip-Gram 负采样（`sg=1, window=20, dim=20, negative=5`）+ k-means++ 初始化的 FCM 重叠聚类（`m=2, λ=0.8·max_j u_ij`、FPC 选最优 `|C|`）+ 资源节点关联与跨社区依赖（边依赖 + 副本节点时序依赖） |
| `compress.py` | Section IV-D / Fig. 6 | 进程模式压缩（同父进程下重复自底向上子树合并）+ 资源模式压缩（同进程/同操作访问的重复资源合并） |
| `summarize.py` | Section IV-E / Eq. 1–3 | 社区主进程、时间跨度、输入/输出节点识别、DFS 最长因果简单路径（InfoPaths，`max_depth=24, max_steps=4000, max_pairs_per_comm=200`）及四特征等权排序（$f_{\text{poi}}, f_{\text{iot}}, f_{\text{uni}}, f_{\text{span}}$） |
| `pipeline.py` / `run_all.py` | Section II-A & V-B / 端到端评测 | 导出口径 A（`mode_a_poi_connected`：从 POI 所在社区出发，仅纳入 Top-3 InfoPath 输出节点与当前攻击社区 Top-3 InfoPath 输入节点或主进程对齐的上游社区）与口径 B（`mode_b_infopaths_top3`：全社区 Top-3 InfoPaths 并集），直接接入 `tools/score_report_product.py`（`triplet-v1`） |

## 三、运行命令

```bash
# 1. 运行单元测试
python3 -m unittest discover -s experiments/DEPCOMM/tests -p "test_*.py" -v

# 2. 单场景测试
python3 experiments/DEPCOMM/run_all.py --scenario 8_FTP_WeakCreds_WebShell_Exfiltration --out-dir output/runs/depcomm/test_s8

# 3. 全 10 场景批量评测与汇总（仅 Sysdig）
python3 experiments/DEPCOMM/run_all.py --out-dir output/runs/depcomm/tsg_v2_gensim

# 4. 正式对比基线：19 场（Sysdig 10 + DARPA E3 5 + DARPA E5 4），默认写 final-v1/depcomm-baseline
python3 experiments/DEPCOMM/run_final_baseline.py
```

## 四、正式基线（final-v1，19 场）

- 位置：`output/experiment-runs/final-v1/depcomm-baseline/<场景>/`，每场含
  `mode_a_poi_connected/`、`mode_b_infopaths_top3/`、`meta/`、`run.json`、
  `score.json`（口径 A）、`score_mode_b.json`（口径 B）、`eval_mode_a.txt`、`eval_mode_b.txt`；
  根目录 `summary.json` 与 `OVERVIEW.md`。
- 基线参数（与 `DepcommConfig` 默认值一致）：`walk_length=200`、`walks_per_process=4`、
  `dim=20`、`window=20`、`lambda_ratio=0.8`、`max_clusters=30`、`top_n_infopaths=3`、`seed=42`。
- 重跑命令：`python experiments/DEPCOMM/run_final_baseline.py`（`--out-dir` 可改输出目录，
  `--only` 可只跑指定场景）。
- 结果（口径 A，triplet-v1 微平均）：合计 736/924（79.65%），查准 14221/134261（10.59%）；
  Sysdig 680/825（82.42%）、DARPA E3 21/50（42.00%）、DARPA E5 35/49（71.43%）。
  口径 B 合计 78/924（8.44%），查准 74/2095（3.53%）。
- 旧归档 `output/archives/experiment-archives/` 中的 DEPCOMM 产物与旧对比汇总已删除，
  不再引用。
