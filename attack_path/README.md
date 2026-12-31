# Attack Path：研究点二攻击路径推理主线

> **目录定位**：`attack_path/` 是 TraceSage **研究点二（基于静态贝叶斯网络的系统异常行为推理方法）** 的主开发目录，与研究点一主线目录 `attack_graph/` 并列。运行期全程零 Neo4j 依赖，只读消费旧基线事件明细（已迁至 `output/archives/attack-graph-baseline-legacy/events_v2/*.events.json.gz`）与单文件全属性索引 `output/parser-v2/<场景名>.tsg`。
> **权威级别**：L1 契约（研究点二模块、命令与问题状态的唯一真源）。｜ **何时读**：开发或改动 `attack_path`、查问题 1 ～ 27 进展时。

## 1. 与 `attack_graph/` 的依赖与耦合边界

- **复用基础规则与索引工具**：`attack_path/` 通过 `_bridge.py` 导入 `attack_graph` 的 `config_loader`（场景配置与 POI）与 `reporting.default_events_path`（由报告路径推导伴生事件明细路径）；
  `preprocess.py` 导入 `os_ontology.STATELESS_HUBS` 与 `models.parse_endpoint`、`models.is_loopback_dns_resolver`；图数据通过 `parser.tsg_format.TSGReader` 按需零拷贝只读访问 `output/parser-v2/<场景名>.tsg`。
- **单向只读消费主线产物**：第一至第三阶段严格只读消费 `output/archives/attack-graph-baseline-legacy/` 下的 `events_v2/*.events.json.gz`（旧基线数据迁移位置；不修改 `attack_graph/` 已有流程与正式基线）。
- **第四阶段反馈联动**：反馈优化闭环（问题 24）需与 `attack_graph/` 配合，通过显式开关参数增量接入复核接口，保留现有基线与 `--replay-trace` 独立复现能力。

## 2. 已落地模块全景（第一至第三阶段主干闭环）

### 第一阶段：图数据准备与无环化（问题 1 ～ 8 已闭环）

| 模块 | 职责 | 对应问题 |
|---|---|---|
| `attack_path/loader.py` | 零数据库直接加载并校验 `events_v2/*.events.json.gz` 与去重实体属性表，完整保留 `prune_stage` 与精确 `llm_verdict` | 问题 1 |
| `attack_path/preprocess.py` | 失败/零字节读过滤、容器前缀保护的 POSIX 路径规约与安全 `chroot` 父子继承还原、无状态枢纽阻断、外网拆向（`NetworkIn`/`NetworkOut`）、IPv6 映射回环识别与 `poi` 反向裁剪（含 `unlink`/`truncate` 文件分代重置传递） | 问题 6 + 问题 8 前置 |
| `attack_path/dag.py` | 按需最小版本分裂构建实体版本有向无环图（0 环）、因果等价折叠（分离 `last_folded_ns` 消除时间倒挂与死端节点）、平行边按 `(is_poi, report_status)` 隔离并归并跨束伴随系统调用（`hist_key` 仍按 `llm_bundle_id` 隔离并汇总第三阶段证据字段）、Kahn 拓扑排序 0 环硬校验 | 问题 2 + 3 + 4 + 5 |
| `attack_path/diagnose.py` | 分阶段耗时统计、候选入口分类、研究点一 `confirmed` 差集断链归因与 10 场景命令行汇总 | 问题 7 + 问题 8 |

### 第二阶段：真实攻击路径标注与评测体系（问题 9 ～ 16 已闭环）

| 模块 | 职责 | 对应问题 |
|---|---|---|
| `attack_path/path_gt.py` | 路径级标准答案数据结构与 JSON 读写（独立于研究点一子图 GT，支持 `exact` 与 `possible` 规则、主/辅路径与物理断点记录） | 问题 9 + 10 + 12 + 13 |
| `attack_path/path_gt_validator.py` | 6 项自动质量门禁校验器（格式完整、事件在 `.tsg`/`events_v2` 存在、实体因果衔接、严格时间递增、末步对齐 POI、`possible` 规则与子图 GT 核查） | 问题 14 |
| `groundtruth/sysdig/path/*.path_gt.json` | 10 个自建场景经人工审核与 6 项门禁校验通过的路径级标准答案 | 问题 11 |
| `attack_path/prop_labels.py` | 将 DAG 边划分为 5 类：`positive`（`1`）、`confirmed_negative`（`0`，仅上游处于攻击态）、`upstream_benign_excluded`（`None`，上游非攻击态）、`unknown_excluded`（`None`，子图旁支与同攻击连接未标注包）、`state_carry_skipped`（`None`） | 问题 15 |
| `attack_path/eval_paths.py` | 两阶段路径评测（阶段一覆盖率 + 阶段二 `Hit@1/3/5/10`、`MRR`、`FP@5/10`、耗时），输出 `all` / `complete_no_break` / `with_physical_break` / `unreachable_in_phase1_dag` / `restricted_or_broken` 五子集分层汇总 | 问题 16 |

### 第三阶段：统一特征建模、两层静态贝叶斯推理与整合管线（问题 17 ～ 23 已闭环）

| 模块 | 职责 | 对应问题 |
|---|---|---|
| `attack_path/features.py` | 统一实体与文件角色分类（16 类通用实体、`classify_entry_node`、`edge_file_role`、`is_file_write_edge`）、节点三类离散观测向量、`18` 维基础特征与 `64` 维富边特征、`DAGGraphContext` 单图上下文与逐边特征/推理缓存、贝叶斯对数几率收益函数 `compute_bn_logit_reward`，以及路径实体对去重正支撑、同文件写后执行闭环与多源确认分析 `analyze_path_dataflow_and_support` | 问题 18 + 19 + 20 |
| `attack_path/params.py` | 基于 SciPy `L-BFGS-B` 拟合三组参数：① 边传播模型（`18` 维线性逻辑回归 `predict_q` 与 `64` 维 24 隐单元 `tanh` MLP `predict_rich_q`，融合加权 + `pipe_ipc` 保底 `0.75` + `carry_transition_prob` 分档衰减）；② 节点观测校准分类器（`64` 维 32 隐单元 `tanh` MLP，配平衡类权重并保留 27 格离散表消融）；③ Noisy-OR 漏项先验 `leak_prob`；提供 `save_bn_params` / `load_bn_params` 模型落盘与加载（`.json` / `.json.gz`）及可选 `full_mlp_maxiter` / `prop_mlp_maxiter` 参数（函数默认 `160/120` 保持兼容） | 问题 21 |
| `attack_path/candidate_paths.py` | 第一层全图信念传播驱动的统一候选解码器：通过 `_backward_dp_with_next` 与 `_forward_max_reward_dp_with_prev` 运行 4 档贝叶斯对数几率收益 DP（`_decode_bp_dp_and_waypoints`），结合 `_rank_early_external_entries` 保护早期外部入口与 3 类锚点双向拼接，再通过 `_refine_seed_paths` 完成兄弟外网扩展、早版本及同文件版本更早读对齐、外网前驱补全、`p2p:exec -> p2f:write + f2p:exec` 数据流展开及精确区间 DP `_exact_interval_max_bp_subpath`，辅以分层多样化 A\* 搜索，组装 `0` 环事件因果图 $G_a^E=(U,F)$ | 问题 17 |
| `attack_path/bn_inference.py` | 双层静态贝叶斯推理引擎：① 第一层全图双向信念传播 `infer_full_dag_bn_posteriors`（固定 `X_poi=1`、开启 `bundle_dedup=True`）；② 第二层共享事件图三套数学等价引擎（小图 `exact`、重要性采样 `importance_sampling`、增量缓存折叠吉布斯采样 `collapsed_gibbs`，默认 `bundle_dedup=True` 同步输出节点与边传播联合后验）；③ 事件图最大后验重解码 `_redecode_event_graph_paths` 与双视角局部 `state_carry` 绕行补全 `_complete_top_paths_via_dag_bn`（逐段校验实体状态延续连通性）；④ 统一三分解贝叶斯评分器 `_score_candidates_unified`（`BNPathScoreBreakdown`）与两阶段 MMR（探索 `keep_top_n=1`、终排 `keep_top_n=3`） | 问题 22 + 23 |
| `attack_path/train.py` | 独立离线训练命令：启动时在导入 NumPy/SciPy 前固定数值线程数（默认 `--threads 1`），默认设置 `--full-mlp-maxiter 2000 --prop-mlp-maxiter 2000`，拟合后将完整 `LearnedBNParams` 与训练场景/指纹/环境元信息原子保存为模型文件 | 问题 21 |
| `attack_path/infer.py` | 独立查路径命令：直接加载已保存模型文件、事件明细（`--scenario` 或 `--events`）与可疑终点（内嵌 `poi_events` 或显式 `--poi-event`），输出排序后的候选攻击路径；全程不重训、不读取标准答案 | 问题 22 + 23 |
| `attack_path/run_phase3.py` | 10 场景端到端验证与消融对比入口（默认 `--rebuild` 从原始输入完整重建并按 `160/120` 步重训，可选 `--reuse-cache` 复用代码与输入双 SHA-256 指纹校验缓存，可选 `--load-model` 直接加载模型评测或 `--save-model` 保存模型）：对比 `BN_Full`、`BN_StrictProd`、`Ablation_NoBNMarginal`、`Ablation_NoPoiClamp`、`Ablation_DiscreteObs`、`Ablation_NoL2BundleDedup`、`Baseline_LLMOnly`、`Baseline_WeightProp` | 问题 16 ～ 23 |

## 3. 阶段进展与实测基线

| 阶段 | 对应问题清单 | 当前状态 | 说明 |
|---|---|---|---|
| 第一阶段：图数据准备与无环化 | 问题 1 ～ 8 | **已完成** | 10/10 场景严格无环、0 死端非终点节点、0 折叠时间倒挂、10/10 主路径物理可达 |
| 第二阶段：路径标注与评测体系 | 问题 9 ～ 16 | **已完成** | 10 份 `groundtruth/sysdig/path/*.path_gt.json` 全部通过 6 项门禁校验；五类边传播标签与按操作边有序严格评测稳定运行 |
| 第三阶段：候选生成、贝叶斯建模与联合推理 | 问题 17 ～ 23 | **已完成融合并验证** | 10 场景 0 环；固化模型 `output/runs/attack-path/bn_model_10scenarios.json` 加载评测 `cov(P/A)=1.00/1.00`，逐场景名次、Hit@K、MRR、FP@K 与耗时以 `output/runs/attack-path/bn_model_10scenarios_eval.json` 为准 |
| 第四阶段与外部衔接 | 问题 24 ～ 27 | **待推进** | 详见 `docs/design/研究点二实现问题清单与解决方案.md` |

## 4. 校验测试与运行命令

```powershell
# 运行全部单元测试
python -m unittest discover -s attack_path/tests -p "test_*.py" -v

# 零 Neo4j 运行 10 场景第一阶段构图与诊断
python -m attack_path.diagnose

# 1. 独立训练并保存 10 场景模型（固定单线程 + 2000 步）
python -m attack_path.train --threads 1 --reuse-cache --output output/runs/attack-path/bn_model_10scenarios.json

# 2. 日常独立查路径（直接加载模型与事件，不重训、不读标准答案）
python -m attack_path.infer --model output/runs/attack-path/bn_model_10scenarios.json --scenario 1_Web_Exploit_Ransomware --top-k 5

# 3. 运行 10 场景第三阶段评测（可加 --load-model 直接评测已保存模型）
python -m attack_path.run_phase3
```

## 5. 后续待推进事项

1. **排序优化**：已知单点 `7_DB_Bruteforce_Datawipe` 的主路径名次靠后（首条命中任一标注路径的候选排第 2 名），排查时对比候选路径与真实主路径在 `BNPathScoreBreakdown` 各分项上的分差，不针对场景调整全局阈值。
2. **未启动主线工作**：按需推进问题 24（与 `attack_graph/` 联动的增量复核反馈衔接）及问题 25 ～ 27（参考 `docs/design/研究点二实现问题清单与解决方案.md`）。
