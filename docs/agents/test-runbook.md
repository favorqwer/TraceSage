# 场景测试执行手册

**适用范围**：要实际跑 `.tsg` 图数据构建、`attack_graph` 主线开发评测、`attack_path` 推理、引擎测试或评分时读本文件。图存储与基线归属见根 `AGENTS.md` 第五部分；评分与汇总口径见 `docs/agents/evaluation-protocol.md`。

## 常用核心工具

| 脚本 | 用途 |
|---|---|
| `tools/score_report_product.py` | `attack_graph` / 智能体报告 vs 标准答案评分（召回按步骤、查准按三元组，同一条边多次发生只计一次）；优先从 `output/parser-v2/<场景名>.tsg` 读取顶点标签（零 Neo4j） |
| `tools/score_graph_product.py` | 引擎 `baseline.json` vs 标准答案评分（与上一条同一口径）；产物未内藏 syscall 时按 `-v2` Neo4j 库反查补全，反查不到即阻断 |
| `tools/rules_match.py` | 评分公共模块：可能集合规则与端点条件判定，动作名 ↔ syscall 词表（优先读取 `.tsg`） |
| `attack_graph/report_merge.py` | 三元组报告边折叠与事件计数刷新公共模块（报告生成与评分工具共用） |
| `tools/build_rule_kg_v2.py` | 从 `.tsg` 与 GT 离线构建统一单文件双向规则知识库 `output/rule-kg/v2/knowledge_base.json` |
| `python -m tools.query_tsg` | 离线 `.tsg` 图查询与 SQLite 导出 CLI（`info`/`find-vertex`/`event`/`edges`/`neighbors`/`export-sqlite`） |
| `tools/run_all_engine_v2.py` | 批量在 `output/parser-v2/*.tsg`（零 Neo4j）上跑 DEPIMPACT 调查引擎并自动评分（仅 Sysdig 10 场） |
| `experiments/DEPIMPACT/run_final_baseline.py` | DEPIMPACT 对比基线 19 场（Sysdig 10 + DARPA E3 5 + DARPA E5 4），默认写 `output/experiment-runs/final-v1/depimpact-baseline/` 并评分 |
| `experiments/DEPCOMM/run_final_baseline.py` | DEPCOMM 对比基线 19 场（同上范围），默认写 `output/experiment-runs/final-v1/depcomm-baseline/`，输出口径 A/B 评分 |
| `tools/preflight_triplet.py` | 检查十场景本地输入、引擎依赖和只读数据库连接，模型调用 0 次 |
| `tools/run_triplet_validation.py` | 在独立目录重建三套系统的三元组结果，并验证研究点二的单事件回配与因果图 |
| `tools/verify_baseline.py` | 校验三元组重建结果的场景、计数和输入输出指纹 |
| `tools/sample_evidence_audit.py` | 抽样检查 `attack_graph/rule_engine` 规则步骤与成员边的结构对齐 |

### 独立验证 attack_graph

对每个场景执行 `python attack_graph/main.py --scenario <场景名> --preflight`，读取本地输入并计算分批规模。首层批次数由实际候选分组确定，其余层给出结构上界，整个预检没有模型请求。

实时验证按资源报备的额度运行。仅验证主线时使用 `--attack-graph-only`，启动前不会执行 Neo4j 联合预检。

```powershell
python tools/run_triplet_validation.py --attack-graph-only --run-dir output/runs/attack-graph/<运行编号> --scene-timeout <每场景秒数> --run-timeout <总秒数> --request-limit <请求额度>
python tools/verify_baseline.py --run-dir output/runs/attack-graph/<运行编号>
```

十场景与下游校验通过后，`release-candidate/` 提供待晋升的报告、事件、判定轨迹和指纹。

## 场景测试标准流程

用户触发测试时，直接在项目虚拟环境下运行对应系统的入口脚本。场景名以 `groundtruth/sysdig/subgraph/<场景全名>.groundtruth.json` 的文件名为准（大小写敏感）；`datasets/sysdig/data/<序号>/` 下的 `.jsonl` 文件名只作备份，不得作为 `--scenario` 的取值依据。

**图数据流式构建（默认直出 `.tsg` 单文件索引）：**
```bash
# 默认 --sink tsg，直接生成 output/parser-v2/<场景全名>.tsg（零 Neo4j）
python parser/main.py \
  --scap datasets/sysdig/data/<序号>/capture.scap \
  --scenario <场景全名>

# 可选：兼容导入 `-v2` Neo4j 库
python parser/main.py \
  --scap datasets/sysdig/data/<序号>/capture.scap \
  --scenario <场景全名> \
  --sink neo4j \
  --neo4j-database attack-<场景名小写连字符>-v2
```

**`attack_graph` 主线评测（当前主要开发入口，零 Neo4j 运行）**：默认直接读取 `output/parser-v2/<场景全名>.tsg` 与统一单文件双极性规则知识库 `output/rule-kg/v2/knowledge_base.json`（由 `tools/build_rule_kg_v2.py` 离线构建，零留一折；自建场景与外部场景的完整系统都使用 `--kb-mode full`。预检时核对 `kb` 中的规则数，同源场景保留 `kb_in_sample_warning`）。
  运行时判定参数由 `attack_graph/config/navigator.toml` 控制（默认 `cap_calls = 0` 无上限自收敛）。默认模式下入口在报告落盘后自动触发官方三元组评分（外部数据集传入 `--external-event-scoring` 跳过，由调用方用 `tools/score_report_product.py` 评分）。
  支持通过 `--replay-trace` 复用已有的 `.trace.jsonl` 批次判定记录对后置精炼（因果补全、碎片过滤、时序剪枝）与报告生成做零 LLM 调用回归验证，并在写报告时同目录同步生成 `<输出文件去后缀>.events.json.gz`：
```bash
# 单场景实时运行（调用大模型，零 Neo4j）
python attack_graph/main.py --scenario <场景全名> \
  --output output/runs/attack-graph/<运行编号>/<场景全名>.json

# 单场景免调用重放（用于因果补全、碎片过滤与时序剪枝的消融验证与伴生事件导出）
python attack_graph/main.py --scenario <场景全名> \
  --replay-trace output/runs/attack-graph/<三元组实时运行编号>/<场景全名>.trace.jsonl \
  --output output/runs/attack-graph/<运行编号>/<场景全名>.json

# 单元测试（修改 tsg / attack_graph / attack_path 后必跑）
python -m unittest discover -s parser/tests -p "test_tsg.py"
python -m unittest discover -s attack_graph/tests/foundation -p "test_*.py"
python -m unittest discover -s attack_path/tests -p "test_*.py"

# 研究点二（attack_path）阶段一诊断、训练存盘、独立查路径与阶段三评测（零 Neo4j）
python -m attack_path.diagnose
python -m attack_path.train --threads 1 --reuse-cache --output output/runs/attack-path/bn_model_10scenarios.json
python -m attack_path.infer --model output/runs/attack-path/bn_model_10scenarios.json --scenario <场景全名> --top-k 5
python -m attack_path.run_phase3 --load-model output/runs/attack-path/bn_model_10scenarios.json --reuse-cache
```

日常开发与测试单场景报告统一写 `output/runs/` 对应子目录，严禁直接写入 `output/provenance-baseline/`、`output/experiment-runs/final-v1/` 或 `output/archives/attack-graph-baseline-legacy/`。

**引擎测试（当次运行，不写基线）：**
```bash
bash experiments/DEPIMPACT/baseline/run-baseline.sh \
  <场景全名> \
  output/runs/engine/<场景全名> \
  <POI 参数...>
```
POI 参数没有默认值，从 `attack_graph/config/scenarios.json` 的 `poi` 字段展开。场景 1 用 `--poi-file /srv/data/README_RESTORE.txt --poi-optype write`；场景 2 用 `--poi-endpoints 100.116.135.31:45794->100.86.108.4:22 --poi-optype write`。

**对比基线重跑（写 `output/experiment-runs/final-v1/`，不是当次运行）：**
```bash
python experiments/DEPIMPACT/run_final_baseline.py    # 19 场，写 depimpact-baseline/
python experiments/DEPCOMM/run_final_baseline.py      # 19 场，写 depcomm-baseline/（需 numpy、gensim，用 Python 3.12）
```
两个脚本都支持 `--only <场景名>`、`--out-dir <目录>`；已有 `score.json` 的场景会跳过。

**评测（按产物类型选脚本，两者口径相同但输入 schema 不同）：**

引擎 `baseline.json`：
```bash
python tools/score_graph_product.py output/runs/engine/<场景全名>/baseline.json \
  --gt groundtruth/sysdig/subgraph/<场景全名>.groundtruth.json
```

`attack_graph` / 智能体报告（优先使用 `output/parser-v2/<场景全名>.tsg` 判定端点类别，零 Neo4j）：
```bash
python tools/score_report_product.py --report output/runs/attack-graph/<运行编号>/<场景全名>.json \
  --gt groundtruth/sysdig/subgraph/<场景全名>.groundtruth.json
```

- 第一段直接给出实测数据结果（召回率、查准率、确认边数、耗时与模型调用次数）。
- 若遇到关键前置依赖未就绪或测试环境异常，坚决执行「阻断诚实法则」，第一时间停止并汇报真实阻断原因，严禁使用非自主的下游数据伪造流程。
