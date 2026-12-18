# TraceSage 项目说明

> **执行反馈底线（最高优先级）**：做任何事情都要边做边跟我说，随时让我知道你在做什么、进展到哪一步；绝对不允许长时间不发声自己一路跑到底，也不允许做完了才一次性汇报。

## 项目定位

TraceSage 使用 Sysdig 生成的主机系统调用事件流（SCAP 二进制文件直接流式解析）构建溯源图，默认直接写出为单文件全属性图索引 `output/parser-v2/<场景名>.tsg`（`tsg-v2`，可选 `--sink neo4j` 兼容历史图数据库）。图模型以 `parser` 代码为准，完整字段口径见 `parser/README.md`，建模公理见 `docs/PROVENANCE_GRAPH_MODELING_AXIOMS.md`。

本文件只放全局约束、顶层结构与文档索引；图模型契约、场景测试流程、评分与汇总口径拆分在 `docs/agents/` 下，按第六部分的索引按需读取。

## 第一部分：四大通用工程法则（最高优先级；任何情况下绝对压倒速度与格式）

违反任一条，该次交付无效并返工。

1. **声明边界法则（系统能力与输入真实性）**
   - 汇报、评估或设计任何系统能力时，必须严格区分「系统自主计算范围」与「外部前置输入范围」。严禁将下游组件、人工标注、人工启发式预选池、已知答案分布伪装为系统自主端到端能力。
   - 判据必须能脱离特定实验场景独立成立。严禁针对测试场景的答案挑选规则、白名单、时间窗或阈值（严禁过拟合伪装与测试作弊）。

2. **阻断诚实法则（未就绪即停与诚实阻断）**
   - 关键依赖未就绪、前置条件不满足或执行出错时，必须立即原地停止并主动说明缺失环节、影响范围与回退方案。
   - 严禁使用任何形式的替代品（如硬编码规则、假数据、人工补丁、上游阶段产物缓存）顶替测量。明确拒绝一切为了交差而制造的虚假数字。

3. **独立可验证法则（闭环复现与数字溯源）**
   - 所有性能、耗时、召回率、查准率数字必须能够通过完整代码闭环直接独立复现，必须说清测量口径、代码版本、输入来源与耗时。
   - 严禁擅自覆盖基线数据，严禁推算上限冒充实测结果。输入口径或代码版本一旦变更，旧数字立即作废。

4. **真实绝对压倒形式法则（本质真实优先于交付形式）**
   - 当「快速给出结果 / 满足交付第一段出数要求」与「系统完整正确运行 / 诚实报告未实现」发生冲突时，本质真实性拥有无限最高优先级。
   - 宁可停下报阻断，绝不允许为了快速交差而走捷径伪造全流程。

## 第二部分：操作安全与交互交付底线

### 权限与物理安全
1. **默认只读**：有副作用（写盘、改配置、动进程、花资源）先报备「做什么、多大代价、多久」，同意再动；「看一下 / 说明 / 分析」只输出文字。
2. **不可逆先拿许可**：覆盖、删除、改名、对外提交、发布先列清单明确确认；许可只对具体对象生效，备份不算许可。
3. **复杂动作先写脚本**：多步或长耗时任务必须编写独立脚本；后台执行配秒级进度与明确超时；停止清理按具体进程号，不用通配名字匹配。

### 交付质量与规范
4. **既定口径优先**：先把已明确的要求（命名、范围、起点、边界、口径）列成检查表；偏离先说明再动，不自创标准；答过的问题不重复问，必须问时一次一件并给默认值。
5. **要清单就穷举**：按「哪些 / 全部」提问时逐条编号列全，不用「共 N 条 / 分几类」代替；没逐项枚举不宣称完整。
6. **交付默认是可执行方案**：不给选择菜单；必须对方决策时一次一件并给默认值；不造多余概念，每句自问「删掉是否丢信息」。
7. **答问一次列全维度**：定义与口径类问题一次列全判定维度（单位、粒度、边界、多实例、失败与重试、聚合、否定事实、阈值、上限、退化等）逐项定，不分轮挤；可说明「这一维没想清」。
8. **排除项不回流**：已排除的因素不再出现在后续任何产物中；认为相关需重新提请说明。
9. **删就是删**：不留「原 X」「已移出」等历史痕迹；修改完毕按当前顺序重排编号并同步所有交叉引用。
10. **改产物先列校验清单**：修改关键产物先列内容（数字、引用、编号连续）、格式（换行、编码、缩进）与一致性清单，改完逐项跑并报结果。

### 算法验证与对比实验底线（防作弊、防伪增益）
11. **主干同构基线（起点真）**：对照组必须 100% 运行既有验证的主干完整流程，严禁自写“简化版/旁路流程”替代基线；启动对比前必须复核对照组数据，偏离已知历史基准立即阻断排查，严禁在漂移基线上算增益。
12. **实体差分归因（过程真）**：任何指标提升必须附带具体的差分清单（Diff List，列出具体多召回或精准剔除了哪些对象），严禁仅凭宏观总数增长宣称有效；必须确认差分对象确实由新机制产生，严禁将系统中既有能力的衍生副产物冒充为新收益。
13. **零假设首段直报（终点真）**：算法验证默认秉持零假设（默认无效甚至有害）；若实测增益为 0、恶化或被既有机制覆盖，必须在交付第一段直接汇报无效结论与物理瓶颈，严禁调参凑数，严禁粉饰交付。
14. **本地模型推理与硬件精度硬底线（严禁擅自降级）**：
   - 既定硬件与精度口径：`Qwen3-Embedding-4B` 必须且仅允许采用 `FP8`（`Float8WeightOnlyConfig`）运行于 CUDA；`Qwen3-Reranker-0.6B` 采用原生 `FP16` 运行于 CUDA。
   - 严禁静默降级：严禁私自将模型迁移至 CPU，严禁私自更换量化方式或精度；在任何情况下，如果 GPU 环境或库调用遇到异常，必须立即执行「阻断诚实法则」停机汇报，严禁「自作主张寻找替代品」。
   - 变更必须报备：任何涉及计算设备（CPU/CUDA）、模型精度（FP8/FP16/BF16）与模型框架底层实现的变动，必须先列出 Diff 清单并显式获得许可后方可实施。

### 讲解与沟通约定
- 默认用户没看过代码、看不懂代码、公式、数学符号及缩写：提到文件、函数、变量先用自然语言说清它是干什么的；专业术语首次出现当场定义（是什么、取值、用途），全文同名；通用行业词（如召回率、查准率、候选集）可直接用。
- **绝对禁止比喻（最高优先级禁令）**：讲解、汇报、回复里一律不得使用比喻、类比、打比方、拟人或生活化例子（如「一屋子人」「倒查三楼」「安检」之类）。一律直接写机制、对象、数字与出处（文件、函数、行号、查询语句）；需要解释概念时用该概念自身在图或代码里的定义说明。违反即本次交付无效，立即重写。

## 第三部分：系统边界

- 系统默认面向企业级多主机环境建模；节点以 `host_id` 作为命名空间属性与复合主键最高前缀，支持单机独立溯源。
- 跨主机场景下 Network 顶点同样按 `host_id` 隔离，两端因果连接需要网络端点（IP、端口、时间）对齐。
- 当前解析器只负责单次 capture 的图，不做跨主机对端自动合并；当前仓库没有对端流量对齐模块。
- 跨主机关联不属于 `parser` 的职责，只能作为外部前置步骤，不得在能力汇报中算作系统自主能力。
- 顶点与边的完整契约（主键、属性、`action` 取值、方向约定、写库约束）见 `docs/agents/graph-model.md`。

## 第四部分：主干资产全景

```
TraceSage/
├── AGENTS.md                 # 项目最高工程法则与操作约定
├── requirements.txt          # Python 依赖清单
├── .env                      # 数据库连接环境配置
├── attack/data/              # 各攻击场景 capture.scap 原始二进制捕获
├── groundtruth/              # 人工标注，按数据集分目录
│   ├── sysdig/               # 10 个自建场景
│   │   ├── subgraph/         # 子图级 GT：*.groundtruth.json
│   │   └── path/             # 路径级 GT：*.path_gt.json
│   ├── darpa-e3/             # DARPA E3 图事件三元组 GT（5 份）
│   └── darpa-e5/             # DARPA E5 图事件三元组 GT（4 份）
├── docs/                     # 图模型公理、攻击清单等设计文档
│   └── agents/               # agent 操作契约：图模型、测试手册、评分口径
├── gt-annotator/             # groundtruth 标注与校验工具
├── output/                   # 产出结果（严格分类，不可混淆）
│   ├── attack-graph-baseline/# attack_graph 主线唯一正式基线（reports_v2/、events_v2/、traces/ 与 OVERVIEW.md）
│   ├── attack-graph-runs/    # attack_graph 运行时测试、消融与重放产物（不得当基线）
│   ├── provenance-baseline/  # 原 provenance 冻结基线（含 distill/fold-libraries/）与 OVERVIEW.md
│   ├── engine-baseline/      # 调查引擎基线与 OVERVIEW.md
│   ├── engine-runs/          # 引擎当次运行产物（不得当基线）
│   ├── plain-llm-runs/       # 纯大模型对照实验（plain_llm）产出
│   ├── parser-v2/            # 解析器生成的单文件 .tsg 索引与可选调试账本
│   ├── rule-kg/              # 规则知识库快照（v1/）
│   └── agent-vs-engine/      # score_report_product.py 默认结果目录（按需生成）
├── tmp/                      # 临时文件与诊断数据区（随时可清）
├── tools/                    # 评测与检查工具（如 score_report_product.py、export_neo4j_to_tsg.py）
├── parser/                   # SCAP 流式解析并构建 .tsg 溯源图索引（可选 --sink neo4j 兼容旧库）
├── attack_graph/             # 当前研究点一开发与迭代主线（零 Neo4j：.tsg + 本地规则库 + 双向因果剪枝）
├── attack_path/              # 当前研究点二开发主线（零查库消费 events_v2/*.events.json.gz 与 .tsg）
├── provenance/               # 原溯源系统冻结基线实现与备份（对应 output/provenance-baseline/，仍依赖 Neo4j）
├── experiments/              # 对比实验与历史基线
│   ├── DEPIMPACT/            # 调查引擎基线（零 Neo4j，直读 output/parser-v2/*.tsg 执行因果路径遍历）
│   └── plain_llm/            # 无图规则约束的纯大模型对照组（读取 -v2 Neo4j）
└── paper/                    # 参考论文
```

## 第五部分：图存储、数据库与产物归属

### 图存储与数据库命名规范
- **主线零 Neo4j 存储口径**：`parser` 默认输出、`attack_graph`、`attack_path`、`experiments/DEPIMPACT`、`tools/run_all_engine_v2.py` 与 `tools/score_report_product.py` 均在运行期不连接 Neo4j，直接读写单文件全属性索引 `output/parser-v2/<场景名>.tsg`（`tsg-v2`）、本地规则快照 `output/rule-kg/v1/folds/<场景名>.json` 与伴生事件明细 `events_v2/*.events.json.gz`。
- **Neo4j `-v2` 兼容与外围模块底线**：每个场景对应的历史 Neo4j 数据库采用小写字母与连字符命名，前缀统一为 `attack-`，结尾为 `-v2`（标准物理规范 Schema）。仍连接 Neo4j 的外围工具与对比基线（`gt-annotator`、`experiments/plain_llm`、历史 `provenance/`、`tools/score_graph_product.py`（仅旧产物无内嵌 syscall 时反查）以及 `parser --sink neo4j`）严禁使用无 `-v2` 后缀的早期遗留库（缺少 `action`、`start_ns`、`result` 等属性），且数据库操作必须使用官方驱动与参数化 Cypher，禁止字符串拼接构造 Cypher。

### 基线产物归属

- 正式基线：当前开发主线 `attack_graph` 写 `output/attack-graph-baseline/`；既有 `provenance` 冻结基线/备份留在 `output/provenance-baseline/`；调查引擎写 `output/engine-baseline/<场景名>/`。
- 当次运行与测试产物：`attack_graph` 写 `output/attack-graph-runs/`，`provenance` 写 `output/provenance-runs/`，引擎写 `output/engine-runs/`，纯大模型实验写 `output/plain-llm-runs/`，均不得当作正式基线，也不得覆盖既有基线。
- `tools/run_all_engine_v2.py` 必须显式传入当次运行的 `--output-root`。直接调用 `experiments/DEPIMPACT/baseline/run-baseline.sh` 做当次测试时，必须显式传输出目录，默认目录指向正式基线。
- 落盘文件构成（`baseline.json`、`groundtruth-eval.txt`、`OVERVIEW.md`、留一折库）与汇总口径见 `docs/agents/evaluation-protocol.md`。

## 第六部分：文档索引

| 文档 | 用途 | 什么时候读 |
|---|---|---|
| `docs/agents/graph-model.md` | 顶点 3 类、边 5 类的主键与属性、`action` 取值、方向约定、写图/写库约束 | 改建图/写库逻辑、写图查询、判定某系统调用落哪条边、读标注 |
| `docs/agents/test-runbook.md` | `.tsg` 导入与构建 / `attack_graph` 与备份基线评测 / 引擎 / 评分命令与核心工具用途 | 要实际跑一次场景测试或评分 |
| `docs/agents/evaluation-protocol.md` | 基线产物落盘位置（含 `events_v2`）、召回与查准口径、多场景合并平均规则 | 出数字、写评测报告、固化或对比基线 |
| `parser/README.md` | 解析器结构、写出模式、读取后端、TSG2 二进制布局与离线查询 | 改解析逻辑、查字段或索引格式、离线查边 |
| `attack_graph/README.md` | 研究点一主线：`attack_graph` 零 Neo4j 架构、判定重放、内存事件流与双向因果剪枝 | 开发或改动 `attack_graph`、查运行与评测口径 |
| `attack_path/README.md` | 研究点二主线：`attack_path` 零查库加载 `events_v2` / `.tsg` 与阶段规划 | 开发或改动 `attack_path`、查问题 1 ～ 24 进展 |
| `docs/研究点二实现问题清单与解决方案.md` | 研究点二 24 个核心问题与 3 项外延衔接的定位与方案 | 核对研究点二工程问题拆分与边界 |
| `provenance/README.md` | 原 `provenance` 冻结基线与备份模块的架构、规则库重建与运行参考 | 复现或核对 `output/provenance-baseline/` 历史基线 |
| `experiments/DEPIMPACT/baseline/README.md` | 引擎基线 runner 的参数、产物与确定性说明 | 跑引擎测试、核对产物格式 |
| `docs/PROVENANCE_GRAPH_MODELING_AXIOMS.md` | 建模公理与物理工程规矩 | 判断某条建模是否有物理依据 |
| `docs/Sysdig-User-Guide.md` | Sysdig 完整使用手册 | 查 sysdig 命令行、字段与输出格式 |
| `docs/Sysdig-Quick-Reference-Guide.md` | Sysdig 命令与选项速查 | 只需要查某个参数时 |
| `docs/多主机环境系统调用图物理级不可见与拓扑盲区攻击清单.md` | 主机日志物理不可见与多主机拓扑盲区的攻击清单 | 声明系统能力边界、评估覆盖范围 |
| `gt-annotator/AGENTS.md` | GT 标注助手的操作规范与交付格式（当前仍连 `-v2` Neo4j 库） | 需要做 groundtruth 标注或校验时 |
