# Attack Graph：当前开发主线溯源图调查系统

> **目录定位**：`attack_graph/` 是 TraceSage 当前研究点一的溯源系统主线目录；历史冻结基线成绩只读归档于 `output/provenance-baseline/`。｜ **权威级别**：L1 契约（模块、判据表、控制点与运行命令的唯一真源）。｜ **何时读**：开发或改动 `attack_graph`、查运行与评测口径时。

## 1. 运行流程

系统从外部提供的目标事件开始调查，直接从单文件全属性溯源图索引 `output/parser-v2/<场景名>.tsg`（`TSGSource`）定位 POI 并抽取候选边，运行时加载统一单文件双向规则知识库 `output/rule-kg/v2/knowledge_base.json`（零 Neo4j、零留一折），由双向神经符号规则引擎与三级束聚合协同完成判定。

```text
场景图与目标事件
  → 模块 1：反向因果闭包 + 统一前向补链 + 单次物理良性约简（输出规范候选图与单次写入集）
  → 模块 2：双向神经符号证据引擎（11 类动作原语 + 7 类实例时序公理 + 两跳基模 → 只读边级证据索引）
  → 模块 3：按对象用途三级分组 + 零权重最远点抽样 + 大模型四值仲裁 + 双向复核
  → 模块 4：统一因果与精确单事件时序精炼（受控闭合 → 碎片与残余裁决 → 双向时序剪枝、同进程保护与服务实例组）→ 报告与评分
```

一个束是同一程序、关系、系统调用及对象类别上的候选边组。判定为 `all`、`none`、`mixed` 或 `unknown`；后两种继续细分或保守保留。

## 2. 双向神经符号规则引擎（`attack_graph/rule_engine/`）

规则引擎由「两层知识表示 + 四个在线控制点」组成；命令行传入 `--no-rules` 时整体关闭这四个控制点，用于干净的消融实验：

1. **知识表示（零留一折、跨数据集可迁移）**
   - **通用规则层（0 训练数据）**：7 类带进程实例与时间先后约束的跨平台通用攻击因果公理（`A1`–`A7`，覆盖落盘执行/脚本读取、外联实例派生 Shell、持久化篡改、凭证访问、临时空间投递与执行、活跃外联、数据加密破坏）与 4 类通用 POSIX 物理良性不变量（无载荷探针与无状态内核/总线伪对象、全图未污染只读静态资源与严格共享库、无后续消费的包解包/系统缓存与字节码/XDG 死端缓存、操作系统基础设施守护进程非执行内务与未污染登录横幅；不含针对特定桌面/浏览器软件的定制黑名单）。
   - **统一单文件知识库（`output/rule-kg/v2/knowledge_base.json`）**：先将系统调用归一化为 11 类通用 POSIX 动作原语（`READ`/`WRITE`/`RENAME`/`DELETE`/`PRIV`/`EXEC`/`SPAWN`/`NET_IN`/`NET_OUT`/`EXIT`/`PROBE`），再从训练源数据集一次性蒸馏出跨数据集可复用的 2 跳攻击基模（带时序 `t0<=t1`、同进程实例连续性与高扇出进程枢纽防爆炸约束）和零攻击 1 跳良性基线。
   - **规则库模式**：完整系统统一使用默认的 `--kb-mode full`，同时启用通用规则和单文件经验知识库。`--kb-mode universal` 仅供显式移除经验库的对照实验。
2. **四个在线控制点**
   - **控制点 1（分束前）**：分束前边级前置良性快通道，将物理安全良性边直接归入 `rule_v2_benign` 排除集合，不进入大模型批次，也不被碎片过滤重新捞回。
   - **控制点 2（提示词）** 第一级按程序、关系、系统调用和对象用途分组，将本地套接字与日志分开。第二级按目录、主机对或管道对端细分，第三级按单边判断。预检和正式运行共用分组逻辑。启用规则时，除攻击证据和背景统计外，还展示同一主机上的进程交接、连接收发、监听和管道读写顺序。这些关系不能直接确认攻击边。
   - **控制点 3（判定后）** 对所有层级复核。判整组无关时检查强攻击证据、关联事件和抽样未覆盖的连接活动。判整组相关时检查背景证据、未展示成员的差异、判定理由及所引用规则的覆盖范围。有冲突就转为混杂，能拆分的继续细分，单边交后续流程处理。越界或相互冲突的成员编号不能直接确认边。
     - 每批轨迹的 `_rule_guard_stats` 分别用 `recheck_none`、`recheck_all`、`bad_witness` 记录额外复核的无关组、相关组和无效成员引用组。计数按组统计。已有回答只能用于核对程序行为，变更分组或提示词后须重新生成判定才能评估召回率与查准率。
   - **控制点 4（因果补全与碎片过滤）**：因果补全基于进程实例→程序路径映射阻断系统监督/登录横幅/维护工具扩散，强制 RAW 写后读方向与时序连续，并尊重束判定排除与安全良性防扩散守卫；碎片过滤保留业务文件 `mmap` 并对残余未决边执行规则裁决。

## 3. 统一单文件知识库构建（零留一折）

```powershell
& ./.venv/Scripts/python.exe tools/build_rule_kg_v2.py --out-dir output/rule-kg/v2
```

该命令直接读取源场景的 `.tsg` 全属性图索引与对应 GT 标注，生成唯一单文件 `output/rule-kg/v2/knowledge_base.json` 与 `manifest.json`（零 Neo4j、零留一折、支持指定 `--scenario` 与 `--gt-dir` 切换或扩展训练数据源）。

## 4. 在线运行、免调用重放与评分

```powershell
# 实时运行单场景（默认使用统一单文件知识库）
& ./.venv/Scripts/python.exe attack_graph/main.py --scenario 8_FTP_WeakCreds_WebShell_Exfiltration --output output/runs/attack-graph/check/report.json

# 完整系统预检，展示加载数量、命中候选和场景来源
& ./.venv/Scripts/python.exe attack_graph/main.py --scenario 8_FTP_WeakCreds_WebShell_Exfiltration --kb-mode full --preflight

# 跨数据集零样本运行（DARPA E3 / E5，默认 --kb-mode full 加载 Sysdig 统一单库）
& ./.venv/Scripts/python.exe attack_graph/main.py --scenario E3_THEIA_3.3_Firefox --scenarios-file attack_graph/config/scenarios_darpa.json --external-event-scoring --output output/runs/attack-graph/e3-firefox/report.json

# 消融模式（完整关闭规则引擎四个控制点）
& ./.venv/Scripts/python.exe attack_graph/main.py --scenario 8_FTP_WeakCreds_WebShell_Exfiltration --no-rules --output output/runs/attack-graph/check-norules/report.json

# 零 LLM 调用预检（查看前置良性排除数与待判批次上界）
& ./.venv/Scripts/python.exe attack_graph/main.py --scenario 8_FTP_WeakCreds_WebShell_Exfiltration --preflight

# 官方口径评分
& ./.venv/Scripts/python.exe tools/score_report_product.py --report output/runs/attack-graph/check/report.json --gt groundtruth/sysdig/subgraph/8_FTP_WeakCreds_WebShell_Exfiltration.groundtruth.json

# 运行 foundation 基础单元测试与 tsg 引擎测试
& ./.venv/Scripts/python.exe -m unittest discover -s attack_graph/tests/foundation -p "test_*.py"
& ./.venv/Scripts/python.exe -m unittest discover -s parser/tests -p "test_tsg.py"
```

## 5. 核心代码目录（3 个业务子包 + 根目录入口与真源，严格无环依赖）

- 根目录入口、编排与公共真源：
  - `main.py`：单场景 CLI 入口（支持 `--scenarios-file`、`--kb`、`--kb-mode full|universal`、`--no-rules`、`--preflight`、`--replay-trace`、`--resume-trace`、`--external-event-scoring`；默认模式下由入口触发官方三元组评分）。
  - `pipeline.py`：端到端流水线编排（串联 `causal/`、`rule_engine/`、`bundle_judge/` 三大子包）。
  - `reporting.py`：聚合报告落盘与 `*.events.json.gz` 单事件明细导出。
  - `report_merge.py`：报告边折叠与事件计数刷新公共逻辑（报告生成与评分工具共用单一真源）。
  - `config_loader.py`：路径解析、`navigator.toml` 运行参数、`.env`、`scenarios.json` 与提示词模板加载。
  - `models.py`：边方向契约、键规范、网络回环判定、运行态容器与调用预算。
  - `os_ontology.py`：POSIX/Linux 程序、路径、系统调用词表与通用谓词唯一真源。
- `causal/`（模块 1 & 4：因果图抽取、单次物理约简与统一因果时序精炼）：`tsg_source.py`（`.tsg` 零拷贝读取）、`ruling.py`（取数期展开判据表）、`traversal.py`（反向闭包与统一前向补链）、`builder.py`（POI 定位、事件折叠与进程血缘表）。
  `heal.py`（受控因果闭合与伴随边纯化）、`debris.py`（统一物理前置约简与碎片过滤）、`temporal.py`（精确单事件双向时序可达剪枝、同进程保护、同监听端点服务实例组、同连接接入保护与子进程已失陷派生边保留）、`refiner.py`（模块 4 统一精炼入口）。
  `evidence.py`（因果补全的逐事件独立核查）、`session_evidence.py`（连接接入到派生进程的会话证据）、`relationships.py`（事件关系观测：监听绑定接入、管道读写与破坏操作）。
- `rule_engine/`（模块 2：双向神经符号证据引擎）：`semantics.py`（11 类动作归一化与实例时序图语义摘要）、`axioms.py`（7 类实例时序攻击公理 `A1`–`A7` 与物理良性委托）、`knowledge_base.py`（单文件知识库与 2 跳基模线性匹配）、`controller.py`（只读 `EvidenceIndex` 产出与在线控制平面）、`review.py`（全层级整组结论、规则引用与成员编号复核，事件关系渲染）。
- `bundle_judge/`（模块 3：分级聚束与证据引导四值仲裁）：`clustering.py`（三级单调细化聚束与零权重字典序最远点抽样）、`gates.py`（统一结构门控与状态机）、`prompt.py`（单次遍历成型提示词渲染）、`client.py`（模型调用、四值解析与默认严格指纹 `.trace.jsonl` 重放）、`judge.py`（三级束并发推进与四值仲裁调度）。
- `tools/build_rule_kg_v2.py`：单文件统一知识库构建脚本。

### 5.1 取数期判据表（`config/closure_rules.json`）

`causal/ruling.py` 读取该表并在进程内缓存一次；表按 `input` 分 `object` 与 `event` 两类，表内顺序即优先级，命中第一条即返回。

- 顶层字段：`effects`（后果名 → 说明）、`defaults.object`（对象未命中时的默认后果）、`rules`（条目数组）。
- 条目必填：`id`（唯一）、`label`、`input`（`object` | `event`）、`match`、`effects`（数组，每项须在顶层 `effects` 声明）、`basis`（`structure` | `distribution` | `mixed`）、`why`。
- `match` 形状：`object` 至少给出 `prefixes`（路径前缀）或 `regexes`（`re.match` 从头匹配）之一；`event` 必填 `rels` 与 `syscalls`，可选 `bytes_at_most`（整数，字节数未观测时不命中该条）。
- 后果含义：`no_expand` = 边照收进闭包但不沿该对象上溯；`not_delivery` = 对象侧取边不取该事件、进程侧照取；不声明后果则正常展开。
- 加载校验：缺字段、重复 `id`、未知 `input` / `basis` / 后果、`match` 形状不符均抛出 `ValueError`；添加条目须同步 `effects` 声明与 `tests/foundation/test_judgments.py`。

## 6. 边界与测量

1. 运行时标注只用于独立评分。知识库由建库场景的图和标注离线生成。若当前场景参与建库，报告会记录 `in_sample_warning` 并输出 `IN_SAMPLE_WARNING`，这类结果按同源评测单独披露。
2. 没有跨主机对端流量自动对齐模块；目标事件和跨主机关联属于外部输入边界。
3. 论文实验统一目录为 `output/experiment-runs/final-v1/`（`sysdig-full/` 为 Sysdig 基线），日常测试与消融运行写 `output/runs/attack-graph/`，不得覆盖既有基线。
4. 场景测试、评分和汇总遵循 `docs/agents/test-runbook.md` 与 `docs/agents/evaluation-protocol.md`。
