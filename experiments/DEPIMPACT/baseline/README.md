# 调查流程基线（baseline runner）

> 适用范围：调查引擎基线 runner。｜ 权威级别：L1 契约（参数、产物与确定性）。｜ 何时读：跑引擎测试、核对产物格式时。

本目录包含对一条 ProGQL 调查流程的**确定性复现工具**（逐阶段复现查询语言层描述的
调查流程），以及它产出的回归对比基线。

## 流程

`BaselineRunner` 以**程序化构造** gql AST 对象的方式驱动调查引擎（TSGTraversal 直读 `.tsg` + GQLBackwardPropagate + 图操作，全程零 Neo4j），逐阶段复现查询文件描述的流程（仓库不包含 ProGQL 查询语言层，`main/Main.java` 不在构建范围）：

1. 定位 POI（`NetworkEvent{optype:"write"}` 写往外传地址，映射到 TSG2 的
   `p2n {syscall:"write"}`）并以因果约束
   `r.starttime<max(collect(vout IN out(v) | vout.endtime))` 反向遍历 → `b_raw`
2. `CausalityPreserve.mergeEdgeFallInTheRange2(10.0)` 因果窗口边合并 → `b_cpr`
3. `SET e.weight=projection(...)` 三特征（amount/time/structure）加权 +
   `SET u.rel=reduce(...)` 声誉传播（`GQLBackwardPropagate`）→ `b_score`
4. 入口候选（仓库适配版，非论文 4.3.2 原样）：网络节点全部入候选并按目的端点聚合
   （同目的 IP:端口只取一个代表，前向扩展用整组成员）；文件节点要求无入边且排除系统
   路径（`/proc`、`/sys`、`/dev`、系统库与二进制目录、`/etc`、`/run`、`/var/run`、
   `/snap`、`/usr/share`、`pipe:` 哨兵、`bashrc/profile` 等）；进程节点要求入边全部
   来自系统库且非空；按网络、文件、进程三类均分配额后顺延取总数 5 个
   （`--entry-limit N` 可调），按节点声誉降序排序（权重 `[1,0]`，时间项未启用）→ top 5
5. 从每个入口以 `re.endtime>min(collect(uin IN in(u) | uin.starttime))` 正向扩展并
   UNION → `forward_union`
6. 最终结果 `INTERSECT(b_score, forward_union)` → `final`

## 运行

```bash
bash experiments/DEPIMPACT/baseline/run-baseline.sh 1_Web_Exploit_Ransomware \
  output/experiment-runs/final-v1/depimpact-baseline/1_Web_Exploit_Ransomware --poi-file /srv/data/README_RESTORE.txt
# 参数: run-baseline.sh <场景名> [outDir] [--poi-... / --poi-file <路径> / --entry-limit ...]
# （POI 没有默认值，必须显式给；各场景的 POI 见 attack_graph/config/scenarios.json）

# 19 场对比基线（Sysdig 10 + DARPA E3 5 + DARPA E5 4），默认写 final-v1/depimpact-baseline
python experiments/DEPIMPACT/run_final_baseline.py
```

- 数据源：**单文件 `.tsg`（`TSG2`）全属性溯源图索引**（全程零 Neo4j，无需启动数据库
  或配置 `.env`）。通过 `--tsg <路径>` 显式指定，省略时默认按场景名自动解析仓库根
  `output/parser-v2/<场景名>.tsg`。
- POI 参数（没有默认值，必须显式给）：`--poi-srcip/--poi-srcport/--poi-dstip/--poi-dstport/--poi-optype`
  描述 Network POI；`--poi-file <绝对路径>` 切换为 File POI
  （`(p:Process)-[st:FileEvent{optype:"..."}]->(f:File{name:"..."})`），
  `name` 经兼容层映射到 `File.path`。入口限额默认 5，用 `--entry-limit N` 覆盖。
  各场景的 POI 见 `attack_graph/config/scenarios.json`。
- `--poi-event-id <ID>` 将上述匹配限定到图中的指定事件。反向遍历纳入这条已指定的
  POI，包含起止同刻的 CDM 事件。其余候选边沿用原有时间条件。`final_edges` 的
  `event_ids` 记录每条合并边所包含的原始图事件编号。
- 进程类 POI 使用 `--poi-process <目标进程的完整顶点键> --poi-event-id <ID> --poi-optype <动作或系统调用>`。图通过顶点键、事件编号和动作共同定位这条进程关系。
- `--cluster-seed <整数>` 固定权重融合所用多轮 K-means 的随机初始化。复现实验时记录此参数。
- 场景范围：当前十场景各自对应一个单文件索引 `output/parser-v2/<场景名>.tsg`（可通过 `--tsg`
  显式覆盖），并用 `run-baseline.sh` 的场景名与产物目录参数区分场景；产物落
  `output/experiment-runs/final-v1/depimpact-baseline/<场景>/`（`baseline.json` + `groundtruth-eval.txt` + `score.json`）。
  当前只处理单次 capture 的单主机图；跨主机横向移动需要额外的网络端点对齐，不在本系统自动闭环内。
- 顶点 id：`TSG2` 顶点目录按 `(kind_code: Process/File/Network, key)` 严格升序存储，
  `TSGNodeRegistry` 直接以 `vid + 1` 分配 `1..N` 的确定性数字 id。
- 事件语义映射：五种方向化关系 p2p/p2f/f2p/p2n/n2p 与查询侧别名
  （`optype→syscall`、`amount→bytes`）对应，由 `TSGTraversal` 兼容层映射；
  Network 顶点的 ip 属性不带 `/32` 或 `/128` cidr 后缀，匹配时自动剥离。
- 入口排序权重固定为 `[1, 0]`（纯节点声誉降序，时间项未启用）；`progql-llm.properties`
  里的 impact 0.55 / time 0.45 复合分在当前代码中未启用（`calculateEntryCompositeScore`
  仅保留未调用）。
- 与论文 4.3.2 的偏离（适配说明）：论文的入口候选要求网络节点无入边、文件节点无入边
  且只排除系统库、进程节点入边全来自系统库、按 `rel` 降序取前 5。在当前 `.tsg` 图里
  所有网络节点都有进程到网络的边，按论文定义网络候选恒为 0；只排除系统库会让 `/proc`
  等只读文件进入候选。因此本实现改用上面的适配规则（网络全部候选并聚合、文件扩展
  路径排除、三类配额），属于项目适配版，不能宣称为论文原样复现。
- 产物：`output/experiment-runs/final-v1/depimpact-baseline/<场景>/baseline.json`（同目录附 `groundtruth-eval.txt` 与 `score.json`；该目录被 `.gitignore` 忽略，
  不随仓库版本化，跨机器需手动保留）。
- 依赖：JDK 17+ 与本机 `~/.m2/repository` 中的 12 个非 Neo4j 依赖 jar（清单见脚本内 `CP`，
  不依赖 Neo4j/Netty/reactive-streams，Linux/Windows 跨平台自适应类路径分隔符）。
- 编译方式：`javac` 直接编译 `src/main/java` 全部源码与 `baseline/BaselineRunner.java`
  （源码不依赖 Neo4j，无需编译排除或 Neo4j 依赖 jar）。

## 产物与对比方法

`baseline.json` 的可 diff 字段（不含任何时间戳/耗时）：

- `stages`：b_raw / b_cpr / b_score / forward_union / final 各阶段顶点数与边数；
- `poi`：POI 事件签名、类型与起止时间；
- `entry_candidates` 与 `entry_ranking`：候选数量与 top-5 入口的排名、排名分（当前等于声誉，权重 `[1,0]`）、声誉；
- `entry_candidate_lists`：三类入口候选的完整名单（id/签名/声誉/排名分/最早因果时间）；
- `forward_per_entry`：每个入口的正向扩展规模；
- `final_vertex_mix`、`final_event_distribution`：最终图构成；
- `final_vertices` / `final_edges`：最终图全部顶点（含声誉）与边；每条边含规范化边键、
  融合权重，以及内嵌的 `syscall` 与 `starttime`/`endtime`（秒，浮点，取自事件边）；
  因此 `tools/score_graph_product.py` 可直接用产物评分，不必回库反查；
- `b_raw_edge_keys`：反向遍历结果全部规范化边键（CPR 合并前的原始内容）；
- `b_score_edges`：b_score 阶段全部规范化边键及融合权重；
- `forward_union_edge_keys`：正向扩展合并图的全部规范化边键。

修改项目后重跑同一命令，与基线 `baseline.json` 做文本 diff：上述任一字段变化都
意味着行为变化，必须归因（预期改进或回归）。

## 确定性

权重融合按聚类成员数降序处理各组，成员数相同时按组内最小规范化事件键排序。
固定分组顺序可消除同一划分因分组顺序变化带来的浮点累加差异。
使用 `--cluster-seed` 可同时固定多轮 K-means 的随机初始化。
