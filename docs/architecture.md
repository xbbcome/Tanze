# Tanze 探赜 · 系统架构

> 探赜索隐，钩深致远。

[查看全部设计图](diagrams/)

> **导出件说明**　`architecture.pdf`、`Tanze-architecture.zip` 与 `diagrams/*.png` 停留在旧版（单 DAG Worker 改造之前），不再更新。设计图以本文和 `diagrams/*.svg` 为准。

## 调度、编排与执行

Tanze 在一台机器上运行任务管线。**DAG Worker 决定下一步做什么，调度器决定何时启动，Agent Worker 按注册的配置完成一次任务。** 调用链分析是默认管线，其他业务可复用同一套调度与执行机制。

![图 1　工作区、调度器与两类 Worker](diagrams/1-system.svg)

### 从一条命令开始

```powershell
python -m tanze init .runs\demo
```

初始化创建工作区和 `workspace.sqlite3`，写入默认模板，此时还没有运行记录。一个工作区只承载一次运行。使用 `run` 启动源码分析，或用 `launch --pipeline NAME` 启动已注册的管线。两者都进入 `pipeline.execute()`。

| 概念 | 生命周期与职责 |
| --- | --- |
| Worker | 可复用的执行定义。用 `(kind, action)` 定位，映射到内置处理器或可信 Python 文件。 |
| Task | 一次具体工作。任务 ID 在工作区内唯一，携带 Worker 名称、输入和依赖。 |
| Attempt | 任务的一次执行尝试。每次启动独立子进程，重试会增加序号，保留此前记录。 |

> **配置选择**　DAG 指定 Worker，Worker 绑定配置，任务只补充动态提示和输入。

## SQLite 模板与运行记录

默认情况下，工作区中的 **6 张模板表**描述可执行的工作，**7 张运行表**记录这次实际发生的事情。也可以用 `catalog-init` 创建独立模板库，通过 `--catalog` 供多个工作区复用。各工作区仍独立保存运行记录。

![图 2　SQLite 模板表、运行表与主要引用关系](diagrams/2-sqlite.svg)

### 从任务找到一组资源

1. `pipelines.tasks_json` 给出初始任务。任务用 `kind + action` 查 `workers`。默认管线初始只有 `analyze`，后续任务由 DAG Worker 动态返回。
2. OpenCode Worker 通过 `worker_profiles` 选择唯一配置。多套配置可复用同一资源。关联表的 `position` 决定顺序，资源正文存入 `content` 或引用绝对文件路径 `path`。
3. `tasks.definition` 保存任务 JSON，含 `payload` 和 `deps`。查询历史尝试时，以 `task_id + number` 关联当时的任务定义、处理器、配置 ID、配置哈希和文件路径。

> **快照边界**　`run_catalog` 记录模板名及外部库路径。配置哈希可判断内容是否变化。若需要重建旧环境，还要另行保留旧模板、资源文件和插件源码。

## 一次任务怎样完成

调度器持有工作区锁，循环读取 SQLite。只有状态为 `queued`、已到可用时间、所有依赖成功且同类并发额度充足的任务才会启动。DAG 和 Agent 分别计数，两类任务可以重叠执行。

![图 3　调度器、数据库、Worker 与文件系统的交互](diagrams/3-sequence.svg)

### 两次数据库提交

**启动时**，调度器将任务改为 `running`，递增尝试号，同时写入 `attempts` 和 `attempt_definitions`。随后通过标准输入将任务、运行参数、处理器及所选配置传给子进程。依赖检查留在调度器。

**成功时**，调度器校验返回值、依赖图和文件路径。在同一个事务中写入子任务、结果、文件索引和成功状态。未知依赖、环或同名冲突使整批派发失败，定义一致的重复任务会去重。

### 可信 Python 插件的生命周期

每次尝试加载脚本，依次调用 `startup(request)`、`run(request)`、`destroy(request)`。进入生命周期后，前两步抛出异常也会进入清理逻辑。日志写入 stderr，标准输出只传一份 JSON 响应。

响应必须包含结果 `result` 和子任务列表 `spawn`，可用 `files` 返回工作区相对路径列表。只有 DAG Worker 可以返回非空的 `spawn`。

> **事务范围**　文件在数据库提交之前就可能存在。判断产物能否使用，应核对任务状态和 `files` 的记录。外部请求和文件写入无法随 SQLite 事务一起回滚。

## 默认管线怎样拆分工作

两个分片对应 **6 个任务**（2N + 2）：一条主阶段任务、四次复核与一个汇总。重试只增加尝试次数，不增加任务。

![图 4　两个分片、四次复核以及汇总依赖](diagrams/4-dag.svg)

| 阶段 | 执行内容与完成条件 |
| --- | --- |
| `analyze` 主阶段 | 一条 DAG 任务内顺序完成 Joern 建图、按 UTF-8 字节预算切片（每片上限 100,000 字节）、逐片初筛，最后派发复核与汇总任务。每片直接调用模型初筛，结果写入 `screens/<index>.json` 并把风险点写入 `risk_mark`。 |
| `review` | 两种角色都由 `agent/review` 执行。`flow` 分析路径，`evidence` 核对源码位置。两者读取相同证据，各自把确认、排除或不确定的风险点经 MCP 写入数据库，并留下溯源文件。 |
| `merge` 汇总阶段 | 等待全部复核成功，与主阶段是同一个 Worker，用 `payload.phase` 区分。按调用边与类别聚合风险点，逐项核对溯源文件与数据库记录，生成 `report.json` 和 `report.md`。 |

`graph.py` 建图切片，`dag.py` 提供提示词并生成后续任务，`analysis.py` 是主阶段、复核与汇总的业务入口，`riskmarks.py` 是风险点的公共读写方法。

### 为什么四项复核不一定同时开始

四项复核之间没有依赖。`--agents` 默认为 2，最多同时启动两项。默认管线不调用预置的 `summarize`。

### `risk_mark` 与多写者

模型经 MCP 工具读写风险点，复核处理器与主阶段处理器直接调用公共方法，调度器不再是工作区数据库的唯一写者。每个运行中的复核尝试带一个 MCP 服务进程（最多 `--agents` 个），主阶段进程写初筛记录，调度器只在失败、中断与恢复时删除记录。

缓解措施：工作区自建立起就是 WAL，读不阻塞写；所有写都是 `BEGIN IMMEDIATE` 加几条语句的短事务，每个连接等待写锁最多 10 秒；行的所有权按任务划分，并发写者不会碰同一行；调度器只在写者进程已经结束后才删除，`_finish` 在关闭子进程之后调用，Windows 上等到作业对象内进程数为 0 才返回，`_loop` 的 `finally` 先关闭全部子进程再中断，`execute` 先确认旧进程树已结束再重新排队。记录与成功事务不原子：任务失败后直接查库可能短暂看到未成功尝试的行，见下文“查询风险点记录”。

## OpenCode 的配置与隔离

DAG 通过 `agent/review` 或 `agent/summarize` 选择注册项。调度器从同一份模板快照解析相应配置，任务可补充动态提示词和输入，不能改用另一套模型、技能、权限或环境配置。

![图 5　同一启动器分别装配复核和摘要配置](diagrams/5-opencode.svg)

### 一次调用如何组装

1. **加载资源。** 固定提示词写入 `agents/<agent>.md`，规则写入 `AGENTS.md`，每个技能单独生成 `skills/<name>/SKILL.md`。动态提示和可选 JSON 输入经标准输入送入 OpenCode。
2. **设置环境。** 每次调用生成独立临时根目录、工作目录、HOME、XDG、缓存和 `run-config.json`。启动器按 `env_json` 从环境取值，使用 `opencode run --standalone`。例如默认配置将宿主机的 `DS-API-KEY` 映射为子进程的 `DEEPSEEK_API_KEY`，数据库中只保存变量名。
3. **限制工具。** 从默认拒绝开始，按配置开放技能与 MCP 工具。启动本地 MCP 时把模型凭据映射中的来源和目标变量置空。复核还验证取证工具确实被访问、所需技能确实被加载。复核的风险点经 `evidence_save_risks` 写入数据库，处理器在会话结束后核对条数与凭据。初筛有风险点而复核没有写入任何记录时，复核任务失败并重试。

> **隔离范围**　独立目录和环境可减少会话串用，但不能限制可信脚本或 MCP 对主机文件的访问。正常退出和异常返回会清理临时目录，强制结束进程可能留下文件。

## 失败、停止与恢复

任务状态和运行状态分别保存。下图展示 `tasks.state` 的变化。若有任务用尽重试额度，调度器会结束本次运行并回收其他仍在执行的子进程。已成功任务继续保留。

![图 6　任务的状态转换和恢复路径](diagrams/6-recovery.svg)

### 重试与主动停止

`--timeout` 默认 1800 秒，`--attempts` 默认 3 次，耗尽后任务进入 `failed`。重试等待依次为 1、2、4、8 秒，之后最多 10 秒。`stop` 写入停止请求，由调度器回收进程树并标记中断。

### 恢复时哪些内容会变

| 对象 | 执行 `resume` 后 |
| --- | --- |
| 已成功任务 | 保留定义、结果和历史尝试，不重新执行。内置复核的同一分片和角色不能被另一个任务占用，其 `risk_mark` 记录一并保留。 |
| 未完成的静态任务 | 按 ID 采用最新模板，可新增任务。删除未完成项、引入依赖环或覆盖动态任务会被拒绝。 |
| 已派发的动态任务 | 保留原定义和输入。未完成项按最新 Worker 绑定执行。失败、中断及遗留运行项重新排队，失败计数清零，尝试序号延续，重新排队前删除未成功任务的 `risk_mark` 记录。 |

> **操作边界**　运行中的配置快照保持不变。恢复会重读原模板库并校验源码指纹。源码或运行参数改变时请新建工作区。若上次外部调用已完成但未提交，恢复可能再次发出请求。

## 扩展与排查指南

扩展时，按要改变的行为选择对应的模板表或插件入口。

| 要做的事 | 修改位置 | 行为依据 |
| --- | --- | --- |
| 增加可复用的提示词、技能或 MCP | `resources`、`profile_resources` | `profiles.py` 校验引用、顺序和配置摘要。 |
| 增加独立 Agent Worker | 注册 `agent/<action>`，绑定 Profile | 通用任务可复用 `builtin:opencode`。配置由 Worker 决定。 |
| 修改初始任务与依赖 | `pipelines.tasks_json` | `catalog.py` 校验任务定义和依赖图。 |
| 根据运行结果派发任务 | 注册 DAG 插件，返回 `spawn` | `worker.py` 管理生命周期，`pipeline.py` 校验并提交。 |

### 示例：DAG 同时派发复核与摘要

以下片段用于自定义管线里 DAG 插件的 `run(request)`。假设父任务 ID 为 `dispatch`，分片 0 和初筛结果已入库。内置管线的复核任务由主阶段派发，同一分片同一角色只允许一个任务，不要再为它追加第二个 `agent/review`。

```python
from callchain.dag import review_prompt

return {"result": {}, "spawn": [
    {"id": "check", "kind": "agent", "action": "review",
     "deps": ["dispatch"], "payload": {"index": 0, "role": "flow",
     "prompt": review_prompt("flow", 0)}},
    {"id": "brief", "kind": "agent", "action": "summarize",
     "deps": ["dispatch"], "payload": {"prompt": "总结已确认和待确认的风险点。",
     "input": {"confirmed": 8, "pending": 2}}}
]}
```

### 查询每次尝试使用的配置与产物

```sql
SELECT a.task_id, a.number, a.state, d.handler, d.profile_id,
       d.profile_hash, f.path
FROM attempts AS a
JOIN attempt_definitions AS d USING (task_id, number)
LEFT JOIN files AS f USING (task_id, number)
ORDER BY a.started, f.path;
```

一次尝试可能关联多个文件。失败时查看 `attempts.error` 指向的 `.attempts/*.stderr.log`。调用图、分片、初筛结果与复核摘要保存在磁盘，风险点记录保存在 `risk_mark` 表。插件应避免把大段正文或密钥写入会被持久化的 `payload` 或 `result`。

### 查询风险点记录

```sql
SELECT task_id, number, source, role, shard, edge_id, category, verdict
FROM risk_mark ORDER BY shard, edge_id, category;
```

`source` 为 `screen` 的行来自初筛，`role` 固定为 `screen`，`verdict` 为空；`source` 为 `review` 的行来自 `flow` 或 `evidence` 角色，带确认状态。行由 Worker 进程在任务成功之前写入，任务失败、超时、中断或恢复时调度器删除未成功任务的行。运行期间直接查库时，用 `JOIN attempts USING (task_id, number) WHERE attempts.state = 'succeeded'` 只看已成功尝试的记录。

