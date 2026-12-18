# Tanze 探赜 · 当前开发知识

[Tanze（探赜）](../../README.md) 是项目名。公开命令由 [tanze.py](../../tanze.py) 进入，和 `python -m callchain` 共用同一套 CLI。历史中的 Callchain 是旧项目名。实现包、默认管线和 `callchain-evidence` 等资源标识沿用原名。

从下表定位修改入口和回归用例，再核对相关源码。若代码、测试和本页出现矛盾，先确认预期行为，再同步修正实现或知识。本页维护行为约束与验证路径，面向使用者的命令和配置示例见 [项目 README](../../README.md)。

## 修改入口

| 修改范围 | 代码入口 | 优先查看的测试 |
| --- | --- | --- |
| CLI 参数、初始化与启动前检查 | [命令入口](../../callchain/__main__.py) · [流程校验](../../callchain/workflow.py) | [运行入口与校验](../../tests/test_runtime.py) |
| 初始任务、Worker 注册、依赖校验、恢复时的任务合并 | [模板库](../../callchain/catalog.py) · [预置 Worker](../../callchain/builtins.py) | [模板库](../../tests/test_catalog.py) · [运行恢复](../../tests/test_runtime.py) |
| 任务启动、派发事务、重试、停止与进程清理 | [调度器](../../callchain/pipeline.py) · [子进程入口](../../callchain/worker.py) | [调度器](../../tests/test_pipeline.py) · [插件协议](../../tests/test_plugins.py) |
| 初筛任务、复核角色和汇总依赖 | [建图与切片](../../callchain/graph.py) · [动态编排](../../callchain/dag.py) · [分析与汇总](../../callchain/analysis.py) | [图谱](../../tests/test_graph.py) · [分析与汇总](../../tests/test_analysis.py) |
| Agent 绑定、Prompt、Skill、MCP 和启动环境 | [配置加载](../../callchain/profiles.py) · [OpenCode 启动器](../../callchain/opencode.py) · [证据 MCP](../../callchain/evidence_mcp.py) · [内置 Agent 资源](../../callchain/agent_profile/) | [配置](../../tests/test_profiles.py) · [启动与隔离](../../tests/test_opencode.py) · [双配置集成](../../tests/test_agent_integration.py) |

## 修改时要守住的行为

- **编排与调度。** DAG Worker 通过 `spawn` 声明子任务和 `deps`，调度器按依赖成功、可运行时间与各类额度启动任务。改默认任务顺序时检查 `graph.py` 和 `dag.py`。当前 `analysis.py` 是多个内置业务处理器的入口，初筛和汇总属 DAG 任务，复核属 Agent 任务。[任务派发](../../callchain/dag.py) · [业务处理入口](../../callchain/analysis.py) · [调度循环](../../callchain/pipeline.py)
- **事务与产物。** 启动事务记录尝试号、任务定义、handler 和所用配置摘要。成功事务一起提交派发、任务结果、文件索引和状态。产物文件可能先于成功事务落盘，判断某次尝试是否提交时同时检查其状态与 `files`。正文留在文件，持久化的 `payload` 和 `result` 只传必要的结构化信息。[提交逻辑](../../callchain/pipeline.py) · [产物边界测试](../../tests/test_plugins.py)
- **暂停与恢复。** 每个工作区保存一次运行。一次启动使用同一份已加载的模板与配置，`resume` 重新读取原模板库。任务合并保留已成功和已派发动态任务的定义，按 ID 更新未成功静态项。未完成任务随后按最新绑定解析 handler 和配置。对源码指纹或运行参数的变更，使用新的工作区。[恢复入口](../../callchain/pipeline.py) · [模板合并](../../callchain/catalog.py) · [恢复测试](../../tests/test_runtime.py)
- **插件协议。** 可信 Python 插件定义 `startup(request)`、`run(request)`、`destroy(request)`，每次尝试加载脚本。日志走 stderr，stdout 只承载 JSON 响应。响应必须有 `result` 和列表 `spawn`，可用 `files` 声明工作区内的产物相对路径。进入插件生命周期后由 `finally` 清理，进程被强制终止时可能来不及执行清理。[子进程协议](../../callchain/worker.py) · [插件生命周期测试](../../tests/test_plugins.py)
- **配置选择与凭据。** `kind/action` 选 Worker，其绑定决定 OpenCode profile。复核 `role` 负责分工和产物命名，修改每个角色的提示词从 DAG 入手。OpenCode 按 profile 生成独立配置，凭据按环境变量名映射，本地 MCP 的相应变量置空。独立工作目录、环境和工具权限用于控制 OpenCode 会话，可信插件与本地 MCP 仍具备主机进程权限。[绑定与输入校验](../../callchain/profiles.py) · [环境与工具权限](../../callchain/opencode.py)
- **分析证据与重用。** 建图保留稳定边 ID，按序列化 JSON 的 UTF-8 字节数切片。复核通过只读 MCP 取得当次任务分片与初筛，写出结果前校验证据访问和技能加载。已有初筛或复核文件必须重新校验输入指纹才能重用。改动切片、证据或配置摘要时同时检查重用与合并。[稳定 ID 与切片](../../callchain/graph.py) · [校验、重用和合并](../../callchain/analysis.py)

## 验证边界

- Windows 的临时目录可能使用 8.3 短路径。测试直接调用需要规范路径的内部函数时，先对临时根目录调用 `Path.resolve()`，与 CLI 保持一致。否则长短路径混用会导致文件被误判为越界。见 [图谱测试](../../tests/test_graph.py) 和 [Harness 测试](../../tests/test_harness.py)。

- 开发时用临时工作区和离线测试验证调度、模板合并和配置隔离。双配置集成测试运行测试替身，覆盖任务与配置装配以及恢复，真实 OpenCode、模型服务与 Joern 联调应单独记录运行证据。[双配置集成用例](../../tests/test_agent_integration.py)
- 涉及强制终止、进程树回收或恢复的修改需要注明验证平台。项目首版验收平台为 Windows，POSIX 进程树恢复尚未验收。[平台约束](../../README.md) · [停止和崩溃恢复用例](../../tests/test_pipeline.py)
- 外部请求与文件写入独立于 SQLite 的事务。恢复后可能重复执行已经产生外部副作用但尚未提交成功的尝试。新增插件调用外部服务时，优先使用可重试或可去重的操作。[尝试提交与恢复](../../callchain/pipeline.py)
