# Tanze 探赜 · 开发快照

由 `python -m harness refresh` 生成。先运行 `python -m harness status` 核对，再按任务读取[知识地图](knowledge.md) 和 [维护规范](README.md)。历史记录中的旧结论仅用于追溯。

验证时间 2026-12-19T02:33:52+00:00 · unittest 103 项通过 · 记录 7

<!-- history e9b1a994e54953226a10c6f5d50c749f40eaaa4087183be0321dcc418da6f7f1 -->

## 生效的架构决策

- [0001 DAG 决定工作，调度器控制执行](decisions/0001-worker-boundaries.md)
- [0002 SQLite 记录模板与进度，正文存文件](decisions/0002-workspace.md)
- [0003 Agent Worker 绑定独立的 OpenCode 配置](decisions/0003-agent-profiles.md)
- [0004 开发知识跟随源码维护并在交付时校验](decisions/0004-development-knowledge.md)
- [0005 项目定名为 Tanze（探赜）](decisions/0005-project-name.md)
- [0006 内置管线只注册一个 DAG Worker](decisions/0006-single-dag-worker.md)
- [0007 结构化风险点经公共方法写入工作区数据库](decisions/0007-risk-mark-store.md)
- [0008 提示词使用简体中文，标识符与枚举码保持英文](decisions/0008-chinese-prompts.md)

## 最近变更

- 2026-12-19 · 提示词中文化第二轮回执：复核结论统一写明“可见代码与风险点矛盾时记为 rejected，证据不足时记为 uncertain”，规则第四条同步；复核提示词与 cwe 校验错误给出 CWE 格式；类别列表去掉多余空格；两条整批上限的错误信息补字面断言；枚举连接词兼容空列表（确认轮评审指出：提示词说“排除”而模型要填的代码是 rejected，规则又把证据不足也算进排除，这会让模型把“看不到证据”判成排除并且用词与代码不一致；cwe 没有给出格式，模型写错后无从改正。）
- 2026-12-19 · 提示词中文化按评审意见收紧：复核提示词写明只能原样填写英文代码；所有枚举值旁补中文含义；输出模板的 cwe 改为 null 并说明取值；复核结论区分“代码矛盾时排除”与“证据不足时 uncertain”；引用方式改为 edge_id 取自输入的 id；取值无效的错误信息列出合法取值；不可信数据的告诫统一措辞；去掉 analysis.ROLE_LABELS 别名；测试断言改为完整短语并钉住结论说明的键集合（两位评审者指出：复核提示词与规格、决策 0008 的自述不一致；小模型可能照抄不是合法 JSON 的占位符而被静默丢弃；“证据不支持”与 uncertain 的界限不清会让模型把看不到证据判成排除；只按字段名断言区分不了不同的错误。英文原文不在 Git 的 HEAD 里（上一批改动尚未提交），已整理到 .omc/autopilot/prompt-baseline-en.md 供逐句对照。）
- 2026-12-19 · 项目内提示词统一改为简体中文：初筛 system 提示词、复核动态提示词、固定提示词、规则、技能、摘要提示词、MCP 工具描述与返回给模型的错误信息、经 MCP 回传的风险点校验错误；JSON 字段名与枚举码保持英文，提示词在每个枚举值旁给出中文含义并要求原样填写代码；角色中文名移入 riskmarks.ROLE_LABELS 供提示词与报告共用；README 与架构文档的示例提示词同步（用户要求项目内所有提示词为中文。模型读到的指令与反馈统一用中文，减少中英混排带来的歧义；JSON 字段名、类别码等是入库取值和协议标识，翻译会改变数据格式，因此保持英文并要求模型原样填写，校验不放宽。提示词改动会改变初筛指纹与配置摘要，只影响新建的工作区，已有工作区保留初始化时复制的内容。真实模型是否始终原样回写英文代码尚未联调。详见决策 0008。）

## 源码模块

| 模块 | 模块说明 |
| --- | --- |
| [`tanze.py`](../../tanze.py) | Public command-line entry point for Tanze (探赜). |
| [`callchain/__init__.py`](../../callchain/__init__.py) | Local call-chain analysis and Worker scheduling for Tanze. |
| [`callchain/__main__.py`](../../callchain/__main__.py) | Tanze command-line interface for analysis and Worker pipelines. |
| [`callchain/analysis.py`](../../callchain/analysis.py) | Security risk-point screening, independent shard review, and risk-point reporting. |
| [`callchain/builtins.py`](../../callchain/builtins.py) | Built-in task definitions and worker adapters. |
| [`callchain/catalog.py`](../../callchain/catalog.py) | SQLite templates for worker handlers and pipeline entry tasks. |
| [`callchain/dag.py`](../../callchain/dag.py) | Prompts and follow-up task generation for the built-in security risk pipeline. |
| [`callchain/evidence_mcp.py`](../../callchain/evidence_mcp.py) | Expose the task's evidence and the risk-point store as MCP tools. |
| [`callchain/graph.py`](../../callchain/graph.py) | Build, extract and shard call evidence from a local Joern CPG. |
| [`callchain/opencode.py`](../../callchain/opencode.py) | Launch OpenCode with one resolved profile in an isolated attempt directory. |
| [`callchain/pipeline.py`](../../callchain/pipeline.py) | Durable local scheduling for DAG and Agent Workers. |
| [`callchain/profiles.py`](../../callchain/profiles.py) | SQLite OpenCode profile definitions and resource validation. |
| [`callchain/riskmarks.py`](../../callchain/riskmarks.py) | Structured security risk points: enums, schema and shared read/write methods. |
| [`callchain/worker.py`](../../callchain/worker.py) | Read one task request and emit one UTF-8 JSON response. |
| [`callchain/workflow.py`](../../callchain/workflow.py) | Configuration and report presentation for the callchain workflow. |

## 测试分布

计数来自源码中的测试方法定义，实际执行结果以测试命令为准。

| 测试文件 | 测试方法定义数 |
| --- | --- |
| [`tests/test_agent_integration.py`](../../tests/test_agent_integration.py) | 1 |
| [`tests/test_analysis.py`](../../tests/test_analysis.py) | 17 |
| [`tests/test_catalog.py`](../../tests/test_catalog.py) | 14 |
| [`tests/test_graph.py`](../../tests/test_graph.py) | 7 |
| [`tests/test_harness.py`](../../tests/test_harness.py) | 11 |
| [`tests/test_harness_facts.py`](../../tests/test_harness_facts.py) | 3 |
| [`tests/test_opencode.py`](../../tests/test_opencode.py) | 3 |
| [`tests/test_pipeline.py`](../../tests/test_pipeline.py) | 9 |
| [`tests/test_plugins.py`](../../tests/test_plugins.py) | 6 |
| [`tests/test_profiles.py`](../../tests/test_profiles.py) | 6 |
| [`tests/test_risk_pipeline.py`](../../tests/test_risk_pipeline.py) | 2 |
| [`tests/test_riskmarks.py`](../../tests/test_riskmarks.py) | 11 |
| [`tests/test_runtime.py`](../../tests/test_runtime.py) | 13 |

## 默认 SQLite 表结构

| 表 | 列（建表顺序） |
| --- | --- |
| `attempt_definitions` | `task_id`、`number`、`definition`、`handler`、`profile_id`、`profile_hash` |
| `attempts` | `task_id`、`number`、`started`、`ended`、`state`、`error` |
| `files` | `task_id`、`number`、`path` |
| `pipelines` | `name`、`tasks_json` |
| `profile_resources` | `profile_id`、`resource_id`、`position` |
| `profiles` | `id`、`agent`、`model`、`env_json` |
| `resources` | `id`、`kind`、`name`、`content`、`path` |
| `risk_mark` | `task_id`、`number`、`source`、`role`、`shard`、`edge_id`、`category`、`severity`、`confidence`、`verdict`、`title`、`explanation`、`cwe`、`updated` |
| `run` | `id`、`config`、`fingerprint`、`state`、`stop_requested` |
| `run_catalog` | `id`、`path`、`name` |
| `tasks` | `id`、`definition`、`source`、`state`、`attempt`、`failures`、`available`、`result`、`error` |
| `worker_profiles` | `kind`、`action`、`profile_id` |
| `workers` | `kind`、`action`、`handler` |

## 预置 Worker 与管线

| Worker | 处理器 | Profile |
| --- | --- | --- |
| `agent/review` | `builtin:review` | `review` |
| `agent/summarize` | `builtin:opencode` | `summarize` |
| `dag/analyze` | `builtin:analyze` | — |

| 管线模板 | 初始任务（任务 ID → Worker） |
| --- | --- |
| `callchain` | `analyze` → `dag/analyze` |

## 默认 OpenCode 配置与资源绑定

| Profile | Agent | 模型 | 资源（装载顺序） |
| --- | --- | --- | --- |
| `review` | `callchain-review` | `deepseek/deepseek-flash` | `prompt` `review-prompt`（`review-prompt`）、`rule` `review-rules`（`review-rules`）、`skill` `callchain-evidence`（`review-skill`）、`mcp` `evidence`（`review-evidence`） |
| `summarize` | `summarize` | `deepseek/deepseek-flash` | `prompt` `summarize-prompt`（`summarize-prompt`） |
