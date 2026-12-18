# Tanze 探赜 · 开发快照

由 `python -m harness refresh` 生成。先运行 `python -m harness status` 核对，再按任务读取[知识地图](knowledge.md) 和 [维护规范](README.md)。历史记录中的旧结论仅用于追溯。

验证时间 2026-12-18T08:46:01+00:00 · unittest 72 项通过 · 记录 3

<!-- history 0a8be9dd659a6362d9f816b44f3f0c34f6400fa499633086b74d438291a1fcb3 -->

## 生效的架构决策

- [0001 DAG 决定工作，调度器控制执行](decisions/0001-worker-boundaries.md)
- [0002 SQLite 记录模板与进度，正文存文件](decisions/0002-workspace.md)
- [0003 Agent Worker 绑定独立的 OpenCode 配置](decisions/0003-agent-profiles.md)
- [0004 开发知识跟随源码维护并在交付时校验](decisions/0004-development-knowledge.md)
- [0005 项目定名为 Tanze（探赜）](decisions/0005-project-name.md)

## 最近变更

- 2026-12-18 · 统一图谱和 Harness 测试中的 Windows 临时目录路径（GitHub Actions 的短路径与已解析的长路径比较会误判越界，使用与 CLI 一致的规范根目录）
- 2026-12-18 · 项目更名为 Tanze（探赜），新增 python -m tanze 入口并统一文档、报告和会话标题（采用探赜的音与意区分项目品牌和调用链应用，保留原有管线与技能标识）
- 2026-12-18 · 建立 Callchain 开发 Harness、知识地图和四项决策基线（让后续 Agent 能从源码和临时库核对当前事实，并在交付前同步验证、变更原因和历史决策）

## 源码模块

| 模块 | 模块说明 |
| --- | --- |
| [`tanze.py`](../../tanze.py) | Public command-line entry point for Tanze (探赜). |
| [`callchain/__init__.py`](../../callchain/__init__.py) | Local call-chain analysis and Worker scheduling for Tanze. |
| [`callchain/__main__.py`](../../callchain/__main__.py) | Tanze command-line interface for analysis and Worker pipelines. |
| [`callchain/analysis.py`](../../callchain/analysis.py) | Model screening, independent shard review, and evidence-backed reporting. |
| [`callchain/builtins.py`](../../callchain/builtins.py) | Built-in task definitions and worker adapters. |
| [`callchain/catalog.py`](../../callchain/catalog.py) | SQLite templates for worker handlers and pipeline entry tasks. |
| [`callchain/dag.py`](../../callchain/dag.py) | Task generation for the built-in call-chain DAG. |
| [`callchain/evidence_mcp.py`](../../callchain/evidence_mcp.py) | Expose the current task's evidence as a read-only MCP tool. |
| [`callchain/graph.py`](../../callchain/graph.py) | Build, extract and shard call evidence from a local Joern CPG. |
| [`callchain/opencode.py`](../../callchain/opencode.py) | Launch OpenCode with one resolved profile in an isolated attempt directory. |
| [`callchain/pipeline.py`](../../callchain/pipeline.py) | Durable local scheduling for DAG and Agent Workers. |
| [`callchain/profiles.py`](../../callchain/profiles.py) | SQLite OpenCode profile definitions and resource validation. |
| [`callchain/worker.py`](../../callchain/worker.py) | Read one task request and emit one UTF-8 JSON response. |
| [`callchain/workflow.py`](../../callchain/workflow.py) | Configuration and report presentation for the callchain workflow. |

## 测试分布

计数来自源码中的测试方法定义，实际执行结果以测试命令为准。

| 测试文件 | 测试方法定义数 |
| --- | --- |
| [`tests/test_agent_integration.py`](../../tests/test_agent_integration.py) | 1 |
| [`tests/test_analysis.py`](../../tests/test_analysis.py) | 6 |
| [`tests/test_catalog.py`](../../tests/test_catalog.py) | 14 |
| [`tests/test_graph.py`](../../tests/test_graph.py) | 7 |
| [`tests/test_harness.py`](../../tests/test_harness.py) | 11 |
| [`tests/test_harness_facts.py`](../../tests/test_harness_facts.py) | 3 |
| [`tests/test_opencode.py`](../../tests/test_opencode.py) | 2 |
| [`tests/test_pipeline.py`](../../tests/test_pipeline.py) | 7 |
| [`tests/test_plugins.py`](../../tests/test_plugins.py) | 6 |
| [`tests/test_profiles.py`](../../tests/test_profiles.py) | 5 |
| [`tests/test_runtime.py`](../../tests/test_runtime.py) | 10 |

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
| `dag/fanout` | `builtin:fanout` | — |
| `dag/graph` | `builtin:graph` | — |
| `dag/merge` | `builtin:merge` | — |
| `dag/screen` | `builtin:screen` | — |

| 管线模板 | 初始任务（任务 ID → Worker） |
| --- | --- |
| `callchain` | `graph` → `dag/graph` |

## 默认 OpenCode 配置与资源绑定

| Profile | Agent | 模型 | 资源（装载顺序） |
| --- | --- | --- | --- |
| `review` | `callchain-review` | `deepseek/deepseek-flash` | `prompt` `review-prompt`（`review-prompt`）、`rule` `review-rules`（`review-rules`）、`skill` `callchain-evidence`（`review-skill`）、`mcp` `evidence`（`review-evidence`） |
| `summarize` | `summarize` | `deepseek/deepseek-flash` | `prompt` `summarize-prompt`（`summarize-prompt`） |
