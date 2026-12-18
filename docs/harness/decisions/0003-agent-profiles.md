# Agent Worker 绑定独立的 OpenCode 配置

## 背景

复核与摘要可以共用启动机制，但需要不同的静态提示、技能和工具。将配置塞入任务会让 DAG 同时负责模型及工具权限。

## 决策

DAG 指定已注册的 Agent Worker，任务提供动态提示与输入。Worker 通过绑定选择一个配置，资源按位置装配，每次尝试独立准备目录与环境。凭据通过环境变量名映射，模型、技能和 MCP 配置由注册项控制。复核的 flow 和 evidence 是业务角色。

## 影响与证据

新增组合优先复用已有资源和启动器。独立目录无法隔离任意本地插件的主机访问。参考 [资源解析](../../../callchain/profiles.py)、[启动器](../../../callchain/opencode.py) 和 [离线双配置集成](../../../tests/test_agent_integration.py)。
