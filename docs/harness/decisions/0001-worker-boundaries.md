# DAG 决定工作，调度器控制执行

## 背景

第一次建立知识基线时，项目已支持内置调用链分析和自定义管线。业务需要根据运行结果动态创建任务，调度器需要对不同管线统一处理并发、重试和恢复。

## 决策

通过 `(kind, action)` 解析 Worker。管线模板提供初始任务，DAG Worker 通过 `spawn` 和 `deps` 描述后续工作，Agent 只执行已派发任务。调度器校验依赖图和返回值、管理子进程及数据库事务。可信脚本实现 `startup`、`run`、`destroy`。Worker 类型由注册项和协议决定，同一个 Python 模块可承接不同类型的内置处理器。

## 影响与证据

调整业务顺序优先改管线或 DAG。修改任务协议要同时核对 [Worker 入口](../../../callchain/worker.py)、[调度器](../../../callchain/pipeline.py) 和 [插件回归](../../../tests/test_plugins.py)。强制结束子进程可能跳过清理。
