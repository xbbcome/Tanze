# Tanze 探赜 · 开发约定

项目英文名为 **Tanze**，中文名为**探赜**，代号为 **TANZE**。项目命名见 [README](README.md)。公开命令入口为 `python -m tanze`，`callchain` 是实现包和内置调用链管线的名称。

在项目根目录使用 Python 3.13，开发工具和调度器仅依赖标准库。以下流程适用于每一批代码、测试、配置、内置 Agent 资源和文档改动。

## 开始任务

1. 运行 `python -m harness status`。如有未刷新的文件，先核对当前工作区与已有改动，保留其他人的工作。不要把未核实的改动整体记成自己的成果。
2. 先读 [开发快照](docs/harness/current.md) 和 [当前知识地图](docs/harness/knowledge.md)，再按涉及的模块读生效决策、源码和测试。快照过期时以工作区源码与重现结果为准。需要追溯时运行 `python -m harness history pipeline.py`。
3. 阅读 [维护规范](docs/harness/README.md)。变更前明确预期行为、验证方式和知识影响。重构先写计划并用回归测试锁住行为。

## 开发与交付

- 产品代码在 `callchain/`，测试和夹具在 `tests/`，开发工具在 `harness/`。遵循现有 Python 风格。按模块运行 `python -m unittest discover -s tests -p "test_pipeline.py" -v` 等针对性测试，完整离线测试为 `python -m unittest discover -s tests -v`。
- 每批改动都复核知识地图、[用户说明](README.md) 和 [架构](docs/architecture.md)。修改受影响的文档。长期取舍在 `docs/harness/decisions/` 追加决策，替代旧结论时用 `Supersedes: NNNN`。不要改写已归档决策或手编历史、快照。
- 交付前运行 `python -m harness refresh --summary "具体变更" --why "原因与取舍"`。若现有知识仍准确且无需改正文，加 `--unchanged "逐项核对后的具体依据"`。有变化时会自动运行完整测试。刷新后运行 `python -m harness check`，继续改动则再次刷新。多人并行时由整合者统一刷新。
- 将代码、测试、文档、`current.md`、`history.jsonl` 一起交付。报告验证结果及未验证边界。检查失败时不得宣称完成。只读问答不写历史。
- 不将密钥、真实任务正文、运行库、日志或个人路径写入开发知识。不要修改 `.omx/` 的运行状态。内置 Agent 的 [运行规则](callchain/agent_profile/AGENTS.md) 只服务于产品会话，不要把开发规约注入产品提示词。
