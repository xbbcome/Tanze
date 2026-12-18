# Tanze 探赜

> 探赜索隐，钩深致远。

Tanze 是一个在本地编排和执行 Worker 管线的项目，内置调用链分析能力。

## 名称由来

中文名是**探赜**，英文名写作 **Tanze**。这个名字也与武当山所在的均州／武当旧称有关。作为项目名，Tanze 主要沿用“探赜”的音与意，不按普通英文单词理解。

需要避免将“探赜”误读为“探则”时，使用项目代号 **TANZE**。意译备选 **ProbeDeep** 侧重“探”，**Occultus** 侧重“赜”。

## 调用链分析与 Worker 调度

内置 `callchain` 管线用 Joern 从源码和入口符号提取调用图。DeepSeek 初筛各分片，OpenCode 以独立会话并行复核调用路径与源码证据。报告列出调用者、被调用者、可用的源码位置和未解析目标。调度器也可直接运行 SQLite catalog 中注册的独立管线。

## 开发入口

从 [当前开发快照](docs/harness/current.md) 和 [知识地图](docs/harness/knowledge.md) 定位实现和测试。[架构文档](docs/architecture.md) 提供设计图和数据流说明。

在根目录用 Python 3.13 运行 `python -m harness status`。每批修改同步相关知识，执行 `python -m harness refresh --summary "改了什么" --why "为什么"` 并用 `python -m harness check` 确认。刷新会运行完整离线测试。未改知识正文时用 `--unchanged` 说明依据。历史查询与决策替代见 [开发维护规范](docs/harness/README.md)。

## 快速开始

在项目根目录运行 `python -m tanze --help` 查看命令。原入口 `python -m callchain` 仍可用，Python 包与默认管线继续使用 `callchain`。

调度器使用 Python 3.13 标准库。内置调用链分析还需要 JDK 21、Joern 4.0.713 和 OpenCode 2.6.3。首版验收平台为 Windows，POSIX 进程树恢复尚未验收。将已有的 DeepSeek 凭据提供给当前进程的 `DS-API-KEY` 环境变量。

```powershell
npm install --prefix .tools @opencode/cli@2.6.3
$opencode = '.tools\node_modules\@opencode\cli\bin\opencode.exe'

python -m tanze init .runs\rxrpc-workspace
python -m tanze run D:\code-space\rxrpc --entry rxrpc_release --language c --out .runs\rxrpc-workspace --joern-home D:\tools\joern\joern-cli --opencode $opencode --agents 2 --depth 2 --budget 100000

python -m tanze status .runs\rxrpc-workspace
python -m tanze stop .runs\rxrpc-workspace
python -m tanze resume .runs\rxrpc-workspace
```

`init WORKSPACE` 在新目录或空目录中创建 `workspace.sqlite3` 并填入默认 catalog。每个 workspace 只保存一次运行，输出目录与源码目录必须分开。源码内容或运行参数变化时使用新 workspace。旧版数据库需在新目录重新初始化，当前版本没有迁移命令。

`run` 接收源码参数，默认选择 `callchain`，可通过 `--pipeline NAME` 切换。语言支持 `c`、`cpp`、`java`、`ts`。优先用完整入口符号，短名须唯一。`--depth` 限制沿调用边探索的层数，`--budget` 限制每片图谱 JSON 的 UTF-8 字节数，提示词和协议开销另计。

`launch --pipeline NAME --out WORKSPACE` 直接启动已有模板，无需提供源码。两种启动方式均可通过 `--catalog PATH` 选择独立 catalog，省略时读取 workspace 内的同名表。用 `catalog-init PATH` 生成可在多个 workspace 复用的独立 catalog。

## Catalog 与运行记录

| 表 | 内容和关系 |
| --- | --- |
| `workers` | 以 `(kind, action)` 标识 Worker，`handler` 指向内置处理器或 Python 文件。同类内置处理器可用不同 action 注册别名。 |
| `pipelines` | 以 `name` 选择模板，`tasks_json` 存放初始任务数组。每项包含 `id`、`kind`、`action`、`payload` 对象和 `deps` ID 数组。 |
| `profiles`、`worker_profiles` | Profile 定义 Agent 名、`provider/model` 和环境变量映射。`worker_profiles` 将 OpenCode Worker 的 `(kind, action)` 绑定到一个 profile。 |
| `resources`、`profile_resources` | Prompt、规则、技能和 MCP 资源可复用。资源取内联 `content` 或绝对 UTF-8 文件 `path`，二选一。关联表的 `position` 为 profile 内唯一的非负整数，按升序加载。 |
| `run`、`run_catalog`、`tasks` | workspace 记录配置、源码指纹、状态、已选 catalog 路径和模板名，以及静态和动态任务的定义与结果。 |
| `attempts`、`attempt_definitions`、`files` | 以任务 ID 和尝试序号关联尝试时间、状态、任务定义、handler、profile ID 与摘要，以及已提交的输出路径。 |

调度器启动时读取一次 catalog 快照。任务以 `kind/action` 选择 Worker，`payload` 只提供任务输入，运行期间的 profile 绑定固定。内置复核的 `role`（`flow` 或 `evidence`）只是分工和输出命名参数，两者默认都调用 `agent/review`。同一分片的同一角色仅允许一个任务，避免多个任务写入同一个文件。该任务仍可重试。

## 独立 Agent 管线

下例在独立 catalog 注册两条可运行的模板。`summary` 使用预置 `agent/summarize`。`brief` 使用同一个内置处理器的命名别名，但绑定自己的提示词、技能和 Agent 名。`payload.prompt` 是必填的非空字符串，可选 `input` 以 JSON 附在动态提示词后。可以用 Python 自带的 SQLite 执行示例 SQL。

```powershell
python -m tanze catalog-init .\workers.sqlite3
function Invoke-CatalogSql($dbPath, $sql) {
    $sql | python -c "import sqlite3,sys; db=sqlite3.connect(sys.argv[1]); db.execute('PRAGMA foreign_keys=ON'); db.executescript(sys.stdin.read())" $dbPath
}
Invoke-CatalogSql .\workers.sqlite3 @'
BEGIN;
INSERT INTO pipelines(name, tasks_json) VALUES
 ('summary', '[{"id":"summary","kind":"agent","action":"summarize","payload":{"prompt":"Summarize in one sentence.","input":["Three tasks passed.","One task is pending."]},"deps":[]}]');

INSERT INTO workers(kind, action, handler) VALUES ('agent','brief','builtin:opencode');
INSERT INTO profiles(id, agent, model, env_json) VALUES
 ('brief','brief-agent','deepseek/deepseek-flash','{"DEEPSEEK_API_KEY":"DS-API-KEY"}');
INSERT INTO worker_profiles(kind, action, profile_id) VALUES ('agent','brief','brief');
INSERT INTO resources(id, kind, name, content) VALUES
 ('brief-prompt','prompt','brief-prompt','Load the concise skill, then summarize the task input.'),
 ('brief-skill','skill','concise','---' || char(10) || 'name: concise' || char(10) ||
  'description: Write short factual summaries.' || char(10) || '---' || char(10) ||
  'State the outcome and retain any quantities in the input.');
INSERT INTO profile_resources(profile_id, resource_id, position) VALUES
 ('brief','brief-prompt',0), ('brief','brief-skill',1);
INSERT INTO pipelines(name, tasks_json) VALUES
 ('brief', '[{"id":"brief","kind":"agent","action":"brief","payload":{"prompt":"Outline the current workload.","input":{"completed":3,"pending":1}},"deps":[]}]');
COMMIT;
'@

python -m tanze init .runs\summary
python -m tanze launch --pipeline summary --out .runs\summary --catalog .\workers.sqlite3 --opencode $opencode
python -m tanze init .runs\brief
python -m tanze launch --pipeline brief --out .runs\brief --catalog .\workers.sqlite3 --opencode $opencode
```

MCP 资源的 `content` 是含 `command` 参数数组与 `tools` 许可列表的 JSON。内置复核 profile 已将 `review-evidence` 绑定在位置 3。以下 SQL 用另一个目录资源替换该绑定，演示如何以自定义资源 ID 保留同一只读证据服务。通用 Agent 如 `brief` 可绑定自己的本地 MCP 命令与工具，并在 prompt 中指定用途。内置 `{evidence}` 命令需要复核任务提供证据快照。

```sql
BEGIN;
INSERT INTO resources(id, kind, name, content) VALUES
 ('custom-evidence','mcp','evidence','{"command":["{evidence}"],"tools":["evidence_snapshot"]}');
UPDATE profile_resources SET resource_id='custom-evidence'
 WHERE profile_id='review' AND resource_id='review-evidence';
COMMIT;
```

每次 Agent 尝试从选定 profile 生成独立临时目录、用户配置、缓存和权限，再启动独立的 OpenCode 会话。默认拒绝工具，只为该 profile 的技能和列出的 MCP 工具开放权限。`env_json` 以目标变量名映射来源变量名，例如 `{"DEEPSEEK_API_KEY":"DS-API-KEY"}`。SQLite 存储变量名，OpenCode 在运行时接收映射后的值，本地 MCP 配置将这些凭据变量置空。内置初筛直接使用 `DS-API-KEY`，Windows 上还可读取机器级同名变量。

## Python DAG Worker

下例保存为 `D:\tanze2\hello_worker.py`。调度器每次尝试在子进程导入文件，依次调用 `startup(request)`、`run(request)` 和 `destroy(request)`。进入生命周期后即使前两步报错也会执行 `destroy`，强制终止时不保证执行。请求包含 `id`、`kind`、`action`、`payload`、`attempt`、`handler`、`config`，绑定了 OpenCode profile 的任务另有 `profile` 字段。

```python
from pathlib import Path

def startup(request):
    pass

def run(request):
    out = Path(request["config"]["out"])
    (out / "hello.txt").write_text(request["payload"]["message"], encoding="utf-8")
    return {"result": {"artifact": "hello.txt"}, "spawn": [], "files": ["hello.txt"]}

def destroy(request):
    pass
```

```powershell
python -m tanze init .runs\hello
Invoke-CatalogSql .runs\hello\workspace.sqlite3 @'
BEGIN;
INSERT INTO workers(kind, action, handler) VALUES ('dag','hello','D:/tanze2/hello_worker.py');
INSERT INTO pipelines(name, tasks_json) VALUES
 ('hello', '[{"id":"hello","kind":"dag","action":"hello","payload":{"message":"Hello from the DAG worker."},"deps":[]}]');
COMMIT;
'@
python -m tanze launch --pipeline hello --out .runs\hello
```

返回值必须包含 `result` 对象和 `spawn` 数组，可附 `files` 路径字符串数组。只有 DAG Worker 可以派生子任务，`spawn` 使用与 `tasks_json` 相同的任务格式。依赖可引用已有任务或同批任务，重复 ID 的定义须一致。文件路径相对 workspace 且必须指向其中已有的文件。调度器原子提交结果、派生任务及文件索引，插件日志进尝试的 stderr 文件。

如需在调用链复核之外生成初筛摘要，可在新 workspace 中注册自己的 fanout。把上一例的 `startup`、`destroy` 与下方 `run` 保存到 `D:\tanze2\custom_fanout.py`，在启动前对该 workspace 的数据库执行 `UPDATE workers SET handler='D:/tanze2/custom_fanout.py' WHERE kind='dag' AND action='fanout';`，随后用 `run` 启动。内置图谱任务会等所有初筛成功后才调度 fanout。默认 fanout 只派发复核和合并，以下扩展会增加模型请求。

```python
import json
from pathlib import Path
from callchain.dag import fanout

def run(request):
    out = Path(request["config"]["out"])
    response = fanout(out, request["id"])  # 包含读取实际分片和初筛证据的 agent/review
    screens = []
    for path in sorted((out / "screens").glob("*.json")):
        judgments = json.loads(path.read_text(encoding="utf-8"))["judgments"]
        screens.append({"shard": int(path.stem), "judgments": len(judgments),
                        "uncertain": sum(item["status"] == "uncertain" for item in judgments)})
    response["spawn"].append({
        "id": "screen-summary", "kind": "agent", "action": "summarize",
        "payload": {"prompt": "Summarize these screening counts and uncertainty.", "input": screens},
        "deps": [request["id"]],
    })
    return response
```

动态任务的 `payload` 会写入 SQLite。摘要示例只派发初筛计数，图谱和初筛正文留在文件中供复核读取。合并任务继续等待所有复核，摘要可并行完成。如需合并也等待摘要，将 `screen-summary` 加入 `merge` 的 `deps`。

## 恢复与产物

`status` 显示状态、任务和尝试时间。`stop` 请求运行中的调度器停止并回收子进程树，运行终端也支持 Ctrl+C。`resume` 刷新原 catalog 的模板、handler 和 profile，保留成功任务及已派生任务，并协调静态模板变更。未完成的静态任务可更新或补充，删除它们、覆盖动态任务或引入依赖环会被拒绝。每个 workspace 同时运行一个 DAG Worker，`--agents` 控制 Agent 并发数。默认每任务最多尝试三次，每次 600 秒，可在启动时通过 `--attempts` 和 `--timeout` 设置。

调用链产物依次写入 `graph.json`、`shards/<index>.json`、`screens/<index>.json` 和 `reviews/<index>-<role>.json`。复核通过只读 MCP 获取对应分片和初筛，通过 `callchain-evidence` 技能核对证据。最终报告 `report.json`、`report.md` 可在成功后的 `status.reports` 找到。通用 Agent 输出到 `opencode/<任务 ID 的 SHA-256>.txt`。查询 workspace 的 `SELECT task_id, number, path FROM files ORDER BY task_id, number, path;` 可定位已提交文件，详细诊断位于 `.attempts/`。中断时文件可能先于数据库提交，应以已提交的索引为准。
初始复核提示词、规则和技能来自 `callchain/agent_profile/`，只读工具由 `callchain/evidence_mcp.py` 提供。

只使用可信的 Python 插件、catalog 和 MCP 命令，进程隔离无法限制自定义代码对本机文件的访问。Joern 分片和源码证据会发送给所选模型服务。外部请求已完成但尚未落库时，恢复可能发出重复请求。OpenCode 临时目录在正常退出后清理，强制结束后可能遗留。归档或清理 workspace 前先停止调度器并确认进程已退出。

## 测试

```powershell
python -m unittest discover -s tests -v
```
