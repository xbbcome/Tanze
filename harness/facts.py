"""Render current source and default workspace facts for the development harness."""

import ast
from contextlib import closing
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from urllib.parse import quote


def _code(value):
    return "`" + str(value).replace("|", "\\|") + "`"


def _link(root, path):
    relative = path.relative_to(root).as_posix()
    return f"[{_code(relative)}](../../{quote(relative)})"


def _table(*columns, rows):
    return "\n".join(
        "| " + " | ".join(row) + " |"
        for row in [columns, ["---"] * len(columns), *rows]
    )


def _read_python(path):
    return ast.parse(path.read_text(encoding="utf-8-sig"), filename=str(path))


def _modules(root):
    rows = []
    for path in [*root.glob("tanze.py"), *sorted((root / "callchain").rglob("*.py"))]:
        doc = ast.get_docstring(_read_python(path))
        summary = doc.splitlines()[0].replace("|", "\\|") if doc else "—"
        rows.append((_link(root, path), summary))
    return _table("模块", "模块说明", rows=rows)


def _tests(root):
    rows = []
    for path in sorted((root / "tests").glob("test_*.py")):
        classes = (node for node in _read_python(path).body if isinstance(node, ast.ClassDef))
        count = sum(
            isinstance(method, (ast.FunctionDef, ast.AsyncFunctionDef)) and method.name.startswith("test")
            for cls in classes
            for method in cls.body
        )
        rows.append((_link(root, path), str(count)))
    return _table("测试文件", "测试方法定义数", rows=rows)


def _database_facts(db):
    tables = _table("表", "列（建表顺序）", rows=(
        (_code(name), "、".join(_code(col) for col, in db.execute(
            "SELECT name FROM pragma_table_info(?) ORDER BY cid", (name,)
        )))
        for name, in db.execute("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
        if not name.startswith("sqlite_")
    ))
    workers = _table("Worker", "处理器", "Profile", rows=(
        (_code(f"{kind}/{action}"), _code(handler) if handler.startswith("builtin:") else "外部脚本",
         _code(profile_id) if profile_id else "—")
        for kind, action, handler, profile_id in db.execute(
            "SELECT kind, action, handler, profile_id "
            "FROM workers LEFT JOIN worker_profiles USING (kind, action) ORDER BY kind, action"
        )
    ))
    pipelines = _table("管线模板", "初始任务（任务 ID → Worker）", rows=(
        (_code(name), "、".join(
            f"{_code(task['id'])} → {_code(task['kind'] + '/' + task['action'])}"
            for task in json.loads(tasks)
        ) or "—")
        for name, tasks in db.execute("SELECT name, tasks_json FROM pipelines ORDER BY name")
    ))
    profiles = _table("Profile", "Agent", "模型", "资源（装载顺序）", rows=(
        (_code(profile_id), _code(agent), _code(model), "、".join(
            f"{_code(kind)} {_code(name)}（{_code(resource_id)}）"
            for kind, name, resource_id in db.execute(
                "SELECT kind, name, resource_id FROM profile_resources "
                "JOIN resources ON resources.id = profile_resources.resource_id "
                "WHERE profile_id = ? ORDER BY position",
                (profile_id,),
            )
        ) or "—")
        for profile_id, agent, model in db.execute("SELECT id, agent, model FROM profiles ORDER BY id")
    ))
    return tables, workers, pipelines, profiles


def render_facts(root: Path) -> str:
    """Render stable Markdown relative to docs/harness/current.md."""
    # History and change detection remain usable if the application cannot import.
    from callchain.pipeline import init_workspace

    with TemporaryDirectory(prefix="callchain-harness-") as temp:
        workspace = init_workspace(Path(temp) / "workspace")
        with closing(sqlite3.connect(workspace["catalog"])) as db:
            tables, workers, pipelines, profiles = _database_facts(db)

    return "\n\n".join((
        "## 源码模块", _modules(root),
        "## 测试分布", "计数来自源码中的测试方法定义，实际执行结果以测试命令为准。", _tests(root),
        "## 默认 SQLite 表结构", tables,
        "## 预置 Worker 与管线", workers, pipelines,
        "## 默认 OpenCode 配置与资源绑定", profiles,
    )) + "\n"

