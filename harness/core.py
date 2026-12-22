"""Keep a verified, append-only history and a rebuildable Agent reading view."""

from contextlib import closing, contextmanager
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
from tempfile import NamedTemporaryFile
from urllib.parse import unquote

from .facts import render_facts


CURRENT = "docs/harness/current.md"
HISTORY = "docs/harness/history.jsonl"
DECISIONS = "docs/harness/decisions/"
KNOWLEDGE = {"README.md", "docs/architecture.md", "docs/harness/knowledge.md"}
REQUIRED = {*KNOWLEDGE, "AGENTS.md", "docs/harness/README.md"}
SKIP = {".git", ".omx", ".omc", ".tools", ".runs", ".venv", "venv", ".idea", ".vscode",
        "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", "node_modules"}
GENERATED = {CURRENT, HISTORY}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def inputs(root):
    """Hash repository inputs, including dot-directories used by OpenCode."""
    paths = []
    def fail(error):
        raise error

    for folder, dirs, names in root.walk(on_error=fail):
        dirs[:] = [d for d in dirs if d not in SKIP]
        paths.extend(folder / name for name in names)
    files = {}
    for path in paths:
        rel = path.relative_to(root)
        name = rel.as_posix()
        if (name in GENERATED or path.name.startswith(".env") or path.name in {".coverage", ".DS_Store"}
                or path.suffix in {".pyc", ".pyo", ".sqlite3", ".db", ".log"}):
            continue
        if path.is_symlink() or not path.resolve().is_relative_to(root):
            raise ValueError(f"不跟踪外部路径或符号链接 {name}")
        data = path.read_bytes()
        if b"\0" not in data:
            data = data.replace(b"\r\n", b"\n")
        files[name] = digest(data)
    if missing := REQUIRED - files.keys():
        raise ValueError(f"缺少开发文档 {sorted(missing)}")
    return files


def encode(event):
    return json.dumps(event, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def read_history(root):
    """Replay per-file deltas. Each checksum covers the previous record as well."""
    events, files = [], {}
    head = ""
    data = (root / HISTORY).read_text(encoding="utf-8")
    for number, line in enumerate(data.removesuffix("\n").split("\n") if data else [], 1):
        try:
            event = json.loads(line)
            checksum = event.pop("hash")
            if event["previous"] != head or checksum != digest(encode(event).encode()):
                raise ValueError
            for path, value in event["changes"].items():
                if value is None:
                    del files[path]
                else:
                    files[path] = value
            head = checksum
            events.append(dict(event, hash=head))
        except (ValueError, AttributeError, KeyError, TypeError) as error:
            raise ValueError(f"history.jsonl 第 {number} 行损坏或顺序错误，请从可信副本恢复") from error
    return events, files


def active_decisions(root, files):
    active = {}
    for path in sorted(p for p in files if p.startswith(DECISIONS)):
        match = re.fullmatch(r"(\d{4})-[a-z0-9-]+\.md", Path(path).name)
        body = (root / path).read_text(encoding="utf-8")
        if not match or not body.startswith("# ") or not body.splitlines()[0][2:].strip():
            raise ValueError(f"决策需使用 NNNN-name.md 和一级标题 {path}")
        number = match[1]
        if number in active:
            raise ValueError(f"决策编号重复 {number}")
        for old in re.findall(r"^Supersedes:(.*)$", body, re.M):
            if old.strip() not in active:
                raise ValueError(f"{path} 引用了非生效的旧决策 {old.strip()}")
            del active[old.strip()]
        active[number] = (body.splitlines()[0][2:], path.removeprefix("docs/harness/"))
    return active


def check_links(root, path, text):
    for target in re.findall(r"\]\(([^)\s]+)\)", text):
        if target.startswith(("#", "https://", "http://", "mailto:")):
            continue
        dest = ((root / path).parent / unquote(target.split("#")[0])).resolve()
        if dest == root / CURRENT:
            continue  # May need to regenerate the view itself.
        if not dest.is_relative_to(root) or not dest.exists():
            raise ValueError(f"{path} 引用了无效路径 {target}")


def view(root, events, active):
    latest = events[-1]
    lines = [
        "# Tanze 探赜 · 开发快照", "",
        "由 `python -m harness refresh` 生成。先运行 `python -m harness status` 核对，再按任务读取"
        "[知识地图](knowledge.md) 和 [维护规范](README.md)。历史记录中的旧结论仅用于追溯。", "",
        f"验证时间 {latest['time']} · {latest['tests']} · 记录 {len(events)}", "",
        f"<!-- history {latest['hash']} -->", "",
        "## 生效的架构决策", "",
        *(f"- [{number} {title}]({path})" for number, (title, path) in active.items()), "",
        "## 最近变更", "",
        *(f"- {item['time'][:10]} · {item['summary']}（{item['why']}）" for item in events[-3:][::-1]),
        "", render_facts(root),
    ]
    return "\n".join(lines)


def run_tests(root):
    result = subprocess.run(
        [sys.executable, "-B", "-m", "unittest", "discover", "-s", "tests"],
        cwd=root, stderr=subprocess.PIPE, text=True, encoding="utf-8", errors="replace",
        env={**os.environ, "PYTHONIOENCODING": "utf-8"},
    )
    sys.stderr.write(result.stderr)
    counts = re.search(r"^Ran (\d+) tests? in ", result.stderr, re.M)
    if result.returncode or not counts or not int(counts[1]):
        raise ValueError("测试失败或未发现测试，未刷新")
    return f"unittest {counts[1]} 项通过" if "skipped=" not in result.stderr else f"unittest {counts[1]} 项，含跳过"


@contextmanager
def publish_lock(root):
    # SQLite releases this local writer lock even after forced process exit.
    folder = root / ".runs"
    folder.mkdir(exist_ok=True)
    with closing(sqlite3.connect(folder / "harness.lock.sqlite3", timeout=0)) as lock:
        lock.execute("BEGIN IMMEDIATE")
        yield


def replace(path, text):
    with NamedTemporaryFile(dir=path.parent, delete=False) as temp:
        staged = Path(temp.name)
        temp.write(text.encode("utf-8"))
    try:
        staged.replace(path)
    finally:
        staged.unlink(missing_ok=True)


def perform(root, command, *, summary="", why="", unchanged=""):
    events, previous = read_history(root)
    files = inputs(root)
    changes = {p: files.get(p) for p in sorted(previous.keys() | files.keys())
               if files.get(p) != previous.get(p)}
    for path, value in changes.items():
        mark = "D" if value is None else ("M" if path in previous else "A")
        print(f"{mark} {path}")
        if path.startswith(DECISIONS) and path in previous:
            raise ValueError(f"已归档决策不可改写 {path}，请新增决策并声明 Supersedes")
    if changes and command != "refresh":
        raise ValueError(f"{len(changes)} 个文件尚未刷新（含 {next(iter(changes))}）。更新知识后执行 python -m harness refresh --help")
    active = active_decisions(root, files)
    if not active:
        raise ValueError("至少需要一条有效架构决策")
    for path in REQUIRED | {"docs/harness/" + name for _, name in active.values()}:
        check_links(root, path, (root / path).read_text(encoding="utf-8"))
    current = root / CURRENT
    old_view = current.read_text(encoding="utf-8") if current.exists() else ""
    marker = re.search(r"<!-- history ([0-9a-f]{64}) -->", old_view)
    if marker and not any(item["hash"] == marker[1] for item in events):
        if read_history(root)[0] != events:
            raise ValueError("其他进程已更新历史，请重试")
        raise ValueError("history.jsonl 缺少快照引用的历史记录，请从可信副本恢复")
    if changes:
        if not summary.strip() or not why.strip():
            raise ValueError("请提供 --summary 和 --why 说明变更及原因")
        if not (KNOWLEDGE.intersection(changes) or any(p.startswith(DECISIONS) for p in changes)
                or unchanged.strip()):
            raise ValueError("请同步修改知识地图、架构或 README，或用 --unchanged 解释为什么知识仍然准确")
        event = dict(time=datetime.now(timezone.utc).isoformat(timespec="seconds"),
                     previous=events[-1]["hash"] if events else "", changes=changes,
                     summary=summary.strip(), why=why.strip(), unchanged=unchanged.strip(),
                     tests=run_tests(root))
        event["hash"] = digest(encode(event).encode())
        events.append(event)
    expected = view(root, events, active)
    check_links(root, CURRENT, expected)
    if command == "refresh":
        with publish_lock(root):
            before = events[:-1] if changes else events
            if inputs(root) != files or read_history(root)[0] != before:
                raise ValueError("验证期间输入或历史已变化，请重新刷新")
            if changes:
                replace(root / HISTORY, "".join(encode(item) + "\n" for item in events))
            if old_view != expected:
                replace(current, expected)
    elif old_view != expected:
        raise ValueError(f"{CURRENT} 与项目不一致，执行 python -m harness refresh 重建")
    print(f"已同步 {len(files)} 个文件 | {len(events)} 条历史 | {CURRENT}")
    if command == "verify":
        run_tests(root)
        if (inputs(root) != files or read_history(root)[0] != events
                or current.read_text(encoding="utf-8") != expected):
            raise ValueError("验证期间输入或历史已变化")
