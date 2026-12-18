"""SQLite templates for worker handlers and pipeline entry tasks."""

import json
import os
import sqlite3
from collections import defaultdict, deque
from contextlib import closing, contextmanager
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType

from . import profiles


DEFAULT_PIPELINE = "callchain"
CATALOG_APPLICATION_ID = 0x43434354
WORKSPACE_APPLICATION_ID = 0x43435753
_KINDS = ("dag", "agent")
_TABLE_COLUMNS = {"workers": "kind, action, handler", "pipelines": "name, tasks_json", **profiles.TABLE_COLUMNS}


@dataclass(frozen=True)
class CatalogSnapshot:
    tasks: list
    handlers: dict
    _profiles: MappingProxyType

    @property
    def profiles(self):
        return {key: json.loads(profile) for key, profile in self._profiles.items()}

    def resolve(self, task):
        key = task["kind"], task["action"]
        profile = self._profiles.get(key)
        if profile is None:
            return None
        profiles.reject_payload_overrides(task["payload"])
        return json.loads(profile)


class GraphError(ValueError):
    """A graph error with a category suitable for scheduler diagnostics."""

    def __init__(self, category):
        super().__init__(category)
        self.category = category


def _json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _check_header(path, application_id):
    with path.open("rb") as stream:
        header = stream.read(100)
        size = os.fstat(stream.fileno()).st_size
    page_size = int.from_bytes(header[16:18], "big")
    if page_size == 1:
        page_size = 65536
    # SQLite considers the stored page count valid only when these counters match.
    page_count = int.from_bytes(header[28:32], "big") if header[24:28] == header[92:96] else 0
    if (len(header) != 100 or header[:16] != b"SQLite format 3\x00"
            or int.from_bytes(header[68:72], "big") != application_id
            or page_size < 512 or page_size & (page_size - 1) or size % page_size
            or size < page_count * page_size):
        kind = "workspace" if application_id == WORKSPACE_APPLICATION_ID else "catalog"
        raise ValueError(f"invalid {kind} database header: {path}")


def _open(path, *, workspace, create, readonly=False):
    path = Path(path).resolve()
    application_id = WORKSPACE_APPLICATION_ID if workspace else CATALOG_APPLICATION_ID
    fresh = False
    try:
        _check_header(path, application_id)
    except FileNotFoundError as error:
        if not create:
            kind = "workspace" if workspace else "catalog"
            raise ValueError(f"{kind} database does not exist: {path}") from error
        try:
            with path.open("xb"):
                pass
            fresh = True
        except FileExistsError:
            _check_header(path, application_id)
    mode = "ro" if readonly else "rw"
    db = sqlite3.connect(f"{path.as_uri()}?mode={mode}", uri=True, isolation_level=None, timeout=10)
    try:
        if fresh:
            db.execute(f"PRAGMA application_id={application_id}")
    except BaseException:
        db.close()
        raise
    return db, fresh


def connect(path, *, workspace=False, create=False):
    """Open a typed SQLite database, verifying existing files before SQLite sees them."""
    return _open(path, workspace=workspace, create=create)[0]


def check_catalog_schema(db):
    try:
        tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not _TABLE_COLUMNS.keys() <= tables:
            raise ValueError("incomplete catalog database")
        for table, columns in _TABLE_COLUMNS.items():
            db.execute(f"SELECT {columns} FROM {table} LIMIT 0")
    except sqlite3.Error as error:
        raise ValueError("incomplete catalog database") from error


@contextmanager
def _savepoint(db):
    db.execute("SAVEPOINT catalog_operation")
    try:
        yield
        db.execute("RELEASE catalog_operation")
    except BaseException:
        db.execute("ROLLBACK TO catalog_operation")
        db.execute("RELEASE catalog_operation")
        raise


def init_catalog(path_or_db):
    """Create and seed the template tables, preserving existing tables and entries."""
    if not isinstance(path_or_db, sqlite3.Connection):
        db, fresh = _open(path_or_db, workspace=False, create=True)
        with closing(db):
            if fresh:
                init_catalog(db)
            else:
                check_catalog_schema(db)
        return

    from .builtins import DEFAULT_TASKS, HANDLERS

    db = path_or_db
    with _savepoint(db):
        tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if tables.intersection(_TABLE_COLUMNS):
            check_catalog_schema(db)
            return
        db.execute("""CREATE TABLE workers (
            kind TEXT NOT NULL, action TEXT NOT NULL, handler TEXT NOT NULL,
            PRIMARY KEY (kind, action)
        )""")
        db.executemany("INSERT INTO workers VALUES (?, ?, ?)", [
            (kind, action, handler) for (kind, action), handler in HANDLERS.items()
        ])
        db.execute("""CREATE TABLE pipelines (
            name TEXT PRIMARY KEY NOT NULL, tasks_json TEXT NOT NULL
        )""")
        db.execute("INSERT INTO pipelines VALUES (?, ?)", (DEFAULT_PIPELINE, _json(DEFAULT_TASKS)))
        profiles.seed_profiles(db)


def validate_task(value):
    """Check and normalize the task definition shared by templates and dispatch."""
    if not isinstance(value, dict) or set(value) != {"id", "kind", "action", "payload", "deps"}:
        raise ValueError("task requires id, kind, action, payload and deps")
    if any(not isinstance(value[key], str) or not value[key].strip() for key in ("id", "kind", "action")):
        raise ValueError("task id, kind and action must be nonempty strings")
    if value["kind"] not in _KINDS or not isinstance(value["payload"], dict):
        raise ValueError("task requires a known kind and object payload")
    try:
        _json(value["payload"])
    except (TypeError, ValueError, RecursionError) as error:
        raise ValueError("task payload must be a JSON object") from error
    deps = value["deps"]
    if not isinstance(deps, list) or any(not isinstance(dep, str) or not dep.strip() for dep in deps):
        raise ValueError("task deps must be a list of nonempty IDs")
    return {**value, "deps": sorted(set(deps))}


def _tasks_by_id(tasks):
    if not isinstance(tasks, list):
        raise ValueError("pipeline tasks must be a JSON array")
    indexed = {}
    for definition in tasks:
        task = validate_task(definition)
        if task["id"] in indexed:
            raise ValueError(f"duplicate task ID {task['id']!r}")
        indexed[task["id"]] = task
    return indexed


def validate_graph(tasks):
    """Validate task fields, ID uniqueness and the dependency graph."""
    _validate_dependencies(_tasks_by_id(tasks))


def _validate_dependencies(indexed):
    dependents = defaultdict(list)
    outstanding = {}
    ready = deque()
    for task_id, task in indexed.items():
        deps = task["deps"]
        outstanding[task_id] = len(deps)
        if not deps:
            ready.append(task_id)
        for dep in deps:
            if dep not in indexed:
                raise GraphError("unknown dependency")
            dependents[dep].append(task_id)

    completed = 0
    while ready:
        task_id = ready.popleft()
        completed += 1
        for next_id in dependents[task_id]:
            outstanding[next_id] -= 1
            if not outstanding[next_id]:
                ready.append(next_id)
    if completed != len(indexed):
        raise GraphError("dependency cycle")


def _validate_handler(kind, action, handler, builtin_handlers):
    if (kind not in _KINDS or not isinstance(action, str) or not action.strip()
            or not isinstance(handler, str)):
        raise ValueError("invalid catalog worker kind, action or handler")
    if (kind, handler) in builtin_handlers:
        return
    path = Path(handler)
    if path.is_absolute() and path.suffix.lower() == ".py" and path.is_file():
        return
    raise ValueError(f"unknown or missing handler for {kind}/{action}: {handler!r}")


def load_catalog(path_or_db, name=DEFAULT_PIPELINE):
    """Read and validate one pipeline and its worker registry from a consistent snapshot."""
    if not isinstance(path_or_db, sqlite3.Connection):
        db, _ = _open(path_or_db, workspace=False, create=False, readonly=True)
        with closing(db):
            return load_catalog(db, name)

    from .builtins import HANDLERS

    db = path_or_db
    try:
        with _savepoint(db):
            check_catalog_schema(db)
            row = db.execute("SELECT tasks_json FROM pipelines WHERE name=?", (name,)).fetchone()
            if row is None:
                raise ValueError(f"unknown pipeline {name!r}")
            handlers = {}
            builtin_handlers = {(kind, handler) for (kind, _), handler in HANDLERS.items()}
            for kind, action, handler in db.execute("SELECT kind, action, handler FROM workers"):
                _validate_handler(kind, action, handler, builtin_handlers)
                handlers[kind, action] = handler
            bindings = profiles.load_profiles(db, handlers)
    except sqlite3.Error as error:
        raise ValueError("cannot read catalog tables") from error
    try:
        tasks = json.loads(row[0])
    except (ValueError, TypeError, RecursionError) as error:
        raise ValueError(f"invalid tasks JSON for pipeline {name!r}") from error
    validate_graph(tasks)

    snapshot = CatalogSnapshot(tasks, handlers, MappingProxyType(bindings))
    for task in tasks:
        if (task["kind"], task["action"]) not in handlers:
            raise ValueError(f"missing handler for task {task['id']!r}")
        snapshot.resolve(task)
    return snapshot


def reconcile(db, tasks):
    """Merge validated template tasks into a run while preserving completed work."""
    incoming = _tasks_by_id(tasks)
    _validate_dependencies(incoming)
    with _savepoint(db):
        existing = {
            task_id: (definition, state, source)
            for task_id, definition, state, source in
            db.execute("SELECT id, definition, state, source FROM tasks")
        }
        merged = incoming.copy()
        for task_id, (definition, state, source) in existing.items():
            if source == "dynamic" and task_id in incoming:
                raise ValueError(f"template would overwrite dynamic task {task_id!r}")
            if source == "static" and state != "succeeded" and task_id not in incoming:
                raise ValueError(f"template would remove unfinished task {task_id!r}")
            if source == "dynamic" or state == "succeeded":
                merged[task_id] = json.loads(definition)
        validate_graph(list(merged.values()))
        db.executemany(
            "INSERT INTO tasks(id, definition, source) VALUES (?, ?, 'static')",
            [(task_id, _json(task)) for task_id, task in incoming.items() if task_id not in existing],
        )
        db.executemany(
            "UPDATE tasks SET definition=? WHERE id=? AND state<>'succeeded'",
            [(_json(task), task_id) for task_id, task in incoming.items() if task_id in existing],
        )
