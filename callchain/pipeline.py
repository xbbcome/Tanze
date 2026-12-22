"""Durable local scheduling for DAG and Agent Workers."""

import contextlib
import hashlib
import json
import os
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from . import catalog, riskmarks, workflow
from .builtins import worker_env


_ROOT = Path(__file__).resolve().parent.parent
_DB = riskmarks.WORKSPACE_DB
_MAX_RESPONSE = 8 * 1024 * 1024
_SCHEMA = """
CREATE TABLE IF NOT EXISTS run (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    config TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    state TEXT NOT NULL,
    stop_requested INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS tasks (
    id TEXT PRIMARY KEY,
    definition TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT 'dynamic',
    state TEXT NOT NULL DEFAULT 'queued',
    attempt INTEGER NOT NULL DEFAULT 0,
    failures INTEGER NOT NULL DEFAULT 0,
    available REAL NOT NULL DEFAULT 0,
    result TEXT,
    error TEXT
);
CREATE TABLE IF NOT EXISTS attempts (
    task_id TEXT NOT NULL,
    number INTEGER NOT NULL,
    started REAL NOT NULL,
    ended REAL,
    state TEXT NOT NULL,
    error TEXT,
    PRIMARY KEY (task_id, number)
);
CREATE TABLE IF NOT EXISTS run_catalog (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    path TEXT,
    name TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS attempt_definitions (
    task_id TEXT NOT NULL,
    number INTEGER NOT NULL,
    definition TEXT NOT NULL,
    handler TEXT NOT NULL,
    profile_id TEXT,
    profile_hash TEXT,
    PRIMARY KEY (task_id, number),
    FOREIGN KEY (task_id, number) REFERENCES attempts(task_id, number)
);
CREATE TABLE IF NOT EXISTS files (
    task_id TEXT NOT NULL,
    number INTEGER NOT NULL,
    path TEXT NOT NULL,
    PRIMARY KEY (task_id, number, path),
    FOREIGN KEY (task_id, number) REFERENCES attempts(task_id, number)
);
""" + riskmarks.DDL


def _json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


@contextlib.contextmanager
def _run_lock(out):
    with (out / "pipeline.lock").open("a+b") as lock:
        try:
            if os.name == "nt":
                import msvcrt
                lock.seek(0)
                msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as error:
            raise ValueError(f"another scheduler owns {out}") from error
        yield


_WORKSPACE_COLUMNS = {
    "run": {"id", "config", "fingerprint", "state", "stop_requested"},
    "tasks": {"id", "definition", "source", "state", "attempt", "failures", "available", "result", "error"},
    "attempts": {"task_id", "number", "started", "ended", "state", "error"},
    "run_catalog": {"id", "path", "name"},
    "attempt_definitions": {"task_id", "number", "definition", "handler", "profile_id", "profile_hash"},
    "files": {"task_id", "number", "path"},
    **riskmarks.COLUMNS,
}


@contextlib.contextmanager
def _database(out, create=False):
    path = out / _DB
    fresh = create and not path.exists()
    db = catalog.connect(path, workspace=True, create=fresh)
    db.row_factory = sqlite3.Row
    try:
        if fresh:
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript("BEGIN IMMEDIATE;\n" + _SCHEMA)
            with db:
                catalog.init_catalog(db)
        else:
            for table, required in _WORKSPACE_COLUMNS.items():
                columns = {row[1] for row in db.execute(f"PRAGMA table_info({table})")}
                if columns != required:
                    raise ValueError(f"incomplete workspace database: {path}")
            catalog.check_catalog_schema(db)
        yield db
    finally:
        db.close()


@contextlib.contextmanager
def _transaction(db):
    db.execute("BEGIN IMMEDIATE")
    try:
        yield
        db.commit()
    except BaseException:
        db.rollback()
        raise


def _run(db):
    row = db.execute("SELECT * FROM run").fetchone()
    if row is None:
        raise ValueError("run has not been initialized")
    return row


def _snapshot(db, out):
    run = _run(db)
    tasks = []
    for row in db.execute("SELECT * FROM tasks ORDER BY rowid"):
        definition = json.loads(row["definition"])
        tasks.append({
            "id": row["id"], "kind": definition["kind"], "action": definition["action"],
            "state": row["state"], "attempt": row["attempt"], "error": row["error"],
        })
    attempts = [dict(row) for row in db.execute("SELECT * FROM attempts ORDER BY started")]
    snapshot = {"state": run["state"], "tasks": tasks, "attempts": attempts}
    workflow.reports(snapshot, json.loads(run["config"]), out)
    return snapshot


def status(out):
    with _database(out) as db:
        db.execute("BEGIN")
        return _snapshot(db, out)


def request_stop(out):
    with _database(out) as db, _transaction(db):
        db.execute("UPDATE run SET stop_requested=1 WHERE state='running'")
        return {"state": _run(db)["state"], "stop_requested": bool(_run(db)["stop_requested"])}


class _WorkerError(ValueError):
    """A diagnostic safe to persist without inspecting external error text."""


def _registered_handler(task, snapshot):
    try:
        return snapshot.handlers[task["kind"], task["action"]]
    except KeyError:
        raise _WorkerError("unknown worker handler") from None


def _resolve(task, snapshot):
    return _registered_handler(task, snapshot), snapshot.resolve(task)


def _validate_artifact_slots(db, snapshot, added=()):
    rows = db.execute("""
        SELECT tasks.definition, tasks.state, attempt_definitions.handler
        FROM tasks LEFT JOIN attempt_definitions
          ON tasks.id=attempt_definitions.task_id AND tasks.attempt=attempt_definitions.number
    """)
    tasks = []
    for row in rows:
        task = json.loads(row["definition"])
        handler = row["handler"] if row["state"] == "succeeded" else _registered_handler(task, snapshot)
        tasks.append((task, handler))
    tasks.extend((task, _registered_handler(task, snapshot)) for task in added)
    workflow.validate_artifact_slots(tasks)


def _dispatch(db, definitions, snapshot):
    if not definitions:
        return
    existing = {
        row["id"]: json.loads(row["definition"])
        for row in db.execute("SELECT id, definition FROM tasks")
    }
    added = {}
    for definition in definitions:
        task = catalog.validate_task(definition)
        task_id = task["id"]
        if task_id in existing and _json(task) != _json(existing[task_id]):
            raise _WorkerError("dispatch conflict")
        if task_id not in existing:
            _resolve(task, snapshot)
            existing[task_id] = added[task_id] = task
    catalog.validate_graph(list(existing.values()))
    _validate_artifact_slots(db, snapshot, added.values())
    db.executemany(
        "INSERT INTO tasks(id, definition) VALUES (?, ?)",
        [(task_id, _json(task)) for task_id, task in added.items()],
    )


def _attempt_key(out, task_id, attempt):
    identity = _json([os.path.normcase(str(out)), task_id, attempt])
    return hashlib.sha256(identity.encode("ascii")).hexdigest()


def _attempt_log(out, task_id, attempt):
    return Path(".attempts") / f"{_attempt_key(out, task_id, attempt)}.stderr.log"


def _wait_for_cleanup(pending):
    deadline = time.monotonic() + 15
    while pending():
        if time.monotonic() >= deadline:
            raise OSError("previous worker tree has not finished shutting down")
        time.sleep(0.05)


def _job_api():
    import ctypes
    from ctypes import wintypes

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
    kernel.CreateJobObjectW.restype = wintypes.HANDLE
    kernel.OpenJobObjectW.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.LPCWSTR]
    kernel.OpenJobObjectW.restype = wintypes.HANDLE
    kernel.SetInformationJobObject.argtypes = [
        wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD,
    ]
    kernel.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    kernel.QueryInformationJobObject.argtypes = [
        wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    kernel.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    return kernel


def _close_job(kernel, job):
    import ctypes
    from ctypes import wintypes

    class Accounting(ctypes.Structure):
        _fields_ = [
            ("times", ctypes.c_int64 * 4), ("page_faults", wintypes.DWORD),
            ("total_processes", wintypes.DWORD), ("active_processes", wintypes.DWORD),
            ("terminated_processes", wintypes.DWORD),
        ]

    def pending():
        data = Accounting()
        if not kernel.QueryInformationJobObject(job, 1, ctypes.byref(data), ctypes.sizeof(data), None):
            raise ctypes.WinError(ctypes.get_last_error())
        return data.active_processes > 0

    try:
        if pending() and not kernel.TerminateJobObject(job, 1):
            raise ctypes.WinError(ctypes.get_last_error())
        _wait_for_cleanup(pending)
    finally:
        kernel.CloseHandle(job)


def _windows_job(process, name):
    """Attach a worker before dispatching its request and contain its full process tree."""
    import ctypes
    from ctypes import wintypes

    class BasicLimits(ctypes.Structure):
        _fields_ = [
            ("process_time", ctypes.c_int64), ("job_time", ctypes.c_int64),
            ("flags", wintypes.DWORD), ("min_working_set", ctypes.c_size_t),
            ("max_working_set", ctypes.c_size_t), ("active_process_limit", wintypes.DWORD),
            ("affinity", ctypes.c_size_t), ("priority", wintypes.DWORD),
            ("scheduling", wintypes.DWORD),
        ]

    class ExtendedLimits(ctypes.Structure):
        _fields_ = [
            ("basic", BasicLimits), ("io", ctypes.c_uint64 * 6),
            ("process_memory", ctypes.c_size_t), ("job_memory", ctypes.c_size_t),
            ("peak_process_memory", ctypes.c_size_t), ("peak_job_memory", ctypes.c_size_t),
        ]

    kernel = _job_api()
    job = kernel.CreateJobObjectW(None, name)
    last_error = ctypes.get_last_error()
    if not job:
        raise ctypes.WinError(last_error)
    if last_error == 183:  # ERROR_ALREADY_EXISTS
        kernel.CloseHandle(job)
        raise OSError("worker job name is already in use")
    limits = ExtendedLimits()
    limits.basic.flags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    try:
        if not kernel.SetInformationJobObject(job, 9, ctypes.byref(limits), ctypes.sizeof(limits)):
            raise ctypes.WinError(ctypes.get_last_error())
        if not kernel.AssignProcessToJobObject(job, wintypes.HANDLE(int(process._handle))):
            raise ctypes.WinError(ctypes.get_last_error())
    except BaseException:
        kernel.CloseHandle(job)
        raise
    return lambda: _close_job(kernel, job)


def _recover_children(db, out):
    for row in db.execute("SELECT task_id, number FROM attempts WHERE state='running'"):
        key = _attempt_key(out, row["task_id"], row["number"])
        if os.name == "nt":
            import ctypes

            kernel = _job_api()
            ctypes.set_last_error(0)
            # QUERY | TERMINATE. The previous scheduler's run lock is already free.
            job = kernel.OpenJobObjectW(0x000C, False, f"Local\\callchain-{key}")
            if job:
                _close_job(kernel, job)
            elif (error := ctypes.get_last_error()) != 2:  # ERROR_FILE_NOT_FOUND
                raise ctypes.WinError(error)
        else:
            import fcntl

            path = out / ".attempts" / key
            if not path.exists():
                continue
            with path.open("rb") as lock:
                def pending():
                    try:
                        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    except BlockingIOError:
                        return True
                    return False

                _wait_for_cleanup(pending)


class _Child:
    def __init__(self, task, attempt, handler, profile, config):
        self.task = task
        self.attempt = attempt
        self.started = time.monotonic()
        self.files = contextlib.ExitStack()
        self.process = None
        self.close_job = None
        try:
            self.stdout = self.files.enter_context(tempfile.TemporaryFile())
            out = Path(config["out"])
            key = _attempt_key(out, task["id"], attempt)
            directory = out / ".attempts"
            directory.mkdir(exist_ok=True)
            stderr = self.files.enter_context((out / _attempt_log(out, task["id"], attempt)).open("xb"))
            options = {}
            if os.name != "nt":
                import fcntl

                lock = self.files.enter_context((directory / key).open("a+b"))
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                options["pass_fds"] = (lock.fileno(),)
            self.process = subprocess.Popen(
                [sys.executable, "-m", "callchain.worker"], cwd=_ROOT,
                stdin=subprocess.PIPE, stdout=self.stdout, stderr=stderr,
                env=worker_env(handler, profile, task["payload"]), **options,
                start_new_session=os.name != "nt",
                creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0,
            )
            self.files.callback(self.process.stdin.close)
            if os.name == "nt":
                self.close_job = _windows_job(self.process, f"Local\\callchain-{key}")
            request = {**task, "attempt": attempt, "handler": handler, "config": config}
            del request["deps"]
            if profile is not None:
                request["profile"] = profile
            message = json.dumps(request, separators=(",", ":"), allow_nan=False)
            self.process.stdin.write((message + "\n").encode("utf-8"))
            self.process.stdin.flush()
        except BaseException:
            self.close()
            raise

    def response(self):
        if self.process.returncode:
            raise _WorkerError(f"worker exited {self.process.returncode}")
        self.stdout.seek(0)
        output = self.stdout.read(_MAX_RESPONSE + 1)
        if len(output) > _MAX_RESPONSE:
            raise _WorkerError("worker response exceeds 8 MiB")
        response = json.loads(output.decode("utf-8"))
        if (not isinstance(response, dict) or not isinstance(response.get("result"), dict)
                or not isinstance(response.get("spawn"), list)):
            raise _WorkerError("invalid worker response")
        if response["spawn"] and self.task["kind"] != "dag":
            raise _WorkerError("agent worker cannot dispatch tasks")
        return response

    def close(self):
        try:
            if self.process is None:
                return
            if self.close_job is not None:
                close_job, self.close_job = self.close_job, None
                close_job()
            elif os.name == "nt":
                if self.process.poll() is None:
                    self.process.kill()
            else:
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(self.process.pid, signal.SIGKILL)
            self.process.wait()
        finally:
            self.files.close()


def _start(db, task, handler, profile):
    with _transaction(db):
        if _run(db)["stop_requested"]:
            return None
        db.execute("UPDATE tasks SET state='running', attempt=attempt+1 WHERE id=?", (task["id"],))
        number = db.execute("SELECT attempt FROM tasks WHERE id=?", (task["id"],)).fetchone()[0]
        db.execute("INSERT INTO attempts VALUES (?, ?, ?, NULL, 'running', NULL)",
                   (task["id"], number, time.time()))
        db.execute("INSERT INTO attempt_definitions VALUES (?, ?, ?, ?, ?, ?)",
                   (task["id"], number, _json(task), handler,
                    profile["id"] if profile else None, profile["digest"] if profile else None))
        return number


def _files(out, files):
    if not isinstance(files, list):
        raise _WorkerError("invalid worker files")
    paths = set()
    for value in files:
        if not isinstance(value, str) or not value.strip() or Path(value).anchor:
            raise _WorkerError("invalid worker files")
        try:
            path = (out / value).resolve()
            inside = path.is_relative_to(out) and path.is_file()
        except (OSError, RuntimeError, ValueError):
            raise _WorkerError("invalid worker files") from None
        if not inside:
            raise _WorkerError("invalid worker files")
        paths.add(path.relative_to(out).as_posix())
    return sorted(paths)


def _finish(db, task_id, number, config, snapshot, *, response=None, error=None):
    out = Path(config["out"])
    if error is None:
        try:
            with _transaction(db):
                if _run(db)["stop_requested"]:
                    return
                files = _files(out, response.get("files", []))
                _dispatch(db, response["spawn"], snapshot)
                db.execute("UPDATE tasks SET state='succeeded', result=?, error=NULL WHERE id=?",
                           (_json(response["result"]), task_id))
                db.execute("UPDATE attempts SET state='succeeded', ended=? WHERE task_id=? AND number=?",
                           (time.time(), task_id, number))
                db.executemany("INSERT INTO files VALUES (?, ?, ?)",
                               [(task_id, number, path) for path in files])
            return
        except _WorkerError as fault:
            error = str(fault)
        except workflow.ArtifactConflict:
            error = "artifact slot conflict"
        except catalog.GraphError as fault:
            error = f"dispatch {fault.category}"
        except (ValueError, RecursionError):
            error = "invalid worker response"
    error = f"{error}; stderr: {_attempt_log(out, task_id, number).as_posix()}"
    with _transaction(db):
        if _run(db)["stop_requested"]:
            return
        riskmarks.delete_attempt(db, task_id, number)
        failures = db.execute("SELECT failures FROM tasks WHERE id=?", (task_id,)).fetchone()[0] + 1
        final = failures >= config["attempts"]
        db.execute("UPDATE tasks SET state=?, failures=?, error=?, available=? WHERE id=?",
                   ("failed" if final else "queued", failures, error,
                    time.time() + min(2 ** min(failures - 1, 4), 10), task_id))
        db.execute("UPDATE attempts SET state='failed', ended=?, error=? WHERE task_id=? AND number=?",
                   (time.time(), error, task_id, number))


def _interrupt(db, state):
    with _transaction(db):
        riskmarks.delete_unfinished(db)
        db.execute("UPDATE attempts SET state='interrupted', ended=? WHERE state='running'", (time.time(),))
        db.execute("UPDATE tasks SET state='interrupted' WHERE state='running'")
        db.execute("UPDATE run SET state=?, stop_requested=0", (state,))


def _loop(db, config, snapshot):
    children = {}
    state = "stopped"
    try:
        while not _run(db)["stop_requested"]:
            for task_id, child in list(children.items()):
                error = None
                response = None
                if child.process.poll() is not None:
                    try:
                        response = child.response()
                    except _WorkerError as fault:
                        error = str(fault)
                    except (ValueError, OSError, RecursionError):
                        error = "invalid worker response"
                elif time.monotonic() - child.started >= config["timeout"]:
                    error = f"worker exceeded {config['timeout']} second timeout"
                else:
                    continue
                child.close()
                del children[task_id]
                _finish(db, task_id, child.attempt, config, snapshot, response=response, error=error)
            rows = list(db.execute("SELECT * FROM tasks ORDER BY rowid"))
            if _run(db)["stop_requested"]:
                break
            if any(row["state"] == "failed" for row in rows):
                state = "failed"
                break
            if all(row["state"] == "succeeded" for row in rows):
                state = "succeeded"
                break
            succeeded = {row["id"] for row in rows if row["state"] == "succeeded"}
            counts = {"dag": 0, "agent": 0}
            limits = {"dag": 1, "agent": config["agents"]}
            for child in children.values():
                counts[child.task["kind"]] += 1
            for row in rows:
                if row["state"] != "queued" or row["available"] > time.time():
                    continue
                task = json.loads(row["definition"])
                kind = task["kind"]
                if counts[kind] >= limits[kind] or not succeeded.issuperset(task["deps"]):
                    continue
                handler, profile = _resolve(task, snapshot)
                attempt = _start(db, task, handler, profile)
                if attempt is None:
                    break
                try:
                    child = _Child(task, attempt, handler, profile, config)
                except OSError:
                    _finish(db, task["id"], attempt, config, snapshot, error="worker launch failed")
                else:
                    children[task["id"]] = child
                    counts[kind] += 1
            time.sleep(0.1)
    except KeyboardInterrupt:
        pass
    finally:
        for child in children.values():
            child.close()
        _interrupt(db, state)


def init_workspace(out):
    out.mkdir(parents=True, exist_ok=True)
    with _run_lock(out):
        if not (out / _DB).exists() and any(path.name != "pipeline.lock" for path in out.iterdir()):
            raise ValueError(f"workspace directory is not empty: {out}")
        with _database(out, create=True):
            pass
    return {"workspace": str(out), "catalog": str(out / _DB)}


def _prepare(db, current, catalog_path, name, config):
    if current is None:
        path, name = catalog_path, name or catalog.DEFAULT_PIPELINE
        db.execute("INSERT INTO run_catalog VALUES (1, ?, ?)", (path, name))
    else:
        template = db.execute("SELECT path, name FROM run_catalog WHERE id=1").fetchone()
        if template is None:
            raise ValueError("workspace run is missing catalog configuration")
        path, stored_name = template
        if (catalog_path is not None and catalog_path != path) or (name is not None and name != stored_name):
            raise ValueError("run catalog changed; select a new workspace")
        name = stored_name
    snapshot = catalog.load_catalog(path if path is not None else db, name)
    catalog.reconcile(db, snapshot.tasks)
    pending = []
    for row in db.execute("SELECT definition FROM tasks WHERE state<>'succeeded'"):
        definition = json.loads(row["definition"])
        pending.append((*_resolve(definition, snapshot), definition["payload"]))
    _validate_artifact_slots(db, snapshot)
    workflow.validate_handlers(config, pending, snapshot.handlers)
    return snapshot


def execute(out, config=None, *, catalog_path=None, name=None):
    if not out.is_dir() or not (out / _DB).exists():
        raise ValueError(f"initialize workspace before running: {out}")
    with _run_lock(out), _database(out) as db:
        current = db.execute("SELECT * FROM run").fetchone()
        if current is not None:
            _recover_children(db, out)
            stored = json.loads(current["config"])
            if config is not None and config != stored:
                raise ValueError("run configuration changed; select a new workspace")
            config = stored
        if config is None:
            raise ValueError("run has not been initialized")
        if min(config["agents"], config["attempts"], config["timeout"]) < 1:
            raise ValueError("agents, attempts and timeout must be positive")
        workflow.validate_config(config)
        fingerprint = workflow.fingerprint(config)
        if current is not None and fingerprint != current["fingerprint"]:
            raise ValueError("source contents changed; select a new workspace")
        if catalog_path is not None:
            catalog_path = str(Path(catalog_path).resolve())
        with _transaction(db):
            snapshot = _prepare(db, current, catalog_path, name, config)
            if current is None:
                db.execute("INSERT INTO run VALUES (1, ?, ?, 'running', 0)", (_json(config), fingerprint))
            elif db.execute("SELECT 1 FROM tasks WHERE state<>'succeeded'").fetchone():
                riskmarks.delete_unfinished(db)
                db.execute("UPDATE attempts SET state='interrupted', ended=? WHERE state='running'",
                           (time.time(),))
                db.execute("""UPDATE tasks SET state='queued', available=0, failures=0
                              WHERE state IN ('running','interrupted','failed')""")
                db.execute("UPDATE run SET state='running', stop_requested=0")
        if _run(db)["state"] != "succeeded":
            _loop(db, config, snapshot)
        return _snapshot(db, out)
