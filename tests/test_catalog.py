import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from callchain.catalog import connect, init_catalog, load_catalog, reconcile, validate_graph


def task(task_id, deps=(), *, action="analyze", payload=None):
    return {
        "id": task_id, "kind": "dag", "action": action,
        "payload": {} if payload is None else payload, "deps": list(deps),
    }


class CatalogTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.catalog = Path(directory.name) / "catalog #1.sqlite3"
        self.script = self.catalog.with_name("entry.py")
        self.script.write_text("raise AssertionError('loading must not execute scripts')\n", encoding="utf-8")

    def test_initialization_preserves_edits_and_loads_custom_entry(self):
        init_catalog(self.catalog)
        default = load_catalog(self.catalog)
        self.assertEqual(default.tasks, [task("analyze")])
        self.assertEqual(set(default.handlers), {("dag", "analyze"), ("agent", "review"), ("agent", "summarize")})
        self.assertEqual(default.handlers["dag", "analyze"], "builtin:analyze")

        custom = [task("entry"), task("next", ["entry"])]
        with closing(sqlite3.connect(self.catalog)) as db, db:
            db.execute("UPDATE workers SET handler=? WHERE kind='dag' AND action='analyze'", (str(self.script),))
            db.execute("UPDATE pipelines SET tasks_json=? WHERE name='callchain'", (json.dumps(custom),))
            db.execute("INSERT INTO pipelines VALUES (?, ?)", ("single", json.dumps(custom[:1])))
        init_catalog(self.catalog)
        self.assertEqual(load_catalog(self.catalog).tasks, custom)
        snapshot = load_catalog(self.catalog, "single")
        self.assertEqual(snapshot.tasks, custom[:1])
        self.assertEqual(snapshot.handlers["dag", "analyze"], str(self.script))

    def test_existing_connection_can_initialize_and_load_in_its_transaction(self):
        with closing(sqlite3.connect(":memory:")) as db:
            db.execute("CREATE TABLE run(id INTEGER PRIMARY KEY)")
            db.execute("BEGIN")
            init_catalog(db)
            self.assertTrue(db.in_transaction)
            self.assertEqual(load_catalog(db).tasks, [task("analyze")])
            db.rollback()
            self.assertEqual(db.execute("SELECT name FROM sqlite_master").fetchall(), [("run",)])

    def test_reinitialization_preserves_deleted_entries(self):
        init_catalog(self.catalog)
        with closing(sqlite3.connect(self.catalog)) as db:
            with db:
                db.execute("DELETE FROM workers WHERE action='analyze'")
                db.execute("DELETE FROM pipelines WHERE name='callchain'")
            init_catalog(db)
            self.assertEqual(db.execute("SELECT * FROM workers WHERE action='analyze'").fetchall(), [])
            self.assertEqual(db.execute("SELECT * FROM pipelines").fetchall(), [])

    def test_pipeline_and_handlers_read_from_one_snapshot(self):
        init_catalog(self.catalog)
        with closing(sqlite3.connect(self.catalog)) as reader, closing(sqlite3.connect(self.catalog)) as writer:
            reader.execute("PRAGMA journal_mode=WAL")

            def edit_before_worker_query(statement):
                if statement == "SELECT kind, action, handler FROM workers":
                    with writer:
                        writer.execute("UPDATE workers SET handler=? WHERE kind='dag' AND action='analyze'",
                                       (str(self.script),))
                        writer.execute("UPDATE pipelines SET tasks_json=? WHERE name='callchain'",
                                       (json.dumps([task("new")]),))
                        writer.execute("UPDATE profiles SET model='provider/changed' WHERE id='review'")

            reader.set_trace_callback(edit_before_worker_query)
            snapshot = load_catalog(reader)
            self.assertEqual(snapshot.tasks, [task("analyze")])
            self.assertEqual(snapshot.handlers["dag", "analyze"], "builtin:analyze")
            self.assertEqual(snapshot.profiles["agent", "review"]["model"], "deepseek/deepseek-flash")
        updated = load_catalog(self.catalog)
        self.assertEqual(updated.tasks, [task("new")])
        self.assertEqual(updated.handlers["dag", "analyze"], str(self.script))
        self.assertEqual(updated.profiles["agent", "review"]["model"], "provider/changed")

    def test_typed_headers_and_rejection_before_sqlite_connect(self):
        init_catalog(self.catalog)
        workspace = self.catalog.with_name("workspace.sqlite3")
        with closing(connect(workspace, workspace=True, create=True)):
            pass
        catalog_id = self.catalog.read_bytes()[68:72]
        workspace_id = workspace.read_bytes()[68:72]
        self.assertNotEqual(catalog_id, workspace_id)
        self.assertNotEqual(catalog_id, bytes(4))
        self.assertNotEqual(workspace_id, bytes(4))
        invalid = self.catalog.with_name("legacy.sqlite3")
        with closing(sqlite3.connect(invalid)) as db:
            db.execute("CREATE TABLE run(id INTEGER PRIMARY KEY)")
        truncated = self.catalog.with_name("short.sqlite3")
        truncated.write_bytes(self.catalog.read_bytes()[:100])
        for path in (workspace, invalid, truncated):
            with self.subTest(path=path), patch("callchain.catalog.sqlite3.connect") as sqlite_connect:
                before = path.read_bytes()
                with self.assertRaises(ValueError):
                    init_catalog(path)
                with self.assertRaises(ValueError):
                    load_catalog(path)
                sqlite_connect.assert_not_called()
                self.assertEqual(path.read_bytes(), before)

    def test_existing_incomplete_catalog_is_not_reseeded(self):
        init_catalog(self.catalog)
        with closing(sqlite3.connect(self.catalog)) as db, db:
            db.execute("DROP TABLE profile_resources")
        with self.assertRaisesRegex(ValueError, "incomplete"):
            init_catalog(self.catalog)

    def test_whole_page_truncation_is_rejected_before_sqlite_connect(self):
        init_catalog(self.catalog)
        workspace = self.catalog.with_name("workspace.sqlite3")
        with closing(connect(workspace, workspace=True, create=True)) as db:
            db.execute("PRAGMA journal_mode=WAL")
            init_catalog(db)
            with closing(connect(workspace, workspace=True)) as reader:
                self.assertEqual(load_catalog(reader).tasks, [task("analyze")])
        for path, is_workspace in ((self.catalog, False), (workspace, True)):
            healthy = path.read_bytes()
            page_size = int.from_bytes(healthy[16:18], "big")
            self.assertGreater(len(healthy), page_size)
            damaged = healthy[:-page_size]
            path.write_bytes(damaged)
            with self.subTest(path=path), patch("callchain.catalog.sqlite3.connect") as sqlite_connect:
                with self.assertRaisesRegex(ValueError, "database header"):
                    connect(path, workspace=is_workspace)
                sqlite_connect.assert_not_called()
                self.assertEqual(path.read_bytes(), damaged)

    def test_missing_catalog_never_creates_database(self):
        with self.assertRaisesRegex(ValueError, "catalog"):
            load_catalog(self.catalog)
        self.assertFalse(self.catalog.exists())

    def test_invalid_catalog_entries(self):
        init_catalog(self.catalog)
        with self.assertRaisesRegex(ValueError, "pipeline"):
            load_catalog(self.catalog, "unknown")
        with closing(sqlite3.connect(self.catalog)) as db:
            for handler in ("builtin:missing", "relative.py", str(self.script.with_name("missing.py"))):
                with self.subTest(handler=handler):
                    with db:
                        db.execute("UPDATE workers SET handler=? WHERE kind='dag' AND action='analyze'", (handler,))
                    with self.assertRaisesRegex(ValueError, "handler"):
                        load_catalog(self.catalog)
            with db:
                db.execute("DELETE FROM workers WHERE kind='dag' AND action='analyze'")
            with self.assertRaisesRegex(ValueError, "handler"):
                load_catalog(self.catalog)

    def test_builtin_aliases_must_match_their_worker_kind(self):
        init_catalog(self.catalog)
        with closing(sqlite3.connect(self.catalog)) as db:
            with db:
                db.execute("INSERT INTO workers VALUES ('dag', 'custom-analyze', 'builtin:analyze')")
            self.assertEqual(load_catalog(self.catalog).handlers["dag", "custom-analyze"], "builtin:analyze")
            with db:
                db.execute("INSERT INTO workers VALUES ('agent', 'custom-analyze', 'builtin:analyze')")
            with self.assertRaisesRegex(ValueError, "handler"):
                load_catalog(self.catalog)
            with db:
                db.execute("DELETE FROM workers WHERE action='custom-analyze'")
            for handler in ("builtin:graph", "builtin:screen", "builtin:fanout", "builtin:merge"):
                with self.subTest(handler=handler):
                    with db:
                        db.execute("INSERT INTO workers VALUES ('dag', ?, ?)",
                                   (f"custom-{handler.removeprefix('builtin:')}", handler))
                    with self.assertRaisesRegex(ValueError, "handler"):
                        load_catalog(self.catalog)
                    with db:
                        db.execute("DELETE FROM workers WHERE handler=?", (handler,))

    def test_invalid_graphs(self):
        cases = [
            ([task("t"), task("t")], "duplicate"),
            ([task("t", ["missing"])], "unknown dependency"),
            ([task("t", ["u"]), task("u", ["t"])], "cycle"),
            ([task("t", payload=[])], "payload"),
            ([task("t", [" "])], "deps"),
            ({"t": task("t")}, "array"),
        ]
        for tasks, error in cases:
            with self.subTest(error=error), self.assertRaisesRegex(ValueError, error):
                validate_graph(tasks)


class ReconcileTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.execute("""
            CREATE TABLE tasks (
                id TEXT PRIMARY KEY, definition TEXT NOT NULL,
                state TEXT NOT NULL DEFAULT 'queued', attempt INTEGER NOT NULL DEFAULT 0,
                result TEXT, source TEXT NOT NULL DEFAULT 'dynamic'
            )
        """)

    def merge(self, tasks):
        with self.db:
            self.db.execute("BEGIN")
            reconcile(self.db, tasks)

    def snapshot(self):
        return self.db.execute("SELECT * FROM tasks ORDER BY id").fetchall()

    def test_reconcile_preserves_completed_and_dynamic_tasks(self):
        completed = task("first")
        self.merge([completed, task("pending", ["first"])])
        dynamic = task("dynamic", ["first"])
        with self.db:
            self.db.execute("UPDATE tasks SET state='succeeded', attempt=2, result='{}' WHERE id='first'")
            self.db.execute("INSERT INTO tasks(id, definition) VALUES (?, ?)",
                            (dynamic["id"], json.dumps(dynamic)))
        changed = task("pending", payload={"revision": 2})
        new = task("new", ["pending"])
        self.merge([changed, new])
        rows = {row[0]: (json.loads(row[1]), *row[2:]) for row in self.snapshot()}
        self.assertEqual(rows["first"], (completed, "succeeded", 2, "{}", "static"))
        self.assertEqual(rows["dynamic"], (dynamic, "queued", 0, None, "dynamic"))
        self.assertEqual(rows["pending"], (changed, "queued", 0, None, "static"))
        self.assertEqual(rows["new"], (new, "queued", 0, None, "static"))

    def test_conflicts_leave_tasks_unchanged(self):
        self.merge([task("pending"), task("first", ["pending"])])
        with self.db:
            self.db.execute("UPDATE tasks SET state='succeeded' WHERE id='first'")
            self.db.execute("INSERT INTO tasks(id, definition) VALUES (?, ?)",
                            ("dynamic", json.dumps(task("dynamic"))))
        before = self.snapshot()
        for tasks, error in [
            ([task("first")], "remove"),
            ([task("pending", payload={"changed": True}), task("dynamic")], "dynamic"),
            ([task("pending", ["first"]), task("first")], "cycle"),
        ]:
            with self.subTest(error=error), self.assertRaisesRegex(ValueError, error):
                self.merge(tasks)
            self.assertEqual(self.snapshot(), before)

    def test_write_failure_rolls_back_inside_callers_transaction(self):
        self.merge([task("existing")])
        self.db.execute("""
            CREATE TRIGGER reject_update BEFORE UPDATE OF definition ON tasks
            BEGIN SELECT RAISE(ABORT, 'reject definition update'); END
        """)
        before = self.snapshot()
        with self.db:
            self.db.execute("BEGIN")
            with self.assertRaisesRegex(sqlite3.IntegrityError, "reject definition update"):
                reconcile(self.db, [task("existing", payload={"changed": True}), task("new")])
            self.assertTrue(self.db.in_transaction)
        self.assertEqual(self.snapshot(), before)


if __name__ == "__main__":
    unittest.main()
