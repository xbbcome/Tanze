import io
import json
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import closing, redirect_stderr
from unittest.mock import patch
from pathlib import Path


from callchain import workflow
from callchain.__main__ import main


_ROOT = Path(__file__).resolve().parent.parent


class RuntimeTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.out = self.root / "output"

    def cli(self, *arguments, code=0):
        result = subprocess.run(
            self.command(*arguments),
            cwd=_ROOT, text=True, capture_output=True, timeout=25,
        )
        self.assertEqual(result.returncode, code, result.stdout + result.stderr)
        return json.loads(result.stdout) if result.stdout else result.stderr

    def command(self, *arguments):
        return [sys.executable, "-m", "callchain", *map(str, arguments)]

    def test_tanze_entry_point_and_existing_workspace_command(self):
        command = [sys.executable, "-m", "tanze"]
        help_text = subprocess.check_output([*command, "--help"], cwd=_ROOT, encoding="utf-8")
        self.assertIn("python -m tanze", help_text)
        self.assertIn("Tanze", help_text)
        self.assertIn("探赜", help_text)
        self.assertIn("探赜索隐，钩深致远。", help_text)
        created = json.loads(subprocess.check_output([*command, "init", self.out], cwd=_ROOT))
        self.assertEqual(Path(created["workspace"]), self.out.resolve())
        with closing(sqlite3.connect(created["catalog"])) as db:
            self.assertEqual(db.execute("SELECT name FROM pipelines").fetchall(), [("callchain",)])
        self.assertIn("run has not been initialized", self.cli("status", self.out, code=1))

    def reap(self, process):
        if process.poll() is None:
            process.kill()
        process.communicate(timeout=15)

    def test_run_and_launch_require_explicit_init(self):
        external = self.root / "catalog.sqlite3"
        self.cli("catalog-init", external)
        for command in (
            ("launch", "--catalog", external, "--pipeline", "callchain", "--out", self.out),
            ("run", self.root, "--entry", "entry", "--language", "c", "--out", self.out),
            ("resume", self.out),
        ):
            with self.subTest(command=command):
                self.assertIn("workspace", self.cli(*command, code=1))
                self.assertFalse(self.out.exists())

    def test_legacy_dag_script_argument_is_rejected(self):
        self.assertIn("unrecognized arguments", self.cli(
            "run", self.root, "--entry", "entry", "--language", "c", "--out", self.out,
            "--dag-script", "worker.py", code=2,
        ))

    def test_default_analyze_requires_workflow_inputs_before_scheduling(self):
        self.cli("init", self.out)
        source = self.root / "source"
        source.mkdir()
        self.assertIn("source directory", self.cli(
            "launch", "--out", self.out, "--pipeline", "callchain", code=1,
        ))
        self.assertIn("--joern-home", self.cli(
            "run", source, "--out", self.out, "--entry", "entry", "--language", "c", code=1,
        ))
        self.assertIn("--opencode", self.cli(
            "run", source, "--out", self.out, "--entry", "entry", "--language", "c",
            "--joern-home", self.root, code=1,
        ))
        with closing(sqlite3.connect(self.out / "workspace.sqlite3")) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM attempts").fetchone()[0], 0)

    def test_opencode_preflight_follows_the_selected_analyze(self):
        main = ("builtin:analyze", None, {})
        merge = ("builtin:analyze", None, {"phase": "merge"})
        source = {"source": str(self.root)}
        joern = {**source, "joern_home": str(self.root)}
        complete = {**joern, "opencode": sys.executable}
        registered = {("agent", "review"): "builtin:review"}
        with self.subTest(case="main phase with every tool"):
            workflow.validate_handlers(complete, [main], registered)
        with self.subTest(case="main phase without a source"), self.assertRaisesRegex(ValueError, "source directory"):
            workflow.validate_handlers({}, [main], registered)
        with self.subTest(case="main phase without joern"), self.assertRaisesRegex(ValueError, "--joern-home"):
            workflow.validate_handlers(source, [main], registered)
        with self.subTest(case="main phase without opencode"), self.assertRaisesRegex(ValueError, "--opencode"):
            workflow.validate_handlers(joern, [main], registered)
        registered[("agent", "review")] = str(self.root / "custom_review.py")
        with self.subTest(case="main phase with an external review worker"):
            workflow.validate_handlers(joern, [main], registered)
        registered[("agent", "review")] = "builtin:review"
        with self.subTest(case="merge phase needs no tool"):
            workflow.validate_handlers({}, [merge], registered)
        with self.subTest(case="generic opencode worker"), self.assertRaisesRegex(ValueError, "--opencode"):
            workflow.validate_handlers({}, [("builtin:opencode", {"id": "generic"}, {})], registered)

    def test_analyze_phases_claim_one_slot_each(self):
        main = {"id": "analyze", "kind": "dag", "action": "analyze", "payload": {}, "deps": []}
        merge = {"id": "merge", "kind": "dag", "action": "analyze", "payload": {"phase": "merge"}, "deps": []}
        handler = "builtin:analyze"
        with self.subTest(case="main phase beside merge phase"):
            workflow.validate_artifact_slots([(main, handler), (merge, handler)])
        with self.subTest(case="two merge phases"), self.assertRaises(workflow.ArtifactConflict):
            workflow.validate_artifact_slots([(merge, handler), ({**merge, "id": "other-merge"}, handler)])
        with self.subTest(case="implicit beside explicit main phase"), self.assertRaises(workflow.ArtifactConflict):
            workflow.validate_artifact_slots([(main, handler), ({**main, "payload": {"phase": "analyze"}}, handler)])
        with self.subTest(case="unknown phase claims no slot"):
            workflow.validate_artifact_slots([
                ({**main, "id": "unknown", "payload": {"phase": "unknown"}}, handler), (main, handler), (merge, handler),
            ])

    def test_distinct_reviews_cannot_claim_the_same_artifact(self):
        self.cli("init", self.out)
        reviews = [
            {"id": f"review-{number}", "kind": "agent", "action": "review",
             "payload": {"index": 0, "role": "flow", "prompt": f"Task {number}"}, "deps": []}
            for number in range(2)
        ]
        with closing(sqlite3.connect(self.out / "workspace.sqlite3")) as db, db:
            db.execute("INSERT INTO pipelines VALUES ('duplicate', ?)", (json.dumps(reviews),))
        result = self.cli("launch", "--out", self.out, "--pipeline", "duplicate",
                          "--opencode", sys.executable, code=1)
        self.assertIn("artifact slot conflict", result)
        with closing(sqlite3.connect(self.out / "workspace.sqlite3")) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM tasks").fetchone()[0], 0)

    def test_resume_reserves_succeeded_artifact_using_recorded_handler(self):
        self.cli("init", self.out)
        (self.out / "graph.json").write_text(json.dumps({
            "entry": "entry", "entry_id": "entry", "edges": [], "shard_count": 0,
        }), encoding="utf-8")
        tasks = [{"id": "first", "kind": "dag", "action": "analyze", "payload": {"phase": "merge"}, "deps": []}]
        workspace = self.out / "workspace.sqlite3"
        with closing(sqlite3.connect(workspace)) as db, db:
            db.execute("INSERT INTO pipelines VALUES ('merge-only', ?)", (json.dumps(tasks),))
        result = self.cli("launch", "--out", self.out, "--pipeline", "merge-only")
        self.assertEqual(result["state"], "succeeded")
        report = self.out / "report.json"
        before = report.read_bytes()

        tasks.append({"id": "second", "kind": "dag", "action": "other-merge", "payload": {"phase": "merge"},
                      "deps": ["first"]})
        fixture = Path(__file__).with_name("pipeline_worker.py").resolve()
        with closing(sqlite3.connect(workspace)) as db, db:
            db.execute("UPDATE workers SET handler=? WHERE kind='dag' AND action='analyze'", (str(fixture),))
            db.execute("INSERT INTO workers VALUES ('dag', 'other-merge', 'builtin:analyze')")
            db.execute("UPDATE pipelines SET tasks_json=? WHERE name='merge-only'", (json.dumps(tasks),))

        self.assertIn("artifact slot conflict", self.cli("resume", self.out, code=1))
        self.assertEqual(self.cli("status", self.out), result)
        self.assertEqual(report.read_bytes(), before)

    def test_old_workspace_without_risk_mark_is_rejected(self):
        self.cli("init", self.out)
        workspace = self.out / "workspace.sqlite3"
        with closing(sqlite3.connect(workspace)) as db, db:
            db.execute("DROP TABLE risk_mark")
        before = {path.name: path.read_bytes() for path in self.out.iterdir()}

        def unchanged():
            self.assertEqual({path.name: path.read_bytes() for path in self.out.iterdir()}, before)

        for command in (
            ("init", self.out), ("status", self.out), ("stop", self.out), ("resume", self.out),
            ("launch", "--out", self.out, "--pipeline", "callchain"),
            ("run", self.root, "--out", self.out, "--entry", "e", "--language", "c"),
        ):
            with self.subTest(command=command):
                self.assertIn("incomplete workspace database", self.cli(*command, code=1))
                unchanged()
        self.cli("catalog-init", workspace, code=1)
        unchanged()

    def test_default_timeout_is_1800_seconds(self):
        tasks = [{"id": "merge", "kind": "dag", "action": "analyze", "payload": {"phase": "merge"}, "deps": []}]
        for name, arguments, timeout in (("default", (), 1800), ("explicit", ("--timeout", 5), 5)):
            with self.subTest(timeout=name):
                out = self.root / name
                self.cli("init", out)
                (out / "graph.json").write_text(json.dumps({
                    "entry": "entry", "entry_id": "entry", "edges": [], "shard_count": 0,
                }), encoding="utf-8")
                with closing(sqlite3.connect(out / "workspace.sqlite3")) as db, db:
                    db.execute("INSERT INTO pipelines VALUES ('merge-only', ?)", (json.dumps(tasks),))
                result = self.cli("launch", "--out", out, "--pipeline", "merge-only", *arguments)
                self.assertEqual(result["state"], "succeeded")
                with closing(sqlite3.connect(out / "workspace.sqlite3")) as db:
                    self.assertEqual(json.loads(db.execute("SELECT config FROM run").fetchone()[0])["timeout"],
                                     timeout)

    def test_invalid_workspace_headers_are_rejected_before_sqlite_connect(self):
        self.out.mkdir()
        path = self.out / "workspace.sqlite3"
        for contents in (b"SQLite format 3\x00", b"SQLite format 3\x00" + bytes(84)):
            path.write_bytes(contents)
            for command in (
                ("init", self.out), ("status", self.out), ("stop", self.out),
                ("resume", self.out), ("launch", "--out", self.out, "--pipeline", "callchain"),
                ("run", self.root, "--out", self.out, "--entry", "entry", "--language", "c"),
            ):
                with self.subTest(command=command, size=len(contents)), patch(
                    "sqlite3.connect", side_effect=AssertionError("invalid file reached SQLite")
                ), redirect_stderr(io.StringIO()):
                    self.assertEqual(main(list(map(str, command))), 1)
                    self.assertEqual(path.read_bytes(), contents)

    def test_database_types_cannot_be_interchanged(self):
        external = self.root / "catalog.sqlite3"
        self.cli("catalog-init", external)
        self.cli("init", self.out)
        workspace = self.out / "workspace.sqlite3"
        self.assertNotEqual(external.read_bytes()[68:72], workspace.read_bytes()[68:72])

        invalid = self.root / "invalid.sqlite3"
        invalid.write_bytes(workspace.read_bytes())
        real_connect = sqlite3.connect

        def connect(path, *args, **kwargs):
            self.assertNotIn(invalid.name, str(path))
            return real_connect(path, *args, **kwargs)

        for command in (
            ("catalog-init", invalid),
            ("launch", "--out", self.out, "--pipeline", "callchain", "--catalog", invalid),
        ):
            with self.subTest(command=command), patch("sqlite3.connect", side_effect=connect), redirect_stderr(
                io.StringIO()
            ):
                before = invalid.read_bytes()
                self.assertEqual(main(list(map(str, command))), 1)
                self.assertEqual(invalid.read_bytes(), before)

        workspace.write_bytes(external.read_bytes())
        with patch("sqlite3.connect", side_effect=AssertionError("catalog opened as workspace")), redirect_stderr(
            io.StringIO()
        ):
            self.assertEqual(main(["init", str(self.out)]), 1)
            self.assertEqual(workspace.read_bytes(), external.read_bytes())

    def test_stop_resume_reloads_pending_static_and_dynamic_workers(self):
        self.cli("init", self.out)
        external = self.root / "workers.sqlite3"
        self.cli("catalog-init", external)
        old = self.root / "old.py"
        old.write_text("""
import time
from pathlib import Path

def startup(request):
    pass

def run(request):
    if request["id"] == "start":
        child = {"id": "queued-child", "kind": "agent", "action": "child", "payload": {},
                 "deps": ["second"]}
        return {"result": {"version": "old"}, "spawn": [child]}
    (Path(request["config"]["out"]) / "active").touch()
    time.sleep(60)

def destroy(request):
    pass
""", encoding="utf-8")
        new = self.root / "new.py"
        new.write_text("""
def startup(request):
    pass

def run(request):
    spawn = []
    if request["id"] == "second":
        spawn = [{"id": "new-child", "kind": "agent", "action": "child", "payload": {},
                  "deps": ["second"]}]
    return {"result": {"version": "new", "payload": request["payload"]}, "spawn": spawn}

def destroy(request):
    pass
""", encoding="utf-8")
        tasks = [
            {"id": "start", "kind": "dag", "action": "custom", "payload": {}, "deps": []},
            {"id": "second", "kind": "dag", "action": "custom", "payload": {}, "deps": ["start"]},
        ]
        with closing(sqlite3.connect(external)) as db, db:
            db.executemany("INSERT INTO workers VALUES (?, ?, ?)",
                           [("dag", "custom", str(old)), ("agent", "child", str(old))])
            db.execute("INSERT INTO pipelines VALUES ('custom', ?)", (json.dumps(tasks),))
        process = subprocess.Popen(
            self.command("launch", "--catalog", external, "--pipeline", "custom", "--out", self.out),
            cwd=_ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        self.addCleanup(self.reap, process)
        marker = self.out / "active"
        deadline = time.monotonic() + 12
        while not marker.exists() and process.poll() is None and time.monotonic() < deadline:
            time.sleep(0.03)
        self.assertTrue(marker.exists(), process.poll())
        self.assertTrue(self.cli("stop", self.out)["stop_requested"])
        output, error = process.communicate(timeout=15)
        self.assertEqual(process.returncode, 130, (output, error))

        tasks[0]["payload"] = {"must_not_replace": True}
        tasks[1]["payload"] = {"updated": True}
        with closing(sqlite3.connect(external)) as db, db:
            db.execute("UPDATE pipelines SET tasks_json=? WHERE name='custom'", (json.dumps(tasks),))
            db.execute("UPDATE workers SET handler=? WHERE action='custom'", (str(new),))
            db.execute("DELETE FROM workers WHERE action='child'")
        failed = self.cli("resume", self.out, code=1)
        self.assertIn("unknown worker handler", failed)
        self.assertEqual(self.cli("status", self.out), json.loads(output))
        with closing(sqlite3.connect(self.out / "workspace.sqlite3")) as db:
            self.assertEqual(json.loads(db.execute(
                "SELECT definition FROM tasks WHERE id='second'"
            ).fetchone()[0])["payload"], {})

        with closing(sqlite3.connect(external)) as db, db:
            db.execute("INSERT INTO workers VALUES ('agent', 'child', ?)", (str(new),))
        resumed = self.cli("resume", self.out)
        self.assertEqual(resumed["state"], "succeeded")
        self.assertEqual({task["id"]: task["attempt"] for task in resumed["tasks"]},
                         {"start": 1, "second": 2, "queued-child": 1, "new-child": 1})
        with closing(sqlite3.connect(self.out / "workspace.sqlite3")) as db:
            self.assertEqual(dict((task_id, json.loads(result)) for task_id, result in
                                  db.execute("SELECT id, result FROM tasks")), {
                "start": {"version": "old"},
                "second": {"version": "new", "payload": {"updated": True}},
                "queued-child": {"version": "new", "payload": {}},
                "new-child": {"version": "new", "payload": {}},
            })
            snapshots = {
                (task_id, attempt): (json.loads(definition)["payload"], handler)
                for task_id, attempt, definition, handler in
                db.execute("SELECT task_id, number, definition, handler FROM attempt_definitions")
            }
        self.assertEqual(snapshots, {
            ("start", 1): ({}, str(old)),
            ("second", 1): ({}, str(old)),
            ("second", 2): ({"updated": True}, str(new)),
            ("queued-child", 1): ({}, str(new)),
            ("new-child", 1): ({}, str(new)),
        })
