import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock
from contextlib import closing
from pathlib import Path

from callchain import pipeline


_FIXTURE = Path(__file__).with_name("pipeline_worker.py").resolve()
_ROOT = Path(__file__).resolve().parent.parent


class PipelineTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.source = self.root / "source"
        self.source.mkdir()
        (self.source / "input.c").write_text("int entry(void) { return 0; }", encoding="utf-8")
        self.out = self.root / "output"

    def init_workspace(self):
        self.cli("init", self.out)
        with closing(sqlite3.connect(self.out / "workspace.sqlite3")) as db, db:
            db.executemany("INSERT OR REPLACE INTO workers VALUES ('dag', ?, ?)", [
                (action, str(_FIXTURE)) for action in ("analyze", "ok", "cycle", "unknown")
            ])
            db.execute("INSERT INTO workers VALUES ('agent', 'fixture-review', ?)", (str(_FIXTURE),))

    def marks(self):
        with closing(sqlite3.connect(self.out / "workspace.sqlite3")) as db:
            return set(db.execute("SELECT task_id, number FROM risk_mark"))

    def prior(self, task_id, attempt):
        rows = json.loads((self.out / f"{task_id}.{attempt}.prior.json").read_text(encoding="utf-8"))
        return {tuple(row) for row in rows}

    def command(self, *arguments):
        return [sys.executable, "-m", "callchain", *map(str, arguments)]

    def cli(self, *arguments, code=0):
        result = subprocess.run(
            self.command(*arguments), cwd=_ROOT, text=True, capture_output=True, timeout=25,
        )
        self.assertEqual(result.returncode, code, result.stdout + result.stderr)
        return json.loads(result.stdout) if result.stdout else result.stderr

    def run_args(self, entry, *arguments):
        return (
            "run", self.source, "--entry", entry, "--language", "c",
            "--out", self.out, *arguments,
        )

    def background(self, entry, *arguments):
        self.init_workspace()
        process = subprocess.Popen(
            self.command(*self.run_args(entry, *arguments)), cwd=_ROOT,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        self.addCleanup(self.reap, process)
        return process

    def reap(self, process):
        if process.poll() is None:
            process.kill()
        process.communicate(timeout=15)

    def wait_for(self, path, process):
        deadline = time.monotonic() + 12
        while not path.exists() and time.monotonic() < deadline and process.poll() is None:
            time.sleep(0.03)
        self.assertTrue(path.exists(), f"missing {path}, process status {process.poll()}")

    def test_dispatch_dependencies_deduplication_and_limited_overlap(self):
        self.init_workspace()
        with mock.patch.dict(os.environ, {"DS-API-KEY": "dummy-key", "DEEPSEEK_API_KEY": "dummy-alias"}):
            result = self.cli(*self.run_args("parallel"))
        self.assertEqual(result["state"], "succeeded")
        tasks = {task["id"]: task for task in result["tasks"]}
        self.assertEqual(set(tasks), {"analyze", "side", "review-0", "review-1", "review-2", "merge"})
        self.assertEqual(self.marks(), {
            ("analyze", 1), ("side", 2), ("review-0", 1), ("review-1", 1), ("review-2", 1), ("merge", 1),
        })
        self.assertEqual(tasks["side"]["attempt"], 2)
        self.assertEqual(len(result["reports"]), 2)
        for task_id, task in tasks.items():
            inherited = json.loads((self.out / f"{task_id}.env.json").read_text(encoding="utf-8"))
            self.assertEqual(inherited, [False, False])

        def peak(kind):
            events = []
            for attempt in result["attempts"]:
                if tasks[attempt["task_id"]]["kind"] == kind:
                    events.extend(((attempt["started"], 1), (attempt["ended"], -1)))
            running = maximum = 0
            for _, change in sorted(events):
                running += change
                maximum = max(maximum, running)
            return maximum

        self.assertEqual(peak("dag"), 1)
        self.assertEqual(peak("agent"), 2)
        attempts = {attempt["task_id"]: attempt for attempt in result["attempts"]}
        self.assertLessEqual(attempts["analyze"]["ended"], attempts["review-0"]["started"])
        # The failed first attempt lost its row before the second one started, not when the run ended.
        self.assertNotIn(("side", 1), self.prior("side", 2))
        failed = next(attempt for attempt in result["attempts"] if attempt["state"] == "failed")
        self.assertNotIn("fixture stderr marker", failed["error"])
        stderr = self.out / failed["error"].split("stderr: ", 1)[1]
        self.assertIn("fixture stderr marker", stderr.read_text(encoding="utf-8"))
        self.assertEqual(self.cli("resume", self.out), result)
        (self.source / "input.c").write_text("changed", encoding="utf-8")
        self.assertIn("source contents changed", self.cli("resume", self.out, code=1))

    def test_dispatch_rejects_entire_invalid_batch(self):
        (self.root / "outside").touch()
        for issue in ("cycle", "conflict", "unknown", "files", "artifact"):
            with self.subTest(issue=issue):
                self.out = self.root / issue
                self.init_workspace()
                result = self.cli(*self.run_args(issue, "--attempts", 1), code=1)
                self.assertEqual(result["state"], "failed")
                self.assertEqual([task["id"] for task in result["tasks"]], ["analyze"])
                self.assertIn(issue, result["tasks"][0]["error"])
                with closing(sqlite3.connect(self.out / "workspace.sqlite3")) as db:
                    self.assertEqual(db.execute("SELECT result FROM tasks").fetchall(), [(None,)])
                    self.assertEqual(db.execute("SELECT * FROM files").fetchall(), [])
                self.assertEqual(self.marks(), set())

    def test_worker_failure_diagnostics_keep_raw_stderr_only_on_disk(self):
        self.init_workspace()
        result = self.cli(*self.run_args("io-failure", "--attempts", 1), code=1)
        error = result["tasks"][0]["error"]
        self.assertEqual(result["attempts"][0]["error"], error)
        self.assertNotIn("fixture stderr marker", error)
        self.assertTrue(error.startswith("worker exited 1; stderr: "))
        log = self.out / error.split("stderr: ", 1)[1]
        self.assertIn("fixture stderr marker", log.read_text(encoding="utf-8"))

    def test_stop_reaps_children_and_resume_skips_successes(self):
        process = self.background("stop")
        delayed = self.out / "descendant-started"
        self.wait_for(delayed, process)
        self.assertIn("another scheduler owns", self.cli("resume", self.out, code=1))
        self.assertTrue(self.cli("stop", self.out)["stop_requested"])
        output, error = process.communicate(timeout=12)
        self.assertEqual(process.returncode, 130, (output, error))
        stopped = json.loads(output)
        self.assertEqual(stopped["state"], "stopped")
        self.assertEqual(self.marks(), {("analyze", 1)})
        self.assertEqual(self.cli("resume", self.out)["state"], "succeeded")
        self.assertEqual([(task["id"], task["attempt"]) for task in self.cli("status", self.out)["tasks"]],
                         [("analyze", 1), ("merge", 2)])
        self.assertEqual(self.marks(), {("analyze", 1), ("merge", 2)})
        time.sleep(2)
        self.assertFalse((self.out / "descendant-survived").exists())

    def test_hard_crash_recovers_before_report_publication(self):
        process = self.background("crash")
        self.wait_for(self.out / "descendant-started", process)
        self.assertTrue((self.out / "report.json").exists())
        self.assertNotIn("reports", self.cli("status", self.out))
        process.kill()
        process.communicate(timeout=10)
        # A hard crash leaves the running attempt's row behind until resume.
        self.assertIn(("merge", 1), self.marks())
        result = self.cli("resume", self.out)
        self.assertEqual(result["state"], "succeeded")
        self.assertEqual(len(result["reports"]), 2)
        self.assertEqual([attempt["state"] for attempt in result["attempts"]],
                         ["succeeded", "interrupted", "succeeded"])
        # Resume removed the crashed attempt's row before the retried worker could read the table.
        self.assertEqual(self.prior("merge", 2), {("analyze", 1)})
        self.assertEqual(self.marks(), {("analyze", 1), ("merge", 2)})
        time.sleep(2)
        self.assertFalse((self.out / "descendant-survived").exists())

    def test_timeout_exhausts_attempts(self):
        self.init_workspace()
        result = self.cli(*self.run_args("timeout", "--attempts", 1, "--timeout", 1), code=1)
        self.assertEqual(result["state"], "failed")
        self.assertIn("timeout", result["tasks"][-1]["error"])
        self.assertNotIn("reports", result)
        self.assertEqual(self.marks(), {("analyze", 1)})
        time.sleep(2)
        self.assertFalse((self.out / "descendant-survived").exists())

    def test_failed_attempt_leaves_no_risk_mark(self):
        self.init_workspace()
        result = self.cli(*self.run_args("risk-fail", "--attempts", 1), code=1)
        self.assertEqual(result["state"], "failed")
        self.assertEqual([(attempt["number"], attempt["state"]) for attempt in result["attempts"]], [(1, "failed")])
        self.assertEqual(self.marks(), set())

    def test_worker_environment_follows_phase(self):
        self.out.mkdir()
        popen = self.enterContext(mock.patch("callchain.pipeline.subprocess.Popen"))
        if os.name == "nt":
            self.enterContext(mock.patch("callchain.pipeline._windows_job", return_value=lambda: None))
        cases = [
            (("builtin:analyze", {}), "test"), (("builtin:analyze", {"phase": "analyze"}), "test"),
            (("builtin:analyze", {"phase": "merge"}), None), ((str(_FIXTURE), {}), None),
        ]
        for number, ((handler, payload), key) in enumerate(cases):
            with self.subTest(handler=handler, payload=payload), mock.patch.dict(os.environ, {"DS-API-KEY": "test"}):
                # Each probe needs its own ID: _Child creates the attempt log exclusively.
                task = {"id": f"probe-{number}", "kind": "dag", "action": "analyze", "payload": payload, "deps": []}
                child = pipeline._Child(task, 1, handler, None, {"out": str(self.out)})
                child.close_job = lambda: None
                try:
                    env = popen.call_args.kwargs["env"]
                    if key is None:
                        self.assertNotIn("DS-API-KEY", env)
                    else:
                        self.assertEqual(env["DS-API-KEY"], key)
                finally:
                    child.close()

    def test_rejects_unrelated_output_directory(self):
        self.out.mkdir()
        old_report = self.out / "report.json"
        old_report.write_text("old", encoding="utf-8")
        error = self.cli("init", self.out, code=1)
        self.assertIn("not empty", error)
        self.assertEqual(old_report.read_text(encoding="utf-8"), "old")
        self.assertFalse((self.out / "workspace.sqlite3").exists())
