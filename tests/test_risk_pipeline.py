"""Offline end-to-end risk pipeline: real scheduler, workers, handlers, MCP script and database."""

from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest

import analyze_worker
import opencode_stub
from callchain import dag, graph, riskmarks


_ROOT = Path(__file__).resolve().parent.parent
_WORKER = Path(__file__).with_name("analyze_worker.py").resolve()
_TITLE = "调用了不安全的函数"
_REVIEWS = [f"review-{index}-{role}" for index in range(2) for role in riskmarks.ROLES]


class RiskPipelineTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        # The workspace disappears with the test, so every failure message carries the evidence that
        # cli() collected while the stderr logs still existed.
        self.evidence = ""
        case = self

        class EvidenceFailure(AssertionError):
            def __init__(self, message=""):
                super().__init__(f"{message}\n--- workspace evidence ---\n{case.evidence}" if case.evidence else message)

        self.failureException = EvidenceFailure
        self.source, self.joern = self.root / "source", self.root / "joern"
        self.source.mkdir()
        (self.joern / "lib").mkdir(parents=True)
        (self.source / "main.c").write_text(analyze_worker.SOURCE, encoding="utf-8")
        normalized = graph._normalize(analyze_worker.RAW, "entry", self.source, check_macro_locations=True)
        self.budget = len(graph._json({**normalized, "edges": []})) + max(
            len(graph._json(edge)) for edge in normalized["edges"])
        # The budget holds the graph and one edge, so each edge gets a shard of its own.
        self.assertEqual(len(list(graph._shards(normalized, self.budget))), 2)
        self.opencode = opencode_stub.install(self.root)

    def cli(self, *arguments, code=0):
        result = subprocess.run(
            [sys.executable, "-m", "callchain", *map(str, arguments)], cwd=_ROOT,
            env={**os.environ, "DS-API-KEY": "fake-risk-key"}, text=True, encoding="utf-8",
            capture_output=True, timeout=120,
        )
        self.evidence = self.evidence_report()
        self.assertEqual(result.returncode, code, result.stdout + result.stderr)
        return json.loads(result.stdout) if result.stdout.strip() else result.stderr

    def rows(self, sql):
        with closing(sqlite3.connect(self.out / "workspace.sqlite3")) as db:
            return db.execute(sql).fetchall()

    def calls(self):
        return tuple(len((self.out / name).read_text(encoding="utf-8").splitlines())
                     for name in ("fake-joern.calls", "fake-model.calls"))

    def evidence_report(self):
        """Every task's state and error, the stderr log each error names, and the fake tool call counts."""
        try:
            return self._evidence_text()
        except Exception as error:
            # Evidence gathered for a failure must never hide the assertion that failed.
            return f"evidence unavailable: {type(error).__name__}"

    def _evidence_text(self):
        out, lines = getattr(self, "out", None), []
        if out and (out / "workspace.sqlite3").is_file():
            for task_id, state, error in self.rows("SELECT id, state, error FROM tasks ORDER BY id"):
                lines.append(f"task {task_id} {state}" + (f": {error}" if error else ""))
                if error and "stderr: " in error:
                    log = out / error.split("stderr: ", 1)[1]
                    lines.append(f"--- {log.name} ---")
                    lines.append(log.read_text(encoding="utf-8", errors="replace") if log.is_file() else "log missing")
        if out:
            for name in ("fake-joern.calls", "fake-model.calls"):
                path = out / name
                count = f"{len(path.read_text(encoding='utf-8').splitlines())} lines" if path.is_file() else "missing"
                lines.append(f"{name}: {count}")
        return "\n".join(lines)

    def workspace(self, name):
        self.out = self.root / name
        self.cli("init", self.out)
        with closing(sqlite3.connect(self.out / "workspace.sqlite3")) as db, db:
            self.assertEqual(db.execute(
                "UPDATE workers SET handler=? WHERE kind='dag' AND action='analyze'", (str(_WORKER),),
            ).rowcount, 1)

    def run_arguments(self, *options):
        return ("run", self.source, "--entry", "entry", "--language", "c", "--out", self.out,
                "--joern-home", self.joern, "--opencode", self.opencode, "--timeout", 60,
                "--budget", self.budget, *options)

    def test_full_run_dispatches_reviews_and_merges_risk_points(self):
        self.workspace("workspace")
        (self.out / "fail-shard-once").touch()
        result = self.cli(*self.run_arguments("--agents", 2, "--attempts", 2))
        self.assertEqual(result["state"], "succeeded")
        tasks = {task["id"]: task for task in result["tasks"]}
        self.assertEqual(set(tasks), {"analyze", "merge", *_REVIEWS})
        definitions = {task_id: json.loads(text) for task_id, text in self.rows("SELECT id, definition FROM tasks")}
        self.assertEqual({task_id: task["deps"] for task_id, task in definitions.items()}, {
            "analyze": [], **{review: ["analyze"] for review in _REVIEWS}, "merge": sorted(_REVIEWS),
        })
        self.assertEqual((definitions["analyze"]["kind"], definitions["analyze"]["action"],
                          definitions["analyze"]["payload"]), ("dag", "analyze", {}))
        for index in range(2):
            for role in riskmarks.ROLES:
                review = definitions[f"review-{index}-{role}"]
                self.assertEqual((review["kind"], review["action"]), ("agent", "review"))
                self.assertEqual(review["payload"],
                                 {"index": index, "role": role, "prompt": dag.review_prompt(role, index)})
        self.assertEqual((definitions["merge"]["kind"], definitions["merge"]["action"],
                          definitions["merge"]["payload"]), ("dag", "analyze", {"phase": "merge"}))
        self.assertEqual({task_id: task["attempt"] for task_id, task in tasks.items()},
                         {"analyze": 2, **{review: 1 for review in (_REVIEWS + ["merge"])}})
        self.assertEqual([(attempt["task_id"], attempt["number"]) for attempt in result["attempts"]
                          if attempt["state"] == "failed"], [("analyze", 1)])
        analyze = json.loads(self.rows("SELECT result FROM tasks WHERE id='analyze'")[0][0])
        self.assertEqual((analyze["shard_count"], analyze["screen"]["reused"]), (2, [0]))
        self.assertEqual(self.calls(), (1, 2))
        self.assertEqual(self.rows("SELECT DISTINCT source, number FROM risk_mark ORDER BY source"),
                         [("review", 1), ("screen", 2)])
        self.assertEqual(self.rows("SELECT task_id, shard, role, verdict FROM risk_mark "
                                   "WHERE source='review' ORDER BY shard, role"), [
            ("review-0-evidence", 0, "evidence", "rejected"), ("review-0-flow", 0, "flow", "confirmed"),
            ("review-1-evidence", 1, "evidence", "confirmed"), ("review-1-flow", 1, "flow", "confirmed"),
        ])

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

        self.assertEqual((peak("dag"), peak("agent")), (1, 2))
        self.assertEqual(len(result["reports"]), 2)
        self.assertEqual(json.loads(self.rows("SELECT result FROM tasks WHERE id='merge'")[0][0]),
                         {"risks": 2, "marks": {"screen": 2, "review": 4}, "report": "report.json"})

        report = json.loads((self.out / "report.json").read_text(encoding="utf-8"))
        counts = report["counts"]
        self.assertEqual(counts["marks"], {"screen": 2, "review": 4})
        self.assertEqual(counts["risks"], 2)
        self.assertEqual(counts["by_status"], {"confirmed": 1, "rejected": 0, "disputed": 1, "pending": 0})
        self.assertEqual(counts["by_severity"]["high"], 2)
        self.assertEqual(counts["by_category"]["dangerous_api"], 2)
        groups = [category for _, category in self.rows("SELECT DISTINCT edge_id, category FROM risk_mark")]
        # Every stored row is high, so every risk item is too; items are counted per distinct edge and category.
        self.assertEqual(self.rows("SELECT DISTINCT severity FROM risk_mark"), [("high",)])
        self.assertEqual(counts["by_severity"], {"critical": 0, "high": len(groups), "medium": 0, "low": 0})
        self.assertEqual(counts["by_category"],
                         {code: groups.count(code) for code in riskmarks.CATEGORIES})
        self.assertEqual({(risk["location"]["line"], risk["status"]) for risk in report["risks"]},
                         {(3, "disputed"), (4, "confirmed")})
        self.assertEqual([risk["title"] for risk in report["risks"]], [_TITLE, _TITLE])
        self.assertEqual({title for (title,) in self.rows("SELECT title FROM risk_mark")}, {_TITLE})
        markdown = (self.out / "report.md").read_text(encoding="utf-8")
        self.assertTrue(markdown.startswith("# Tanze 探赜 · 安全风险点报告\n"), markdown[:60])
        self.assertIn("main.c:3", markdown)
        self.assertIn("main.c:4", markdown)

    def test_wrong_saved_count_fails_and_resume_recomputes(self):
        self.workspace("fresh")
        (self.out / "stub-wrong-saved").touch()
        # One agent slot keeps the reviews sequential, so the failing review leaves the later ones unstarted.
        result = self.cli(*self.run_arguments("--agents", 1, "--attempts", 1), code=1)
        self.assertEqual(result["state"], "failed")
        tasks = {task["id"]: task for task in result["tasks"]}
        attempts = {(attempt["task_id"], attempt["number"]): attempt["state"] for attempt in result["attempts"]}
        self.assertEqual(attempts["review-1-flow", 1], "failed")
        self.assertEqual({task_id: task["state"] for task_id, task in tasks.items()}, {
            "analyze": "succeeded", "review-0-flow": "succeeded", "review-0-evidence": "succeeded",
            "review-1-flow": "failed", "review-1-evidence": "queued", "merge": "queued",
        })
        log = self.out / tasks["review-1-flow"]["error"].split("stderr: ", 1)[1]
        self.assertIn("Review saved count does not match the stored risk points",
                      log.read_text(encoding="utf-8"))
        self.assertNotIn("reports", result)
        self.assertEqual(self.rows("SELECT COUNT(*) FROM risk_mark WHERE task_id='review-1-flow'"), [(0,)])
        self.assertEqual(self.rows("SELECT DISTINCT source, number FROM risk_mark ORDER BY source"),
                         [("review", 1), ("screen", 1)])
        calls = self.calls()
        self.assertEqual(calls, (1, 2))

        (self.out / "stub-wrong-saved").unlink()
        resumed = self.cli("resume", self.out)
        self.assertEqual(resumed["state"], "succeeded")
        self.assertEqual({task["id"]: task["attempt"] for task in resumed["tasks"]},
                         {"analyze": 1, "review-0-flow": 1, "review-0-evidence": 1, "review-1-flow": 2,
                          "review-1-evidence": 1, "merge": 1})
        self.assertEqual(len(resumed["reports"]), 2)
        self.assertEqual(self.rows("SELECT DISTINCT task_id, number FROM risk_mark ORDER BY task_id"), [
            ("analyze", 1), ("review-0-evidence", 1), ("review-0-flow", 1),
            ("review-1-evidence", 1), ("review-1-flow", 2),
        ])
        self.assertEqual(self.calls(), calls)
        report = json.loads((self.out / "report.json").read_text(encoding="utf-8"))
        self.assertEqual(report["counts"]["marks"], {"screen": 2, "review": 4})
        self.assertEqual({title for (title,) in self.rows("SELECT title FROM risk_mark")}, {_TITLE})
