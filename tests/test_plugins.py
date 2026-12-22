from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from callchain import analysis, graph, pipeline, riskmarks
from callchain.builtins import worker_env


class PluginTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.out = Path(temporary.name)
        self.plugin = self.out / "worker.py"

    def invoke(self, handler, *, config=None, action="example"):
        request = {
            "id": "example", "kind": "dag", "action": action, "payload": {}, "deps": [],
            "config": {"out": str(self.out), **(config or {})}, "attempt": 1,
        }
        if handler is not None:
            request["handler"] = handler
        return subprocess.run(
            [sys.executable, "-m", "callchain.worker"], input=json.dumps(request) + "\n",
            capture_output=True, text=True, encoding="utf-8", timeout=10,
        )

    def write_plugin(self, failing=None, response=None):
        response = response or '{"result": {"value": "old"}, "spawn": [], "files": ["events"]}'
        self.plugin.write_text(
            'import os, subprocess, sys\nfrom pathlib import Path\n'
            'print("import log")\n'
            'def event(request, name):\n'
            '    with (Path(request["config"]["out"]) / "events").open("a") as log:\n'
            '        log.write(name + "\\n")\n'
            '    print(name + " log")\n'
            f'    if name == {failing!r}:\n'
            '        raise RuntimeError(name + " failed")\n'
            'def startup(request):\n    event(request, "startup")\n'
            'def run(request):\n    event(request, "run")\n'
            '    os.write(1, b"native log\\n")\n'
            '    subprocess.run([sys.executable, "-c", "print(\'child log\')"], check=True)\n'
            f'    return {response}\n'
            'def destroy(request):\n    event(request, "destroy")\n',
            encoding="utf-8",
        )

    def test_plugin_lifecycle_and_logs(self):
        self.write_plugin()
        result = self.invoke(str(self.plugin))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), {
            "result": {"value": "old"}, "spawn": [], "files": ["events"],
        })
        self.assertEqual((self.out / "events").read_text().splitlines(), ["startup", "run", "destroy"])
        for name in ("import", "startup", "run", "native", "child", "destroy"):
            self.assertIn(f"{name} log", result.stderr)

    def test_lifecycle_failures_and_invalid_responses(self):
        for stage, response, events in (
            ("startup", None, ["startup", "destroy"]),
            ("run", None, ["startup", "run", "destroy"]),
            ("destroy", None, ["startup", "run", "destroy"]),
            (None, '{"result": {}, "spawn": "invalid"}', ["startup", "run", "destroy"]),
            (None, '{"result": {}, "spawn": [], "files": 42}', ["startup", "run", "destroy"]),
        ):
            with self.subTest(stage=stage, response=response):
                self.write_plugin(stage, response)
                result = self.invoke(str(self.plugin))
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, "")
                self.assertIn(f"{stage} failed" if stage else "ValueError", result.stderr)
                event_path = self.out / "events"
                self.assertEqual(event_path.read_text().splitlines(), events)
                event_path.unlink()

    def test_same_size_and_timestamp_update_reloads_source(self):
        self.write_plugin()
        original = self.plugin.stat()
        self.assertEqual(json.loads(self.invoke(str(self.plugin)).stdout)["result"]["value"], "old")
        self.plugin.write_text(self.plugin.read_text().replace('"old"', '"new"'), encoding="utf-8")
        os.utime(self.plugin, ns=(original.st_atime_ns, original.st_mtime_ns))
        self.assertEqual(json.loads(self.invoke(str(self.plugin)).stdout)["result"]["value"], "new")

    def test_request_requires_handler(self):
        result = self.invoke(None, action="analyze")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")

    def test_credentials_follow_selected_handler_and_profile(self):
        with patch.dict(os.environ, {"DS-API-KEY": "fake", "UNSELECTED": "other", "SELECTED": "chosen"}):
            profile = {"env": {"MODEL_API_KEY": "SELECTED"}}
            for handler in ("builtin:review", "builtin:opencode"):
                env = worker_env(handler, profile)
                self.assertEqual(env["SELECTED"], "chosen")
                self.assertNotIn("DS-API-KEY", env)
                self.assertNotIn("UNSELECTED", env)
            self.assertIn("DS-API-KEY", worker_env("builtin:analyze", None, {}))
            self.assertIn("DS-API-KEY", worker_env("builtin:analyze", None, {"phase": "analyze"}))
            self.assertNotIn("DS-API-KEY", worker_env("builtin:analyze", None, {"phase": "merge"}))
            self.assertNotIn("DS-API-KEY", worker_env(str(self.plugin), None, {}))
            self.assertNotIn("UNSELECTED", worker_env(str(self.plugin), None, {}))

    def test_builtins_reference_evidence_files_and_keep_bodies_on_disk(self):
        # The workspace must be empty when it is initialized, so it comes before source and joern.
        out = self.out.resolve()
        pipeline.init_workspace(out)
        source, joern = out / "source", out / "joern"
        (joern / "lib").mkdir(parents=True)
        source.mkdir()
        (source / "test.c").write_text("int entry(void)\n    sink();\n    return 0;\n", encoding="utf-8")
        tasks = ("analyze", "review-0-flow", "review-0-evidence", "merge")
        with closing(sqlite3.connect(out / riskmarks.WORKSPACE_DB)) as db, db:
            db.executemany("INSERT INTO attempts VALUES (?, 1, 1.0, 1.0, 'succeeded', NULL)",
                           [(task_id,) for task_id in tasks])
        config = {
            "source": str(source), "out": str(out), "joern_home": str(joern),
            "entry": "entry", "language": "c", "depth": 2, "budget": 100000,
            "opencode": "opencode",
        }
        profile = {
            "id": "review", "digest": "a" * 64, "model": f"{analysis.PROVIDER}/{analysis.MODEL}", "env": {},
            "prompts": [], "mcp": {"evidence": {"command": ["{evidence}"], "tools": [
                "evidence_snapshot", "evidence_save_risks"]}},
        }
        marker = "Evidence body stays on disk"
        entry = {"name": "entry", "full_name": "entry", "signature": "int()", "file": "test.c", "line": 1}

        def invoke(joern_home, main_class, arguments, work, log_name):
            if main_class.endswith("JoernParse"):
                (work / "cpg.bin").touch()
            else:
                (work / "raw.json").write_text(json.dumps({"entry": entry, "edges": [{
                    "caller": entry, "callee": None, "target_name": "sink", "target_full_name": "sink",
                    "file": "test.c", "line": 2, "column": 5, "code": "sink();",
                    "dispatch": "STATIC_DISPATCH", "candidates": [],
                }]}), encoding="utf-8")

        def execute(task):
            # The handler is given directly: the catalog registers the built-in dag/analyze.
            request = {**task, "attempt": 1, "config": config}
            if request["handler"] == "builtin:review":
                request["profile"] = profile
            return analysis.run(request)

        def screen(raw, edge_ids):
            return {"summary": marker, "risks": [{"edge_id": sorted(edge_ids)[0], "category": "dangerous_api",
                                                  "severity": "high", "confidence": "medium", "title": marker,
                                                  "explanation": marker, "cwe": None}],
                    "dropped": 0, "model": analysis.MODEL, "request_id": "fake"}

        def launch(executable, selected, shard, screen_summary, prompt, context, secrets):
            with closing(riskmarks.open_workspace(out)) as db:
                riskmarks.upsert_review_marks(
                    db, task_id=context["task_id"], number=context["number"], shard=context["index"],
                    role=context["role"], edge_ids={item["id"] for item in shard["edges"]},
                    marks=[{"edge_id": shard["edges"][0]["id"], "category": "dangerous_api", "severity": "high",
                            "confidence": "high", "verdict": "confirmed", "title": marker, "explanation": marker,
                            "cwe": None}])
            return {"summary": marker, "saved": 1, "session_id": context["role"], "model": selected["model"],
                    "mcp_evidence_read": True, "skill_loaded": True}

        with (patch.object(graph, "_invoke", side_effect=invoke),
              patch.object(analysis, "screen_shard", side_effect=screen),
              patch.object(analysis, "launch_review", side_effect=launch) as launched):
            main = execute({"id": "analyze", "kind": "dag", "action": "analyze", "payload": {},
                            "handler": "builtin:analyze"})
            *reviews, summary = main["spawn"]
            self.assertEqual([task["id"] for task in main["spawn"]], [
                "review-0-flow", "review-0-evidence", "merge"])
            self.assertEqual(summary["payload"], {"phase": "merge"})
            review_results = [execute({**task, "handler": "builtin:review"}) for task in reviews]
            self.assertEqual(launched.call_count, 2)
            for task, result in zip(reviews, review_results):
                # A finished review is reused from its provenance file and stored rows.
                self.assertEqual(execute({**task, "handler": "builtin:review"})["files"], result["files"])
            self.assertEqual(launched.call_count, 2)
            merged = execute({**summary, "handler": "builtin:analyze"})

        responses = [main, *review_results, merged]
        files = {file for response in responses for file in response["files"]}
        self.assertEqual(files, {
            "graph.json", "shards/0.json", main["result"]["cpg"], "screens/0.json",
            "reviews/0-flow.json", "reviews/0-evidence.json", "report.json", "report.md",
        })
        self.assertEqual(main["files"], ["graph.json", main["result"]["cpg"], "shards/0.json", "screens/0.json"])
        for file in files:
            self.assertTrue((out / file).is_file(), file)
        self.assertNotIn(marker, json.dumps(responses))
        self.assertIn(marker, (out / "screens/0.json").read_text(encoding="utf-8"))
        self.assertIn(marker, (out / "reviews/0-flow.json").read_text(encoding="utf-8"))
        with closing(riskmarks.open_workspace(out)) as db:
            rows = riskmarks.list_marks(db)
        self.assertEqual([(row["source"], row["role"], row["task_id"], row["number"]) for row in rows], [
            ("review", "evidence", "review-0-evidence", 1), ("review", "flow", "review-0-flow", 1),
            ("screen", "screen", "analyze", 1),
        ])
