import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from callchain import analysis, graph
from callchain.builtins import HANDLERS, run_builtin, worker_env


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
        result = self.invoke(None, action="graph")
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
            self.assertIn("DS-API-KEY", worker_env("builtin:screen", None))
            self.assertNotIn("DS-API-KEY", worker_env(str(self.plugin), None))
            self.assertNotIn("UNSELECTED", worker_env(str(self.plugin), None))

    def test_builtins_reference_evidence_files_and_keep_bodies_on_disk(self):
        source = self.out / "source"
        source.mkdir()
        joern = self.out / "joern"
        (joern / "lib").mkdir(parents=True)
        config = {
            "source": str(source), "out": str(self.out), "joern_home": str(joern),
            "entry": "entry", "language": "c", "depth": 2, "budget": 100000,
            "opencode": "opencode",
        }

        def invoke(joern_home, main_class, arguments, work, log_name):
            (work / "cpg.bin").touch()
            (work / "raw.json").write_text(json.dumps({
                "entry": {"name": "entry", "full_name": "entry", "signature": "int()",
                          "file": "test.c", "line": 1},
                "edges": [],
            }), encoding="utf-8")

        def execute(task):
            request = {**task, "config": config}
            handler = HANDLERS[task["kind"], task["action"]]
            if handler == "builtin:review":
                request["profile"] = {
                    "id": "review", "digest": "a" * 64,
                    "model": f"{analysis.PROVIDER}/{analysis.MODEL}", "env": {},
                }
            return run_builtin(handler, request)

        marker = "Evidence body stays on disk"
        screen = {"summary": marker, "judgments": [], "model": analysis.MODEL, "request_id": "fake"}
        review = {
            "summary": marker, "judgments": [], "model": f"{analysis.PROVIDER}/{analysis.MODEL}",
            "mcp_evidence_read": True, "skill_loaded": True,
        }
        with (
            patch.object(graph, "_invoke", side_effect=invoke),
            patch.object(analysis, "screen_shard", return_value=screen),
            patch.object(analysis, "launch_review", side_effect=[
                {**review, "session_id": role} for role in analysis.ROLES
            ]),
        ):
            graph_result = execute({"kind": "dag", "action": "graph", "id": "graph"})
            screen_task, fanout_task = graph_result["spawn"]
            screen_result = execute(screen_task)
            fanout_result = execute(fanout_task)
            *review_tasks, merge_task = fanout_result["spawn"]
            review_results = [execute(task) for task in review_tasks]
            self.assertEqual(execute(screen_task)["files"], screen_result["files"])
            self.assertEqual(execute(review_tasks[0])["files"], review_results[0]["files"])
            merge_result = execute(merge_task)

        responses = [graph_result, screen_result, *review_results, merge_result]
        files = {file for response in responses for file in response["files"]}
        self.assertEqual(files, {
            "graph.json", "shards/0.json", graph_result["result"]["cpg"], "screens/0.json",
            "reviews/0-flow.json", "reviews/0-evidence.json", "report.json", "report.md",
        })
        for file in files:
            self.assertTrue((self.out / file).is_file(), file)
        self.assertNotIn(marker, json.dumps(responses))
        self.assertIn(marker, (self.out / "screens/0.json").read_text(encoding="utf-8"))
        self.assertIn(marker, (self.out / "reviews/0-flow.json").read_text(encoding="utf-8"))
