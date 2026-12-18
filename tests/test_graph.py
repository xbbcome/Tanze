import json
from pathlib import Path
from subprocess import CompletedProcess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from callchain.graph import _invoke, _json, _normalize, _shards


def method(name, file="one.c", line=1):
    return {"name": name, "full_name": name, "signature": "int()", "file": file, "line": line}


def call(caller, callee, name, line):
    return {
        "caller": caller, "callee": callee, "target_name": name, "target_full_name": name,
        "file": caller["file"], "line": line, "column": 1, "code": f"{name}()",
        "dispatch": "STATIC_DISPATCH", "candidates": [callee] if callee else [],
    }


class GraphEvidenceTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.source = Path(temporary.name).resolve()
        (self.source / "one.c").write_text("entry()\nleaf()\nmacro()\n", encoding="utf-8")
        (self.source / "two.c").write_text("leaf()\nentry()\n", encoding="utf-8")

    def test_entry_ambiguity_reports_qualified_candidates(self):
        raw = {"candidates": [method("leaf", line=2), method("leaf", file="two.c")]}
        with self.assertRaisesRegex(ValueError, "one.c:2::leaf, two.c:1::leaf"):
            _normalize(raw, "leaf", self.source)

    def test_cycle_preserves_identity_across_shards(self):
        entry, leaf = method("entry"), method("leaf", file="two.c")
        raw = {
            "entry": entry,
            "edges": [call(leaf, entry, "entry", 2), call(entry, leaf, "leaf", 2)],
        }
        graph = _normalize(raw, "entry", self.source)
        overhead = len(_json({**graph, "edges": []}))
        budget = overhead + max(len(_json(edge)) for edge in graph["edges"])
        shards = list(_shards(graph, budget))
        self.assertEqual(len(shards), 2)
        self.assertEqual([edge for shard in shards for edge in shard["edges"]], graph["edges"])
        forward, backward = graph["edges"]
        self.assertEqual(forward["caller_id"], graph["entry_id"])
        self.assertEqual(forward["callee_id"], backward["caller_id"])
        self.assertEqual(backward["callee_id"], graph["entry_id"])
        self.assertTrue(all(len(_json(shard)) <= budget for shard in shards))

    def test_unverified_macro_positions_preserve_distinct_calls(self):
        entry = method("entry")
        first = {**call(entry, None, "expanded_function", 3), "column": 3}
        second = {**first, "column": 31}
        raw = {"entry": entry, "edges": [first, second]}
        evidence = _normalize(raw, "entry", self.source, check_macro_locations=True)["edges"]
        self.assertEqual(len(evidence), 2)
        self.assertEqual(len({edge["id"] for edge in evidence}), 2)
        self.assertEqual({edge["joern_column"] for edge in evidence}, {3, 31})
        for edge in evidence:
            self.assertEqual(edge["file"], "one.c")
            self.assertIsNone(edge["line"])
            self.assertIsNone(edge["column"])
            self.assertEqual(edge["joern_line"], 3)
            self.assertFalse(edge["resolved"])

    def test_joern_subprocess_receives_no_model_credentials(self):
        with (
            patch.dict("os.environ", {"DS-API-KEY": "test", "DEEPSEEK_API_KEY": "test"}),
            patch("callchain.graph.shutil.which", return_value="java"),
            patch("callchain.graph.subprocess.run", return_value=CompletedProcess([], 0)) as execute,
        ):
            _invoke(self.source, "JoernMain", [], self.source, "joern.log")
        environment = execute.call_args.kwargs["env"]
        self.assertNotIn("DS-API-KEY", environment)
        self.assertNotIn("DEEPSEEK_API_KEY", environment)

    def test_location_outside_source_root_is_unavailable(self):
        entry = method("entry", file="../outside.c")
        raw = {"entry": entry, "edges": [call(entry, None, "unknown", 1)]}
        edge = _normalize(raw, "entry", self.source)["edges"][0]
        self.assertIsNone(edge["file"])
        self.assertIsNone(edge["line"])

    def test_utf8_exact_budget_and_code_excerpt(self):
        edge = {"id": "one", "code": '中文"\n' * 300}
        graph = {"entry": "入口", "entry_id": "root", "edges": [edge]}
        original = _json(graph)
        self.assertEqual(list(_shards(graph, len(original))), [graph])
        shard = list(_shards(graph, 360))[0]
        data = _json(shard)
        self.assertLessEqual(len(data), 360)
        excerpt = json.loads(data)["edges"][0]
        self.assertTrue(excerpt["code_truncated"])
        self.assertTrue(edge["code"].startswith(excerpt["code"]))
        self.assertEqual(excerpt["id"], edge["id"])
        with self.assertRaisesRegex(ValueError, "metadata"):
            list(_shards(graph, 65))

    def test_empty_graph_still_creates_one_shard(self):
        graph = {"entry": "entry", "entry_id": "root", "edges": []}
        self.assertEqual(list(_shards(graph, 1000)), [graph])


if __name__ == "__main__":
    unittest.main()
