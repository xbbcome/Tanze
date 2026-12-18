import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from callchain import analysis
from callchain.evidence_mcp import serve
from callchain.opencode import OpenCodeResult, parse_output


def edge(edge_id, caller_id, callee_id, caller, callee):
    return {
        "id": edge_id, "caller_id": caller_id, "callee_id": callee_id,
        "caller": caller, "callee": callee, "file": "fixture.c", "line": 2,
        "code": f"{callee}()", "resolved": True,
    }


class AnalysisTests(unittest.TestCase):
    def test_screen_one_post_and_validated_evidence(self):
        response = io.BytesIO(json.dumps({
            "id": "response-id", "model": analysis.MODEL,
            "choices": [{"finish_reason": "stop", "message": {
                "content": '{"summary":"possible call","judgments":[]}',
            }}],
        }).encode())
        endpoint = Mock(return_value=response)
        with patch.object(analysis, "urlopen", endpoint), patch.object(
            analysis, "credential", return_value="test-only-key"
        ):
            result = analysis.screen_shard(b'{"edges":[]}', set())
        endpoint.assert_called_once()
        self.assertEqual(endpoint.call_args.args[0].get_method(), "POST")
        self.assertEqual(result["request_id"], "response-id")
        self.assertNotIn("test-only-key", json.dumps(result))

    def test_reject_bad_output_and_credential_echo(self):
        with self.assertRaisesRegex(ValueError, "unknown"):
            analysis.verdict(
                '{"summary":"s","judgments":[{"edge_id":"x","status":"supported","note":"n"}]}',
                {"e"},
            )
        with self.assertRaisesRegex(ValueError, "credential"):
            analysis.verdict('{"summary":"fake-key","judgments":[]}', set(), "fake-key")
        with self.assertRaisesRegex(ValueError, "credential"):
            analysis.verdict(r'{"summary":"\u0066ake-key","judgments":[]}', set(), "fake-key")
        with self.assertRaisesRegex(ValueError, "credential"):
            analysis.verdict(
                r'{"summary":"s","judgments":[{"edge_id":"e","status":"supported",'
                r'"note":"\u0066ake-key"}]}', {"e"}, "fake-key",
            )
        with self.assertRaisesRegex(ValueError, "unique session"):
            parse_output("", ("fake-key",))
        with self.assertRaisesRegex(RuntimeError, "error event"):
            parse_output('{"type":"error"}', ("fake-key",))

    def test_review_parses_final_text_and_skill_event(self):
        events = [
            {"type": "text", "sessionID": "example", "part": {"text": "Gathering evidence."}},
            {"type": "tool_use", "sessionID": "example", "part": {
                "tool": "skill", "state": {"status": "completed",
                                           "input": {"id": "callchain-evidence"}},
            }},
            {"type": "text", "sessionID": "example", "part": {
                "text": '{"summary":"evidence checked","judgments":[]}',
            }},
        ]
        result = parse_output("\n".join(map(json.dumps, events)), ("fake-key",))
        self.assertIn("callchain-evidence", result.skills)
        self.assertEqual(result.session_id, "example")

    def test_readonly_mcp_rejects_arbitrary_paths(self):
        def call(request_id, arguments):
            return {"id": request_id, "method": "tools/call",
                    "params": {"name": "snapshot", "arguments": arguments}}

        with TemporaryDirectory() as directory:
            marker = Path(directory) / "used"
            destination = io.StringIO()
            serve('{"only":"shard"}', marker,
                  io.StringIO(json.dumps(call(1, {"path": "wrong"})) + "\n"), destination)
            self.assertIn("error", json.loads(destination.getvalue()))
            self.assertFalse(marker.exists())
            destination = io.StringIO()
            serve('{"only":"shard"}', marker, io.StringIO(json.dumps(call(2, {})) + "\n"), destination)
            self.assertEqual(json.loads(destination.getvalue())["result"]["content"][0]["text"],
                             '{"only":"shard"}')
            self.assertTrue(marker.exists())

    def test_merge_stitches_across_shards_by_stable_ids(self):
        edges = [
            edge("e1", "entry", "a", "entry", "same"),
            edge("e2", "a", "target", "same", "target"),
            edge("e3", "homonym", "other", "same", "other"),
        ]
        verdict = {"summary": "observed evidence", "judgments": []}
        profile = {"id": "review-profile", "digest": "a" * 64, "model": "example/review", "env": {}}
        with TemporaryDirectory() as directory:
            out = Path(directory)
            analysis.write_json(out / "graph.json", {
                "entry": "entry", "entry_id": "entry", "edges": edges, "shard_count": 2,
            })
            self.assertEqual(len(analysis.fanout(out)["spawn"]), 5)

            def run_shard(index):
                config = {"out": str(out), "opencode": "opencode"}
                screen_result = {**verdict, "request_id": f"request-{index}", "model": analysis.MODEL,
                                 "summary": "There are 99 resolved calls."}
                with patch.object(analysis, "screen_shard", return_value=screen_result):
                    analysis.run({"config": config, "action": "screen", "payload": {"index": index}})
                for role in analysis.ROLES:
                    result = {
                        **verdict, "session_id": f"session-{index}-{role}",
                        "model": profile["model"],
                        "mcp_evidence_read": True, "skill_loaded": True,
                        "summary": ("有 25 条调用边，已解析的调用都缺少行号。" if role == "evidence"
                                    else "The entry can reach the target along this branch." if index
                                    else "本分片包含二十五条调用边。"),
                    }
                    task = {"config": config, "action": "custom-review", "handler": "builtin:review",
                            "profile": profile, "payload": {
                        "index": index, "role": role, "prompt": f"Custom {role} review",
                    }}
                    def launch_review(executable, selected, raw, screen, prompt):
                        return {**result, "model": selected["model"]}

                    with patch.object(analysis, "launch_review", side_effect=launch_review) as launch:
                        initial = analysis.run(task)
                        self.assertTrue(analysis.run(task)["result"]["reused"])
                        self.assertEqual(launch.call_count, int(not initial["result"].get("reused")))
                        if role == "flow":
                            edited = {**profile, "digest": "b" * 64}
                            self.assertNotIn("reused", analysis.run({**task, "profile": edited})["result"])
                            edited["model"] = "different/review"
                            updated = analysis.run({**task, "profile": edited})
                            self.assertNotIn("reused", updated["result"])
                            artifact = analysis.read_json(out / updated["files"][0])
                            self.assertEqual(artifact["profile_sha256"], edited["digest"])
                            self.assertEqual(artifact["model"], edited["model"])

            for index, subset in enumerate([edges[:1], edges[1:]]):
                analysis.write_json(out / f"shards/{index}.json", {
                    "entry": "entry", "entry_id": "entry", "edges": subset,
                })
                run_shard(index)
            analysis.merge(out, 100000)
            report = analysis.read_json(out / "report.json")
            self.assertEqual(report["edges"][1]["path_edge_ids"], ["e1", "e2"])
            self.assertIsNone(report["edges"][2]["path_edge_ids"])
            self.assertEqual(report["counts"], {"total": 3, "resolved": 3,
                                               "unresolved": 0, "located": 3})
            markdown = (out / "report.md").read_text(encoding="utf-8")
            self.assertTrue(markdown.startswith("# Tanze 探赜 · 调用链分析报告"))
            self.assertIn("fixture.c:2", markdown)
            self.assertIn("已解析目标中有源码位置 1/1 条", markdown)
            self.assertIn("The entry can reach the target", markdown)
            for false_claim in ("25 条调用边", "25条调用边", "二十五条调用边", "99 resolved calls", "都缺少行号"):
                self.assertNotIn(false_claim, markdown)
                self.assertNotIn(false_claim, json.dumps(report, ensure_ascii=False))
            self.assertIn("25 条调用边", analysis.read_json(out / "reviews/0-evidence.json")["summary"])
            flow_path = out / "reviews/0-flow.json"
            other_path = out / "reviews/0-evidence.json"
            flow = analysis.read_json(flow_path)
            other = analysis.read_json(other_path)
            analysis.write_json(flow_path, other)
            analysis.write_json(other_path, flow)
            with self.assertRaisesRegex(ValueError, "Review provenance"):
                analysis.merge(out, 100000)
            analysis.write_json(other_path, other)
            for invalid in ({"skill_loaded": False}, {"input_sha256": "stale"},
                            {"mcp_evidence_read": False}, {"session_id": 123}):
                with self.subTest(invalid=invalid):
                    analysis.write_json(flow_path, {**flow, **invalid})
                    with self.assertRaisesRegex(ValueError, "Review provenance"):
                        analysis.merge(out, 100000)
            run_shard(0)
            analysis.merge(out, 100000)
            screen_path = out / "screens/0.json"
            screen = analysis.read_json(screen_path)
            analysis.write_json(screen_path, {**screen, "request_id": "different-request"})
            with self.assertRaisesRegex(ValueError, "Review provenance"):
                analysis.merge(out, 100000)
            analysis.write_json(screen_path, screen)
            path = out / "shards/1.json"
            shard = analysis.read_json(path)
            shard["edges"][0]["line"] = 91
            analysis.write_json(path, shard)
            with self.assertRaisesRegex(ValueError, "inconsistent edge"):
                analysis.merge(out, 100000)
            shard["edges"][0]["line"] = edges[1]["line"]
            shard["edges"][0]["code"] = ""
            shard["edges"][0]["code_truncated"] = True
            analysis.write_json(path, shard)
            with self.assertRaisesRegex(ValueError, "Screening provenance"):
                analysis.merge(out, 100000)
            run_shard(1)
            analysis.merge(out, 100000)
            (out / "reviews/0-flow.json").unlink()
            with self.assertRaises(FileNotFoundError):
                analysis.merge(out, 100000)

    def test_review_checks_task_evidence_and_skill(self):
        profile = {"id": "review-profile", "digest": "a" * 64, "model": "example/review", "env": {}}
        text = '{"summary":"checked","judgments":[]}'
        for skills, read, error in (
            (frozenset({"callchain-evidence"}), False, "did not query"),
            (frozenset(), True, "did not load"),
        ):
            with self.subTest(skills=skills, read=read):
                result = OpenCodeResult(text, "test-session", skills, read)
                with patch.object(analysis, "run_opencode", return_value=result) as launch:
                    with self.assertRaisesRegex(ValueError, error):
                        analysis.launch_review("fake", profile, b'{"edges":[]}', {}, "Dynamic task")
                self.assertEqual(launch.call_args.kwargs["evidence"], {"shard": {"edges": []}, "screen": {}})


if __name__ == "__main__":
    unittest.main()
