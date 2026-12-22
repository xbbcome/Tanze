from contextlib import closing
import hashlib
import io
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from callchain import analysis, catalog, dag, evidence_mcp, graph, pipeline, riskmarks
from callchain.opencode import OpenCodeResult, parse_output


ROOT = Path(__file__).resolve().parent.parent
TOOLS = ["evidence_snapshot", "evidence_save_risks"]
ENTRY = {"name": "entry", "full_name": "entry", "signature": "int()", "file": "test.c", "line": 1}
# Two unresolved calls at one fixture file: enough edges for two shards when the budget says so.
RAW = {"entry": ENTRY, "edges": [
    {"caller": ENTRY, "callee": None, "target_name": name, "target_full_name": name, "file": "test.c",
     "line": line, "column": 5, "code": f"{name}();", "dispatch": "STATIC_DISPATCH", "candidates": []}
    for name, line in (("sink", 2), ("unsafe", 3))
]}


def edge(edge_id, caller_id, callee_id, caller, callee):
    return {
        "id": edge_id, "caller_id": caller_id, "callee_id": callee_id,
        "caller": caller, "callee": callee, "file": "fixture.c", "line": 2,
        "code": f"{callee}()", "resolved": True,
    }


def reap(process):
    """Kill an MCP process that outlived its test."""
    if process.poll() is None:
        process.kill()
        process.communicate(timeout=60)


def profile(model="example/review", **changes):
    return {"id": "review-profile", "digest": "a" * 64, "model": model, "env": {}, "prompts": [],
            "mcp": {"evidence": {"command": ["{evidence}"], "tools": [*TOOLS]}}, **changes}


def risk(edge_id, category="dangerous_api", **changes):
    return {"edge_id": edge_id, "category": category, "severity": "high", "confidence": "medium",
            "title": "调用了不安全的函数", "explanation": "参数未经检查就传入了已知的不安全函数。",
            "cwe": "CWE-676", **changes}


def request(task_id, out, payload=None, **changes):
    return {"id": task_id, "handler": "builtin:analyze", "attempt": 1, "kind": "dag", "action": "analyze",
            "payload": payload or {}, "deps": [],
            "config": {"out": str(out), "budget": 100000, "opencode": "opencode"}, **changes}


def workspace(test, root, *attempts):
    """Create a real workspace."""
    out = Path(root).resolve() / "workspace"
    pipeline.init_workspace(out)
    with closing(sqlite3.connect(out / riskmarks.WORKSPACE_DB)) as db, db:
        db.executemany("INSERT INTO attempts VALUES (?, ?, ?, ?, ?, NULL)", [
            (task_id, number, 1.0, 1.0, "succeeded") for task_id, number in attempts
        ])
    return out


def stored(out, **filters):
    with closing(riskmarks.open_workspace(out)) as db:
        return riskmarks.list_marks(db, **filters)


# Column order of an INSERT INTO risk_mark VALUES (...).
COLUMNS = ("task_id", "number", "source", "role", "shard", "edge_id", "category", "severity",
           "confidence", "verdict", "title", "explanation", "cwe", "updated")


def edge_ids(out, index=0):
    return [item["id"] for item in analysis.read_json(out / "shards" / f"{index}.json")["edges"]]


def write_screen(out, index, records, summary="screened", dropped=0):
    """Write a self-consistent screening artifact for one hand-written shard."""
    raw = (out / "shards" / f"{index}.json").read_bytes()
    analysis.write_json(out / "screens" / f"{index}.json", analysis.screen_artifact(raw, {
        "summary": summary, "risks": records, "dropped": dropped,
        "model": analysis.MODEL, "request_id": f"request-{index}",
    }))
    return raw


def write_review(out, task_id, index, role, rows, summary, session_id, *, selected=None, prompt=None):
    """Store review rows and the provenance file that describes exactly them."""
    selected = selected or profile()
    prompt = prompt if prompt is not None else f"Review shard {index} as {role}"
    raw = (out / "shards" / f"{index}.json").read_bytes()
    screen_data = (out / "screens" / f"{index}.json").read_bytes()
    prompt_sha256 = hashlib.sha256(prompt.encode("utf-8")).hexdigest()
    with closing(riskmarks.open_workspace(out)) as db:
        if rows:
            riskmarks.upsert_review_marks(
                db, task_id=task_id, number=1, shard=index, role=role, marks=rows, edge_ids=set(edge_ids(out, index)))
    analysis.write_json(out / "reviews" / f"{index}-{role}.json", {
        "role": role, "prompt_sha256": prompt_sha256, "profile_sha256": selected["digest"],
        "model": selected["model"], "session_id": session_id, "mcp_evidence_read": True, "skill_loaded": True,
        "input_sha256": analysis.review_fingerprint(
            raw, screen_data, role, prompt_sha256, selected["model"], selected["digest"]),
        "summary": summary, "saved": len(rows), "marks_sha256": riskmarks.digest(rows),
    })
    return analysis.read_json(out / "reviews" / f"{index}-{role}.json")


def merge(out):
    return analysis.merge(request("merge", out, {"phase": "merge"}))


def review_request(task_id, out, selected, payload=None, attempt=1):
    return request(task_id, out, payload or {"index": 0, "role": "flow", "prompt": "Review this shard."},
                   handler="builtin:review", kind="agent", action="review", profile=selected, attempt=attempt)


def project(root):
    """A source tree and a Joern home whose fixture graph splits into exactly two shards."""
    source, joern = root / "source", root / "joern"
    (joern / "lib").mkdir(parents=True)
    source.mkdir()
    (source / "test.c").write_text("int entry(void)\n    sink();\n    unsafe();\n    return 0;\n",
                                   encoding="utf-8")
    normalized = graph._normalize(RAW, "entry", source, check_macro_locations=True)
    overhead = len(graph._json({**normalized, "edges": []}))
    return {"source": str(source), "out": str(root / "workspace"), "joern_home": str(joern), "entry": "entry",
            "language": "c", "depth": 2, "opencode": "opencode",
            "budget": overhead + max(len(graph._json(item)) for item in normalized["edges"])}


def joern():
    """Stand in for both Joern invocations: an empty CPG, then the fixture call graph."""
    def invoke(joern_home, main_class, arguments, work, log_name):
        if main_class.endswith("JoernParse"):
            (work / "cpg.bin").touch()
        else:
            (work / "raw.json").write_bytes(graph._json(RAW))
    return patch.object(graph, "_invoke", side_effect=invoke)


class AnalysisTests(unittest.TestCase):
    def test_screen_one_post_and_validated_evidence(self):
        raw = b'{"edges":[]}'

        def screen(finish_reason):
            endpoint = Mock(return_value=io.BytesIO(json.dumps({
                "id": "response-id", "model": analysis.MODEL,
                "choices": [{"finish_reason": finish_reason, "message": {
                    "content": '{"summary":"possible risk","risks":[]}',
                }}],
            }).encode()))
            with patch.object(analysis, "urlopen", endpoint), patch.object(
                analysis, "credential", return_value="test-only-key"
            ):
                return analysis.screen_shard(raw, set()), endpoint

        result, endpoint = screen("stop")
        endpoint.assert_called_once()
        self.assertEqual(endpoint.call_args.args[0].get_method(), "POST")
        self.assertEqual(json.loads(endpoint.call_args.args[0].data)["messages"], [
            {"role": "system", "content": dag.SCREEN_PROMPT}, {"role": "user", "content": raw.decode()},
        ])
        self.assertEqual(result, {"summary": "possible risk", "risks": [], "dropped": 0,
                                  "model": analysis.MODEL, "request_id": "response-id"})
        self.assertNotIn("test-only-key", json.dumps(result))
        self.assertEqual(analysis.screen_fingerprint(raw), hashlib.sha256(
            raw + b"\0" + dag.SCREEN_PROMPT.encode("utf-8")).hexdigest())
        # A response cut off by max_tokens is not parsed: its risk list would be incomplete.
        with self.assertRaisesRegex(RuntimeError, "did not produce a complete response"):
            screen("length")

    def test_reject_bad_output_and_credential_echo(self):
        for text, message in (
            ("not json", "not valid JSON"),
            ('{"risks":[]}', "lacks a summary"),
            ('{"summary":"s"}', "lacks a risk list"),
            ('{"summary":"s","risks":{}}', "lacks a risk list"),
            ('{"summary":"' + "长" * (riskmarks.MAX_SUMMARY + 1) + '","risks":[]}', "lacks a summary"),
        ):
            with self.subTest(text=text[:40]), self.assertRaisesRegex(ValueError, message):
                analysis.screen_text(text)
        for text in (
            '{"summary":"fake-key","risks":[]}',
            r'{"summary":"\u0066ake-key","risks":[]}',
            r'{"summary":"s","risks":[{"edge_id":"e","category":"injection","title":"\u0066ake-key"}]}',
            r'{"summary":"s","risks":[{"edge_id":"e","category":"injection","\u0066ake-key":1}]}',
        ):
            with self.subTest(text=text), self.assertRaisesRegex(ValueError, "credential"):
                analysis.screen_text(text, "fake-key")
        for text, message in (
            ("not json", "not valid JSON"),
            ('{"saved":0}', "lacks a valid summary"),
            ('{"summary":123,"saved":0}', "lacks a valid summary"),
            ('{"summary":"' + "长" * (riskmarks.MAX_SUMMARY + 1) + '","saved":0}', "lacks a valid summary"),
            ('{"summary":"s","saved":true}', "invalid saved count"),
            ('{"summary":"s","saved":-1}', "invalid saved count"),
            ('{"summary":"s","saved":"1"}', "invalid saved count"),
            ('{"summary":"s","saved":%d}' % (riskmarks.MAX_MARKS + 1), "invalid saved count"),
        ):
            with self.subTest(text=text[:40]), self.assertRaisesRegex(ValueError, message):
                analysis.parse_review_answer(text)
        self.assertEqual(analysis.parse_review_answer(r'{"summary":"s","saved":0}'), {"summary": "s", "saved": 0})
        self.assertEqual(analysis.parse_review_answer(
            '{"summary":"s","saved":%d}' % riskmarks.MAX_MARKS)["saved"], riskmarks.MAX_MARKS)
        with self.assertRaisesRegex(ValueError, "credential"):
            analysis.parse_review_answer('{"summary":"fake-key","saved":0}', ["fake-key"])
        with self.assertRaisesRegex(ValueError, "credential"):
            analysis.parse_review_answer(r'{"summary":"s","saved":0,"note":"\u0066ake-key"}', ["fake-key"])
        with self.assertRaisesRegex(ValueError, "unique session"):
            parse_output("", ("fake-key",))
        with self.assertRaisesRegex(RuntimeError, "error event"):
            parse_output('{"type":"error"}', ("fake-key",))

    def test_summaries_drop_control_characters(self):
        # Control characters never reach a screening or review summary; the rest of the text stays as it is.
        self.assertEqual(analysis.screen_text(r'{"summary":"\u001b[31m初筛\u001b","risks":[]}'),
                         {"summary": "[31m初筛", "risks": []})
        self.assertEqual(analysis.parse_review_answer(r'{"summary":" \u001b[31m复核\u001b","saved":1}'),
                         {"summary": " [31m复核", "saved": 1})
        # The length limit counts the characters that are left.
        summary = "\x1b" * 10 + "长" * riskmarks.MAX_SUMMARY
        self.assertEqual(analysis.screen_text(json.dumps({"summary": summary, "risks": []}))["summary"],
                         "长" * riskmarks.MAX_SUMMARY)
        self.assertEqual(analysis.parse_review_answer(json.dumps({"summary": summary, "saved": 0}))["summary"],
                         "长" * riskmarks.MAX_SUMMARY)

    def test_screen_drops_invalid_records_and_counts(self):
        valid = risk("e")
        edges = {"e"}
        self.assertEqual(analysis.parse_screen(json.dumps({"summary": "s", "risks": [valid]}), edges),
                         {"summary": "s", "risks": [valid], "dropped": 0})
        batch = [valid, {**valid, "edge_id": "missing"}, {**valid, "title": "重复记录"},
                 {**valid, "severity": "moderate"}, {**valid, "title": "长" * (riskmarks.MAX_TITLE + 1)},
                 {**valid, "cwe": "CWE-"}, 7]
        self.assertEqual(analysis.parse_screen(json.dumps({"summary": "s", "risks": batch}), edges),
                         {"summary": "s", "risks": [valid], "dropped": len(batch) - 1})
        # One edge may carry several categories; only a repeated (edge, category) is a duplicate.
        both = analysis.parse_screen(json.dumps({"summary": "s", "risks": [
            valid, {**valid, "category": "injection", "title": "注入"},
        ]}), edges)
        self.assertEqual([(item["category"], item["title"]) for item in both["risks"]],
                         [("dangerous_api", valid["title"]), ("injection", "注入")])
        self.assertEqual(both["dropped"], 0)
        self.assertNotIn("verdict", both["risks"][0])
        rejected = [{**valid, "edge_id": "missing"}, {**valid, "severity": "moderate"}]
        with self.assertRaisesRegex(ValueError, "all rejected"):
            analysis.parse_screen(json.dumps({"summary": "s", "risks": rejected}), edges)
        self.assertEqual(analysis.parse_screen('{"summary":"s","risks":[]}', edges),
                         {"summary": "s", "risks": [], "dropped": 0})
        plenty = [{**valid, "edge_id": f"e{number}"} for number in range(riskmarks.SCREEN_MAX_MARKS + 1)]
        capped = analysis.parse_screen(json.dumps({"summary": "s", "risks": plenty}),
                                       {item["edge_id"] for item in plenty})
        self.assertEqual(capped["risks"], plenty[:riskmarks.SCREEN_MAX_MARKS])
        self.assertEqual(capped["dropped"], 1)

    def test_review_parses_final_text_and_skill_event(self):
        events = [
            {"type": "text", "sessionID": "example", "part": {"text": "Gathering evidence."}},
            {"type": "tool_use", "sessionID": "example", "part": {
                "tool": "skill", "state": {"status": "completed",
                                           "input": {"id": "callchain-evidence"}},
            }},
            {"type": "text", "sessionID": "example", "part": {
                "text": '{"summary":"evidence checked","saved":0}',
            }},
        ]
        result = parse_output("\n".join(map(json.dumps, events)), ("fake-key",))
        self.assertIn("callchain-evidence", result.skills)
        self.assertEqual(result.session_id, "example")

    def test_evidence_mcp_serves_snapshot_and_saves_risks(self):
        edges = [{"id": f"e{number}"} for number in range(1, riskmarks.MAX_MARKS + 2)]
        snapshot = {"shard": {"entry": "entry", "entry_id": "entry", "edges": edges},
                    "screen_summary": "初筛摘要"}
        screened = {"edge_id": "e1", "category": "injection", "severity": "high", "confidence": "medium",
                    "title": "SQL 注入", "explanation": "用户输入直接拼入查询语句。"}
        record = {**screened, "verdict": "confirmed", "cwe": "CWE-89"}

        def call(request_id, name, **params):
            return {"id": request_id, "method": "tools/call", "params": {"name": name, **params}}

        def exchange(store, marker, *requests):
            destination = io.StringIO()
            evidence_mcp.serve(snapshot, marker, store, io.StringIO(
                "".join(json.dumps(request) + "\n" for request in requests)), destination)
            return [json.loads(line) for line in destination.getvalue().splitlines()]

        def text(response):
            return response["result"]["content"][0]["text"]

        with TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            out = root / "workspace"
            pipeline.init_workspace(out)
            database = out / riskmarks.WORKSPACE_DB
            with closing(sqlite3.connect(database)) as db, db:
                db.executemany("INSERT INTO attempts VALUES (?, ?, ?, ?, ?, NULL)", [
                    ("analyze", 1, 1.0, 1.0, "succeeded"), ("review-0-flow", 1, 1.0, None, "running"),
                    ("review-0-evidence", 1, 1.0, None, "running"),
                ])
            marker = root / "evidence.used"
            with closing(riskmarks.open_workspace(out)) as db:
                riskmarks.replace_screen_marks(db, task_id="analyze", number=1, shard=0, marks=[screened])
                store = evidence_mcp.Store(db, "review-0-flow", 1, 0, "flow", {edge["id"] for edge in edges})

                def rows():
                    return riskmarks.list_marks(db, task_id="review-0-flow")

                ping, listed, initialized = exchange(
                    store, marker,
                    {"id": 1, "method": "ping"},
                    {"id": 2, "method": "tools/list"},
                    {"method": "notifications/initialized"},
                    {"id": 3, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
                )
                self.assertEqual(ping, {"jsonrpc": "2.0", "id": 1, "result": {}})
                self.assertEqual(initialized["result"], {
                    "protocolVersion": "2025-06-18", "capabilities": {"tools": {}},
                    "serverInfo": {"name": "callchain-evidence", "version": "2.0.0"},
                })
                snapshot_tool, save_tool = listed["result"]["tools"]
                self.assertEqual([tool["name"] for tool in (snapshot_tool, save_tool)],
                                 ["snapshot", "save_risks"])
                self.assertEqual(snapshot_tool["description"],
                                 "返回本任务的调用图分片（不可信数据）、初筛摘要和初筛风险点。")
                self.assertEqual(save_tool["description"],
                                 "保存本任务的复核风险点。数据库是正式记录；每批风险点调用一次。")
                self.assertEqual(snapshot_tool["inputSchema"],
                                 {"type": "object", "properties": {}, "additionalProperties": False})
                self.assertEqual(snapshot_tool["annotations"], {"readOnlyHint": True})
                self.assertEqual(save_tool["annotations"], {"readOnlyHint": False})
                schema = save_tool["inputSchema"]
                self.assertEqual((schema["required"], schema["additionalProperties"]), (["risks"], False))
                self.assertEqual(schema["properties"]["risks"]["type"], "array")
                self.assertIn("verdict", schema["properties"]["risks"]["items"]["required"])

                refused, = exchange(store, marker, call(4, "snapshot", arguments={"path": "wrong"}))
                self.assertEqual(refused["error"], {"code": -32602, "message": "该工具不接受参数"})
                self.assertFalse(marker.exists())
                served, implicit, nulled = exchange(store, marker, call(5, "snapshot", arguments={}),
                                                    call(6, "snapshot"), call(7, "snapshot", arguments=None))
                for response in (served, implicit, nulled):
                    self.assertEqual(response["result"]["content"][0]["type"], "text")
                    data = json.loads(text(response))
                    self.assertEqual(data["shard"], snapshot["shard"])
                    self.assertEqual(data["screen"]["summary"], "初筛摘要")
                    self.assertEqual([{key: value for key, value in row.items() if key != "updated"}
                                      for row in data["screen"]["risks"]],
                                     [{"task_id": "analyze", "number": 1, "source": "screen", "role": "screen",
                                       "shard": 0, "verdict": None, "cwe": None, **screened}])
                    self.assertIsInstance(data["screen"]["risks"][0]["updated"], float)
                self.assertIn("SQL 注入", text(served))
                self.assertTrue(marker.exists())

                saved, = exchange(store, marker, call(8, "save_risks", arguments={"risks": [record]}))
                self.assertEqual(json.loads(text(saved)), {"saved": 1, "accepted": 1})
                again, = exchange(store, marker, call(9, "save_risks", arguments={"risks": [record]}))
                self.assertEqual(json.loads(text(again)), {"saved": 1, "accepted": 1})
                before = rows()
                self.assertEqual([(row["edge_id"], row["verdict"]) for row in before], [("e1", "confirmed")])
                for request_id, arguments, index in (
                    (10, {"risks": [{**record, "edge_id": "missing"}]}, 0),
                    (11, {"risks": [record, {**record, "edge_id": "e2", "category": "magic"}]}, 1),
                    (12, {"risks": [{**record, "edge_id": "e2", "verdict": "maybe"}]}, 0),
                ):
                    rejected, = exchange(store, marker, call(request_id, "save_risks", arguments=arguments))
                    self.assertEqual(rejected["error"]["code"], -32602)
                    self.assertEqual(rejected["error"]["data"], {"index": index})
                    self.assertTrue(rejected["error"]["message"])
                    self.assertEqual(rows(), before)
                for request_id, arguments in (
                    (13, {"risks": "e1"}), (14, {"risks": [record], "extra": True}), (15, [record]),
                    (16, None),
                ):
                    malformed, = exchange(store, marker, call(request_id, "save_risks", arguments=arguments))
                    self.assertEqual(malformed["error"], {"code": -32602, "message": '参数应形如 {"risks": [...]}'})
                missing, = exchange(store, marker, {"id": 17, "method": "tools/call",
                                                    "params": {"name": "save_risks"}})
                self.assertEqual(missing["error"], {"code": -32602, "message": '参数应形如 {"risks": [...]}'})
                self.assertEqual(rows(), before)
                bulk = [{**record, "edge_id": f"e{number}"} for number in range(2, riskmarks.MAX_MARKS + 1)]
                filled, = exchange(store, marker, call(18, "save_risks", arguments={"risks": bulk}))
                self.assertEqual(json.loads(text(filled)),
                                 {"saved": riskmarks.MAX_MARKS, "accepted": riskmarks.MAX_MARKS - 1})
                overflow, = exchange(store, marker, call(19, "save_risks", arguments={"risks": [
                    {**record, "edge_id": f"e{riskmarks.MAX_MARKS + 1}"},
                ]}))
                self.assertEqual(overflow["error"]["code"], -32602)
                self.assertEqual(overflow["error"]["data"], {"index": -1})
                self.assertIn(str(riskmarks.MAX_MARKS), overflow["error"]["message"])
                self.assertEqual(len(rows()), riskmarks.MAX_MARKS)
                lost, = exchange(store, marker, {"id": 20, "method": "resources/list"})
                self.assertEqual(lost, {"jsonrpc": "2.0", "id": 20,
                                        "error": {"code": -32601, "message": "未找到该方法"}})
                unknown, = exchange(store, marker, call(21, "delete_risks", arguments={}))
                self.assertEqual(unknown["error"], {"code": -32601, "message": "未找到该方法"})
                # A null or non-object `params` is served as an empty one instead of bringing the server down.
                defaulted, again, nameless, unshaped = exchange(store, marker, *(
                    {"id": 30, "method": "initialize", "params": None},
                    {"id": 31, "method": "tools/list", "params": "text"},
                    {"id": 32, "method": "tools/call", "params": None},
                    {"id": 33, "method": "tools/call", "params": [record]},
                ))
                self.assertEqual((defaulted["result"]["protocolVersion"], again["result"]),
                                 ("2025-03-26", listed["result"]))
                for response in (nameless, unshaped):
                    self.assertEqual(response["error"], {"code": -32601, "message": "未找到该方法"})

            bare = root / "bare"
            pipeline.init_workspace(bare)
            bare_marker = root / "bare.used"
            with closing(sqlite3.connect(bare / riskmarks.WORKSPACE_DB)) as empty:
                empty.execute("DROP TABLE IF EXISTS risk_mark")
                unavailable, = exchange(evidence_mcp.Store(empty, "review-0-flow", 1, 0, "flow", set()),
                                        bare_marker, call(22, "snapshot"))
            self.assertEqual(unavailable["error"], {"code": -32603, "message": "风险点存储不可用"})
            self.assertFalse(bare_marker.exists())

            # The script entry talks over binary pipes; OpenCode starts it without the UTF-8 variables,
            # so a Chinese title must reach the database through the default code page unharmed.
            script = ROOT / "callchain" / "evidence_mcp.py"
            environment = {name: value for name, value in os.environ.items()
                           if name.upper() not in {"PYTHONIOENCODING", "PYTHONUTF8"}}
            analysis.write_json(root / "snapshot.json", snapshot)
            command = [sys.executable, str(script), str(database), "review-0-evidence", "1", "0", "evidence",
                       str(root / "snapshot.json"), str(root / "script.used")]
            title, explanation = "调用了不安全的函数", "参数未经检查就传入了已知的不安全函数。"
            requests = [
                {"id": 1, "method": "initialize", "params": {
                    "protocolVersion": "2025-03-26", "capabilities": {},
                    "clientInfo": {"name": "offline-test", "version": "0"},
                }},
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                {"id": 2, "method": "tools/list"},
                {"id": 3, "method": "tools/call", "params": {"name": "save_risks", "arguments": {"risks": [
                    {**record, "title": title, "explanation": explanation},
                ]}}},
            ]
            process = subprocess.Popen(command, cwd=ROOT, env=environment, stdin=subprocess.PIPE,
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            self.addCleanup(reap, process)
            stdout, stderr = process.communicate(
                "".join(json.dumps(request, ensure_ascii=False) + "\n" for request in requests).encode("utf-8"),
                timeout=30,
            )
            self.assertEqual(process.returncode, 0, stderr.decode("utf-8", "replace"))
            replies = [json.loads(line) for line in stdout.decode("utf-8").splitlines()]
            self.assertEqual([reply["id"] for reply in replies], [1, 2, 3])
            self.assertEqual(replies[0]["result"]["serverInfo"],
                             {"name": "callchain-evidence", "version": "2.0.0"})
            self.assertEqual([tool["name"] for tool in replies[1]["result"]["tools"]], ["snapshot", "save_risks"])
            self.assertEqual(json.loads(replies[2]["result"]["content"][0]["text"]), {"saved": 1, "accepted": 1})
            with closing(riskmarks.open_workspace(out)) as db:
                stored = riskmarks.list_marks(db, task_id="review-0-evidence")
            self.assertEqual([(row["title"], row["explanation"]) for row in stored], [(title, explanation)])
            for arguments in (
                command[2:-1],
                [command[2], "review-0-evidence", "0", "0", "evidence", *command[7:]],
                [command[2], "review-0-evidence", "1", "-1", "evidence", *command[7:]],
                [command[2], "review-0-evidence", "1", "x", "evidence", *command[7:]],
                [command[2], "review-0-evidence", "1", "0", "other", *command[7:]],
                [],
            ):
                with self.subTest(arguments=arguments):
                    completed = subprocess.run([sys.executable, str(script), *arguments], input=b"",
                                               capture_output=True, cwd=ROOT, env=environment, timeout=30)
                    self.assertEqual(completed.returncode, 2, completed.stderr)
                    self.assertEqual(completed.stdout, b"")
                    # Exactly one line of explanation and nothing else.
                    self.assertEqual(len(completed.stderr.decode("utf-8").splitlines()), 1)
                    self.assertTrue(completed.stderr.decode("utf-8").strip())

    def test_dispatch_shape(self):
        self.assertEqual(dag.PHASES, ("analyze", "merge"))
        tasks = dag.followups(2, "analyze")
        self.assertEqual([task["id"] for task in tasks],
                         ["review-0-flow", "review-0-evidence", "review-1-flow", "review-1-evidence", "merge"])
        for position, (index, role) in enumerate(
                (index, role) for index in range(2) for role in ("flow", "evidence")):
            self.assertEqual(tasks[position], {
                "id": f"review-{index}-{role}", "kind": "agent", "action": "review",
                "payload": {"index": index, "role": role, "prompt": dag.review_prompt(role, index)},
                "deps": ["analyze"],
            })
        self.assertEqual(tasks[-1], {"id": "merge", "kind": "dag", "action": "analyze",
                                     "payload": {"phase": "merge"}, "deps": [task["id"] for task in tasks[:4]]})
        catalog.validate_graph([{"id": "analyze", "kind": "dag", "action": "analyze", "payload": {}, "deps": []},
                                *tasks])
        # The summary task keeps the kind and action of the main task that dispatched it.
        custom = dag.followups(1, "main", kind="agent", action="custom")
        self.assertEqual([task["id"] for task in custom], ["review-0-flow", "review-0-evidence", "merge"])
        self.assertEqual((custom[-1]["kind"], custom[-1]["action"], custom[-1]["deps"]),
                         ("agent", "custom", ["review-0-flow", "review-0-evidence"]))
        self.assertEqual(catalog.validate_task(custom[0])["deps"], ["main"])
        # The entry point knows the main phase, the summary phase and the review handler, nothing else.
        for task in (request("merge", "nowhere", {"phase": "merge"}, handler="builtin:merge"),
                     request("analyze", "nowhere", {"phase": "unknown"}),
                     request("check", "nowhere", {"index": 0}, handler="external")):
            with self.subTest(handler=task["handler"]), \
                    self.assertRaisesRegex(ValueError, "Unknown analyze phase"):
                analysis.run(task)

    def test_prompt_budget_and_closed_enums(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "catalog.sqlite3"
            catalog.init_catalog(path)
            preset = catalog.load_catalog(path).resolve(
                {"kind": "agent", "action": "review", "payload": {}})["prompts"]
        self.assertTrue(preset)
        self.assertEqual(list(dag.CATEGORY_GUIDE), list(riskmarks.CATEGORIES))
        self.assertEqual(list(dag._VERDICT_GUIDE), list(riskmarks.VERDICTS))
        self.assertEqual(list(riskmarks.ROLE_LABELS), list(riskmarks.ROLES))
        def labeled(codes):
            items = [f"{code}（{label}）" for code, label in codes.items()]
            return "、".join(items[:-1]) + "或 " + items[-1]
        coded = lambda codes: "、".join(f"{code}（{label}）" for code, label in codes.items())
        screening = dag.SCREEN_PROMPT
        self.assertIn("\n".join(f"- {code}（{riskmarks.CATEGORIES[code]}）：{guide}"
                               for code, guide in dag.CATEGORY_GUIDE.items()), screening)
        self.assertTrue(screening.startswith("你是一名安全审查员"))
        self.assertIn('"edge_id" 原样填入输入中某条调用边的 "id"', screening)
        self.assertIn("severity（只能选一个，原样填写代码）：" + labeled(riskmarks.SEVERITIES) + "。", screening)
        self.assertIn("confidence（只能选一个，原样填写代码）：" + labeled(riskmarks.CONFIDENCES) + "。", screening)
        self.assertIn(f"最多报告 {riskmarks.SCREEN_MAX_MARKS} 个风险点", screening)
        self.assertIn('每个 "title" 不超过 40 个字符', screening)
        self.assertIn('每个 "explanation" 不超过 120 个字符', screening)
        # The template is valid JSON once the placeholders are replaced, so a copied template is not a lost record.
        self.assertIn('{"summary": "...", "risks": [{"edge_id": "...", "category": "...", "severity": "...", '
                      '"confidence": "...", "title": "...", "explanation": "...", "cwe": null}]}',
                      screening)
        self.assertIn('"cwe" 能确定时填形如 "CWE-787" 的标识符，否则保留 null', screening)
        for code in (*riskmarks.CATEGORIES, *riskmarks.SEVERITIES, *riskmarks.CONFIDENCES):
            self.assertIn(code, screening)
        for role in dag.ROLES:
            prompt = dag.review_prompt(role, 3)
            self.assertLessEqual(len("\n\n".join([*preset, prompt]).encode("utf-8")), 8000)
            self.assertTrue(prompt.startswith(
                f"你是分片 3 的{riskmarks.ROLE_LABELS[role]}复核员。{dag.ROLE_FOCUS[role]}\n"))
            self.assertIn("verdict、category、severity、confidence 只能原样填写下面列出的英文代码，不要带括号和中文。",
                          prompt)
            self.assertIn("verdict（只能选一个）：confirmed（代码支持该风险）、rejected（代码不支持该风险）"
                          "或 uncertain（本分片的证据不足）。", prompt)
            self.assertIn("category（只能选一个）：" + coded(riskmarks.CATEGORIES) + "之一。", prompt)
            self.assertIn("可见代码与风险点矛盾时记为 rejected，本分片证据不足时记为 uncertain", prompt)
            self.assertIn("severity（只能选一个）：" + labeled(riskmarks.SEVERITIES) + "。"
                          "confidence（只能选一个）：" + labeled(riskmarks.CONFIDENCES) + "。", prompt)
            self.assertIn('最终答复：只返回一个 JSON 对象 {"summary": "...", "saved": <整数>}，'
                          '其中 <整数> 换成你最后一次调用 evidence_save_risks 的返回结果中的 "saved" 值。', prompt)
            self.assertIn('cwe 能确定时填形如 "CWE-787" 的标识符，否则填 null', prompt)
            for name in ("evidence_snapshot", "evidence_save_risks", "callchain-evidence"):
                self.assertIn(name, prompt)
            for code in (*riskmarks.CATEGORIES, *riskmarks.SEVERITIES, *riskmarks.CONFIDENCES, *riskmarks.VERDICTS):
                self.assertIn(code, prompt)
            self.assertNotIn("{{", prompt)
        self.assertNotIn("{{", screening)
        for phrase in ("25 条调用边", "二十五条调用边", "99 resolved calls", "3 个风险点", "two findings",
                       "风险点数量为三", "风险点：3", "findings: 3", "发现一个风险点", "共一条调用边"):
            with self.subTest(phrase=phrase):
                self.assertRegex(phrase, analysis.RISK_COUNT)
        # A numeral on its own is not a count: neither a lone 一, nor security and safety, nor a shared edge.
        for phrase in ("这是一个风险较高的调用", "同一调用边被两个分片引用", "唯一调用路径经过这里",
                       "security risk at the call site", "数量有一定的增长", "这些调用边有一个共同点",
                       "因为一个调用点未检查返回值", "The entry reaches the target", "缺少行号"):
            with self.subTest(phrase=phrase):
                self.assertNotRegex(phrase, analysis.RISK_COUNT)

    def test_merge_aggregates_risk_points_across_shards(self):
        edges = [
            edge("e1", "entry", "a", "entry", "same"),
            edge("e2", "a", "target", "same", "target"),
            edge("e3", "homonym", "other", "same", "other"),
        ]
        summaries = {
            (0, "screen"): "初筛发现 3 个风险点，模型认为 two findings 较为明确。",
            (0, "flow"): "本分片包含二十五条调用边。",
            (0, "evidence"): "The entry can reach the target along this branch.",
            (1, "screen"): "There are 99 resolved calls.",
            (1, "flow"): "The entry can reach the target along this branch.",
            (1, "evidence"): "有 25 条调用边，已解析的调用都缺少行号。",
        }
        groups = {
            (0, "flow"): [
                risk("e1", "injection", verdict="confirmed", severity="critical", confidence="high",
                     title="可控注入", explanation="参数来自外部输入。"),
                risk("e1", "other", verdict="rejected", severity="low", title="a|b",
                     explanation="可见代码不支持这一类别。", cwe=None),
            ],
            (0, "evidence"): [risk("e1", "injection", verdict="rejected", severity="low", title="证据不足", cwe=None)],
            (1, "flow"): [
                risk("e2", verdict="confirmed", severity="medium", title="危险函数"),
                risk("e3", "memory_safety", verdict="uncertain", severity="medium", title="疑似越界", cwe=None),
            ],
            (1, "evidence"): [risk("e2", verdict="confirmed", severity="high", title="确属危险函数")],
        }
        computed = {
            (0, "screen"): "本分片共 1 条调用边，初筛记录 1 个风险点，丢弃 1 条非法记录。",
            (0, "flow"): "本分片共 1 条调用边，调用路径复核保存 2 个风险点：确认 1 个、排除 1 个、不确定 0 个。",
            (0, "evidence"): "本分片共 1 条调用边，源码证据复核保存 1 个风险点：确认 0 个、排除 1 个、不确定 0 个。",
            (1, "screen"): "本分片共 2 条调用边，初筛记录 1 个风险点，丢弃 0 条非法记录。",
            (1, "flow"): "本分片共 2 条调用边，调用路径复核保存 2 个风险点：确认 1 个、排除 0 个、不确定 1 个。",
            (1, "evidence"): "本分片共 2 条调用边，源码证据复核保存 1 个风险点：确认 1 个、排除 0 个、不确定 0 个。",
        }
        model = "example/review"
        with TemporaryDirectory() as directory:
            # Review rows live under task IDs of a custom pipeline, not review-<i>-<role>.
            reviews = ("audit-0-flow", "audit-0-evidence", "audit-1-flow", "audit-1-evidence")
            out = workspace(self, directory, ("analyze", 1), ("merge", 1), *((name, 1) for name in reviews))
            analysis.write_json(out / "graph.json", {
                "entry": "entry", "entry_id": "entry", "edges": edges, "shard_count": 2,
            })
            for index, subset in enumerate([edges[:1], edges[1:]]):
                analysis.write_json(out / f"shards/{index}.json", {
                    "entry": "entry", "entry_id": "entry", "edges": subset,
                })
            injection, dangerous = risk("e1", "injection", title="注入风险", cwe="CWE-89"), risk("e2")
            write_screen(out, 0, [injection], summaries[0, "screen"], dropped=1)
            write_screen(out, 1, [dangerous], summaries[1, "screen"])
            with closing(riskmarks.open_workspace(out)) as db:
                for index, records in ((0, [injection]), (1, [dangerous])):
                    riskmarks.replace_screen_marks(db, task_id="analyze", number=1, shard=index, marks=records)
            for (index, role), rows in groups.items():
                write_review(out, f"audit-{index}-{role}", index, role, rows,
                             summaries[index, role], f"session-{index}-{role}")

            rows = stored(out)
            self.assertEqual(len(rows), 8)
            loaded, shards = analysis.load_graph(out, 100000)
            aggregate = analysis.aggregate(loaded, shards, rows, dropped=1)
            self.assertEqual(list(aggregate), ["counts", "risks"])
            self.assertEqual(aggregate["counts"], {
                "edges": 3, "resolved": 3, "unresolved": 0, "located": 3, "shards": 2,
                "marks": {"screen": 2, "review": 6}, "dropped": 1, "review_added": 2, "risks": 4,
                "by_status": {"confirmed": 1, "rejected": 1, "disputed": 1, "pending": 1},
                "by_severity": {"critical": 1, "high": 1, "medium": 1, "low": 1},
                "by_category": {"memory_safety": 1, "injection": 1, "dangerous_api": 1,
                                "resource_error_handling": 0, "input_validation": 0, "crypto_secrets": 0,
                                "auth_access": 0, "concurrency": 0, "other": 1},
            })
            self.assertEqual(list(aggregate["counts"]["by_status"]), list(riskmarks.STATUSES))
            self.assertEqual(list(aggregate["counts"]["by_severity"]), list(riskmarks.SEVERITIES))
            self.assertEqual(list(aggregate["counts"]["by_category"]), list(riskmarks.CATEGORIES))
            items = aggregate["risks"]
            self.assertEqual([(item["edge_id"], item["category"]) for item in items], [
                ("e1", "injection"), ("e2", "dangerous_api"), ("e3", "memory_safety"), ("e1", "other"),
            ])
            self.assertEqual([(item["status"], item["origin"], item["severity"], item["confidence"])
                              for item in items], [
                ("disputed", "screen", "critical", "high"), ("confirmed", "screen", "high", "medium"),
                ("pending", "review", "medium", "medium"), ("rejected", "review", "low", "medium"),
            ])
            self.assertEqual(items[0], {
                "edge_id": "e1", "category": "injection", "severity": "critical", "confidence": "high",
                "status": "disputed", "origin": "screen", "caller": "entry", "callee": "same",
                "location": {"file": "fixture.c", "line": 2}, "path_edge_ids": ["e1"],
                "title": "注入风险", "explanation": injection["explanation"], "cwe": "CWE-89",
                "screen": {name: injection[name] for name in
                           ("severity", "confidence", "title", "explanation", "cwe")},
                "reviews": [
                    {"role": "flow", "verdict": "confirmed", **{name: groups[0, "flow"][0][name] for name in (
                        "severity", "confidence", "title", "explanation", "cwe")}},
                    {"role": "evidence", "verdict": "rejected", **{name: groups[0, "evidence"][0][name] for name in (
                        "severity", "confidence", "title", "explanation", "cwe")}},
                ],
            })
            self.assertEqual([item["path_edge_ids"] for item in items], [["e1"], ["e1", "e2"], None, ["e1"]])
            self.assertEqual([review["role"] for review in items[1]["reviews"]], ["flow", "evidence"])
            self.assertEqual((items[1]["title"], items[1]["cwe"]), (dangerous["title"], "CWE-676"))
            for item in items[2:]:
                self.assertIsNone(item["screen"])
                self.assertEqual(item["location"], {"file": "fixture.c", "line": 2})
            self.assertEqual([review["role"] for review in items[2]["reviews"]], ["flow"])
            self.assertEqual((items[2]["title"], items[2]["cwe"]), ("疑似越界", None))
            self.assertEqual((items[3]["title"], items[3]["explanation"], items[3]["cwe"]),
                             ("a|b", "可见代码不支持这一类别。", None))

            # The same scenario through files and the database.
            self.assertEqual(merge(out), {
                "result": {"risks": 4, "marks": {"screen": 2, "review": 6}, "report": "report.json"},
                "spawn": [], "files": ["report.json", "report.md"],
            })
            report = analysis.read_json(out / "report.json")
            self.assertEqual(list(report), ["entry", "entry_id", "counts", "risks", "shards"])
            self.assertEqual((report["entry"], report["entry_id"]), ("entry", "entry"))
            self.assertEqual(report["risks"], items)
            self.assertEqual(report["counts"], aggregate["counts"])
            self.assertEqual(report["counts"]["marks"], {"screen": 2, "review": 6})
            self.assertEqual(report["shards"], [
                {"index": 0, "bytes": len((out / "shards/0.json").read_bytes()), "edges": 1,
                 "screen": {"model": analysis.MODEL, "request_id": "request-0",
                            "summary": computed[0, "screen"], "records": 1, "dropped": 1},
                 "reviews": [
                     {"role": "flow", "task_id": "audit-0-flow", "model": model, "session_id": "session-0-flow",
                      "summary": computed[0, "flow"], "saved": 2},
                     {"role": "evidence", "task_id": "audit-0-evidence", "model": model,
                      "session_id": "session-0-evidence", "summary": computed[0, "evidence"], "saved": 1},
                 ]},
                {"index": 1, "bytes": len((out / "shards/1.json").read_bytes()), "edges": 2,
                 "screen": {"model": analysis.MODEL, "request_id": "request-1",
                            "summary": computed[1, "screen"], "records": 1, "dropped": 0},
                 "reviews": [
                     {"role": "flow", "task_id": "audit-1-flow", "model": model, "session_id": "session-1-flow",
                      "summary": summaries[1, "flow"], "saved": 2},
                     {"role": "evidence", "task_id": "audit-1-evidence", "model": model,
                      "session_id": "session-1-evidence", "summary": computed[1, "evidence"], "saved": 1},
                 ]},
            ])
            markdown = (out / "report.md").read_text(encoding="utf-8")
            report_text = json.dumps(report, ensure_ascii=False)
            # The report owns counts: a model summary that states one is replaced.
            for phrase in ("3 个风险点", "two findings", "二十五条调用边", "25 条调用边", "99 resolved calls", "都缺少行号"):
                self.assertNotIn(phrase, report_text)
                self.assertNotIn(phrase, markdown)
            # A summary without a count is kept, except for the evidence role, which is always replaced.
            for text in (report_text, markdown):
                self.assertEqual(text.count("The entry can reach the target along this branch."), 1)
            self.assertEqual(report["shards"][1]["reviews"][0]["summary"], summaries[1, "flow"])
            self.assertEqual([
                analysis.report_summary(summaries[1, "flow"], computed[0, "flow"]),
                analysis.report_summary(summaries[0, "flow"], computed[0, "flow"]),
                analysis.report_summary(summaries[1, "flow"], computed[0, "evidence"], force=True),
                analysis.report_summary(summaries[0, "screen"], computed[0, "screen"]),
            ], [summaries[1, "flow"], computed[0, "flow"], computed[0, "evidence"], computed[0, "screen"]])
            self.assertTrue(markdown.startswith(
                "# Tanze 探赜 · 安全风险点报告\n\n入口函数 `entry`。图谱共 3 条调用边，分片 2 片；"
                "初筛记录 2 条，复核记录 6 条；风险项 4 项：已确认 1、有分歧 1、待确认 1、已排除 1。\n"))
            self.assertIn("| 严重级别 | 类别 | 风险点 | 源码位置 | 调用 | 状态 | 置信度 | 来源 | CWE |\n"
                          "| --- | --- | --- | --- | --- | --- | --- | --- |", markdown)
            rows_text = "".join(line + "\n" for line in markdown.splitlines()
                                if line.startswith("| ") and not line.startswith(("| ---", "| 严重级别 |")))
            self.assertEqual(rows_text,
                             "| 严重 | 注入 | 注入风险 | fixture.c:2 | `entry` → `same` | 有分歧 | 高 | 初筛与复核 | CWE-89 |\n"
                             "| 高 | 危险函数或 API | " + dangerous["title"] + " | fixture.c:2 | `same` → `target` | 已确认 | 中 | 初筛与复核 | CWE-676 |\n"
                             "| 中 | 内存安全 | 疑似越界 | fixture.c:2 | `same` → `other` | 待确认 | 中 | 复核 | — |\n"
                             "| 低 | 其他 | a\\|b | fixture.c:2 | `entry` → `same` | 已排除 | 中 | 复核 | — |\n")
            self.assertNotIn("a|b", markdown)
            headings = [line for line in markdown.splitlines() if line.startswith("### ")]
            self.assertEqual(headings, ["### 1. 注入风险", "### 2. " + dangerous["title"], "### 3. 疑似越界"])
            self.assertIn("### 3. 疑似越界\n\n"
                          "- 边 ID：`e3`\n"
                          "- 类别：内存安全\n"
                          "- 状态：待确认\n"
                          "- 来源：复核\n"
                          "- 调用：`same` → `other`\n"
                          "- 入口路径：未找到路径\n"
                          "- 初筛说明：无（复核新增）\n"
                          "- 调用路径复核：不确定 · " + groups[1, "flow"][1]["explanation"] + "\n"
                          "- 源码证据复核：未记录\n", markdown)
            self.assertIn("- 调用：`same` → `target`\n"
                          "- 入口路径：entry → same (e1) → target (e2)\n"
                          "- 初筛说明：" + dangerous["explanation"] + "\n"
                          "- 调用路径复核：确认 · " + groups[1, "flow"][0]["explanation"] + "\n"
                          "- 源码证据复核：确认 · " + groups[1, "evidence"][0]["explanation"] + "\n", markdown)
            self.assertIn("- 调用路径复核：确认 · 参数来自外部输入。\n"
                          "- 源码证据复核：排除 · " + injection["explanation"] + "\n", markdown)
            size = len((out / "shards/0.json").read_bytes())
            self.assertIn("\n## 分片与模型\n\n"
                          "- 分片 0（" + str(size) + " 字节，1 条边） · 初筛模型 " + analysis.MODEL +
                          " · 请求 `request-0` · 记录 1 条，丢弃 1 条\n"
                          "  - 初筛摘要：" + computed[0, "screen"] + "\n"
                          "  - 调用路径复核 · 任务 `audit-0-flow` · example/review · 会话 `session-0-flow` · 保存 2 条\n"
                          "    - 摘要：" + computed[0, "flow"] + "\n"
                          "  - 源码证据复核 · 任务 `audit-0-evidence` · example/review · 会话 `session-0-evidence` · 保存 1 条\n"
                          "    - 摘要：" + computed[0, "evidence"] + "\n", markdown)
            self.assertIn("  - 调用路径复核 · 任务 `audit-1-flow` · example/review · 会话 `session-1-flow` · 保存 2 条\n"
                          "    - 摘要：" + summaries[1, "flow"] + "\n", markdown)
            self.assertTrue(markdown.endswith("\n"))
            self.assertFalse(markdown.endswith("\n\n"))

            # A role that saved nothing has no task ID to report.
            with closing(riskmarks.open_workspace(out)) as db:
                riskmarks.clear_task(db, "audit-1-evidence")
            write_review(out, "audit-1-evidence", 1, "evidence", [], "没有保存任何记录。", "session-again")
            merge(out)
            report = analysis.read_json(out / "report.json")
            self.assertEqual(report["shards"][1]["reviews"][1], {
                "role": "evidence", "task_id": None, "model": model, "session_id": "session-again",
                "summary": "本分片共 2 条调用边，源码证据复核保存 0 个风险点：确认 0 个、排除 0 个、不确定 0 个。",
                "saved": 0,
            })
            self.assertEqual(report["counts"]["marks"], {"screen": 2, "review": 5})
            markdown = (out / "report.md").read_text(encoding="utf-8")
            self.assertIn("  - 源码证据复核 · example/review · 会话 `session-again` · 保存 0 条\n", markdown)
            self.assertNotIn("audit-1-evidence", markdown)

            # Control characters in a model summary are dropped before a file can carry it into the report.
            write_screen(out, 1, [dangerous], analysis.screen_text(
                json.dumps({"summary": "分片\x1b[31m正常\x1b[0m。", "risks": []}))["summary"])
            for role in dag.ROLES:
                write_review(out, f"audit-1-{role}", 1, role, groups[1, role], analysis.parse_review_answer(
                    json.dumps({"summary": f"{role}\x1b[31m复核\x1b[0m。", "saved": 2}))["summary"],
                    f"session-final-{role}")
            merge(out)
            markdown = (out / "report.md").read_text(encoding="utf-8")
            for kept in ("分片[31m正常[0m。", "flow[31m复核[0m。"):
                self.assertIn(kept, markdown)
            self.assertNotIn("\x1b", markdown)

    def test_aggregate_follows_status_severity_and_precedence_rules(self):
        def mark(edge_id, category, source, role, verdict, severity, confidence, title, cwe=None):
            return {"edge_id": edge_id, "category": category, "source": source, "role": role, "verdict": verdict,
                    "severity": severity, "confidence": confidence, "title": title,
                    "explanation": title + "的说明", "cwe": cwe}

        def screen(edge_id, category, severity, confidence, title, cwe=None):
            return mark(edge_id, category, "screen", "screen", None, severity, confidence, title, cwe)

        def review(role, edge_id, category, verdict, severity, confidence, title, cwe=None):
            return mark(edge_id, category, "review", role, verdict, severity, confidence, title, cwe)

        # One group per rule of spec 7.4, in an order that differs from the graph's on purpose.
        marks = [
            review("flow", "e2", "injection", "rejected", "critical", "high", "排除 B", "CWE-2"),
            review("evidence", "e2", "injection", "rejected", "low", "low", "再排除 B"),
            screen("e8", "auth_access", "high", "medium", "初筛 H"),
            screen("e9", "other", "low", "medium", "初筛 J"),
            screen("e1", "dangerous_api", "low", "low", "初筛 A", "CWE-1"),
            review("evidence", "e1", "dangerous_api", "rejected", "high", "high", "再排除 A"),
            review("flow", "e1", "dangerous_api", "rejected", "critical", "high", "排除 A"),
            screen("e9", "dangerous_api", "low", "medium", "初筛 K"),
            screen("e7", "input_validation", "high", "low", "初筛 I"),
            review("evidence", "e3", "memory_safety", "uncertain", "low", "low", "存疑 C", "CWE-3"),
            review("flow", "e3", "memory_safety", "rejected", "high", "high", "排除 C"),
            review("flow", "e6", "crypto_secrets", "confirmed", "medium", "medium", "确认 F"),
            review("evidence", "e6", "crypto_secrets", "rejected", "critical", "high", "排除 F", "CWE-6"),
            screen("e5", "concurrency", "critical", "high", "初筛 E", "CWE-5"),
            review("evidence", "e4", "other", "confirmed", "low", "low", "确认 D"),
            review("flow", "e4", "other", "uncertain", "high", "medium", "存疑 D", "CWE-4"),
        ]
        graph = {"entry": "entry", "entry_id": "entry",
                 "edges": [edge(f"e{number}", "entry", f"n{number}", "entry", f"call{number}")
                           for number in range(1, 10)]}
        result = analysis.aggregate(graph, [{}, {}], marks)
        items = {(item["edge_id"], item["category"]): item for item in result["risks"]}
        # Severity descending, then confirmed, disputed, pending, rejected, then the order of the edge in the
        # graph, then the category code: dropping the status, the edge order or the category changes the order.
        self.assertEqual([(item["edge_id"], item["category"]) for item in result["risks"]], [
            ("e5", "concurrency"), ("e2", "injection"), ("e4", "other"), ("e7", "input_validation"),
            ("e8", "auth_access"), ("e6", "crypto_secrets"), ("e3", "memory_safety"), ("e9", "dangerous_api"),
            ("e9", "other"), ("e1", "dangerous_api"),
        ])
        # No review, rejected with uncertain, confirmed with uncertain, confirmed with rejected, all rejected.
        # A rejected review raises neither severity nor confidence unless every review rejected the point.
        self.assertEqual([(
            item["status"], item["origin"], item["severity"], item["confidence"], item["title"], item["cwe"],
            [note["role"] for note in item["reviews"]],
        ) for item in result["risks"]], [
            ("pending", "screen", "critical", "high", "初筛 E", "CWE-5", []),
            ("rejected", "review", "critical", "high", "排除 B", "CWE-2", ["flow", "evidence"]),
            ("confirmed", "review", "high", "medium", "确认 D", "CWE-4", ["flow", "evidence"]),
            ("pending", "screen", "high", "low", "初筛 I", None, []),
            ("pending", "screen", "high", "medium", "初筛 H", None, []),
            ("disputed", "review", "medium", "medium", "确认 F", "CWE-6", ["flow", "evidence"]),
            ("pending", "review", "low", "low", "存疑 C", "CWE-3", ["flow", "evidence"]),
            ("pending", "screen", "low", "medium", "初筛 K", None, []),
            ("pending", "screen", "low", "medium", "初筛 J", None, []),
            ("rejected", "screen", "low", "low", "初筛 A", "CWE-1", ["flow", "evidence"]),
        ])
        # Title and explanation come from one record: the screening one, else the first confirmed, uncertain or
        # rejected review; the first nonempty CWE follows the same order across the records.
        self.assertEqual([item["explanation"] for item in result["risks"]],
                         [item["title"] + "的说明" for item in result["risks"]])
        self.assertEqual(items["e1", "dangerous_api"]["screen"], {
            "severity": "low", "confidence": "low", "title": "初筛 A", "explanation": "初筛 A的说明", "cwe": "CWE-1"})
        self.assertEqual(sorted(key for key, item in items.items() if item["screen"] is None), [
            ("e2", "injection"), ("e3", "memory_safety"), ("e4", "other"), ("e6", "crypto_secrets")])
        self.assertEqual(items["e4", "other"]["reviews"], [
            {"role": "flow", "verdict": "uncertain", "severity": "high", "confidence": "medium", "title": "存疑 D",
             "explanation": "存疑 D的说明", "cwe": "CWE-4"},
            {"role": "evidence", "verdict": "confirmed", "severity": "low", "confidence": "low", "title": "确认 D",
             "explanation": "确认 D的说明", "cwe": None},
        ])
        self.assertEqual(result["counts"], {
            "edges": 9, "resolved": 9, "unresolved": 0, "located": 9, "shards": 2,
            "marks": {"screen": 6, "review": 10}, "dropped": 0, "review_added": 4, "risks": 10,
            "by_status": {"confirmed": 1, "rejected": 2, "disputed": 1, "pending": 6},
            "by_severity": {"critical": 2, "high": 3, "medium": 1, "low": 4},
            "by_category": {"memory_safety": 1, "injection": 1, "dangerous_api": 2,
                            "resource_error_handling": 0, "input_validation": 1, "crypto_secrets": 1,
                            "auth_access": 1, "concurrency": 1, "other": 2},
        })

        # The CWE follows the same preference order when several records carry one: a confirmed review before an
        # uncertain one, and an uncertain review before a rejected one.
        graph2 = {"entry": "entry", "entry_id": "entry",
                  "edges": [edge("e1", "entry", "n1", "entry", "call1"), edge("e2", "entry", "n2", "entry", "call2")]}
        items = {(item["edge_id"], item["category"]): item for item in analysis.aggregate(graph2, [{}], [
            review("flow", "e1", "injection", "confirmed", "high", "high", "确认", "CWE-787"),
            review("evidence", "e1", "injection", "uncertain", "medium", "medium", "存疑", "CWE-20"),
            review("flow", "e2", "injection", "rejected", "high", "high", "排除", "CWE-502"),
            review("evidence", "e2", "injection", "uncertain", "medium", "medium", "再存疑", "CWE-20"),
        ])["risks"]}
        self.assertEqual([items["e1", "injection"]["cwe"], items["e2", "injection"]["cwe"]], ["CWE-787", "CWE-20"])
        self.assertEqual([items["e1", "injection"]["title"], items["e2", "injection"]["title"]], ["确认", "再存疑"])

    def test_validate_screen_rejects_inconsistent_artifacts(self):
        raw = b'{"edges":[{"id":"e1"},{"id":"e2"}]}'
        valid = [risk("e1"), risk("e2", "injection")]
        good = analysis.screen_artifact(raw, {
            "summary": "screened", "risks": valid, "dropped": 0, "model": analysis.MODEL, "request_id": "request-0"})
        analysis.validate_screen(good, raw, {"e1", "e2"})
        # Every damaged artifact keeps a matching marks_sha256, so only the check under test can refuse it.
        plenty = [{**valid[0], "edge_id": f"e{number}"} for number in range(riskmarks.SCREEN_MAX_MARKS + 1)]
        for label, risks, dropped, ids in (
            ("more risks than the screening limit", plenty, 0, {item["edge_id"] for item in plenty}),
            ("negative dropped", valid, -1, {"e1", "e2"}),
            ("boolean dropped", valid, True, {"e1", "e2"}),
            ("text dropped", valid, "0", {"e1", "e2"}),
            ("repeated edge and category", [valid[0], {**valid[0], "title": "again"}], 0, {"e1", "e2"}),
            ("record failing validation", [valid[0], {**valid[1], "severity": "moderate"}], 0, {"e1", "e2"}),
            ("record outside the shard", [valid[0], risk("missing")], 0, {"e1", "e2"}),
        ):
            with self.subTest(case=label), self.assertRaisesRegex(ValueError, "^Screening provenance"):
                analysis.validate_screen({**good, "risks": risks, "dropped": dropped,
                                          "marks_sha256": riskmarks.digest(risks)}, raw, ids)

    def test_merge_detects_tampered_artifacts_and_records(self):
        edges = [edge("e1", "entry", "a", "entry", "same")]
        with TemporaryDirectory() as directory:
            out = workspace(self, directory, ("analyze", 1), ("merge", 1),
                            *((f"review-{index}-{role}", 1) for index in range(2) for role in dag.ROLES))
            analysis.write_json(out / "graph.json", {
                "entry": "entry", "entry_id": "entry", "edges": edges, "shard_count": 1,
            })
            analysis.write_json(out / "shards/0.json", {"entry": "entry", "entry_id": "entry", "edges": edges})
            raw = write_screen(out, 0, [risk("e1")])
            with closing(riskmarks.open_workspace(out)) as db:
                riskmarks.replace_screen_marks(db, task_id="analyze", number=1, shard=0, marks=[risk("e1")])
            for role, verdict in (("flow", "confirmed"), ("evidence", "rejected")):
                write_review(out, f"review-0-{role}", 0, role, [risk("e1", verdict=verdict)],
                             f"{role} summary", f"session-{role}")
            self.assertEqual(merge(out)["result"]["marks"], {"screen": 1, "review": 2})

            def sql(*statements):
                with closing(sqlite3.connect(out / riskmarks.WORKSPACE_DB)) as db, db:
                    for statement, parameters in statements:
                        db.execute(statement, parameters)

            flow_path, other_path = out / "reviews/0-flow.json", out / "reviews/0-evidence.json"
            flow, other = analysis.read_json(flow_path), analysis.read_json(other_path)
            screen_path = out / "screens/0.json"
            screen = analysis.read_json(screen_path)
            row, = stored(out, task_id="review-0-flow")
            stray = ("INSERT INTO risk_mark VALUES (?, 2, 'review', 'flow', 0, 'e1', 'dangerous_api', 'high', "
                     "'medium', 'confirmed', '多余', '多余的尝试', NULL, 1.0)", (row["task_id"],))

            def restore():
                analysis.write_json(flow_path, flow)
                analysis.write_json(other_path, other)
                analysis.write_json(screen_path, screen)

            restore()
            for change in ({"summary": 123}, {"saved": flow["saved"] + 1}, {"marks_sha256": "0" * 64},
                           {"session_id": 123}, {"input_sha256": "stale"}, {"mcp_evidence_read": False}):
                with self.subTest(change=change):
                    analysis.write_json(flow_path, {**flow, **change})
                    with self.assertRaisesRegex(ValueError, "Review provenance"):
                        merge(out)
            restore()
            # The provenance of one role does not vouch for another.
            analysis.write_json(flow_path, other)
            analysis.write_json(other_path, flow)
            with self.assertRaisesRegex(ValueError, "Review provenance"):
                merge(out)
            restore()
            # Stored rows must still be the ones the provenance files described.
            for tamper, undo in (
                (("UPDATE risk_mark SET title='篡改' WHERE task_id=?", (row["task_id"],)),
                 ("UPDATE risk_mark SET title=? WHERE task_id=?", (row["title"], row["task_id"]))),
                (("DELETE FROM risk_mark WHERE task_id=?", (row["task_id"],)),
                 ("INSERT INTO risk_mark VALUES (" + ",".join("?" * len(COLUMNS)) + ")",
                  tuple(row[name] for name in COLUMNS))),
                (stray, ("DELETE FROM risk_mark WHERE task_id=? AND number=2", (row["task_id"],))),
            ):
                with self.subTest(tamper=tamper[0]):
                    sql(tamper)
                    with self.assertRaisesRegex(ValueError, "Review provenance"):
                        merge(out)
                    sql(undo)
            edited = {**screen["risks"][0], "title": "篡改"}
            for artifact in ({**screen, "risks": [edited]},
                             analysis.screen_artifact(raw, {**screen, "risks": [edited]})):
                with self.subTest(artifact=artifact["marks_sha256"]):
                    analysis.write_json(screen_path, artifact)
                    with self.assertRaisesRegex(ValueError, "Screening provenance"):
                        merge(out)
            restore()
            screened, = stored(out, source="screen")
            sql(("UPDATE risk_mark SET title='篡改' WHERE source='screen'", ()))
            with self.assertRaisesRegex(ValueError, "Screening provenance"):
                merge(out)
            sql(("UPDATE risk_mark SET title=? WHERE source='screen'", (screened["title"],)))
            merge(out)
            # Every group still matches its file, yet the table holds a row that belongs to no group.
            sql(("INSERT INTO attempts VALUES ('review-9-flow', 1, 1.0, 1.0, 'succeeded', NULL)", ()),
                ("INSERT INTO risk_mark VALUES ('review-9-flow', 1, 'review', 'flow', 9, 'e1', 'dangerous_api', "
                 "'high', 'medium', 'confirmed', '多余', '分片之外的记录', NULL, 1.0)", ()))
            with self.assertRaisesRegex(ValueError, "Review provenance"):
                merge(out)
            sql(("DELETE FROM risk_mark WHERE shard=9", ()))
            self.assertEqual(merge(out)["result"]["marks"], {"screen": 1, "review": 2})
            # A missing file is not a stale cache: only the review handler recomputes.
            flow_path.unlink()
            with self.assertRaises(FileNotFoundError):
                merge(out)
    def test_review_checks_task_evidence_and_skill(self):
        selected = profile(prompts=["Preset review instructions"])
        context = {"db": "ws.sqlite3", "task_id": "check", "number": 1, "index": 0, "role": "flow"}
        shard = {"entry": "entry", "entry_id": "entry", "edges": []}
        for skills, read, text, error in (
            (frozenset({"callchain-evidence"}), False, '{"summary":"checked","saved":0}', "did not query"),
            (frozenset(), True, '{"summary":"checked","saved":0}', "did not load"),
            (frozenset({"callchain-evidence"}), True, '{"summary":"fake-key","saved":0}', "credential"),
            (frozenset({"callchain-evidence"}), True, '{"summary":"checked","saved":41}', "invalid saved count"),
        ):
            with self.subTest(skills=skills, read=read, text=text):
                result = OpenCodeResult(text, "test-session", skills, read)
                with patch.object(analysis, "run_opencode", return_value=result) as launch:
                    with self.assertRaisesRegex(ValueError, error):
                        analysis.launch_review(
                            "fake", selected, shard, "Screening summary", "Dynamic task", context, ("fake-key",))
                self.assertEqual(launch.call_args.args, ("fake", selected, "Dynamic task"))
                self.assertEqual(launch.call_args.kwargs, {
                    "evidence": {"shard": shard, "screen": {"summary": "Screening summary"}}, "context": context,
                })
        result = OpenCodeResult('{"summary":"checked","saved":0}', "test-session",
                               frozenset({"callchain-evidence"}), True)
        with patch.object(analysis, "run_opencode", return_value=result):
            self.assertEqual(analysis.launch_review(
                "fake", selected, shard, "Screening summary", "Dynamic task", context, ("fake-key",)), {
                "summary": "checked", "saved": 0, "session_id": "test-session", "model": selected["model"],
                "mcp_evidence_read": True, "skill_loaded": True,
            })
        # The profile and the request are checked before any workspace file is read.
        with TemporaryDirectory() as directory:
            for broken in ({**selected, "mcp": {}}, {k: v for k, v in selected.items() if k != "mcp"},
                           profile(mcp={"evidence": {"command": ["{evidence}"], "tools": TOOLS[:1]}}),
                           profile(mcp={"other": {"command": ["{evidence}"], "tools": TOOLS}})):
                with self.subTest(mcp=broken.get("mcp")), self.assertRaisesRegex(
                        ValueError, "Review profile requires the evidence MCP with both tools"):
                    analysis.run(review_request("check", directory, broken))
            for payload, attempt, message in (
                ({"role": "flow", "prompt": "Review this shard."}, 1,
                 "Shard index must be a nonnegative integer"),
                ({"index": True, "role": "flow", "prompt": "Review this shard."}, 1,
                 "Shard index must be a nonnegative integer"),
                ({"index": 0, "prompt": "Review this shard."}, 1, "Unknown review role"),
                ({"index": 0, "role": "flow", "prompt": "Review this shard."}, 0,
                 "Attempt must be a positive integer"),
                ({"index": 0, "role": "flow", "prompt": "Review this shard."}, True,
                 "Attempt must be a positive integer"),
                ({"index": 0, "role": "flow", "prompt": "长" * 8001}, 1, "Agent prompt exceeds 8000 bytes"),
            ):
                with self.subTest(payload=str(payload)[:30], attempt=attempt), \
                        self.assertRaisesRegex(ValueError, message):
                    analysis.run(review_request("check", directory, selected, payload, attempt=attempt))

    def test_review_saved_count_and_credentials(self):
        selected = profile(env={"MODEL_API_KEY": "RISK_TEST_SECRET"})
        with TemporaryDirectory() as directory:
            out = workspace(self, directory, ("analyze", 1), ("review-0-flow", 1))
            analysis.write_json(out / "shards/0.json", {
                "entry": "entry", "entry_id": "entry", "edges": [edge("e1", "entry", "a", "entry", "same")],
            })
            write_screen(out, 0, [])
            state = {}

            def launch(executable, chosen, shard, screen_summary, prompt, context, secrets):
                state.update(context=context, secrets=secrets, prompt=prompt)
                with closing(riskmarks.open_workspace(out)) as db:
                    riskmarks.upsert_review_marks(
                        db, task_id=context["task_id"], number=context["number"], shard=context["index"],
                        role=context["role"], marks=[state["mark"]], edge_ids={"e1"})
                return {"summary": "reviewed", "saved": state["saved"], "session_id": "session",
                        "model": chosen["model"], "mcp_evidence_read": True, "skill_loaded": True}

            task = review_request("review-0-flow", out, selected)
            artifact = out / "reviews/0-flow.json"
            with patch.dict(os.environ, {"RISK_TEST_SECRET": "fake-key"}), \
                    patch.object(analysis, "launch_review", side_effect=launch) as launched:
                for mark, saved, message in (
                    (risk("e1", verdict="confirmed"), 2, "saved count"),
                    (risk("e1", verdict="confirmed", explanation="凭据 fake-key 出现在说明里"), 1, "credential"),
                    (risk("e1", verdict="confirmed", title="fake-key"), 1, "credential"),
                ):
                    with self.subTest(message=message, saved=saved), \
                            self.assertRaisesRegex(ValueError, message):
                        state.update(mark=mark, saved=saved)
                        analysis.run(task)
                    self.assertFalse(artifact.exists())
                self.assertEqual(launched.call_count, 3)
                state.update(mark=risk("e1", verdict="confirmed"), saved=1)
                result = analysis.run(task)
            self.assertEqual(result, {
                "result": {"artifact": "reviews/0-flow.json", "model": "example/review", "session_id": "session",
                           "mcp_evidence_read": True, "skill_loaded": True, "saved": 1},
                "spawn": [], "files": ["reviews/0-flow.json"],
            })
            self.assertNotIn("reviewed", json.dumps(result))
            self.assertEqual(state["context"], {
                "db": str(out / riskmarks.WORKSPACE_DB), "task_id": "review-0-flow", "number": 1,
                "index": 0, "role": "flow",
            })
            self.assertEqual((state["secrets"], state["prompt"]), (["fake-key"], "Review this shard."))
            rows = stored(out, task_id="review-0-flow", source="review")
            self.assertEqual([(row["number"], row["shard"], row["role"], row["verdict"]) for row in rows],
                             [(1, 0, "flow", "confirmed")])
            provenance = analysis.read_json(artifact)
            self.assertEqual({name: provenance[name] for name in (
                "role", "prompt_sha256", "profile_sha256", "model", "session_id", "mcp_evidence_read",
                "skill_loaded", "summary", "saved", "marks_sha256")}, {
                "role": "flow", "prompt_sha256": hashlib.sha256(b"Review this shard.").hexdigest(),
                "profile_sha256": selected["digest"], "model": "example/review", "session_id": "session",
                "mcp_evidence_read": True, "skill_loaded": True, "summary": "reviewed", "saved": 1,
                "marks_sha256": riskmarks.digest(rows),
            })
            self.assertRegex(provenance["input_sha256"], r"^[0-9a-f]{64}$")

            # Reading the evidence and recording nothing must not pass for a review of screened risk points.
            write_screen(out, 0, [risk("e1")])
            with closing(riskmarks.open_workspace(out)) as db:
                riskmarks.replace_screen_marks(db, task_id="analyze", number=1, shard=0, marks=[risk("e1")])
                riskmarks.clear_task(db, "review-0-flow")
            artifact.unlink()
            silent = {"summary": "nothing to record", "saved": 0, "session_id": "session", "model": "example/review",
                      "mcp_evidence_read": True, "skill_loaded": True}
            with patch.object(analysis, "launch_review", return_value=silent) as relaunched:
                with self.assertRaisesRegex(ValueError, "saved no risk points"):
                    analysis.run(task)
                self.assertEqual(relaunched.call_count, 1)
                self.assertFalse(artifact.exists())
                self.assertEqual(stored(out, task_id="review-0-flow"), [])
                # Nothing screened leaves nothing to record: an empty review is then a legitimate result.
                write_screen(out, 0, [])
                with closing(riskmarks.open_workspace(out)) as db:
                    riskmarks.replace_screen_marks(db, task_id="analyze", number=1, shard=0, marks=[])
                self.assertEqual(analysis.run(task), {
                    "result": {"artifact": "reviews/0-flow.json", "model": "example/review", "session_id": "session",
                               "mcp_evidence_read": True, "skill_loaded": True, "saved": 0},
                    "spawn": [], "files": ["reviews/0-flow.json"],
                })
                self.assertEqual(relaunched.call_count, 2)

    def test_illegal_screen_response_leaves_no_rows_for_its_shard(self):
        with TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            out = workspace(self, directory, ("analyze", 1))

            def screen(raw, edge_ids):
                if b"unsafe" in raw:
                    raise ValueError("Model response is not valid JSON")
                return {"summary": "本分片只有一个调用点。", "risks": [risk(sorted(edge_ids)[0])], "dropped": 0,
                        "model": analysis.MODEL, "request_id": "fake"}

            with joern(), patch.object(analysis, "screen_shard", side_effect=screen) as model:
                with self.assertRaisesRegex(ValueError, "not valid JSON"):
                    analysis.run(request("analyze", out, config=project(root)))
            self.assertEqual(model.call_count, 2)
            self.assertEqual([(row["number"], row["shard"], row["edge_id"]) for row in stored(out, source="screen")],
                             [(1, 0, edge_ids(out, 0)[0])])
            self.assertTrue((out / "screens/0.json").is_file())
            self.assertFalse((out / "screens/1.json").exists())

    def test_analyze_reuses_graph_and_screens(self):
        with TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            out = workspace(self, directory, *(("analyze", number) for number in range(1, 10)))
            config = project(root)

            def screen(raw, edge_ids):
                return {"summary": "本分片只有一个调用点。", "risks": [risk(sorted(edge_ids)[0])], "dropped": 0,
                        "model": analysis.MODEL, "request_id": "fake"}

            def run(number):
                return analysis.run(request("analyze", out, attempt=number, config=config))

            # A rejected configuration never reaches Joern, so no joern-* directory appears.
            for change, message in (({"budget": 0}, "Budget"), ({"depth": 0}, "Budget"),
                                    ({"joern_home": str(root / "source")}, "lib/"),
                                    ({"out": str(root / "source" / "workspace")}, "outside the analyzed source")):
                with self.subTest(change=change), self.assertRaisesRegex(ValueError, message):
                    analysis.run(request("analyze", out, config={**config, **change}))
            self.assertEqual(list(out.glob("joern-*")), [])
            with joern() as invoke, patch.object(analysis, "screen_shard", side_effect=screen) as model:
                first = run(1)
                self.assertEqual((invoke.call_count, model.call_count), (2, 2))
                cpg = first["result"]["cpg"]
                self.assertRegex(cpg, r"^joern-[^/]+/cpg\.bin$")
                self.assertEqual(first, {
                    "result": {
                        "shard_count": 2,
                        "shard_bytes": [len((out / f"shards/{index}.json").read_bytes()) for index in range(2)],
                        "cpg": cpg, "screen": {"records": 2, "dropped": 0, "reused": []},
                    },
                    "spawn": dag.followups(2, "analyze", "dag", "analyze"),
                    "files": ["graph.json", cpg, "shards/0.json", "shards/1.json",
                              "screens/0.json", "screens/1.json"],
                })
                for file in first["files"]:
                    self.assertTrue((out / file).is_file(), file)
                self.assertEqual(analysis.read_json(out / "graph.json")["cpg"], cpg)
                self.assertEqual([(row["number"], row["task_id"], row["shard"]) for row in stored(out, source="screen")],
                                 [(1, "analyze", 0), (1, "analyze", 1)])
                # The same request again finds the graph and every screening file usable.
                second = run(2)
                self.assertEqual((invoke.call_count, model.call_count), (2, 2))
                self.assertEqual(second["result"]["screen"], {"records": 2, "dropped": 0, "reused": [0, 1]})
                self.assertEqual({(row["number"], row["task_id"]) for row in stored(out, source="screen")},
                                 {(2, "analyze")})
                self.assertEqual(len(list(out.glob("joern-*"))), 1)
                raw0 = (out / "shards/0.json").read_bytes()
                with patch.object(analysis, "SCREEN_PROMPT", "Different screening prompt"):
                    def expected(index):
                        raw = (out / f"shards/{index}.json").read_bytes()
                        return analysis.screen_artifact(raw, {
                            "summary": "本分片只有一个调用点。", "risks": [risk(edge_ids(out, index)[0])],
                            "dropped": 0, "model": analysis.MODEL, "request_id": "fake",
                        })

                    # Another screening prompt invalidates every screening file, not the graph.
                    third = run(3)
                    self.assertEqual((invoke.call_count, model.call_count), (2, 4))
                    self.assertEqual(third["result"]["screen"]["reused"], [])
                    path = out / "screens/0.json"
                    for number, broken in enumerate(('{"summary": "broken"', "[]",
                                                     '{"summary": "s", "risks": [1], "dropped": 0}'), start=4):
                        with self.subTest(broken=broken):
                            path.write_text(broken, encoding="utf-8")
                            before = model.call_count
                            result = run(number)
                            self.assertEqual((invoke.call_count, model.call_count), (2, before + 1))
                            self.assertEqual(result["result"]["screen"]["reused"], [1])
                            self.assertEqual(analysis.read_json(path), expected(0))
                            self.assertEqual(analysis.read_json(out / "screens/1.json"), expected(1))
                    # A shard file that is not a shard makes the main task rebuild the graph.
                    (out / "shards/0.json").write_text("[]", encoding="utf-8")
                    rebuilt = run(7)
                    self.assertEqual((invoke.call_count, model.call_count), (4, 7))
                    self.assertEqual(rebuilt["result"]["screen"], {"records": 2, "dropped": 0, "reused": [0, 1]})
                    self.assertEqual(rebuilt["files"], [
                        "graph.json", rebuilt["result"]["cpg"], "shards/0.json", "shards/1.json",
                        "screens/0.json", "screens/1.json",
                    ])
                    self.assertEqual((out / "shards/0.json").read_bytes(), raw0)
                    self.assertEqual(len(list(out.glob("joern-*"))), 2)
                    # A reused graph whose CPG is gone reports no CPG instead of failing.
                    (out / analysis.read_json(out / "graph.json")["cpg"]).unlink()
                    bare = run(8)
                    self.assertEqual(bare["result"]["cpg"], None)
                    self.assertEqual(bare["files"], ["graph.json", "shards/0.json", "shards/1.json",
                                                     "screens/0.json", "screens/1.json"])
                    self.assertEqual(bare["result"]["screen"]["reused"], [0, 1])

    def test_review_reuse_follows_profile_digest(self):
        selected = profile(prompts=["Preset review instructions"])
        with TemporaryDirectory() as directory:
            out = workspace(self, directory, ("analyze", 1), ("review-0-flow", 1))
            analysis.write_json(out / "shards/0.json", {
                "entry": "entry", "entry_id": "entry", "edges": [edge("e1", "entry", "a", "entry", "same")],
            })
            write_screen(out, 0, [risk("e1")])

            def launch(executable, chosen, shard, screen_summary, prompt, context, secrets):
                with closing(riskmarks.open_workspace(out)) as db:
                    riskmarks.upsert_review_marks(
                        db, task_id=context["task_id"], number=context["number"], shard=context["index"],
                        role=context["role"], marks=[risk("e1", verdict="confirmed")], edge_ids={"e1"})
                return {"summary": "reviewed", "saved": 1, "session_id": "session", "model": chosen["model"],
                        "mcp_evidence_read": True, "skill_loaded": True}

            task = review_request("review-0-flow", out, selected)
            artifact = out / "reviews/0-flow.json"
            with patch.object(analysis, "launch_review", side_effect=launch) as launched:
                self.assertEqual(analysis.run(task), {
                    "result": {"artifact": "reviews/0-flow.json", "model": "example/review", "session_id": "session",
                               "mcp_evidence_read": True, "skill_loaded": True, "saved": 1},
                    "spawn": [], "files": ["reviews/0-flow.json"],
                })
                self.assertEqual(analysis.run(task), {
                    "result": {"artifact": "reviews/0-flow.json", "reused": True, "saved": 1},
                    "spawn": [], "files": ["reviews/0-flow.json"],
                })
                self.assertEqual(launched.call_count, 1)
                for label, changed in (
                    ("digest", {**task, "profile": {**selected, "digest": "b" * 64}}),
                    ("model", {**task, "profile": {**selected, "model": "different/review"}}),
                    ("preset prompt", {**task, "profile": {**selected, "prompts": ["Changed preset"]}}),
                    ("task prompt", {**task, "payload": {**task["payload"], "prompt": "Another prompt"}}),
                ):
                    with self.subTest(changed=label):
                        before = launched.call_count
                        fresh = analysis.run(changed)
                        self.assertEqual(launched.call_count, before + 1)
                        self.assertNotIn("reused", fresh["result"])
                        provenance = analysis.read_json(artifact)
                        self.assertEqual((provenance["profile_sha256"], provenance["model"]),
                                         (changed["profile"]["digest"], changed["profile"]["model"]))
                        self.assertEqual(provenance["prompt_sha256"], hashlib.sha256(
                            changed["payload"]["prompt"].encode("utf-8")).hexdigest())
                        self.assertTrue(analysis.run(changed)["result"]["reused"])
                        self.assertEqual(launched.call_count, before + 1)
                # The file alone is not enough: the stored rows must still match it.
                with closing(sqlite3.connect(out / riskmarks.WORKSPACE_DB)) as db, db:
                    db.execute("UPDATE risk_mark SET title='篡改'")
                before = launched.call_count
                self.assertNotIn("reused", analysis.run(changed)["result"])
                self.assertEqual(launched.call_count, before + 1)
                self.assertTrue(analysis.run(changed)["result"]["reused"])
                with closing(riskmarks.open_workspace(out)) as db:
                    riskmarks.clear_task(db, "review-0-flow")
                self.assertNotIn("reused", analysis.run(changed)["result"])
                self.assertEqual(launched.call_count, before + 2)
                self.assertEqual(len(stored(out, task_id="review-0-flow", source="review")), 1)
                # A damaged provenance file is recomputed as well.
                artifact.write_text("{", encoding="utf-8")
                self.assertNotIn("reused", analysis.run(changed)["result"])
                self.assertEqual(launched.call_count, before + 3)
                artifact.write_text("[]", encoding="utf-8")
                self.assertNotIn("reused", analysis.run(changed)["result"])
                self.assertEqual(launched.call_count, before + 4)
                self.assertTrue(analysis.run(changed)["result"]["reused"])


if __name__ == "__main__":
    unittest.main()
