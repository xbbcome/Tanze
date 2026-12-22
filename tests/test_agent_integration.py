"""Exercise named Agent profiles through the real CLI and an offline OpenCode stub."""

import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from callchain import analysis


_ROOT = Path(__file__).resolve().parent.parent
_PLUGIN = """
def startup(request):
    pass

def run(request):
    return {"result": {}, "spawn": [
        {"id": "check", "kind": "agent", "action": "review", "deps": ["start"],
         "payload": {"index": 0, "role": "flow", "prompt": "Review this shard."}},
        {"id": "summary", "kind": "agent", "action": "summarize", "deps": ["start"],
         "payload": {"prompt": "Summarize this input.", "input": ["sample-input"]}},
    ]}

def destroy(request):
    pass
"""
_FAKE = """
import json
import os
import sqlite3
import sys
import time
from contextlib import closing
from pathlib import Path

agent = sys.argv[sys.argv.index("--agent") + 1]
model = sys.argv[sys.argv.index("--model") + 1]
prompt = sys.stdin.read()
out = Path(__file__).parent / "workspace"
root = Path.cwd().parent
folder = Path(os.environ["OPENCODE_CONFIG_DIR"])
config = json.loads(Path(os.environ["OPENCODE_CONFIG"]).read_text(encoding="utf-8"))
agent_text = (folder / "agents" / f"{agent}.md").read_text(encoding="utf-8")
trace = {
    "agent": agent, "model": model, "prompt": prompt, "agent_text": agent_text, "root": str(root),
    "rules": "instructions" in config, "mcp": "mcp" in config, "skills": (folder / "skills").exists(),
    "server_order": list(config.get("mcp", {}).get("servers", {})),
    "skill_order": [item["resource"] for item in config["permissions"] if item["action"] == "skill"],
    "mcp_command": config.get("mcp", {}).get("servers", {}).get("evidence", {}).get("command"),
    "review_key": os.environ.get("DEEPSEEK_API_KEY") == "fake-review",
    "summary_key": os.environ.get("SUMMARY_API_KEY") == "fake-summary",
    "isolated": Path(os.environ["HOME"]).is_relative_to(root) and "HOST_ONLY_KEY" not in os.environ,
}
(out / f"trace-{root.name}.json").write_text(json.dumps(trace), encoding="utf-8")

def event(kind, part):
    print(json.dumps({"type": kind, "sessionID": "test-session", "part": part}))

def wait_until(predicate):
    deadline = time.monotonic() + 8
    while not predicate():
        if time.monotonic() >= deadline:
            raise RuntimeError("offline test rendezvous timed out")
        time.sleep(0.02)

if agent == "callchain-review":
    wait_until(lambda: (out / "summary-started").exists())
    snapshot, marker = map(Path, config["mcp"]["servers"]["evidence"]["command"][-2:])
    assert json.loads(snapshot.read_text(encoding="utf-8"))["shard"]["edges"] == []
    marker.touch()
    event("tool_use", {"tool": "skill", "state": {
        "status": "completed", "input": {"id": "callchain-evidence"},
    }})
    event("text", {"text": '{"summary":"REVIEW_DISK_ONLY","saved":0}'})
else:
    (out / "summary-started").touch()
    if "Updated summary instructions" not in agent_text:
        with closing(sqlite3.connect(out / "workspace.sqlite3")) as db:
            wait_until(lambda: db.execute(
                "SELECT state FROM tasks WHERE id='check'"
            ).fetchone() == ("succeeded",))
        print("SUMMARY_FAILURE_DISK_ONLY", file=sys.stderr)
        sys.exit(1)
    event("text", {"text": "SUMMARY_DISK_ONLY"})
"""


class AgentIntegrationTests(unittest.TestCase):
    def test_launch_two_profiles_and_resume_with_changed_summary_prompt(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.exercise_profiles(root)

    def exercise_profiles(self, root):
        out = root / "workspace"
        env = {**os.environ, "DS-API-KEY": "fake-review", "CALLCHAIN_SUMMARY_KEY": "fake-summary",
               "HOST_ONLY_KEY": "host-only"}

        def cli(*arguments, code=0):
            completed = subprocess.run(
                [sys.executable, "-m", "callchain", *map(str, arguments)],
                cwd=_ROOT, env=env, text=True, capture_output=True, timeout=30,
            )
            self.assertEqual(completed.returncode, code, completed.stdout + completed.stderr)
            self.assertTrue(completed.stdout, completed.stderr)
            return json.loads(completed.stdout)

        cli("init", out)
        database = out / "workspace.sqlite3"
        plugin = root / "dispatch.py"
        plugin.write_text(_PLUGIN, encoding="utf-8")
        executable = root / ("opencode.cmd" if os.name == "nt" else "opencode")
        if os.name == "nt":
            script = root / "opencode.py"
            script.write_text(_FAKE, encoding="utf-8")
            executable.write_text(f'@"{sys.executable}" "{script}" %*\n', encoding="utf-8")
        else:
            executable.write_text(f"#!{sys.executable}\n{_FAKE}", encoding="utf-8")
            executable.chmod(0o700)
        analysis.write_json(out / "shards/0.json", {"entry": "fixture", "edges": []})
        analysis.write_json(out / "screens/0.json", analysis.screen_artifact(
            (out / "shards/0.json").read_bytes(),
            {"summary": "Fixture", "risks": [], "dropped": 0, "model": analysis.MODEL, "request_id": "offline"},
        ))
        entry = [{"id": "start", "kind": "dag", "action": "dispatch", "deps": [], "payload": {}}]
        with closing(sqlite3.connect(database)) as db, db:
            db.execute("INSERT INTO workers VALUES ('dag', 'dispatch', ?)", (str(plugin),))
            db.execute("INSERT INTO pipelines VALUES ('agents', ?)", (json.dumps(entry),))
            db.execute("UPDATE profiles SET model='offline/summary', env_json=? WHERE id='summarize'",
                       (json.dumps({"SUMMARY_API_KEY": "CALLCHAIN_SUMMARY_KEY"}),))
            mcp = json.dumps({"command": ["unused-offline-tool"], "tools": ["test_tool"]})
            db.executemany("INSERT INTO resources VALUES (?, ?, ?, ?, NULL)", [
                ("skill-z", "skill", "z", "z skill"), ("skill-a", "skill", "a", "a skill"),
                ("mcp-z", "mcp", "z", mcp), ("mcp-a", "mcp", "a", mcp),
            ])
            db.executemany("INSERT INTO profile_resources VALUES ('review', ?, ?)", [
                ("skill-z", 10), ("skill-a", 11), ("mcp-z", 12), ("mcp-a", 13),
            ])

        first = cli("launch", "--out", out, "--pipeline", "agents", "--opencode", executable,
                    "--agents", 2, "--attempts", 1, "--timeout", 15, code=1)
        self.assertEqual({task["id"]: task["state"] for task in first["tasks"]},
                         {"start": "succeeded", "check": "succeeded", "summary": "failed"})
        failed_summary, = [task for task in first["tasks"] if task["id"] == "summary"]
        self.assertIn("stderr: ", failed_summary["error"])
        failure_log = out / failed_summary["error"].split("stderr: ", 1)[1]
        self.assertIn("SUMMARY_FAILURE_DISK_ONLY", failure_log.read_text(encoding="utf-8"))
        review_artifact = out / "reviews/0-flow.json"
        review_before = review_artifact.read_bytes()
        audit_query = """SELECT task_id, number, definition, handler, profile_id, profile_hash
                         FROM attempt_definitions WHERE profile_id IS NOT NULL"""
        with closing(sqlite3.connect(database)) as db, db:
            review_result = db.execute("SELECT result FROM tasks WHERE id='check'").fetchone()
            previous_audit = set(db.execute(audit_query))
            db.execute("UPDATE resources SET content=? WHERE id='summarize-prompt'",
                       ("Updated summary instructions",))

        resumed = cli("resume", out)
        self.assertEqual({task["id"]: task["attempt"] for task in resumed["tasks"]},
                         {"start": 1, "check": 1, "summary": 2})
        self.assertEqual(review_artifact.read_bytes(), review_before)
        self.assertIn(b"REVIEW_DISK_ONLY", review_before)
        with closing(sqlite3.connect(database)) as db:
            self.assertEqual(db.execute("SELECT result FROM tasks WHERE id='check'").fetchone(), review_result)
            rows = db.execute(audit_query).fetchall()
            results = db.execute("SELECT id, result, error FROM tasks").fetchall()
            errors = db.execute("SELECT error FROM attempts").fetchall()
            files = dict(db.execute("SELECT task_id, path FROM files"))
        self.assertEqual(len(previous_audit), 2)
        self.assertTrue(previous_audit < set(rows))
        audit = {(task_id, number): (json.loads(definition)["action"], handler, profile_id, digest)
                 for task_id, number, definition, handler, profile_id, digest in rows}
        self.assertEqual(audit["check", 1][:3], ("review", "builtin:review", "review"))
        for number in (1, 2):
            self.assertEqual(audit["summary", number][:3], ("summarize", "builtin:opencode", "summarize"))
        self.assertEqual(len({item[3] for item in audit.values()}), 3)
        self.assertTrue(all(len(item[3]) == 64 for item in audit.values()))
        self.assertEqual((out / files["summary"]).read_text(encoding="utf-8"), "SUMMARY_DISK_ONLY")
        self.assertNotIn("DISK_ONLY", json.dumps([rows, results, errors]))

        traces = [json.loads(path.read_text(encoding="utf-8")) for path in out.glob("trace-*.json")]
        self.assertEqual(len({item["root"] for item in traces}), 3)
        self.assertTrue(all(item["isolated"] and not Path(item["root"]).exists() for item in traces))
        review, = [item for item in traces if item["agent"] == "callchain-review"]
        self.assertTrue(all(review[key] for key in ("rules", "skills", "mcp", "review_key")))
        self.assertFalse(review["summary_key"])
        self.assertEqual(review["server_order"], ["evidence", "z", "a"])
        self.assertEqual(review["skill_order"], ["callchain-evidence", "z", "a"])
        mcp_command = review["mcp_command"]
        self.assertEqual(len(mcp_command), 9)
        self.assertTrue(mcp_command[1].endswith("evidence_mcp.py"))
        self.assertTrue(mcp_command[2].endswith("workspace.sqlite3"))
        self.assertEqual(mcp_command[3:7], ["check", "1", "0", "flow"])
        summaries = [item for item in traces if item["agent"] == "summarize"]
        self.assertEqual(len(summaries), 2)
        for summary in summaries:
            self.assertEqual(summary["model"], "offline/summary")
            self.assertIn("sample-input", summary["prompt"])
            self.assertTrue(summary["summary_key"])
            self.assertFalse(any(summary[key] for key in ("rules", "skills", "mcp", "review_key")))
        self.assertEqual(sum("Updated summary instructions" in item["agent_text"] for item in summaries), 1)
