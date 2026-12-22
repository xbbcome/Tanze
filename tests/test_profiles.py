import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from callchain.catalog import init_catalog, load_catalog


def agent_task(action, **payload):
    return {"kind": "agent", "action": action, "payload": payload}


class ProfileTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "catalog.sqlite3"
        init_catalog(self.path)
        self.db = sqlite3.connect(self.path)
        self.addCleanup(self.db.close)

    def test_action_selects_profile_and_role_is_metadata(self):
        snapshot = load_catalog(self.path)
        with patch.dict("os.environ", {"DS-API-KEY": "secret-value"}):
            review = snapshot.resolve(agent_task("review", role="flow"))
            self.assertEqual(review, snapshot.resolve(agent_task("review", role="evidence")))
            summarize = snapshot.resolve(agent_task("summarize", role="flow"))
        self.assertEqual(review["id"], "review")
        self.assertEqual(review["mcp"]["evidence"]["tools"], ["evidence_snapshot", "evidence_save_risks"])
        self.assertTrue(review["prompts"][0].startswith("在调用图分片中检出并核实安全风险点"))
        self.assertEqual(review["rules"][0].splitlines()[0], "# 安全风险点复核")
        self.assertIn("confirmed：代码支持该风险", review["skills"]["callchain-evidence"])
        self.assertEqual(summarize["id"], "summarize")
        self.assertEqual(summarize["prompts"], ["总结给定的输入。保留重要事实，并遵循要求的格式。"])
        self.assertEqual(summarize["mcp"], {})
        self.assertEqual(summarize["skills"], {})
        self.assertNotIn("secret-value", json.dumps(review))
        self.assertRegex(review["digest"], r"^[a-f0-9]{64}$")
        review["prompts"].clear()
        self.assertTrue(snapshot.resolve(agent_task("review"))["prompts"])
        for override in ("profile", "model", "agent", "env", "mcp", "rules", "skills", "prompts"):
            with self.subTest(override=override), self.assertRaisesRegex(ValueError, "override"):
                snapshot.resolve(agent_task("review", **{override: "bad"}))

    def test_evidence_resource_requires_both_builtin_tools(self):
        valid = {"command": ["{evidence}"], "tools": ["evidence_snapshot", "evidence_save_risks"]}
        rejected = [
            {"command": ["{evidence}"], "tools": ["evidence_snapshot"]},
            {"command": ["{evidence}"], "tools": ["evidence_snapshot", "evidence_save_risks", "extra"]},
            {"command": ["python", "{evidence}"], "tools": ["evidence_snapshot", "evidence_save_risks"]},
        ]

        def use(content):
            with self.db:
                self.db.execute("UPDATE resources SET content=? WHERE id='review-evidence'", (json.dumps(content),))

        for content in rejected:
            use(content)
            with self.subTest(content=content), self.assertRaisesRegex(
                    ValueError, "invalid evidence MCP command or tool permissions"):
                load_catalog(self.path)
            use(valid)
        custom = {"command": ["custom-tool"], "tools": ["evidence_snapshot"]}
        use(custom)
        self.assertEqual(load_catalog(self.path).resolve(agent_task("review"))["mcp"]["evidence"], custom)
        use(valid)

    def test_shared_resources_sort_and_file_edits_change_only_new_snapshots(self):
        prompt = self.path.with_name("shared.txt")
        prompt.write_text("initial content", encoding="utf-8")
        with self.db:
            self.db.execute("INSERT INTO resources VALUES ('shared', 'prompt', 'shared', NULL, ?)", (str(prompt),))
            self.db.executemany("INSERT INTO profile_resources VALUES (?, 'shared', 20)",
                                [(name,) for name in ("review", "summarize")])
        snapshot = load_catalog(self.path)
        for name in ("review", "summarize"):
            self.assertEqual(snapshot.resolve(agent_task(name))["prompts"][-1], "initial content")
        prompt.write_text("edited content", encoding="utf-8")
        changed = load_catalog(self.path)
        for name in ("review", "summarize"):
            old = snapshot.resolve(agent_task(name))
            new = changed.resolve(agent_task(name))
            self.assertEqual(old["prompts"][-1], "initial content")
            self.assertEqual(new["prompts"][-1], "edited content")
            self.assertNotEqual(old["digest"], new["digest"])
        with self.db:
            self.db.execute("UPDATE profiles SET model='provider/new' WHERE id='review'")
        self.assertNotEqual(changed.resolve(agent_task("review"))["digest"],
                            load_catalog(self.path).resolve(agent_task("review"))["digest"])

    def test_binding_uniqueness_and_missing_binding(self):
        with self.db, self.assertRaises(sqlite3.IntegrityError):
            self.db.execute("INSERT INTO worker_profiles VALUES ('agent', 'review', 'summarize')")
        with self.db:
            self.db.execute("DELETE FROM worker_profiles WHERE action='review'")
        with self.assertRaisesRegex(ValueError, "binding"):
            load_catalog(self.path)

    def test_skill_and_mcp_order_is_preserved_and_fingerprinted(self):
        content = json.dumps({"tools": ["tool"], "command": ["local-tool"]})
        with self.db:
            self.db.executemany("INSERT INTO resources VALUES (?, ?, ?, ?, NULL)", [
                ("skill-z", "skill", "z", "z skill"), ("skill-a", "skill", "a", "a skill"),
                ("mcp-z", "mcp", "z", content), ("mcp-a", "mcp", "a", content),
            ])
            self.db.executemany("INSERT INTO profile_resources VALUES ('summarize', ?, ?)", [
                ("skill-z", 1), ("skill-a", 2), ("mcp-z", 3), ("mcp-a", 4),
            ])
            self.db.execute("UPDATE profiles SET env_json=? WHERE id='summarize'",
                            ('{"Z_KEY":"SOURCE_Z","A_KEY":"SOURCE_A"}',))
        before = load_catalog(self.path).resolve(agent_task("summarize"))
        self.assertEqual(list(before["skills"]), ["z", "a"])
        self.assertEqual(list(before["mcp"]), ["z", "a"])

        with self.db:
            self.db.execute("UPDATE profiles SET env_json=? WHERE id='summarize'",
                            ('{"A_KEY":"SOURCE_A","Z_KEY":"SOURCE_Z"}',))
            self.db.execute("UPDATE resources SET content=? WHERE id='mcp-z'",
                            ('{"command":["local-tool"],"tools":["tool"]}',))
        self.assertEqual(load_catalog(self.path).resolve(agent_task("summarize"))["digest"], before["digest"])

        with self.db:
            self.db.execute("UPDATE profile_resources SET position=10 WHERE resource_id='skill-z'")
            self.db.execute("UPDATE profile_resources SET position=11 WHERE resource_id='mcp-z'")
        after = load_catalog(self.path).resolve(agent_task("summarize"))
        self.assertEqual(list(after["skills"]), ["a", "z"])
        self.assertEqual(list(after["mcp"]), ["a", "z"])
        self.assertNotEqual(after["digest"], before["digest"])

    def test_invalid_paths_names_and_reserved_environment(self):
        with self.db:
            self.db.execute("INSERT INTO resources VALUES ('other', 'skill', 'callchain-evidence', 'text', NULL)")
            self.db.execute("INSERT INTO profile_resources VALUES ('review', 'other', 20)")
        with self.assertRaisesRegex(ValueError, "duplicate"):
            load_catalog(self.path)
        with self.db:
            self.db.execute("UPDATE resources SET name='other', content=NULL, path='relative.txt' WHERE id='other'")
        with self.assertRaisesRegex(ValueError, "path"):
            load_catalog(self.path)
        with self.db:
            self.db.execute("UPDATE resources SET name='CON', content='text', path=NULL WHERE id='other'")
        with self.assertRaisesRegex(ValueError, "name"):
            load_catalog(self.path)
        with self.db:
            self.db.execute("DELETE FROM profile_resources WHERE resource_id='other'")
            self.db.execute("DELETE FROM resources WHERE id='other'")
            self.db.execute("UPDATE profiles SET env_json=? WHERE id='review'", (json.dumps({"Home": "DS-API-KEY"}),))
        with self.assertRaisesRegex(ValueError, "environment"):
            load_catalog(self.path)
