from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from callchain.pipeline import init_workspace
from harness.facts import render_facts


ROOT = Path(__file__).resolve().parents[1]


class FactsTests(unittest.TestCase):
    def test_renders_checked_in_sources_and_seeded_workspace(self):
        facts = render_facts(ROOT)

        self.assertTrue(facts.startswith("## "))
        self.assertEqual(facts, render_facts(ROOT))
        self.assertIn("](../../tanze.py)", facts)
        self.assertIn("](../../callchain/pipeline.py)", facts)
        self.assertIn("](../../callchain/riskmarks.py)", facts)
        self.assertIn("](../../tests/test_agent_integration.py)", facts)
        self.assertIn("`attempt_definitions`", facts)
        self.assertIn("`profile_hash`", facts)
        self.assertIn("`risk_mark`", facts)
        self.assertIn("`agent/review`", facts)
        self.assertIn("`builtin:review`", facts)
        self.assertIn("`dag/analyze`", facts)
        self.assertIn("`builtin:analyze`", facts)
        self.assertNotIn("`dag/graph`", facts)
        self.assertNotIn("`builtin:fanout`", facts)
        self.assertIn("`callchain-evidence`", facts)
        self.assertIn("`summarize-prompt`", facts)
        self.assertNotIn(str(ROOT), facts)
        self.assertNotIn("总结给定的输入。", facts)
        self.assertNotIn("DS-API-KEY", facts)

    def test_reports_new_source_without_running_it(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "callchain").mkdir()
            (root / "tests").mkdir()
            (root / "callchain" / "new.py").write_text(
                '"""Description from source."""\nraise RuntimeError("do not import")',
                encoding="utf-8",
            )
            (root / "tests" / "test_new.py").write_text(
                "class Suite:\n    def test_one(self):\n        pass\n",
                encoding="utf-8",
            )
            facts = render_facts(root)
            self.assertIn("](../../callchain/new.py) | Description from source.", facts)
            self.assertIn("](../../tests/test_new.py) | 1 |", facts)

    def test_uses_disposable_workspace_and_removes_it(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            workspaces = []

            def capture(out):
                workspaces.append(out)
                return init_workspace(out)

            with patch("callchain.pipeline.init_workspace", side_effect=capture):
                render_facts(root)
            self.assertEqual(len(workspaces), 1)
            self.assertFalse(workspaces[0].exists())
            self.assertEqual(list(root.iterdir()), [])

