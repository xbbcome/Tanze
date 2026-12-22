"""Development checks run against disposable projects, never the live journal."""

from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from harness import core
from harness.__main__ import check_baseline


class HarnessTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        for path in core.REQUIRED:
            self.write(path, "project\n")
        self.write(core.HISTORY, "")
        self.write("callchain/a.py", "value = 1\n")
        self.adr = "docs/harness/decisions/0001-storage.md"
        self.write(self.adr, "# Storage\n\nUse SQLite.\n")
        self.tests = self.enterContext(patch("harness.core.run_tests", return_value="OK"))
        self.enterContext(patch("harness.core.render_facts", return_value="## Modules\n"))
        self.output = self.enterContext(redirect_stdout(io.StringIO()))
        self.refresh()
        self.tests.reset_mock()

    def write(self, path, text):
        file = self.root / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_bytes(text.encode())

    def refresh(self, unchanged=""):
        core.perform(self.root, "refresh", summary="change", why="reason", unchanged=unchanged)

    def journal(self):
        return (self.root / core.HISTORY).read_bytes()

    def test_idempotence_and_repair_of_generated_view(self):
        initial = self.journal()
        self.write(core.CURRENT, "outdated")
        with self.assertRaises(ValueError):
            core.perform(self.root, "check")
        core.perform(self.root, "refresh")
        core.perform(self.root, "refresh")
        self.assertEqual(initial, self.journal())
        core.perform(self.root, "check")
        self.tests.assert_not_called()

    def test_source_change_requires_knowledge_review_and_verified_entry(self):
        self.write("callchain/a.py", "value = 2\n")
        with self.assertRaisesRegex(ValueError, "callchain/a.py"):
            core.perform(self.root, "check")
        with self.assertRaisesRegex(ValueError, "unchanged"):
            self.refresh()
        self.tests.assert_not_called()
        self.refresh("internal refactor only")
        self.tests.assert_called_once()
        core.perform(self.root, "check")
        self.assertEqual(len(self.journal().splitlines()), 2)
        self.assertEqual(json.loads(self.journal().splitlines()[-1])["unchanged"], "internal refactor only")

    def test_tracks_added_deleted_and_hidden_resources_ignores_runtime_and_crlf(self):
        for path in (".runs/test/output.txt", "tests/__pycache__/test.pyc", ".tools/app.py", ".omx/state.json", ".omc/state.json"):
            self.write(path, "ignored")
        self.write("callchain/a.py", "value = 1\r\n")
        core.perform(self.root, "check")
        (self.root / "callchain/a.py").unlink()
        self.write("callchain/agent_profile/.opencode/skills/demo/SKILL.md", "new")
        self.write("tests/fixtures/demo.ts", "new")
        self.write("docs/harness/knowledge.md", "new contract")
        self.refresh()
        changes = json.loads(self.journal().splitlines()[-1])["changes"]
        self.assertIsNone(changes["callchain/a.py"])
        self.assertEqual(len(changes), 4)
        core.perform(self.root, "check")

    def test_history_rewrite_cannot_be_blessed_by_refresh(self):
        self.write(core.HISTORY, self.journal().decode().replace('"reason"', '"edited"'))
        with self.assertRaisesRegex(ValueError, "history"):
            self.refresh()

    def test_ci_requires_target_branch_history_prefix(self):
        base = self.journal().replace(b"\n", b"\r\n")
        self.write("docs/harness/knowledge.md", "new contract")
        self.refresh()
        with (patch("subprocess.run"), patch("subprocess.check_output",
              side_effect=[b"tracked", base, b"tracked", base.replace(b"reason", b"edited")])):
            check_baseline(self.root, "a" * 40)
            with self.assertRaises(ValueError):
                check_baseline(self.root, "b" * 40)

    def test_new_source_tree_and_unicode_history(self):
        self.write("future/src/new.py", "source")
        with self.assertRaisesRegex(ValueError, "new.py"):
            core.perform(self.root, "check")
        self.refresh("one\u2028two")
        core.perform(self.root, "check")

    def test_other_process_cannot_publish_while_locked(self):
        initial = self.journal()
        self.write("callchain/a.py", "change")
        child = subprocess.Popen(
            [sys.executable, "-B", "-c",
             "from harness.core import publish_lock; from pathlib import Path; import sys\n"
             "with publish_lock(Path(sys.argv[1])): print('ready', flush=True); input()", str(self.root)],
            cwd=Path(__file__).resolve().parents[1], stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, text=True,
        )
        try:
            self.assertEqual(child.stdout.readline().strip(), "ready")
            with self.assertRaises(sqlite3.OperationalError):
                self.refresh("internal change")
            self.assertEqual(initial, self.journal())
        finally:
            child.communicate("\n", timeout=10)
        self.refresh("internal change")
        core.perform(self.root, "check")

    def test_rebuild_after_interrupted_view_publication(self):
        self.write("docs/harness/knowledge.md", "current knowledge")
        original = core.replace

        def interrupt(path, text):
            if path.name == "current.md":
                raise OSError("interrupted")
            original(path, text)

        with patch("harness.core.replace", side_effect=interrupt), self.assertRaises(OSError):
            self.refresh()
        expected = self.journal()
        core.perform(self.root, "refresh")
        self.assertEqual(expected, self.journal())
        core.perform(self.root, "check")

    def test_supersession_preserves_original_records(self):
        self.write("docs/harness/decisions/0002-storage.md", "# New storage\n\nSupersedes: 0001\n")
        self.refresh()
        current = (self.root / core.CURRENT).read_text(encoding="utf-8")
        self.assertIn("0002-storage.md", current)
        self.assertNotIn("0001-storage.md", current)
        self.write(self.adr, "# Changed")
        with self.assertRaisesRegex(ValueError, "0001"):
            self.refresh()

    def test_unknown_supersession_and_dangling_knowledge_links_fail(self):
        path = "docs/harness/decisions/0002-new.md"
        self.write(path, "# New\n\nSupersedes: 0999\n")
        with self.assertRaisesRegex(ValueError, "0999"):
            self.refresh()
        (self.root / path).unlink()
        self.write("docs/harness/knowledge.md", "[old](../../callchain/missing.py)")
        with self.assertRaisesRegex(ValueError, "missing.py"):
            self.refresh()
        self.tests.assert_not_called()

    def test_failed_verification_and_edit_during_tests_leave_history_untouched(self):
        initial = self.journal()
        self.write("tests/test_more.py", "new")
        self.tests.side_effect = ValueError("failed")
        with self.assertRaisesRegex(ValueError, "failed"):
            self.refresh("new coverage")
        self.tests.side_effect = lambda root: self.write("callchain/a.py", "another edit")
        with self.assertRaises(ValueError):
            self.refresh("new coverage")
        self.assertEqual(initial, self.journal())
