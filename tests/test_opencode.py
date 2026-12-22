import json
import os
from pathlib import Path
from subprocess import CompletedProcess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from callchain import opencode


ROOT = Path(__file__).resolve().parent.parent


def profile(**overrides):
    return {
        "id": "test-profile", "digest": "a" * 64, "agent": "test-agent",
        "model": "example/model", "env": {"MODEL_KEY": "TEST_MODEL_SOURCE"},
        "prompts": ["First instruction", "Second instruction"], "rules": ["Work rules"],
        "skills": {}, "mcp": {}, **overrides,
    }


def answer(text, *events):
    return "\n".join(json.dumps({**event, "sessionID": "test-session"}) for event in (
        *events, {"type": "text", "part": {"text": text}},
    ))


class OpenCodeTests(unittest.TestCase):
    def test_only_selected_configuration_reaches_process_and_mcp(self):
        selected = profile(
            skills={"callchain-evidence": "skill contents"},
            mcp={"evidence": {"command": ["{evidence}"],
                              "tools": ["evidence_snapshot", "evidence_save_risks"]}},
        )
        roots = []

        def launch(command, *, cwd, env, input, **kwargs):
            roots.append(Path(cwd).parent)
            self.assertEqual(input, "ask about this task")
            self.assertEqual(command[command.index("--model") + 1], "example/model")
            self.assertEqual(command[command.index("--agent") + 1], "test-agent")
            self.assertEqual(command[command.index("--title") + 1], "Tanze task")
            self.assertEqual(env["MODEL_KEY"], "fake-key")
            for name in ("TEST_MODEL_SOURCE", "UNDECLARED_KEY", "OPENCODE_PERMISSION"):
                self.assertNotIn(name, env)
            for name in ("HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "TMP", "TEMP", "TMPDIR",
                         "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME", "XDG_STATE_HOME"):
                self.assertTrue(Path(env[name]).is_relative_to(roots[-1]), name)
                self.assertTrue(Path(env[name]).is_dir(), name)
            folder = Path(env["OPENCODE_CONFIG_DIR"])
            self.assertFalse((folder / "opencode.json").exists())
            self.assertIn("First instruction\n\nSecond instruction",
                          (folder / "agents/test-agent.md").read_text(encoding="utf-8"))
            self.assertEqual((folder / "skills/callchain-evidence/SKILL.md").read_text(encoding="utf-8"),
                             "skill contents")
            config = json.loads(Path(env["OPENCODE_CONFIG"]).read_text(encoding="utf-8"))
            self.assertNotIn("providers", config)
            self.assertEqual(Path(config["instructions"][0]).read_text(encoding="utf-8"), "Work rules")
            mcp = config["mcp"]["servers"]["evidence"]
            self.assertEqual(mcp["environment"], {"MODEL_KEY": "", "TEST_MODEL_SOURCE": ""})
            command = mcp["command"]
            # python, the MCP script, five values from the request, then the snapshot and the marker.
            self.assertEqual(command[:2], [sys.executable, str(ROOT / "callchain" / "evidence_mcp.py")])
            self.assertEqual(len(command), 9)
            self.assertEqual(command[2:7], ["ws.sqlite3", "t", "1", "0", "flow"])
            snapshot, marker = map(Path, command[-2:])
            self.assertEqual(json.loads(snapshot.read_text(encoding="utf-8")),
                             {"shard": {}, "screen_summary": "s"})
            marker.touch()
            return CompletedProcess(command, 0, answer("review contents"), "")

        with (
            patch.dict(os.environ, {"TEST_MODEL_SOURCE": "fake-key", "UNDECLARED_KEY": "leak",
                                    "OPENCODE_PERMISSION": "allow", "HOME": "ambient"}),
            patch.object(opencode.subprocess, "run", side_effect=launch),
        ):
            for _ in range(2):
                result = opencode.run_opencode(
                    "opencode", selected, "ask about this task",
                    evidence={"shard": {}, "screen": {"summary": "s"}},
                    context={"db": "ws.sqlite3", "task_id": "t", "number": 1, "index": 0, "role": "flow"},
                )
                self.assertTrue(result.evidence_read)
                self.assertEqual(result.text, "review contents")
        self.assertNotEqual(*roots)
        self.assertTrue(all(not root.exists() for root in roots))

    def test_evidence_mcp_requires_task_context(self):
        valid = {"db": "ws.sqlite3", "task_id": "t", "number": 1, "index": 0, "role": "flow"}
        evidence = {"shard": {}, "screen": {"summary": "s"}}
        selected = profile(mcp={"evidence": {"command": ["{evidence}"], "tools": ["evidence_snapshot"]}})
        rejected = [None, [], *({key: value for key, value in valid.items() if key != missing} for missing in valid)]
        rejected += [{**valid, **change} for change in (
            {"db": ""}, {"db": 1}, {"task_id": ""}, {"number": 0}, {"number": True}, {"number": "1"},
            {"index": -1}, {"index": False}, {"role": "other"}, {"role": None}, {"attempt": 1},
        )]
        # The context is checked before an attempt directory exists or OpenCode is launched.
        with (
            patch.object(opencode.subprocess, "run") as launch,
            patch.object(opencode, "TemporaryDirectory") as temporary,
        ):
            for context in rejected:
                with self.subTest(context=context), self.assertRaisesRegex(
                        ValueError, "Evidence MCP requires task evidence"):
                    opencode.run_opencode("opencode", selected, "ask about this task",
                                          evidence=evidence, context=context)
            with self.assertRaisesRegex(ValueError, "Evidence MCP requires task evidence"):
                opencode.run_opencode("opencode", selected, "ask about this task", context=valid)
            self.assertFalse(launch.called)
            self.assertFalse(temporary.called)
        # A profile that starts its own MCP server ignores the context.
        custom = profile(env={}, mcp={"tool": {"command": ["custom-tool"], "tools": ["custom_tool"]}})
        with patch.object(opencode.subprocess, "run",
                          return_value=CompletedProcess([], 0, answer("done"), "")) as launch:
            opencode.run_opencode("opencode", custom, "ask about this task", context=valid)
            opencode.run_opencode("opencode", custom, "ask about this task", context={"anything": "goes"})
            self.assertEqual(launch.call_count, 2)

    def test_generic_worker_writes_independent_artifact_and_cleans_up_on_failure(self):
        with TemporaryDirectory() as out:
            request = {"id": "a/summary", "action": "summarize", "config": {"out": out, "opencode": "fake"},
                       "profile": profile(env={}, rules=[]), "payload": {"prompt": "Summarize", "input": [1]}}

            def launch(command, *, cwd, env, input, **kwargs):
                self.assertIn("Summarize", input)
                self.assertIn("任务输入（JSON）：", input)
                self.assertIn("[1]", input)
                folders.append(Path(cwd).parent)
                self.assertFalse((Path(env["OPENCODE_CONFIG_DIR"]) / "skills").exists())
                return CompletedProcess(command, 0, answer("model response body"), "")

            folders = []
            with patch.object(opencode.subprocess, "run", side_effect=launch):
                response = opencode.run(request)
            file, = response["files"]
            self.assertEqual((Path(out) / file).read_text(encoding="utf-8"), "model response body")
            self.assertNotIn("model response body", json.dumps(response))

            def fail(command, *, cwd, **kwargs):
                folders.append(Path(cwd).parent)
                raise OSError("fake launcher failed")

            with patch.object(opencode.subprocess, "run", side_effect=fail), self.assertRaises(OSError):
                opencode.run(request)
            self.assertTrue(all(not folder.exists() for folder in folders))
