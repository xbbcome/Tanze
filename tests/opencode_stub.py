"""OpenCode stand-in for the offline risk pipeline test: drives the real evidence MCP script over pipes."""

import os
import sys


_STUB = r'''
import json
import os
from pathlib import Path
import subprocess
import sys

agent = sys.argv[sys.argv.index("--agent") + 1]
model = sys.argv[sys.argv.index("--model") + 1]
prompt = sys.stdin.buffer.read().decode("utf-8")
config = json.loads(Path(os.environ["OPENCODE_CONFIG"]).read_text(encoding="utf-8"))
command = config["mcp"]["servers"]["evidence"]["command"]
task_id, number, index, role = command[3:7]
out, (snapshot, marker) = Path(command[2]).parent, map(Path, command[-2:])
allowed = {item["action"] for item in config["permissions"] if item["effect"] == "allow"}


def check(ok, step, received):
    # A failed self-check exits non-zero after naming the step and what it saw, so the attempt's stderr
    # log explains it. UTF-8 bytes: the launcher decodes this pipe as UTF-8 whatever the console code page.
    if not ok:
        sys.stderr.buffer.write(f"stub {task_id}: {step}: {received!r}\n".encode("utf-8"))
        sys.stderr.buffer.flush()
        raise SystemExit(1)


def expect(actual, expected, step):
    check(actual == expected, step, actual)


# The task context in the MCP command must be the one the task prompt names.
LABELS = {"flow": "调用路径", "evidence": "源码证据"}
check(agent and model and prompt.startswith(f"你是分片 {index} 的{LABELS[role]}复核员。"),
      "the prompt must open with the review of this shard and role", (agent, model, prompt[:80]))
check({"evidence_snapshot", "evidence_save_risks"} <= allowed, "MCP permissions must cover both tools",
      config["permissions"])
check(snapshot.is_file() and not marker.exists(), "the snapshot file must exist and the marker must not",
      (str(snapshot), snapshot.is_file(), str(marker), marker.exists()))

process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE)


def rpc(request_id, method, **params):
    # Unescaped UTF-8 over a binary pipe: the MCP has to decode it without the console code page.
    message = {"jsonrpc": "2.0", "id": request_id, "method": method, "params": params}
    process.stdin.write(json.dumps(message, ensure_ascii=False).encode("utf-8") + b"\n")
    process.stdin.flush()
    response = json.loads(process.stdout.readline())
    check(response.get("id") == request_id and "error" not in response, f"{method} response", response)
    return response["result"]


rpc(1, "initialize", protocolVersion="2025-06-18", capabilities={},
    clientInfo={"name": "offline-stub", "version": "1"})
expect(rpc(2, "ping"), {}, "ping must return an empty object")
expect([tool["name"] for tool in rpc(3, "tools/list")["tools"]], ["snapshot", "save_risks"],
       "tools/list must offer exactly snapshot and save_risks")
served = json.loads(rpc(4, "tools/call", name="snapshot", arguments={})["content"][0]["text"])
records = [{**{name: risk[name] for name in (
    "edge_id", "category", "severity", "confidence", "title", "explanation", "cwe")},
    "verdict": "rejected" if role == "evidence" and index == "0" else "confirmed"}
    for risk in served["screen"]["risks"]]
saved = 0
if records:
    saved = json.loads(rpc(5, "tools/call", name="save_risks",
                           arguments={"risks": records})["content"][0]["text"])["saved"]
check(marker.is_file(), "save_risks must create the marker", str(marker))
if (out / "stub-wrong-saved").exists() and task_id == "review-1-flow":
    saved += 1
process.stdin.close()
expect(process.wait(), 0, "MCP exit status")
process.stdout.close()


def event(kind, part):
    event = {"type": kind, "sessionID": "stub-" + task_id, "part": part}
    sys.stdout.buffer.write(json.dumps(event, ensure_ascii=False).encode("utf-8") + b"\n")


event("tool_use", {"tool": "skill", "state": {"status": "completed", "input": {"id": "callchain-evidence"}}})
event("text", {"text": json.dumps({"summary": "离线复核完成", "saved": saved}, ensure_ascii=False)})
'''


def install(root):
    script = root / "opencode.py"
    script.write_text(_STUB, encoding="utf-8")
    if os.name == "nt":
        executable = root / "opencode.cmd"
        executable.write_text(f'@"{sys.executable}" "{script}" %*\n', encoding="utf-8")
    else:
        executable = root / "opencode"
        executable.write_text(f"#!{sys.executable}\n{_STUB}", encoding="utf-8")
        executable.chmod(0o700)
    return executable
