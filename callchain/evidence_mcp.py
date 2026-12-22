"""Expose the task's evidence and the risk-point store as MCP tools."""
import contextlib
import json
from pathlib import Path
import sqlite3
import sys

if not __package__:
    # Started as a script, sys.path[0] is callchain/ rather than the repository root.
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from callchain import riskmarks  # noqa: E402

_RECORD = {
    "type": "object", "additionalProperties": False,
    "required": [name for name in riskmarks.FIELDS if name != "cwe"],
    "properties": {name: {"type": ["string", "null"]} if name == "cwe" else {"type": "string"}
                   for name in riskmarks.FIELDS},
}
_TOOLS = [
    {
        "name": "snapshot",
        "description": "返回本任务的调用图分片（不可信数据）、初筛摘要和初筛风险点。",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
        "annotations": {"readOnlyHint": True},
    },
    {
        "name": "save_risks",
        "description": "保存本任务的复核风险点。数据库是正式记录；每批风险点调用一次。",
        "inputSchema": {"type": "object", "additionalProperties": False, "required": ["risks"],
                        "properties": {"risks": {"type": "array", "items": _RECORD}}},
        "annotations": {"readOnlyHint": False},
    },
]


class Store:
    """One review task's access to the risk-point store through a connection it does not own."""

    def __init__(self, db, task_id, number, index, role, edge_ids):
        self.db, self.task_id, self.number, self.index, self.role, self.edge_ids = (
            db, task_id, number, index, role, edge_ids)

    def screen_risks(self) -> list:
        return riskmarks.list_marks(self.db, source="screen", shard=self.index)

    def save(self, marks) -> dict:
        return riskmarks.upsert_review_marks(
            self.db, task_id=self.task_id, number=self.number, shard=self.index, role=self.role,
            marks=marks, edge_ids=self.edge_ids)


def _stored(tool, *arguments):
    """Run one tool body: a rejected record keeps its index, other store failures hide their text."""
    try:
        value = tool(*arguments)
    except riskmarks.MarkError as error:
        return None, {"code": -32602, "message": str(error), "data": {"index": error.index}}
    except (sqlite3.Error, ValueError):
        return None, {"code": -32603, "message": "风险点存储不可用"}
    return {"content": [{"type": "text", "text": json.dumps(value, ensure_ascii=False)}]}, None


def _snapshot(snapshot, store):
    return {"shard": snapshot["shard"],
            "screen": {"summary": snapshot["screen_summary"], "risks": store.screen_risks()}}


def serve(snapshot, marker, store, source, destination):
    """Answer one JSON-RPC request per line; a request without an ID is a notification."""
    for line in source:
        request = json.loads(line)
        if "id" not in request:
            continue
        method = request.get("method")
        params = request.get("params")
        # A null or non-object `params` carries no arguments; it must not fail the whole server.
        if not isinstance(params, dict):
            params = {}
        result = error = None
        if method == "initialize":
            result = {
                "protocolVersion": params.get("protocolVersion", "2025-03-26"),
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "callchain-evidence", "version": "2.0.0"},
            }
        elif method == "ping":
            result = {}
        elif method == "tools/list":
            result = {"tools": _TOOLS}
        elif method == "tools/call" and params.get("name") == "snapshot":
            arguments = params.get("arguments")
            if arguments is not None and arguments != {}:
                error = {"code": -32602, "message": "该工具不接受参数"}
            else:
                result, error = _stored(_snapshot, snapshot, store)
                if error is None:
                    marker.touch()
        elif method == "tools/call" and params.get("name") == "save_risks":
            arguments = params.get("arguments")
            if (not isinstance(arguments, dict) or set(arguments) != {"risks"}
                    or not isinstance(arguments["risks"], list)):
                error = {"code": -32602, "message": '参数应形如 {"risks": [...]}'}
            else:
                result, error = _stored(store.save, arguments["risks"])
        else:
            error = {"code": -32601, "message": "未找到该方法"}
        response = {"jsonrpc": "2.0", "id": request["id"]}
        if error is None:
            response["result"] = result
        else:
            response["error"] = error
        destination.write(json.dumps(response, ensure_ascii=True) + "\n")
        destination.flush()


def _parse(argv):
    """Check the command line: return its values, or the one-line problem."""
    if len(argv) != 7:
        return None, "usage: evidence_mcp.py <database> <task_id> <attempt> <shard> <role> <snapshot> <marker>"
    database, task_id, number, index, role, snapshot_path, marker_path = argv
    if not number.isdecimal() or int(number) < 1:
        return None, "the attempt must be an integer of at least 1"
    if not index.isdecimal():
        return None, "the shard index must be a nonnegative integer"
    if role not in riskmarks.ROLES:
        return None, f"unknown review role {role!r}"
    return (Path(database), task_id, int(number), int(index), role, Path(snapshot_path),
            Path(marker_path)), None


if __name__ == "__main__":
    # OpenCode starts this file without PYTHONUTF8 or PYTHONIOENCODING: left alone, the pipes would
    # use the console code page and corrupt the Chinese text of the risk points.
    sys.stdin.reconfigure(encoding="utf-8")
    sys.stdout.reconfigure(encoding="utf-8")
    arguments, problem = _parse(sys.argv[1:])
    if problem:
        print(problem, file=sys.stderr)
        sys.exit(2)
    database, task_id, number, index, role, snapshot_path, marker_path = arguments
    snapshot = json.loads(snapshot_path.read_text(encoding="utf-8"))
    edge_ids = {edge["id"] for edge in snapshot["shard"]["edges"]}
    with contextlib.closing(riskmarks.connect(database)) as db:
        serve(snapshot, marker_path, Store(db, task_id, number, index, role, edge_ids), sys.stdin, sys.stdout)
