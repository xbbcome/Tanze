"""Expose the current task's evidence as a read-only MCP tool."""
import json
from pathlib import Path
import sys


def serve(snapshot, marker, source, destination):
    for line in source:
        request = json.loads(line)
        if "id" not in request:
            continue
        method = request.get("method")
        params = request.get("params", {})
        response = {"jsonrpc": "2.0", "id": request["id"]}
        if method == "initialize":
            response["result"] = {
                "protocolVersion": params.get("protocolVersion", "2025-03-26"),
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "callchain-evidence", "version": "1.0.0"},
            }
        elif method == "ping":
            response["result"] = {}
        elif method == "tools/list":
            response["result"] = {"tools": [{
                "name": "snapshot",
                "description": "Return the read-only Joern shard and screening result for this task.",
                "inputSchema": {
                    "type": "object", "properties": {}, "additionalProperties": False,
                },
                "annotations": {"readOnlyHint": True},
            }]}
        elif method == "tools/call" and params.get("name") == "snapshot":
            if params.get("arguments", {}):
                response["error"] = {"code": -32602, "message": "This tool takes no arguments"}
            else:
                response["result"] = {"content": [{"type": "text", "text": snapshot}]}
                marker.touch()
        else:
            response["error"] = {"code": -32601, "message": "Method not found"}
        destination.write(json.dumps(response, ensure_ascii=True) + "\n")
        destination.flush()


if __name__ == "__main__":
    serve(Path(sys.argv[1]).read_text(encoding="utf-8"), Path(sys.argv[2]), sys.stdin, sys.stdout)
