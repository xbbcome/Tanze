"""External DAG plugin for the offline risk pipeline test: stands in for Joern and the screening model."""

import io
import json
from pathlib import Path
from unittest.mock import patch

from callchain import analysis, graph
from callchain.builtins import run_builtin


SOURCE = """int entry(void)
{
    sink_a(x);
    sink_b(y);
    return 0;
}
"""
ENTRY = {"name": "entry", "full_name": "entry", "signature": "int(void)", "file": "main.c", "line": 1}
RAW = {"entry": ENTRY, "edges": [
    {"caller": ENTRY, "callee": None, "target_name": target, "target_full_name": target, "file": "main.c",
     "line": line, "column": 5, "code": code, "dispatch": "STATIC_DISPATCH", "candidates": []}
    for target, line, code in (("sink_a", 3, "sink_a(x);"), ("sink_b", 4, "sink_b(y);"))
]}


def startup(request):
    pass


def destroy(request):
    pass


def _count(path):
    with path.open("a", encoding="utf-8") as log:
        log.write("call\n")


def run(request):
    out = Path(request["config"]["out"])

    def invoke(joern_home, main_class, arguments, work, log_name):
        if main_class.endswith("JoernParse"):
            # One line per graph build: JoernParse starts it and ReplBridge only finishes it.
            (work / "cpg.bin").touch()
            _count(out / "fake-joern.calls")
        else:
            (work / "raw.json").write_bytes(graph._json(RAW))

    def urlopen(model_request, timeout):
        shard = json.loads(json.loads(model_request.data)["messages"][1]["content"])
        once = out / "fail-shard-once"
        if once.exists() and shard["edges"][0]["callee"] != "sink_a":
            # The marker file is the once: this failed request is not a counted model call.
            once.unlink()
            raise RuntimeError("fake screening model failed once")
        _count(out / "fake-model.calls")
        content = json.dumps({"summary": "本分片存在对不安全函数的调用", "risks": [{
            "edge_id": shard["edges"][0]["id"], "category": "dangerous_api", "severity": "high",
            "confidence": "medium", "title": "调用了不安全的函数", "explanation": "调用了已知不安全的 sink",
            "cwe": "CWE-676",
        }]}, ensure_ascii=False)
        return io.BytesIO(json.dumps({"id": "fake-response", "model": "deepseek-flash", "choices": [
            {"finish_reason": "stop", "message": {"content": content}},
        ]}, ensure_ascii=False).encode("utf-8"))

    with (patch.object(graph, "_invoke", invoke),
          patch.object(analysis, "credential", return_value="test-only-key"),
          patch.object(analysis, "urlopen", urlopen)):
        return run_builtin("builtin:analyze", request)
