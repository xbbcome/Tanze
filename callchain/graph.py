"""Build, extract and shard call evidence from a local Joern CPG."""

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
from tempfile import NamedTemporaryFile, mkdtemp


_LANGUAGES = {"c": "C", "cpp": "C", "java": "JAVASRC", "ts": "JSSRC"}


def _json(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode("utf-8")


def _write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        temporary = Path(stream.name)
        try:
            stream.write(data)
        except BaseException:
            stream.close()
            temporary.unlink(missing_ok=True)
            raise
    try:
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def _invoke(joern_home, main_class, arguments, work, log_name):
    # Pass filenames directly to Java. The Joern Windows launchers reparse
    # arguments via cmd.exe, which can alter legal Windows path characters.
    java_home = os.environ.get("JAVA_HOME")
    executable = "java.exe" if os.name == "nt" else "java"
    jdk_java = Path(java_home, "bin", executable) if java_home else None
    java = str(jdk_java) if jdk_java and jdk_java.is_file() else shutil.which(executable)
    if not java:
        raise RuntimeError("JDK 21 is required. Set JAVA_HOME or put Java on PATH.")
    command = [
        java,
        "-XX:+UseG1GC",
        "-XX:CompressedClassSpaceSize=128m",
        f"-Dlog4j.configurationFile={joern_home / 'conf' / 'log4j2.xml'}",
        "-cp",
        str(joern_home / "lib" / "*"),
        main_class,
        *arguments,
    ]
    log = work / log_name
    environment = os.environ.copy()
    environment.pop("DS-API-KEY", None)
    environment.pop("DEEPSEEK_API_KEY", None)
    with log.open("wb") as stream:
        result = subprocess.run(
            command, cwd=work, stdout=stream, stderr=subprocess.STDOUT, env=environment,
        )
    if result.returncode:
        raise RuntimeError(f"Joern exited with code {result.returncode}. See {log}")


def _source_position(root, filename, line, source_lines):
    if not filename or filename.startswith("<"):
        return None, None
    try:
        absolute = (root / filename).resolve()
        relative = absolute.relative_to(root).as_posix()
        if relative not in source_lines:
            source_lines[relative] = absolute.read_text(encoding="utf-8", errors="replace").splitlines()
    except (OSError, ValueError):
        return None, None
    if not isinstance(line, int) or isinstance(line, bool) or not 1 <= line <= len(source_lines[relative]):
        return relative, None
    return relative, line


def _stable_id(value):
    return hashlib.sha256(_json(value)).hexdigest()[:24]


def _normalize(raw, entry, source, *, check_macro_locations=False):
    source_lines = {}

    def method(data):
        file, line = _source_position(source, data["file"], data["line"], source_lines)
        value = {
            "name": data["name"],
            "full_name": data["full_name"],
            "signature": data["signature"],
            "file": file,
            "line": line,
            "column": data.get("column") if line else None,
        }
        return {**value, "id": _stable_id(value)}

    if "candidates" in raw:
        matches = [method(candidate) for candidate in raw["candidates"]]
        if not matches:
            raise ValueError(f"Entrypoint {entry!r} was not found in Joern")
        descriptions = sorted(
            f"{item['file']}:{item['line']}::{item['full_name']}" for item in matches
        )
        raise ValueError(f"Ambiguous entrypoint {entry!r}. Candidates: " + ", ".join(descriptions))

    root = method(raw["entry"])
    edges = {}
    for call in raw["edges"]:
        caller = method(call["caller"])
        callee = method(call["callee"]) if call["callee"] else None
        file, line = _source_position(source, call["file"], call["line"], source_lines)
        unverified_line = None
        target_name = call["target_name"]
        if check_macro_locations and line and target_name.isidentifier():
            pattern = rf"(?<!\w){re.escape(target_name)}(?!\w)"
            if not re.search(pattern, source_lines[file][line - 1]):
                unverified_line, line = line, None
        column = call["column"] if line else None
        value = {
            "caller": caller["name"],
            "caller_id": caller["id"],
            "callee": callee["name"] if callee else target_name,
            "callee_id": callee["id"] if callee else None,
            "file": file,
            "line": line,
            "column": column,
            "code": call["code"],
            "dispatch": call["dispatch"],
            "resolved": callee is not None,
            "target_full_name": call["target_full_name"],
            "candidate_ids": sorted({method(item)["id"] for item in call["candidates"]}),
        }
        if unverified_line is not None:
            value["joern_line"] = unverified_line
            value["joern_column"] = call["column"]
        # Joern may report identical synthetic calls at the same source position.
        key = _stable_id(value)
        edges[key] = {"id": key, **value}
    ordered = sorted(edges.values(), key=lambda edge: (
        edge["file"] or "", edge["line"] or 0, edge["column"] or 0,
        edge["caller_id"], edge["callee"], edge["id"],
    ))
    return {"entry": root["name"], "entry_id": root["id"], "edges": ordered}


def _fit_edge(edge, limit):
    if len(_json(edge)) <= limit:
        return edge
    excerpt = {**edge, "code": "", "code_truncated": True}
    if len(_json(excerpt)) > limit:
        raise ValueError(f"Call evidence metadata for {edge['id']} exceeds the shard budget")
    lower, upper = 0, len(edge["code"])
    while lower < upper:
        middle = (lower + upper + 1) // 2
        excerpt["code"] = edge["code"][:middle]
        if len(_json(excerpt)) <= limit:
            lower = middle
        else:
            upper = middle - 1
    excerpt["code"] = edge["code"][:lower]
    return excerpt


def _shards(graph, budget):
    empty = {**graph, "edges": []}
    overhead = len(_json(empty))
    if overhead > budget:
        raise ValueError("The entry metadata exceeds the shard budget")
    size = overhead
    edges = []
    for original in graph["edges"]:
        edge = _fit_edge(original, budget - overhead)
        extra = len(_json(edge)) + bool(edges)
        if size + extra > budget:
            yield {**empty, "edges": edges}
            edges = []
            size, extra = overhead, extra - 1
        edges.append(edge)
        size += extra
    yield {**empty, "edges": edges}


def run(request):
    """Run the graph DAG task and return the screen and fanout task definitions."""
    config = request["config"]
    source = Path(config["source"]).resolve(strict=True)
    out = Path(config["out"]).resolve()
    joern_home = Path(config["joern_home"]).resolve(strict=True)
    if not source.is_dir():
        raise ValueError("Source must be a directory")
    if out.is_relative_to(source):
        raise ValueError("The run directory must be outside the analyzed source tree")
    if not (joern_home / "lib").is_dir():
        raise ValueError("The Joern distribution directory must contain lib/")
    budget = config["budget"]
    depth = config["depth"]
    if not 1 <= budget <= 100000 or depth < 1:
        raise ValueError("Budget must be 1–100000 bytes and depth must be positive")

    out.mkdir(parents=True, exist_ok=True)
    work = Path(mkdtemp(prefix="joern-", dir=out))
    shutil.copyfile(Path(__file__).with_name("joern_calls.sc"), work / "joern_calls.sc")
    (work / "query.json").write_bytes(_json({"entry": config["entry"], "depth": depth}))
    _invoke(joern_home, "io.joern.joerncli.JoernParse", [
        str(source), "--language", _LANGUAGES[config["language"]], "-o", "cpg.bin",
    ], work, "parse.log")
    _invoke(joern_home, "io.joern.joerncli.console.ReplBridge", [
        "--script", "joern_calls.sc",
    ], work, "extract.log")
    try:
        raw = json.loads((work / "raw.json").read_bytes())
    except (OSError, ValueError) as error:
        raise RuntimeError(f"Joern produced no readable call graph. See {work / 'extract.log'}") from error
    graph = _normalize(raw, config["entry"], source,
                       check_macro_locations=config["language"] in {"c", "cpp"})
    shard_bytes = []
    shard_files = []
    for index, shard in enumerate(_shards(graph, budget)):
        data = _json(shard)
        shard_file = f"shards/{index}.json"
        _write(out / shard_file, data)
        shard_files.append(shard_file)
        shard_bytes.append(len(data))
    _write(out / "graph.json", _json({
        **graph, "shard_count": len(shard_bytes), "shard_bytes": shard_bytes,
    }))
    parent = request["id"]
    screens = [
        {"id": f"screen-{index}", "kind": "dag", "action": "screen",
         "payload": {"index": index}, "deps": [parent]}
        for index in range(len(shard_bytes))
    ]
    fanout = {
        "id": "fanout", "kind": "dag", "action": "fanout", "payload": {},
        "deps": [screen["id"] for screen in screens],
    }
    cpg_file = (work / "cpg.bin").relative_to(out).as_posix()
    return {
        "result": {"shard_count": len(shard_bytes), "shard_bytes": shard_bytes,
                   "cpg": cpg_file},
        "spawn": [*screens, fanout],
        "files": ["graph.json", cpg_file, *shard_files],
    }
