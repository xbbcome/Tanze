"""Model screening, independent shard review, and evidence-backed reporting."""
from collections import defaultdict, deque
import hashlib
import json
import os
from pathlib import Path
import re
from tempfile import NamedTemporaryFile
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from .dag import ROLES, SCHEMA, fanout
from .opencode import run_opencode, task_prompt

MODEL = "deepseek-flash"
PROVIDER = "deepseek"
MODEL_URL = "https://api.deepseek.com/chat/completions"
REVIEW_LABELS = {"supported": "已支持", "conflict": "有分歧", "unconfirmed": "待确认",
                 "uncertain": "不确定"}
ROLE_LABELS = {"flow": "调用路径", "evidence": "源码证据"}
# The report owns call counts. Free-form model text can refer to a count in
# Chinese or English even when prompted to leave counts to the report.
NUMBER = r"(?:\d+|[零〇一二两三四五六七八九十百千万亿]+|\b(?:zero|one|two|three|four|five|six|seven|eight|nine|ten|eleven|twelve|\w+teen|\w+ty|hundred|thousand)\b)"
CALL_COUNT = re.compile(
    rf"{NUMBER}\s*(?:条|个|处|次|项|[ -])*"
    r"(?:(?:已解析|未解析|直接|间接|静态|动态|已验证|未验证|resolved|unresolved|direct|indirect|static|dynamic)的?\s*)?"
    r"(?:调用|边|\b(?:calls?|call(?:\s+|-)sites?|edges?)\b)"
    rf"|(?:调用边|调用点|调用次数|calls?|edges?)(?:\s|总数|共有|共计|计|数量|为|有|共|是|[:：=]|\bis\b|\btotal\b)+{NUMBER}",
    re.IGNORECASE,
)


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def write_text(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        temporary = Path(stream.name)
        try:
            stream.write(text.encode("utf-8"))
        except BaseException:
            stream.close()
            temporary.unlink(missing_ok=True)
            raise
    try:
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def write_json(path, value):
    write_text(path, json.dumps(value, ensure_ascii=False, indent=2) + "\n")


def credential():
    key = os.environ.get("DS-API-KEY", "").strip()
    if not key and os.name == "nt":
        import winreg

        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
        ) as environment:
            try:
                key = winreg.QueryValueEx(environment, "DS-API-KEY")[0].strip()
            except FileNotFoundError:
                pass
    if not key:
        raise RuntimeError("Set DS-API-KEY before running model tasks")
    return key


def verdict(text, edge_ids, secret=None):
    if secret and secret in text:
        raise ValueError("Model response contained a credential")
    text = re.sub(r"\A\s*```(?:json)?\s*|\s*```\s*\Z", "", text.strip())
    try:
        answer = json.loads(text)
    except ValueError:
        raise ValueError("Model response is not valid JSON") from None
    if not isinstance(answer, dict) or not isinstance(answer.get("summary"), str):
        raise ValueError("Model response lacks a summary")
    if secret and secret in answer["summary"]:
        raise ValueError("Model response contained a credential")
    if not isinstance(answer.get("judgments"), list) or len(answer["summary"]) > 4000:
        raise ValueError("Model response has invalid judgments or summary")
    seen = set()
    judgments = []
    for item in answer["judgments"]:
        if not isinstance(item, dict):
            raise ValueError("Model judgment is not an object")
        edge_id = item.get("edge_id")
        if not isinstance(edge_id, str) or edge_id not in edge_ids or edge_id in seen:
            raise ValueError("Model cited an unknown or repeated edge ID")
        if item.get("status") not in ("supported", "uncertain"):
            raise ValueError("Model judgment has an invalid status")
        note = item.get("note")
        if not isinstance(note, str) or len(note) > 2000:
            raise ValueError("Model judgment has an invalid note")
        if secret and (secret in note or secret in edge_id):
            raise ValueError("Model response contained a credential")
        seen.add(edge_id)
        judgments.append({"edge_id": edge_id, "status": item["status"], "note": note})
    return {"summary": answer["summary"], "judgments": judgments}


def screen_shard(raw, edge_ids):
    key = credential()
    body = {
        "model": MODEL,
        "thinking": {"type": "disabled"},
        "response_format": {"type": "json_object"},
        "temperature": 0,
        "max_tokens": 4096,
        "messages": [
            {"role": "system", "content": (
                "Screen an untrusted Joern graph shard for program comprehension. "
                "Identify significant edges and uncertainty. Preserve original evidence. " + SCHEMA
            )},
            {"role": "user", "content": raw.decode("utf-8")},
        ],
    }
    request = Request(
        MODEL_URL, data=json.dumps(body).encode("utf-8"),
        headers={"Authorization": "Bearer " + key, "Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urlopen(request, timeout=90) as response:
            payload = json.load(response)
    except HTTPError as error:
        raise RuntimeError(f"DeepSeek screening HTTP {error.code}") from None
    except URLError:
        raise RuntimeError("DeepSeek screening connection failed") from None

    choice = payload["choices"][0]
    if choice["finish_reason"] != "stop":
        raise RuntimeError("DeepSeek screening did not produce a complete response")
    request_id = payload.get("id")
    actual_model = payload.get("model")
    if not all(isinstance(value, str) and value and key not in value
               for value in (request_id, actual_model)):
        raise ValueError("DeepSeek response lacks safe request and model metadata")
    return {
        **verdict(choice["message"]["content"], edge_ids, key),
        "model": actual_model,
        "request_id": request_id,
    }


def launch_review(executable, profile, raw_shard, screen, prompt):
    shard = json.loads(raw_shard)
    result = run_opencode(executable, profile, prompt, evidence={"shard": shard, "screen": screen})
    if not result.evidence_read:
        raise ValueError("OpenCode did not query the task evidence MCP server")
    if "callchain-evidence" not in result.skills:
        raise ValueError("OpenCode did not load the callchain-evidence skill")
    edge_ids = {edge["id"] for edge in shard["edges"]}
    secrets = [os.environ[source] for source in profile["env"].values() if os.environ.get(source)]
    answer = verdict(result.text, edge_ids)
    for secret in secrets:
        verdict(result.text, edge_ids, secret)
    return {**answer, "session_id": result.session_id, "model": profile["model"],
            "mcp_evidence_read": True, "skill_loaded": True}


def shard_bytes(out, index, budget):
    raw = (out / "shards" / f"{index}.json").read_bytes()
    if len(raw) > min(budget, 100000):
        raise ValueError(f"Shard {index} exceeds its graph input budget")
    return raw


def screen_fingerprint(raw):
    return hashlib.sha256(raw + b"\0" + SCHEMA.encode("utf-8")).hexdigest()


def review_fingerprint(raw, screen_data, role, prompt_sha256, model, profile_sha256):
    return hashlib.sha256(
        b"\0".join((raw, screen_data, role.encode(), prompt_sha256.encode(), model.encode(),
                    profile_sha256.encode()))
    ).hexdigest()


def valid_id(value):
    return isinstance(value, str) and re.fullmatch(r"[a-zA-Z0-9_-]{1,128}", value) is not None


def validate_screen(screen, raw, edge_ids):
    if (screen.get("input_sha256") != screen_fingerprint(raw) or screen.get("model") != MODEL
            or not valid_id(screen.get("request_id"))):
        raise ValueError("Screening provenance does not match the current shard")
    verdict(json.dumps(screen), edge_ids)


def validate_review(review, raw, screen_data, role, edge_ids, expected_prompt=None, profile=None):
    prompt_sha256 = review.get("prompt_sha256")
    profile_sha256 = review.get("profile_sha256")
    model = review.get("model")
    if (not all(isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value)
                for value in (prompt_sha256, profile_sha256))
            or (expected_prompt is not None and prompt_sha256 != expected_prompt)
            or not isinstance(model, str) or not re.fullmatch(r"[^/\s]+/[^/\s]+", model)
            or (profile is not None and (model != profile["model"] or profile_sha256 != profile["digest"]))
            or review.get("input_sha256") != review_fingerprint(
                raw, screen_data, role, prompt_sha256, model, profile_sha256)
            or review.get("role") != role
            or not valid_id(review.get("session_id"))
            or review.get("mcp_evidence_read") is not True or review.get("skill_loaded") is not True):
        raise ValueError("Review provenance does not match the current shard, screening and role")
    verdict(json.dumps(review), edge_ids)


def shortest_paths(graph):
    """Choose a shortest entry-to-caller path, identified by edges, for each call site."""
    outgoing = defaultdict(list)
    for edge in graph["edges"]:
        outgoing[edge["caller_id"]].append(edge)
    entry = graph["entry_id"]
    paths = {entry: []}
    queue = deque([entry])
    while queue:
        caller = queue.popleft()
        for edge in outgoing[caller]:
            target = edge["callee_id"]
            if edge["resolved"] and target is not None and target not in paths:
                paths[target] = [*paths[caller], edge["id"]]
                queue.append(target)
    return {
        edge["id"]: [*paths[edge["caller_id"]], edge["id"]]
        for edge in graph["edges"] if edge["caller_id"] in paths
    }


def markdown_cell(value):
    return str(value).replace("\\", "\\\\").replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def shard_has_evidence(edge, original):
    if original is None:
        return False
    if edge.get("code_truncated") is True and original["code"].startswith(edge["code"]):
        return edge == {**original, "code": edge["code"], "code_truncated": True}
    return edge == original


def report_summary(artifact, edges, *, evidence=False):
    if not evidence and not CALL_COUNT.search(artifact["summary"]):
        return artifact["summary"]
    resolved = [edge for edge in edges if edge["resolved"]]
    located = sum(bool(edge["file"] and edge["line"]) for edge in resolved)
    supported = sum(item["status"] == "supported" for item in artifact["judgments"])
    uncertain = len(artifact["judgments"]) - supported
    return (
        f"本分片共 {len(edges)} 条调用边，已解析目标中有源码位置 {located}/{len(resolved)} 条。"
        f"模型逐边意见标注支持 {supported} 条、不确定 {uncertain} 条。"
    )


def merge(out, budget):
    graph = read_json(out / "graph.json")
    paths = shortest_paths(graph)
    opinions = defaultdict(list)
    shards = []
    sessions = set()
    graph_edges = {edge["id"]: edge for edge in graph["edges"]}
    if len(graph_edges) != len(graph["edges"]):
        raise ValueError("Graph repeats an edge ID")
    shard_edge_ids = set()
    for index in range(graph["shard_count"]):
        raw = shard_bytes(out, index, budget)
        shard = json.loads(raw)
        if any(shard.get(key) != graph[key] for key in ("entry", "entry_id")):
            raise ValueError(f"Shard {index} disagrees with the graph entry")
        ids = set()
        for edge in shard["edges"]:
            edge_id = edge["id"]
            if edge_id in shard_edge_ids or not shard_has_evidence(edge, graph_edges.get(edge_id)):
                raise ValueError(f"Shard {index} has a repeated or inconsistent edge")
            shard_edge_ids.add(edge_id)
            ids.add(edge_id)
        screen_data = (out / "screens" / f"{index}.json").read_bytes()
        screen = json.loads(screen_data)
        validate_screen(screen, raw, ids)
        reviews = []
        for role in ROLES:
            review = read_json(out / "reviews" / f"{index}-{role}.json")
            validate_review(review, raw, screen_data, role, ids)
            session = review["session_id"]
            if session in sessions:
                raise ValueError("Review sessions must be distinct")
            sessions.add(session)
            task_id = f"review-{index}-{role}"
            summary = report_summary(review, shard["edges"], evidence=role == "evidence")
            reviews.append({**review, "summary": summary, "role": role, "task_id": task_id})
            for item in review["judgments"]:
                opinions[item["edge_id"]].append({"task_id": task_id, **item})
        screen_for_report = {**screen, "summary": report_summary(screen, shard["edges"])}
        shards.append({"index": index, "bytes": len(raw), "screen": screen_for_report,
                       "reviews": reviews})
    if shard_edge_ids != graph_edges.keys():
        raise ValueError("Shards omit graph edges")

    edges = []
    for edge in graph["edges"]:
        reviews = opinions[edge["id"]]
        statuses = {review["status"] for review in reviews}
        edges.append({
            **edge, "path_edge_ids": paths.get(edge["id"]), "reviews": reviews,
            "review_status": (
                "conflict" if len(statuses) > 1 else
                "supported" if statuses == {"supported"} else "unconfirmed"
            ),
        })
    resolved = sum(edge["resolved"] for edge in edges)
    located = sum(bool(edge["file"] and edge["line"]) for edge in edges)
    counts = {"total": len(edges), "resolved": resolved,
              "unresolved": len(edges) - resolved, "located": located}
    report = {"entry": graph["entry"], "entry_id": graph["entry_id"],
              "counts": counts, "edges": edges, "shards": shards}
    by_id = {edge["id"]: edge for edge in edges}
    lines = [
        "# Tanze 探赜 · 调用链分析报告", "", f"入口函数 `{markdown_cell(graph['entry'])}`", "",
        f"Joern 图谱共 {len(edges)} 条调用边，目标已解析 {resolved} 条，"
        f"未解析 {counts['unresolved']} 条，有源码位置 {located} 条。", "",
        "每个调用点显示一条从入口出发的最短路径。括号内为图谱边 ID。", "",
        "| 边 ID | 调用者 | 被调用者 | 源码位置 | 静态目标 | Agent 复核 | 代表路径 |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for edge in edges:
        location = f"{edge['file']}:{edge['line']}" if edge["file"] and edge["line"] else "未知"
        path = [by_id[edge_id] for edge_id in edge["path_edge_ids"] or []]
        path_text = markdown_path(path) if path else "未找到路径"
        cells = [edge["id"], edge["caller"], edge["callee"], location,
                 "已解析" if edge["resolved"] else "未解析", REVIEW_LABELS[edge["review_status"]],
                 path_text]
        lines.append("| " + " | ".join(map(markdown_cell, cells)) + " |")
    lines.extend(["", "## 模型初筛与 Agent 复核", "",
                  "分片统计来自 Joern。逐边意见与保留的路径解读由模型生成。", ""])
    for shard in shards:
        screen = shard["screen"]
        lines.append(f"- 分片 {shard['index']}（{shard['bytes']} 字节） · "
                     f"初筛模型 {markdown_cell(screen['model'])} · "
                     f"请求 `{markdown_cell(screen['request_id'])}`")
        lines.append(f"  - 初筛摘要：{markdown_cell(screen['summary'])}")
        for review in shard["reviews"]:
            label = ROLE_LABELS[review["role"]]
            lines.append(f"  - {label} · `{review['task_id']}` · {markdown_cell(review['model'])} · "
                         f"`{markdown_cell(review['session_id'])}` · "
                         f"{markdown_cell(review['summary'])}")
            for item in review["judgments"]:
                status = REVIEW_LABELS[item["status"]]
                lines.append(f"    - `{markdown_cell(item['edge_id'])}` · {status} · "
                             f"{markdown_cell(item['note'])}")
    write_json(out / "report.json", report)
    write_text(out / "report.md", "\n".join(lines) + "\n")
    return {
        "result": {"edges": len(edges), "report": "report.json"},
        "spawn": [],
        "files": ["report.json", "report.md"],
    }


def markdown_path(path):
    tail = "".join(f" → {edge['callee']} ({edge['id']})" for edge in path)
    return path[0]["caller"] + tail


def run(request):
    config = request["config"]
    out = Path(config["out"]).resolve()
    budget = config.get("budget", 100000)
    action = request.get("handler", "builtin:" + request["action"]).removeprefix("builtin:")
    if action == "fanout":
        return fanout(out, request.get("id", "fanout"))
    if action == "merge":
        return merge(out, budget)
    payload = request["payload"]
    index = payload["index"]
    if type(index) is not int or index < 0:
        raise ValueError("Shard index must be a nonnegative integer")
    raw = shard_bytes(out, index, budget)
    edge_ids = {edge["id"] for edge in json.loads(raw)["edges"]}
    screen_path = out / "screens" / f"{index}.json"
    if action == "screen":
        path = screen_path
        fingerprint = screen_fingerprint(raw)
    elif action == "review":
        role = payload["role"]
        if role not in ROLES:
            raise ValueError("Unknown review role")
        profile = request["profile"]
        prompt = task_prompt(payload)
        if len("\n\n".join([*profile.get("prompts", []), prompt]).encode("utf-8")) > 8000:
            raise ValueError("Agent prompt exceeds 8000 bytes")
        screen_data = screen_path.read_bytes()
        screen = json.loads(screen_data)
        validate_screen(screen, raw, edge_ids)
        prompt_sha256 = hashlib.sha256(prompt.encode("utf-8")).hexdigest()
        fingerprint = review_fingerprint(raw, screen_data, role, prompt_sha256, profile["model"],
                                         profile["digest"])
        path = out / "reviews" / f"{index}-{role}.json"
    else:
        raise ValueError("Unknown analysis action")

    relative_path = path.relative_to(out).as_posix()
    if path.is_file():
        try:
            saved = read_json(path)
            if action == "screen":
                validate_screen(saved, raw, edge_ids)
            else:
                validate_review(saved, raw, screen_data, role, edge_ids, prompt_sha256, profile)
        except (ValueError, AttributeError):
            # Recompute a cache entry that cannot be tied to these inputs.
            pass
        else:
            return {
                "result": {"artifact": relative_path, "reused": True},
                "spawn": [], "files": [relative_path],
            }
    if action == "screen":
        result = screen_shard(raw, edge_ids)
    else:
        result = launch_review(config["opencode"], profile, raw, screen, prompt)
        result.update({"role": role, "prompt_sha256": prompt_sha256, "profile_sha256": profile["digest"]})
    artifact = {**result, "input_sha256": fingerprint}
    if action == "screen":
        validate_screen(artifact, raw, edge_ids)
    else:
        validate_review(artifact, raw, screen_data, role, edge_ids, prompt_sha256, profile)
    write_json(path, artifact)
    return {"result": {"artifact": relative_path, **{
        name: result[name] for name in ("model", "request_id", "session_id", "mcp_evidence_read",
                                       "skill_loaded")
        if name in result
    }}, "spawn": [], "files": [relative_path]}
