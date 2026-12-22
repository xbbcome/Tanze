"""Security risk-point screening, independent shard review, and risk-point reporting."""
from collections import defaultdict, deque
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import re
from tempfile import NamedTemporaryFile
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from . import graph, riskmarks
# SCREEN_PROMPT is bound here: the request body and the screening fingerprint must both see a patched prompt.
from .dag import PHASES, ROLES, SCREEN_PROMPT, followups
from .opencode import run_opencode, task_prompt

MODEL = "deepseek-flash"
PROVIDER = "deepseek"
MODEL_URL = "https://api.deepseek.com/chat/completions"
SOURCE_LABELS = {"screen": "初筛", "review": "复核"}
# The report owns every count. Free-form model text can state one in Chinese or English even
# when prompted to leave counts to the report.
DIGIT = "[零〇一二两三四五六七八九十百千万亿]"
ARABIC = r"\d+"
ENGLISH = r"\b(?:zero|one|two|three|four|five|six|seven|eight|nine|ten|eleven|twelve|thirteen|fourteen|fifteen|sixteen|seventeen|eighteen|nineteen|twenty|thirty|forty|fifty|sixty|seventy|eighty|ninety|hundred|thousand)\b"
# After a noun, a lone 一 is an article (调用边有一个共同点), not a count.
TAIL = rf"(?:{ARABIC}|(?:[零〇二两三四五六七八九十百千万亿]|{DIGIT}{{2,}})+|{ENGLISH})"
# Number first: a Chinese numeral counts only before a measure word, and a lone 一 only right after a
# counting context (共一条调用边) that is not 因为, 认为, 作为, 称为 or 视为, so that 同一调用边, 唯一调用路径
# and 因为一个调用点未检查返回值 stay legal summaries.
RISK_COUNT = re.compile(
    rf"(?:(?:{ARABIC}|{ENGLISH})\s*(?:条|个|处|次|项|[ -])*"
    rf"|(?:[零〇二两三四五六七八九十百千万亿]|{DIGIT}{{2,}})(?:条|个|处|次|项)"
    rf"|(?:共|有|发现|检出|记录|存在|含|计|达|[:：]|(?<![因认作称视])为)一(?:条|个|处|次|项))"
    rf"(?:(?:已解析|未解析|直接|间接|静态|动态|已验证|未验证|resolved|unresolved|direct|indirect|static|dynamic)的?\s*)?"
    r"(?:调用|边|风险点|风险|问题|发现|漏洞|隐患|缺陷"
    r"|\b(?:calls?|call(?:\s+|-)sites?|edges?|risks?|findings?|issues?|vulnerabilit(?:y|ies)|flaws?)\b)"
    rf"|(?:调用边|调用点|调用次数|风险点|calls?|edges?|risks?|findings?|issues?|vulnerabilit(?:y|ies)|flaws?)"
    rf"(?:\s|总数|共有|共计|计|数量|为|有|共|是|[:：=]|\bis\b|\btotal\b)+{TAIL}",
    re.IGNORECASE,
)
EVIDENCE_TOOLS = frozenset({"evidence_snapshot", "evidence_save_risks"})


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


def _echoes(value, secret):
    """Search every string key and value of a parsed response for the credential."""
    if isinstance(value, str):
        return secret in value
    if isinstance(value, dict):
        return any(_echoes(key, secret) or _echoes(item, secret) for key, item in value.items())
    if isinstance(value, list):
        return any(_echoes(item, secret) for item in value)
    return False


def _response(text, secrets):
    # Escapes such as \u0066 hide a credential from the raw text, so the parsed value is searched too.
    if any(secret in text for secret in secrets):
        raise ValueError("Model response contained a credential")
    try:
        answer = json.loads(re.sub(r"\A\s*```(?:json)?\s*|\s*```\s*\Z", "", text.strip()))
    except ValueError:
        raise ValueError("Model response is not valid JSON") from None
    if any(_echoes(answer, secret) for secret in secrets):
        raise ValueError("Model response contained a credential")
    return answer


def screen_text(text, secret=None):
    """Parse one screening response after checking it for a credential echo."""
    answer = _response(text, (secret,) if secret else ())
    summary = answer.get("summary") if isinstance(answer, dict) else None
    if isinstance(summary, str):
        answer["summary"] = summary = riskmarks.plain(summary)
    if not isinstance(summary, str) or len(summary) > riskmarks.MAX_SUMMARY:
        raise ValueError("Model response lacks a summary")
    if not isinstance(answer.get("risks"), list):
        raise ValueError("Model response lacks a risk list")
    return answer


def parse_screen(text, edge_ids, secret=None):
    """Keep the valid risk points of a screening response and count the records dropped."""
    answer = screen_text(text, secret)
    risks, seen, dropped = [], set(), 0
    for item in answer["risks"]:
        try:
            if len(risks) >= riskmarks.SCREEN_MAX_MARKS:
                raise riskmarks.MarkError("risk point exceeds the screening limit")
            record = riskmarks.validate_record(item, edge_ids=edge_ids, review=False)
            if (record["edge_id"], record["category"]) in seen:
                raise riskmarks.MarkError("risk point repeats an edge ID and category")
        except riskmarks.MarkError:
            dropped += 1
            continue
        del record["verdict"]
        seen.add((record["edge_id"], record["category"]))
        risks.append(record)
    if answer["risks"] and not risks:
        raise ValueError("Model risk points were all rejected")
    return {"summary": answer["summary"], "risks": risks, "dropped": dropped}


def parse_review_answer(text, secrets=()):
    """Parse the final text of a review session: a summary and the number of saved risk points."""
    answer = _response(text, secrets)
    summary = answer.get("summary") if isinstance(answer, dict) else None
    if isinstance(summary, str):
        summary = riskmarks.plain(summary)
    if not isinstance(summary, str) or len(summary) > riskmarks.MAX_SUMMARY:
        raise ValueError("Model response lacks a valid summary")
    saved = answer.get("saved")
    if type(saved) is not int or not 0 <= saved <= riskmarks.MAX_MARKS:
        raise ValueError("Model response has an invalid saved count")
    return {"summary": summary, "saved": saved}


def screen_artifact(raw, result):
    """Complete one screening result with its fingerprints; the caller writes the file."""
    artifact = {
        "summary": result["summary"], "risks": result["risks"], "dropped": result["dropped"],
        "model": result["model"], "request_id": result["request_id"],
        "input_sha256": screen_fingerprint(raw), "marks_sha256": riskmarks.digest(result["risks"]),
    }
    validate_screen(artifact, raw, {edge["id"] for edge in json.loads(raw)["edges"]})
    return artifact


def screen_shard(raw, edge_ids):
    key = credential()
    body = {
        "model": MODEL,
        "thinking": {"type": "disabled"},
        "response_format": {"type": "json_object"},
        "temperature": 0,
        "max_tokens": 4096,
        "messages": [
            {"role": "system", "content": SCREEN_PROMPT},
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
        **parse_screen(choice["message"]["content"], edge_ids, key),
        "model": actual_model,
        "request_id": request_id,
    }


def launch_review(executable, profile, shard, screen_summary, prompt, context, secrets):
    """Run one review session; the model records its risk points through the evidence MCP."""
    result = run_opencode(
        executable, profile, prompt, evidence={"shard": shard, "screen": {"summary": screen_summary}},
        context=context,
    )
    if not result.evidence_read:
        raise ValueError("OpenCode did not query the task evidence MCP server")
    if "callchain-evidence" not in result.skills:
        raise ValueError("OpenCode did not load the callchain-evidence skill")
    return {
        **parse_review_answer(result.text, secrets), "session_id": result.session_id,
        "model": profile["model"], "mcp_evidence_read": True, "skill_loaded": True,
    }


def shard_bytes(out, index, budget):
    raw = (out / "shards" / f"{index}.json").read_bytes()
    if len(raw) > min(budget, 100000):
        raise ValueError(f"Shard {index} exceeds its graph input budget")
    return raw


def screen_fingerprint(raw):
    return hashlib.sha256(raw + b"\0" + SCREEN_PROMPT.encode("utf-8")).hexdigest()


def review_fingerprint(raw, screen_data, role, prompt_sha256, model, profile_sha256):
    return hashlib.sha256(
        b"\0".join((raw, screen_data, role.encode(), prompt_sha256.encode(), model.encode(),
                    profile_sha256.encode()))
    ).hexdigest()


def valid_id(value):
    return isinstance(value, str) and re.fullmatch(r"[a-zA-Z0-9_-]{1,128}", value) is not None


_SCREEN_MISMATCH = "Screening provenance does not match the current shard"
_REVIEW_MISMATCH = "Review provenance does not match the current shard, screening and role"


def validate_screen(screen, raw, edge_ids):
    """Tie a screening artifact to this shard, prompt and model, and check that it is self-consistent."""
    # Every check comes before anything that would raise AttributeError on a damaged file.
    if (not isinstance(screen, dict)
            or screen.get("input_sha256") != screen_fingerprint(raw) or screen.get("model") != MODEL
            or not valid_id(screen.get("request_id"))
            or not isinstance(screen.get("summary"), str) or len(screen["summary"]) > riskmarks.MAX_SUMMARY
            or type(screen.get("dropped")) is not int or screen["dropped"] < 0
            or not isinstance(screen.get("risks"), list) or len(screen["risks"]) > riskmarks.SCREEN_MAX_MARKS
            or not all(isinstance(risk, dict) for risk in screen["risks"])
            or screen.get("marks_sha256") != riskmarks.digest(screen["risks"])):
        raise ValueError(_SCREEN_MISMATCH)
    seen = set()
    for risk in screen["risks"]:
        try:
            record = riskmarks.validate_record(risk, edge_ids=edge_ids, review=False)
        except riskmarks.MarkError:
            record = None
        if record is None or (record["edge_id"], record["category"]) in seen:
            raise ValueError(_SCREEN_MISMATCH)
        seen.add((record["edge_id"], record["category"]))


def validate_review(review, raw, screen_data, role, edge_ids, expected_prompt=None, profile=None):
    """Tie a review provenance file to this shard, screening, prompt, profile and role."""
    if not isinstance(review, dict):
        raise ValueError(_REVIEW_MISMATCH)
    prompt_sha256 = review.get("prompt_sha256")
    profile_sha256 = review.get("profile_sha256")
    model = review.get("model")
    saved = review.get("saved")
    if (not all(isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value)
                for value in (prompt_sha256, profile_sha256, review.get("marks_sha256")))
            or (expected_prompt is not None and prompt_sha256 != expected_prompt)
            or not isinstance(model, str) or not re.fullmatch(r"[^/\s]+/[^/\s]+", model)
            or (profile is not None and (model != profile["model"] or profile_sha256 != profile["digest"]))
            or review.get("input_sha256") != review_fingerprint(
                raw, screen_data, role, prompt_sha256, model, profile_sha256)
            or review.get("role") != role
            or not valid_id(review.get("session_id"))
            or review.get("mcp_evidence_read") is not True or review.get("skill_loaded") is not True
            or type(saved) is not int or not 0 <= saved <= riskmarks.MAX_MARKS
            or not isinstance(review.get("summary"), str) or len(review["summary"]) > riskmarks.MAX_SUMMARY):
        raise ValueError(_REVIEW_MISMATCH)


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


def report_summary(summary, computed, *, force=False):
    """Let the report own the counts: replace a model summary as soon as it states one."""
    if not force and not RISK_COUNT.search(summary):
        return summary
    return computed


def load_graph(out, budget):
    """Return (graph, [(index, raw, shard, ids)]) or raise OSError, ValueError, KeyError or TypeError."""
    graph = read_json(out / "graph.json")
    graph_edges = {edge["id"]: edge for edge in graph["edges"]}
    if len(graph_edges) != len(graph["edges"]):
        raise ValueError("Graph repeats an edge ID")
    shard_edge_ids = set()
    shards = []
    for index in range(graph["shard_count"]):
        raw = shard_bytes(out, index, budget)
        shard = json.loads(raw)
        if not isinstance(shard, dict):
            raise ValueError(f"Shard {index} has a repeated or inconsistent edge")
        if any(shard.get(key) != graph[key] for key in ("entry", "entry_id")):
            raise ValueError(f"Shard {index} disagrees with the graph entry")
        ids = set()
        for edge in shard["edges"]:
            if not isinstance(edge, dict):
                raise ValueError(f"Shard {index} has a repeated or inconsistent edge")
            edge_id = edge["id"]
            if edge_id in shard_edge_ids or not shard_has_evidence(edge, graph_edges.get(edge_id)):
                raise ValueError(f"Shard {index} has a repeated or inconsistent edge")
            shard_edge_ids.add(edge_id)
            ids.add(edge_id)
        shards.append((index, raw, shard, ids))
    if shard_edge_ids != graph_edges.keys():
        raise ValueError("Shards omit graph edges")
    return graph, shards


def merge(request):
    """Summary phase: cross-check every artifact against the stored rows, then write the report."""
    config = request["config"]
    out = Path(config["out"]).resolve()
    budget = config.get("budget", 100000)
    graph, shards = load_graph(out, budget)
    reports, marks, sessions = [], [], set()
    with closing(riskmarks.open_workspace(out)) as db:
        for index, raw, shard, ids in shards:
            screen_data = (out / "screens" / f"{index}.json").read_bytes()
            screen = json.loads(screen_data)
            validate_screen(screen, raw, ids)
            screened = riskmarks.list_marks(db, source="screen", shard=index)
            if riskmarks.digest(screened) != screen["marks_sha256"]:
                raise ValueError(_SCREEN_MISMATCH)
            reviews = []
            for role in ROLES:
                review = read_json(out / "reviews" / f"{index}-{role}.json")
                validate_review(review, raw, screen_data, role, ids)
                if review["session_id"] in sessions:
                    raise ValueError("Review sessions must be distinct")
                sessions.add(review["session_id"])
                rows = riskmarks.list_marks(db, source="review", shard=index, role=role)
                if len(rows) != review["saved"] or riskmarks.digest(rows) != review["marks_sha256"]:
                    raise ValueError(_REVIEW_MISMATCH)
                verdicts = [row["verdict"] for row in rows]
                reviews.append({
                    "role": role, "task_id": rows[0]["task_id"] if rows else None,
                    "model": review["model"], "session_id": review["session_id"], "saved": len(rows),
                    "summary": report_summary(review["summary"], (
                        f"本分片共 {len(shard['edges'])} 条调用边，{riskmarks.ROLE_LABELS[role]}复核保存 "
                        f"{len(rows)} 个风险点：确认 {verdicts.count('confirmed')} 个、"
                        f"排除 {verdicts.count('rejected')} 个、不确定 {verdicts.count('uncertain')} 个。"
                    ), force=role == "evidence"),
                })
                marks.extend(rows)
            reports.append({
                "index": index, "bytes": len(raw), "edges": len(shard["edges"]),
                "screen": {
                    "model": screen["model"], "request_id": screen["request_id"],
                    "summary": report_summary(screen["summary"], (
                        f"本分片共 {len(shard['edges'])} 条调用边，初筛记录 {len(screened)} 个风险点，"
                        f"丢弃 {screen['dropped']} 条非法记录。"
                    )),
                    "records": len(screened), "dropped": screen["dropped"],
                },
                "reviews": reviews,
            })
            marks.extend(screened)
        # A row outside every shard and role passed no check at all, so none of them may exist.
        if len(marks) != len(riskmarks.list_marks(db)):
            raise ValueError(_REVIEW_MISMATCH)
    report = {
        "entry": graph["entry"], "entry_id": graph["entry_id"],
        **aggregate(graph, shards, marks, dropped=sum(item["screen"]["dropped"] for item in reports)),
        "shards": reports,
    }
    write_json(out / "report.json", report)
    write_text(out / "report.md", render_markdown(report, graph))
    return {
        "result": {"risks": report["counts"]["risks"], "marks": report["counts"]["marks"],
                   "report": "report.json"},
        "spawn": [], "files": ["report.json", "report.md"],
    }


# What a risk item repeats from a record: every record field except the group keys and the verdict.
_DETAILS = tuple(name for name in riskmarks.FIELDS if name not in ("edge_id", "category", "verdict"))


def aggregate(graph, shards, marks, *, dropped=0):
    """Turn validated rows into risk items, one per (edge, category), and count them.

    `dropped` comes from the screening files, which the rows do not describe.
    """
    rank = {"severity": {code: position for position, code in enumerate(riskmarks.SEVERITIES)},
            "confidence": {code: position for position, code in enumerate(riskmarks.CONFIDENCES)}}
    position = {edge["id"]: index for index, edge in enumerate(graph["edges"])}
    by_id = {edge["id"]: edge for edge in graph["edges"]}
    paths = shortest_paths(graph)
    groups = defaultdict(lambda: {"screen": [], "review": []})
    for row in marks:
        groups[row["edge_id"], row["category"]][row["source"]].append(row)
    risks = []
    for (edge_id, category), group in groups.items():
        reviews = sorted(group["review"], key=lambda row: ROLES.index(row["role"]))
        verdicts = {row["verdict"] for row in reviews}
        # A rejected review does not raise the severity, unless every review rejected the point.
        counted = group["screen"] + [row for row in reviews if row["verdict"] != "rejected"]
        pool = counted or group["screen"] + reviews
        # The screening record names the risk; without one the first confirmed, uncertain or rejected review does.
        preferred = group["screen"][:1] + [next(
            (row for row in reviews if row["verdict"] == verdict), None)
            for verdict in ("confirmed", "uncertain", "rejected")]
        preferred = [row for row in preferred if row is not None]
        edge = by_id[edge_id]
        risks.append({
            "edge_id": edge_id, "category": category,
            "severity": min((row["severity"] for row in pool), key=rank["severity"].get),
            "confidence": min((row["confidence"] for row in pool), key=rank["confidence"].get),
            "status": ("disputed" if "confirmed" in verdicts and "rejected" in verdicts else
                       "confirmed" if "confirmed" in verdicts else
                       "rejected" if verdicts == {"rejected"} else "pending"),
            "origin": "screen" if group["screen"] else "review",
            "caller": edge["caller"], "callee": edge["callee"],
            "location": {"file": edge["file"], "line": edge["line"]} if edge["file"] and edge["line"] else None,
            "path_edge_ids": paths.get(edge_id),
            "title": preferred[0]["title"], "explanation": preferred[0]["explanation"],
            "cwe": next((row["cwe"] for row in preferred if row["cwe"]), None),
            "screen": {name: group["screen"][0][name] for name in _DETAILS} if group["screen"] else None,
            "reviews": [{"role": row["role"], "verdict": row["verdict"],
                         **{name: row[name] for name in _DETAILS}} for row in reviews],
        })
    order = ("confirmed", "disputed", "pending", "rejected")
    risks.sort(key=lambda risk: (rank["severity"][risk["severity"]], order.index(risk["status"]),
                                 position[risk["edge_id"]], risk["category"]))
    edges = graph["edges"]
    resolved = sum(edge["resolved"] for edge in edges)
    return {"counts": {
        "edges": len(edges), "resolved": resolved, "unresolved": len(edges) - resolved,
        "located": sum(bool(edge["file"] and edge["line"]) for edge in edges), "shards": len(shards),
        "marks": {"screen": sum(row["source"] == "screen" for row in marks),
                  "review": sum(row["source"] == "review" for row in marks)},
        "dropped": dropped, "review_added": sum(risk["origin"] == "review" for risk in risks),
        "risks": len(risks),
        "by_status": {code: sum(risk["status"] == code for risk in risks) for code in riskmarks.STATUSES},
        "by_severity": {code: sum(risk["severity"] == code for risk in risks) for code in riskmarks.SEVERITIES},
        "by_category": {code: sum(risk["category"] == code for risk in risks) for code in riskmarks.CATEGORIES},
    }, "risks": risks}


def markdown_path(path):
    tail = "".join(f" → {edge['callee']} ({edge['id']})" for edge in path)
    return path[0]["caller"] + tail


def render_markdown(report, graph):
    """Lay out report.json as Markdown; every piece of model text passes through markdown_cell."""
    counts = report["counts"]
    status = riskmarks.STATUSES
    by_id = {edge["id"]: edge for edge in graph["edges"]}
    lines = [
        "# Tanze 探赜 · 安全风险点报告", "",
        f"入口函数 `{markdown_cell(report['entry'])}`。图谱共 {counts['edges']} 条调用边，"
        f"分片 {counts['shards']} 片；初筛记录 {counts['marks']['screen']} 条，"
        f"复核记录 {counts['marks']['review']} 条；风险项 {counts['risks']} 项："
        f"已确认 {counts['by_status']['confirmed']}、有分歧 {counts['by_status']['disputed']}、"
        f"待确认 {counts['by_status']['pending']}、已排除 {counts['by_status']['rejected']}。", "",
        "## 风险点总表", "",
        "| 严重级别 | 类别 | 风险点 | 源码位置 | 调用 | 状态 | 置信度 | 来源 | CWE |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]

    def location(risk):
        if risk["location"] is None:
            return "未知"
        return f"{markdown_cell(risk['location']['file'])}:{risk['location']['line']}"

    def call(risk):
        return f"`{markdown_cell(risk['caller'])}` → `{markdown_cell(risk['callee'])}`"

    def source(risk):
        if risk["origin"] == "review":
            return SOURCE_LABELS["review"]
        return "初筛与复核" if risk["reviews"] else SOURCE_LABELS["screen"]

    for risk in report["risks"]:
        lines.append("| " + " | ".join((
            riskmarks.SEVERITIES[risk["severity"]], riskmarks.CATEGORIES[risk["category"]],
            markdown_cell(risk["title"]), location(risk), call(risk), status[risk["status"]],
            riskmarks.CONFIDENCES[risk["confidence"]], source(risk), markdown_cell(risk["cwe"] or "—"),
        )) + " |")
    lines.extend(["", "## 逐项明细", ""])
    number = 0
    for risk in report["risks"]:
        if risk["status"] == "rejected":
            continue
        number += 1
        path = [{**by_id[edge_id], "caller": markdown_cell(by_id[edge_id]["caller"]),
                 "callee": markdown_cell(by_id[edge_id]["callee"])} for edge_id in risk["path_edge_ids"] or []]
        recorded = {review["role"]: review for review in risk["reviews"]}
        lines.extend([
            f"### {number}. {markdown_cell(risk['title'])}", "",
            f"- 边 ID：`{markdown_cell(risk['edge_id'])}`",
            f"- 类别：{riskmarks.CATEGORIES[risk['category']]}",
            f"- 状态：{status[risk['status']]}", f"- 来源：{source(risk)}", f"- 调用：{call(risk)}",
            f"- 入口路径：{markdown_path(path) if path else '未找到路径'}",
            f"- 初筛说明：{markdown_cell(risk['screen']['explanation']) if risk['screen'] else '无（复核新增）'}",
        ])
        for role in ROLES:
            review = recorded.get(role)
            verdict = (f"{riskmarks.VERDICTS[review['verdict']]} · {markdown_cell(review['explanation'])}"
                       if review else "未记录")
            lines.append(f"- {riskmarks.ROLE_LABELS[role]}复核：{verdict}")
        lines.append("")
    lines.extend(["## 分片与模型", ""])
    for shard in report["shards"]:
        screen = shard["screen"]
        lines.append(f"- 分片 {shard['index']}（{shard['bytes']} 字节，{shard['edges']} 条边） · "
                     f"初筛模型 {markdown_cell(screen['model'])} · "
                     f"请求 `{markdown_cell(screen['request_id'])}` · "
                     f"记录 {screen['records']} 条，丢弃 {screen['dropped']} 条")
        lines.append(f"  - 初筛摘要：{markdown_cell(screen['summary'])}")
        for review in shard["reviews"]:
            task = "" if review["task_id"] is None else f" · 任务 `{markdown_cell(review['task_id'])}`"
            lines.append(f"  - {riskmarks.ROLE_LABELS[review['role']]}复核{task} · {markdown_cell(review['model'])} · "
                         f"会话 `{markdown_cell(review['session_id'])}` · 保存 {review['saved']} 条")
            lines.append(f"    - 摘要：{markdown_cell(review['summary'])}")
    return "\n".join(lines) + "\n"


def analyze(request):
    """Main phase: reuse or build the graph, screen every shard, then dispatch review and summary."""
    config = request["config"]
    source, out, joern_home, budget, depth = graph.check_config(config)
    stale = (OSError, ValueError, KeyError, TypeError)
    try:
        model_graph, items = load_graph(out, budget)
    except stale:
        # Anything unreadable or inconsistent in graph.json or a shard leads to one fresh Joern run.
        _, shards, cpg = graph.build(config, out)
        items = []
        for index, raw, *_ in shards:
            shard = json.loads(raw)
            items.append((index, raw, shard, {edge["id"] for edge in shard["edges"]}))
    else:
        # A reused graph names its CPG, but the file may be gone: then the run reports none.
        cpg = model_graph.get("cpg")
        if not (isinstance(cpg, str) and cpg and not Path(cpg).anchor and (out / cpg).is_file()):
            cpg = None
    reused, records, dropped = [], 0, 0
    for index, raw, _, ids in items:
        path = out / "screens" / f"{index}.json"
        try:
            artifact = read_json(path)
            validate_screen(artifact, raw, ids)
        except stale:
            # A missing, damaged or stale screening file is recomputed, never fatal.
            artifact = screen_artifact(raw, screen_shard(raw, ids))
            write_json(path, artifact)
        else:
            reused.append(index)
        with closing(riskmarks.open_workspace(out)) as db:
            riskmarks.replace_screen_marks(db, task_id=request["id"], number=request["attempt"],
                                           shard=index, marks=artifact["risks"])
        records += len(artifact["risks"])
        dropped += artifact["dropped"]
    return {
        "result": {"shard_count": len(items), "shard_bytes": [len(raw) for _, raw, _, _ in items], "cpg": cpg,
                   "screen": {"records": records, "dropped": dropped, "reused": reused}},
        "spawn": followups(len(items), request["id"], request["kind"], request["action"]),
        "files": ["graph.json", *([cpg] if cpg else []),
                  *[f"shards/{index}.json" for index, _, _, _ in items],
                  *[f"screens/{index}.json" for index, _, _, _ in items]],
    }


def review(request):
    """Review one shard in one role; the provenance file is written only after the rows are checked."""
    payload = request["payload"]
    index = payload.get("index")
    if type(index) is not int or index < 0:
        raise ValueError("Shard index must be a nonnegative integer")
    role = payload.get("role")
    if role not in ROLES:
        raise ValueError("Unknown review role")
    attempt = request.get("attempt")
    if type(attempt) is not int or attempt < 1:
        raise ValueError("Attempt must be a positive integer")
    profile = request["profile"]
    prompt = task_prompt(payload)
    if len("\n\n".join([*profile.get("prompts", []), prompt]).encode("utf-8")) > 8000:
        raise ValueError("Agent prompt exceeds 8000 bytes")
    tools = (profile.get("mcp") or {}).get("evidence")
    tools = tools.get("tools") if isinstance(tools, dict) else None
    if not isinstance(tools, list) or not EVIDENCE_TOOLS <= set(tools):
        raise ValueError("Review profile requires the evidence MCP with both tools")
    config = request["config"]
    out = Path(config["out"]).resolve()
    raw = shard_bytes(out, index, config.get("budget", 100000))
    shard = json.loads(raw)
    edge_ids = {edge["id"] for edge in shard["edges"]}
    screen_data = (out / "screens" / f"{index}.json").read_bytes()
    screen = json.loads(screen_data)
    validate_screen(screen, raw, edge_ids)
    prompt_sha256 = hashlib.sha256(prompt.encode("utf-8")).hexdigest()
    path = out / "reviews" / f"{index}-{role}.json"
    artifact = path.relative_to(out).as_posix()
    context = {"db": str(out / riskmarks.WORKSPACE_DB), "task_id": request["id"], "number": attempt,
               "index": index, "role": role}
    try:
        saved = read_json(path)
        validate_review(saved, raw, screen_data, role, edge_ids, prompt_sha256, profile)
        with closing(riskmarks.open_workspace(out)) as db:
            rows = riskmarks.list_marks(db, task_id=request["id"], source="review")
        reusable = len(rows) == saved["saved"] and riskmarks.digest(rows) == saved["marks_sha256"]
    except (OSError, ValueError, KeyError, TypeError):
        # A missing, damaged or stale provenance file, or rows that no longer match it: review again.
        reusable = False
    if reusable:
        return {"result": {"artifact": artifact, "reused": True, "saved": len(rows)},
                "spawn": [], "files": [artifact]}
    with closing(riskmarks.open_workspace(out)) as db:
        riskmarks.clear_task(db, request["id"])
    secrets = [os.environ[source] for source in profile["env"].values() if os.environ.get(source)]
    answer = launch_review(config["opencode"], profile, shard, screen["summary"], prompt, context, secrets)
    with closing(riskmarks.open_workspace(out)) as db:
        rows = riskmarks.list_marks(db, task_id=request["id"], source="review")
        # The MCP process wrote these rows without the credentials in its environment, so check them here.
        for row in rows:
            for name in riskmarks.FIELDS:
                if any(row[name] is not None and secret in row[name] for secret in secrets):
                    raise ValueError("Model response contained a credential")
        if len(rows) != answer["saved"]:
            raise ValueError("Review saved count does not match the stored risk points")
        # Reading the evidence but recording nothing leaves every screened risk point unreviewed.
        if not rows and riskmarks.list_marks(db, source="screen", shard=index):
            raise ValueError("Review saved no risk points for a shard with screening risk points")
    provenance = {
        "role": role, "prompt_sha256": prompt_sha256, "profile_sha256": profile["digest"],
        "model": profile["model"], "session_id": answer["session_id"],
        "mcp_evidence_read": True, "skill_loaded": True,
        "input_sha256": review_fingerprint(raw, screen_data, role, prompt_sha256, profile["model"],
                                           profile["digest"]),
        "summary": answer["summary"], "saved": len(rows), "marks_sha256": riskmarks.digest(rows),
    }
    write_json(path, provenance)
    return {"result": {"artifact": artifact, "model": profile["model"], "session_id": answer["session_id"],
                       "mcp_evidence_read": True, "skill_loaded": True, "saved": len(rows)},
            "spawn": [], "files": [artifact]}


def run(request):
    handler = request.get("handler", "builtin:" + request["action"]).removeprefix("builtin:")
    if handler == "review":
        return review(request)
    if handler == "analyze":
        phase = (request.get("payload") or {}).get("phase", "analyze")
        if phase not in PHASES:
            raise ValueError("Unknown analyze phase")
        return merge(request) if phase == "merge" else analyze(request)
    raise ValueError("Unknown analyze phase")
