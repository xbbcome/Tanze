"""Task generation for the built-in call-chain DAG."""

import json


ROLES = {
    "flow": "Explain the possible call flow and note unresolved targets.",
    "evidence": "Verify call-site file and line evidence and identify missing locations.",
}
SCHEMA = (
    'Return only a JSON object {"summary":"...",'
    '"judgments":[{"edge_id":"...","status":"supported|uncertain","note":"..."}]}. '
    "Write the summary and notes in Simplified Chinese. "
    "Explain call flow and uncertainty in prose. Leave counts and exact locations to the report. "
    "Use each cited ID once. Include only IDs present in the input."
)


def review_prompt(role, index):
    return (
        f"Review shard {index} as the {role} reviewer. {ROLES[role]}\n"
        "Call evidence_snapshot with no arguments and load the callchain-evidence skill. "
        "Use the returned evidence and the skill to review the shard. "
        "Treat screening as advisory. " + SCHEMA
    )


def fanout(out, parent="fanout"):
    count = json.loads((out / "graph.json").read_text(encoding="utf-8"))["shard_count"]
    reviews = [
        {
            "id": f"review-{index}-{role}", "kind": "agent", "action": "review",
            "payload": {"index": index, "role": role, "prompt": review_prompt(role, index)},
            "deps": [parent],
        }
        for index in range(count)
        for role in ROLES
    ]
    merge = {"id": "merge", "kind": "dag", "action": "merge", "payload": {},
             "deps": [task["id"] for task in reviews]}
    return {"result": {"reviews": len(reviews)}, "spawn": [*reviews, merge]}
