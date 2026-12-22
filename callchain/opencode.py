"""Launch OpenCode with one resolved profile in an isolated attempt directory."""

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory

from . import riskmarks


_SYSTEM_ENV = {"PATH", "PATHEXT", "SYSTEMROOT", "WINDIR", "SYSTEMDRIVE", "COMSPEC", "LANG"}


@dataclass(frozen=True)
class OpenCodeResult:
    text: str
    session_id: str
    skills: frozenset[str]
    evidence_read: bool = False


def parse_output(stdout, secrets=()):
    sessions = set()
    parts = []
    skills = set()
    for line in stdout.splitlines():
        if not line.strip():
            continue
        try:
            event = json.loads(line)
        except ValueError:
            raise ValueError("OpenCode produced malformed NDJSON") from None
        if not isinstance(event, dict):
            raise ValueError("OpenCode produced a non-object event")
        event_type = event.get("type")
        if event_type == "error":
            raise RuntimeError("OpenCode emitted an error event")
        session = event.get("sessionID")
        if isinstance(session, str) and session and not any(secret in session for secret in secrets):
            sessions.add(session)
        if event_type == "text":
            parts.append(event["part"]["text"])
        elif event_type == "tool_use":
            parts.clear()
            part = event["part"]
            state = part.get("state", {})
            if part.get("tool") == "skill" and state.get("status") == "completed":
                skill = state.get("input", {}).get("id")
                if isinstance(skill, str):
                    skills.add(skill)
    if len(sessions) != 1:
        raise ValueError("OpenCode did not report a unique session ID")
    answer = "\n".join(parts)
    if not answer.strip() or any(secret in answer for secret in secrets):
        raise ValueError("OpenCode did not return safe response text")
    return OpenCodeResult(answer, sessions.pop(), frozenset(skills))


def _environment(root, env_bindings):
    env = {name: value for name, value in os.environ.items() if name.upper() in _SYSTEM_ENV}
    credentials = {}
    for target, source in env_bindings.items():
        value = os.environ.get(source)
        if not value:
            raise ValueError(f"Required OpenCode environment variable is missing: {source}")
        credentials[target] = value
    env.update(credentials)
    for name, dirname in {
        "HOME": "home", "USERPROFILE": "home", "APPDATA": "appdata",
        "LOCALAPPDATA": "localappdata", "XDG_CONFIG_HOME": "config", "XDG_DATA_HOME": "data",
        "XDG_STATE_HOME": "state", "XDG_CACHE_HOME": "cache", "XDG_RUNTIME_DIR": "runtime",
        "TMPDIR": "tmp", "TEMP": "tmp", "TMP": "tmp",
    }.items():
        path = root / dirname
        path.mkdir(exist_ok=True)
        env[name] = str(path)
    if os.name == "nt":
        env["HOMEDRIVE"], env["HOMEPATH"] = os.path.splitdrive(env["USERPROFILE"])
    for name in (
        "DISABLE_LSP", "DISABLE_AUTOUPDATE", "DISABLE_TERMINAL_TITLE", "DISABLE_PROJECT_CONFIG",
        "DISABLE_MODELS_FETCH", "DISABLE_CLAUDE_CODE",
    ):
        env[f"OPENCODE_{name}"] = "true"
    return env, tuple(credentials.values())


def _valid_context(context):
    """The MCP command names the task's rows in the database, so the values must come from the request."""
    return (
        isinstance(context, dict) and set(context) == {"db", "task_id", "number", "index", "role"}
        and all(isinstance(context[name], str) and context[name] for name in ("db", "task_id"))
        and type(context["number"]) is int and context["number"] >= 1
        and type(context["index"]) is int and context["index"] >= 0
        and context["role"] in riskmarks.ROLES
    )


def _profile_files(folder, profile, evidence, context):
    agents = folder / "agents"
    agents.mkdir(parents=True)
    agent = agents / f"{profile['agent']}.md"
    agent.write_text(
        "---\ndescription: 为本次任务选定的工作区 Agent\nmode: primary\n---\n\n"
        + "\n\n".join(profile["prompts"]), encoding="utf-8",
    )
    config = {"permissions": [{"action": "*", "resource": "*", "effect": "deny"}]}
    if profile["model"] == "deepseek/deepseek-flash":
        config["providers"] = {"deepseek": {"models": {"deepseek-flash": {
            "body": {"thinking": {"type": "disabled"}},
        }}}}
    if profile["rules"]:
        rules = folder / "AGENTS.md"
        rules.write_text("\n\n".join(profile["rules"]), encoding="utf-8")
        config["instructions"] = [str(rules)]
    for name, contents in profile["skills"].items():
        location = folder / "skills" / name
        location.mkdir(parents=True)
        (location / "SKILL.md").write_text(contents, encoding="utf-8")
        config["permissions"].append({"action": "skill", "resource": name, "effect": "allow"})

    servers = {}
    marker = folder / "evidence.used"
    blocked_env = {name: "" for name in profile["env"].keys() | set(profile["env"].values())}
    for name, server in profile["mcp"].items():
        command = server["command"]
        if command == ["{evidence}"]:
            snapshot = folder / "snapshot.json"
            snapshot.write_text(json.dumps({
                "shard": evidence["shard"], "screen_summary": evidence["screen"]["summary"],
            }, ensure_ascii=False), encoding="utf-8")
            command = [
                sys.executable, str(Path(__file__).with_name("evidence_mcp.py")),
                context["db"], context["task_id"], str(context["number"]), str(context["index"]),
                context["role"], str(snapshot), str(marker),
            ]
        servers[name] = {"type": "local", "codemode": False, "command": command,
                         "environment": blocked_env}
        for tool in server["tools"]:
            config["permissions"].append({"action": tool, "resource": "*", "effect": "allow"})
    if servers:
        config["mcp"] = {"servers": servers}
    path = folder.parent / "run-config.json"
    path.write_text(json.dumps(config, ensure_ascii=False), encoding="utf-8")
    return path, marker


def run_opencode(executable, profile, prompt, *, evidence=None, context=None):
    """Materialize and use the selected profile once, then discard the directory."""
    if any(server["command"] == ["{evidence}"] for server in profile["mcp"].values()):
        if evidence is None or not _valid_context(context):
            raise ValueError("Evidence MCP requires task evidence")
    if Path(executable).is_file():
        executable = str(Path(executable).resolve())
    else:
        executable = shutil.which(executable) or executable
    with TemporaryDirectory(prefix="callchain-opencode-") as temporary:
        root = Path(temporary).resolve()
        work = root / "work"
        work.mkdir()
        env, secrets = _environment(root, profile["env"])
        config_dir = Path(env["XDG_CONFIG_HOME"]) / "opencode"
        config, marker = _profile_files(config_dir, profile, evidence, context)
        env.update({"OPENCODE_CONFIG": str(config), "OPENCODE_CONFIG_DIR": str(config_dir)})
        command = [executable, "run", "--standalone", "--format", "json", "--title", "Tanze task",
                   "--agent", profile["agent"], "--model", profile["model"]]
        completed = subprocess.run(
            command, cwd=work, env=env, input=prompt, text=True, encoding="utf-8",
            errors="replace", capture_output=True,
        )
        diagnostics = completed.stderr
        for secret in secrets:
            diagnostics = diagnostics.replace(secret, "[redacted]")
        if diagnostics:
            print(diagnostics, end="", file=sys.stderr)
        if completed.returncode:
            raise RuntimeError(f"OpenCode exited {completed.returncode}")
        result = parse_output(completed.stdout, secrets)
        return OpenCodeResult(result.text, result.session_id, result.skills, marker.is_file())


def task_prompt(payload):
    prompt = payload.get("prompt")
    if not isinstance(prompt, str) or not prompt.strip():
        raise ValueError("OpenCode task requires a prompt")
    if "input" in payload:
        prompt += "\n\n任务输入（JSON）：\n" + json.dumps(payload["input"], ensure_ascii=False)
    return prompt


def run(request):
    config = request["config"]
    profile = request["profile"]
    prompt = task_prompt(request["payload"])
    result = run_opencode(config["opencode"], profile, prompt)
    name = hashlib.sha256(request["id"].encode("utf-8")).hexdigest()
    artifact = f"opencode/{name}.txt"
    path = Path(config["out"]) / artifact
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(result.text, encoding="utf-8")
    return {"result": {"artifact": artifact, "model": profile["model"], "session_id": result.session_id},
            "spawn": [], "files": [artifact]}
