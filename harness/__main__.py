"""Run from the project root with python -m harness."""

import argparse
from pathlib import Path
import sqlite3
import subprocess
import sys

from .core import HISTORY, perform, read_history


ROOT = Path(__file__).resolve().parents[1]


def check_baseline(root, commit):
    """In PR CI, require byte-equivalent prior records, allowing CRLF checkouts."""
    if len(commit) != 40 or any(c not in "0123456789abcdef" for c in commit):
        raise ValueError("--base 需要完整的 Git SHA")
    target = f"{commit}:{HISTORY}"
    subprocess.run(["git", "cat-file", "-e", commit], cwd=root, check=True)
    if not subprocess.check_output(["git", "ls-tree", commit, "--", HISTORY], cwd=root):
        return  # First change introducing the Harness.
    baseline = subprocess.check_output(["git", "show", target], cwd=root).decode().replace("\r\n", "\n")
    current = (root / HISTORY).read_text(encoding="utf-8")
    if not current.startswith(baseline):
        raise ValueError("已修改或删除基线历史，请保留基线记录，再追加本次变更")


def main(argv=None):
    parser = argparse.ArgumentParser(prog="python -m harness", description="Tanze 探赜 · 项目开发与知识维护")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("status", help="开始开发前查看工作区和知识是否一致")
    for command, help_text in (("check", "只读检查历史、链接、输入与快照"),
                               ("verify", "检查知识一致性并运行完整离线测试")):
        commands.add_parser(command, help=help_text).add_argument("--base", help="额外校验 Git 基线历史")
    refresh = commands.add_parser("refresh", help="运行测试、追加变更并重建快照")
    refresh.add_argument("--summary", default="", help="改了什么")
    refresh.add_argument("--why", default="", help="变更原因与取舍")
    refresh.add_argument("--unchanged", default="", help="未修改知识文档时，解释其仍然准确的依据")
    history = commands.add_parser("history", help="按路径或关键词追溯历史")
    history.add_argument("query", nargs="?", default="", help="可选路径片段或关键词")
    history.add_argument("--limit", type=int, default=10)
    args = vars(parser.parse_args(argv))
    command = args.pop("command")
    try:
        if command == "history":
            if args["limit"] < 1:
                raise ValueError("--limit 应为正整数")
            events, _ = read_history(ROOT)
            query = args["query"].replace("\\", "/").casefold()
            count = 0
            for item in reversed(events):
                paths = list(item["changes"])
                notes = [item["summary"], item["why"], item["unchanged"]]
                if query not in "\n".join(paths + notes).casefold():
                    continue
                print(f"{item['time']}  {item['hash'][:12]}  {item['tests']}")
                print("\n".join(filter(None, notes)))
                print("  " + ", ".join(paths))
                count += 1
                if count == args["limit"]:
                    break
            if not count:
                print("没有匹配的历史记录")
        else:
            if base := args.pop("base", None):
                check_baseline(ROOT, base)
            perform(ROOT, command, **args)
        return 0
    except (OSError, ValueError, SyntaxError, sqlite3.Error, subprocess.CalledProcessError) as error:
        print(f"harness: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    for stream in (sys.stdout, sys.stderr):
        if not stream.isatty():
            stream.reconfigure(encoding="utf-8")
    raise SystemExit(main())
