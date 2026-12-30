# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 MRVL Technologies
"""Community adapters for local snapshots and explicitly selected Git history."""
import json
from pathlib import Path

from . import intent_contract as contract, constitution
from .scan import materialise, ScanError
from .scan_source import _git, resolve_commit, ScanSourceError


def read(root, commit):
    with materialise(root, commit=commit) as (directory, record):
        selected = [p for p in directory.rglob("*") if p.is_file() and contract.role(p.relative_to(directory).as_posix())]
        selected.sort(key=lambda p: (p.relative_to(directory).as_posix() != contract.DOCUMENT, p))
        files = {}
        size = 0
        for path in selected[:contract.MAX_FILES]:
            if path.stat().st_size > contract.MAX_FILE:
                continue
            data = path.read_bytes()
            if size + len(data) > contract.MAX_BYTES or b"\0" in data:
                continue
            try:
                files[path.relative_to(directory).as_posix()] = data.decode("utf-8")
            except UnicodeDecodeError:
                continue
            size += len(data)
        skipped = len(selected)-len(files) + sum(s["reason"] != "version-control metadata not scanned"
                                                   for s in record["skipped"])
        return contract.analyze(files, record["commit"] if commit else None, skipped=skipped)


def assess(root, *, commit=None, since=None, history=0):
    if not 0 <= history <= 5 or (since and history):
        raise ScanError("choose a baseline or 1–5 first-parent revisions")
    try:
        if history:
            if not commit:
                raise ScanError("history needs --commit")
            head = resolve_commit(root, commit)
            revisions = _git(Path(root), "rev-list", "--first-parent", "--max-count="+str(history+1), head)
            commits = list(reversed(revisions.decode("ascii").splitlines()))
            if len(commits) < 2:
                raise ScanError("no local first-parent history available")
            commit, bases = head, commits[:-1]
        else:
            bases = [since] if since else []
        past = [read(root, ref) for ref in bases]
        return contract.reconcile(read(root, commit), past)
    except ScanSourceError as exc:
        raise ScanError(str(exc)) from exc


def commands(sub):
    for name in ("constitution", "understand", "assumptions", "changes", "verify", "intent"):
        parser = sub.add_parser(name, help="local engineering intent " + name)
        if name == "constitution":
            parser.add_argument("--require", action="append", default=[], choices=constitution.REQUIREMENTS)
        if name == "intent":
            parser.add_argument("action", choices=("check", "answer"))
            parser.add_argument("--question-id")
            parser.add_argument("--choice", choices=contract.CHOICES)
        if name == "understand":
            parser.add_argument("--draft-out", help="create a separate Markdown draft without overwriting files")
        if name == "verify":
            parser.add_argument("--answer-file", help="recheck a saved local response against this exact evidence")
        parser.add_argument("path", nargs="?", default=".")
        parser.add_argument("--commit")
        parser.add_argument("--since")
        parser.add_argument("--history", type=int, default=0)
        parser.add_argument("--json-out")


def execute(args):
    if args.command == "changes" and not (args.since or args.history):
        raise ScanError("changes requires --since or --history")
    report = assess(args.path, commit=args.commit, since=args.since, history=args.history)
    try:
        if getattr(args, "draft_out", None):
            if args.json_out and Path(args.draft_out).resolve() == Path(args.json_out).resolve():
                raise ValueError("draft and report require separate paths")
            with Path(args.draft_out).open("x", encoding="utf-8") as out:
                out.write(contract.draft(report))
        if getattr(args, "action", None) == "answer":
            return contract.answer(report, args.question_id, args.choice), 0
        if getattr(args, "answer_file", None):
            file = Path(args.answer_file)
            if not file.is_file() or file.is_symlink() or file.stat().st_size > 4096:
                raise ValueError("bounded local answer required")
            provided = json.loads(file.read_text(encoding="utf-8"))
            if not isinstance(provided, dict) or provided != contract.answer(
                    report, provided.get("question_id"), provided.get("choice")):
                raise ValueError("stale or altered response")
            report["response"] = provided
    except (OSError, ValueError, RecursionError) as exc:
        raise ScanError("invalid draft or clarification request") from exc
    if args.command == "constitution":
        result = constitution.evaluate(report, args.require)
        result["static_evidence"] = report
        return result, int(result["review_required"])
    gate = args.command in {"intent", "verify"}
    return report, int(gate and report["review_required"])
