# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 MRVL Technologies
"""Resolve what a scan actually reads.

A scan result is only attributable if the source it read is identified. Two modes:

* ``pinned-commit``: every blob of one commit is read straight from the Git
  object database into a temporary directory. No checkout, no hooks, no filters
  and no ``.gitattributes`` processing (so ``export-ignore`` cannot hide files).
  Symlinks and submodules are recorded, never followed. The working tree can
  change during the scan without affecting the result.
* ``working-tree``: the directory is read as it is and Git is not run at all:
  a repository's own configuration (``core.fsmonitor``, filters, a promisor
  remote with ``core.sshCommand``) can make Git execute commands or fetch, and
  the scanned directory is untrusted input. HEAD is read from ``.git`` files
  when that is possible without Git; the result is never marked attributable
  to a commit.

In pinned-commit mode Git runs with system and global configuration ignored,
``core.fsmonitor`` off, every transport disallowed (``protocol.allow=never``),
lazy fetching and replace refs disabled, implicit bare repositories refused
and repository discovery stopped at the requested directory. Every blob read
is re-hashed and must match its object ID. Tree and commit objects are taken
from the local object database as stored, so a pinned result is attributable to
the commit *according to that database*.
"""
from __future__ import annotations

import hashlib
import re
import subprocess
import tempfile
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator


class ScanSourceError(RuntimeError):
    pass


_GIT_ENV = {"PATH": "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin", "HOME": "/nonexistent", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_OPTIONAL_LOCKS": "0", "GIT_TERMINAL_PROMPT": "0", "GIT_NO_LAZY_FETCH": "1", "GIT_NO_REPLACE_OBJECTS": "1", "GIT_PROTOCOL_FROM_USER": "0", "LC_ALL": "C"}
_GIT_SAFETY = (
    "-c", "core.fsmonitor=false", "-c", "protocol.allow=never", "-c", "safe.bareRepository=explicit",
    "-c", "core.hooksPath=/dev/null",
)


def _git_env(repo: Path) -> dict[str, str]:
    return {**_GIT_ENV, "GIT_CEILING_DIRECTORIES": str(repo.resolve().parent)}


def _git(repo: Path, *arguments: str, timeout: int = 120) -> bytes:
    try:
        completed = subprocess.run(["git", *_GIT_SAFETY, "-C", str(repo), *arguments], stdin=subprocess.DEVNULL, capture_output=True, env=_git_env(repo), timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ScanSourceError(f"git {arguments[0]} could not run: {exc}") from exc
    if completed.returncode != 0:
        raise ScanSourceError(f"git {arguments[0]} failed: {completed.stderr.decode('utf-8', 'replace').strip()[:300]}")
    return completed.stdout


def resolve_commit(repo: str | Path, ref: str) -> str:
    if not ref or ref.startswith("-"):
        raise ScanSourceError("invalid commit reference")
    try:
        sha = _git(Path(repo), "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}").decode().strip()
    except ScanSourceError as exc:
        raise ScanSourceError(f"reference did not resolve to a commit in this repository: {ref}") from exc
    if len(sha) != 40:
        raise ScanSourceError(f"reference did not resolve to a commit: {ref}")
    return sha


_SHA = re.compile(r"^[0-9a-f]{40}(?:[0-9a-f]{24})?$")


def _read_small(path: Path) -> str | None:
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > 1_000_000:
            return None
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _head_without_git(root: Path) -> str | None:
    """Resolve HEAD from ``.git`` files only; never runs Git."""
    git_dir = root / ".git"
    if git_dir.is_symlink() or not git_dir.is_dir():
        return None
    head = (_read_small(git_dir / "HEAD") or "").strip()
    if _SHA.match(head):
        return head
    if not head.startswith("ref: refs/"):
        return None
    ref = head[5:].strip()
    if ".." in Path(ref).parts:
        return None
    loose = (_read_small(git_dir / ref) or "").strip()
    if _SHA.match(loose):
        return loose
    for line in (_read_small(git_dir / "packed-refs") or "").splitlines():
        value, _, name = line.partition(" ")
        if name.strip() == ref and _SHA.match(value):
            return value
    return None


def working_tree_state(root: str | Path) -> dict[str, Any]:
    head = _head_without_git(Path(root).resolve())
    return {
        "mode": "working-tree", "commit": None, "head": head, "dirty": None,
        "attributable_to_commit": False,
        "reason": (
            "working tree was read directly and its uncommitted state was not evaluated; pin --commit for an attributable scan"
            if head else "not a readable Git checkout (HEAD read without running Git)"
        ),
    }


@contextmanager
def scan_source(
    root: str | Path,
    commit: str | None = None,
    *,
    max_file_bytes: int = 20_000_000,
    max_files: int | None = None,
    max_total_bytes: int | None = None,
) -> Iterator[tuple[Path, dict[str, Any]]]:
    """Yield ``(directory_to_scan, source_record)``.

    ``max_files`` and ``max_total_bytes`` bound the pinned commit as a whole and
    are checked from the tree listing before any file is written.
    """
    root_path = Path(root).resolve()
    if commit is None:
        yield root_path, working_tree_state(root_path)
        return

    sha = resolve_commit(root_path, commit)
    tree = _git(root_path, "rev-parse", "--verify", f"{sha}^{{tree}}").decode().strip()
    listing = _git(root_path, "ls-tree", "-r", "-z", "-l", "--full-tree", sha)
    skipped: list[dict[str, Any]] = []
    blobs: list[tuple[str, str]] = []
    total_bytes = 0
    for record in listing.split(b"\0"):
        if not record:
            continue
        meta, _, raw_path = record.partition(b"\t")
        mode, kind, oid, size = meta.decode().split()
        try:
            path = raw_path.decode("utf-8")
        except UnicodeDecodeError:
            skipped.append({"path": raw_path.decode("utf-8", "replace"), "reason": "path is not valid UTF-8"})
            continue
        parts = Path(path).parts
        if path.startswith("/") or ".." in parts or any(part.lower() == ".git" for part in parts):
            skipped.append({"path": path, "reason": "unsafe path"})
        elif kind == "commit":
            skipped.append({"path": path, "reason": "submodule not followed"})
        elif mode == "120000":
            skipped.append({"path": path, "reason": "symlink not followed"})
        elif kind != "blob":
            skipped.append({"path": path, "reason": f"unsupported object type {kind}"})
        elif size != "-" and int(size) > max_file_bytes:
            skipped.append({"path": path, "reason": f"larger than {max_file_bytes} bytes"})
        else:
            blobs.append((oid, path))
            total_bytes += int(size)
            if max_files is not None and len(blobs) > max_files:
                raise ScanSourceError(f"commit has more than {max_files} files; narrow the scan")
            if max_total_bytes is not None and total_bytes > max_total_bytes:
                raise ScanSourceError(f"commit exceeds {max_total_bytes} bytes; narrow the scan")

    with tempfile.TemporaryDirectory(prefix="berea-pinned-source-") as tmp:
        target = Path(tmp)
        try:
            process = subprocess.Popen(["git", *_GIT_SAFETY, "-C", str(root_path), "cat-file", "--batch"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=_git_env(root_path))
        except OSError as exc:
            raise ScanSourceError(f"git cat-file could not run: {exc}") from exc
        try:
            assert process.stdin is not None and process.stdout is not None
            for oid, path in blobs:
                process.stdin.write(oid.encode() + b"\n")
                process.stdin.flush()
                header = process.stdout.readline().split()
                if len(header) != 3 or header[1] != b"blob":
                    raise ScanSourceError(f"object for {path} is missing from the repository")
                size = int(header[2])
                data = process.stdout.read(size)
                process.stdout.read(1)
                if len(data) != size:
                    raise ScanSourceError(f"short read for {path}")
                digest = hashlib.sha1 if len(oid) == 40 else hashlib.sha256
                if digest(b"blob %d\0" % size + data).hexdigest() != oid:
                    raise ScanSourceError(f"object for {path} does not match its object ID; the repository is corrupt or tampered with")
                destination = target / path
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_bytes(data)
        finally:
            if process.stdin:
                process.stdin.close()
            process.wait(timeout=30)
        yield target, {
            "mode": "pinned-commit", "commit": sha, "tree": tree, "requested_ref": commit,
            "dirty": False, "attributable_to_commit": True,
            "files_materialized": len(blobs), "skipped": skipped,
        }
