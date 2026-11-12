"""Verify exact edits in trusted, disposable, single-file staging trees."""

from io import BytesIO
from itertools import groupby
import os
from pathlib import Path
import re
import shutil
import subprocess
from tempfile import TemporaryDirectory
from tokenize import detect_encoding
from typing import BinaryIO

from hw2_scan import scan_file


def replace_once(source: BinaryIO, old: str, new: str) -> bytes:
    """Edit one unambiguous occurrence in a Python source stream, retaining its encoding and line endings."""
    if not old or old == new:
        raise ValueError("supply nonempty old text and a different replacement")
    encoding, _ = detect_encoding(source.readline)
    source.seek(0)
    original = source.read()
    text = original.decode(encoding)
    start = text.find(old)
    if start < 0 or text.find(old, start + 1) >= 0:
        raise ValueError("old text must match exactly once")
    if text.encode(encoding) != original:
        raise ValueError("cannot preserve the source encoding byte for byte")
    return (text[:start] + new + text[start + len(old):]).encode(encoding)


def _candidate_location(diff: bytes, flagged: int) -> tuple[bool, range]:
    """Map a staged line through the single-file GNU unified diff."""
    offset = 0
    old_line = 1
    # Skip the two filenames and GNU's missing-final-newline annotations.
    rows = (r for r in diff.split(b"\n")[2:] if r and not r.startswith(b"\\"))
    for kind, group in groupby(rows, key=lambda r: b"edit" if r[:1] in (b"-", b"+") else r[:1]):
        if kind == b"@":
            header = re.match(rb"@@ -(\d+)(?:,(\d+))? \+", next(group))
            if header is None:
                raise ValueError("invalid unified diff hunk header")
            old_line = int(header[1]) + (header[2] == b"0")
        elif kind == b" ":
            old_line += sum(1 for _ in group)
        elif kind == b"edit":
            removed = added = 0
            for row in group:
                if row.startswith(b"-"):
                    removed += 1
                else:
                    added += 1
            if old_line <= flagged < old_line + removed:
                first = old_line + offset
                return True, range(first, first + added)
            if old_line <= flagged:
                offset += added - removed
            old_line += removed
        else:
            raise ValueError("invalid unified diff body")
    mapped = flagged + offset
    return False, range(mapped, mapped + 1)


def scan_candidate(root: Path, path: str) -> list[dict]:
    return [{"path": path, "line": row["line"], "test_id": row["test_id"]}
            for row in scan_file(root, path)]


def _applies_to_pin(staging: Path, path: str, diff: bytes, pinned: BinaryIO | None) -> bool:
    if pinned is None:
        return False
    with TemporaryDirectory(dir=staging) as replay:
        snapshot = Path(replay) / path
        snapshot.parent.mkdir(parents=True, exist_ok=True)
        with snapshot.open("xb") as copy:
            shutil.copyfileobj(pinned, copy)
        result = subprocess.run(
            ["patch", "--dry-run", "--binary", "--batch", "--forward", "--fuzz=0", "-p1", "--", path],
            cwd=replay, input=diff, capture_output=True, timeout=60,
        )
    if result.returncode not in (0, 1):
        raise RuntimeError("patch could not check applicability")
    return result.returncode == 0


def _check_selected_path(path: str, finding: dict) -> None:
    rel = Path(path)
    if (finding["path"] != path or rel.is_absolute() or ".." in rel.parts
            or rel.as_posix() != path or rel.suffix != ".py"):
        raise ValueError("expected the selected finding's relative Python path")


def verify_exact_edit(directory: Path, path: str, finding: dict, staged: bytes, pinned: bytes,
                      old: str, new: str) -> dict:
    """Edit the staged bytes in a private tree and check the resulting diff against pristine bytes."""
    edited = replace_once(BytesIO(staged), old, new)
    return verify_candidate(directory, path, finding, staged=staged, edited=edited, pinned=pinned)


def verify_candidate(directory: Path, path: str, finding: dict, *,
                     staged: bytes, edited: bytes, pinned: bytes) -> dict:
    """Derive the checks from host snapshots of the pre-edit, post-edit and pinned source."""
    _check_selected_path(path, finding)
    with TemporaryDirectory(dir=directory) as temporary:
        tree = Path(temporary)
        original = tree / "a" / path
        candidate = tree / "b" / path
        original.parent.mkdir(parents=True)
        candidate.parent.mkdir(parents=True)
        original.write_bytes(staged)
        candidate.write_bytes(edited)
        return verify_staged_edit(tree, path, finding, BytesIO(pinned))


def verify_staged_edit(staging: Path, path: str, finding: dict, pinned: BinaryIO | None) -> dict:
    """Check host-staged a/path and b/path against an independently opened pin at offset zero."""
    _check_selected_path(path, finding)
    result = subprocess.run(["diff", "-u", "--", f"a/{path}", f"b/{path}"], cwd=staging,
                            env={**os.environ, "LC_ALL": "C"}, capture_output=True, timeout=60)
    if result.returncode != 1 or not result.stdout.startswith(b"--- "):
        raise ValueError("could not produce a unified diff for the edit")
    # The JSON string plus its encoding must reconstruct the exact diff bytes.
    try:
        diff = result.stdout.decode("utf-8")
        encoding = "utf-8"
    except UnicodeDecodeError:
        encoding = "latin-1"
        diff = result.stdout.decode(encoding)
    touched, candidate_lines = _candidate_location(result.stdout, finding["line"])
    remaining = scan_candidate(staging / "b", path)
    clean = not any(row["test_id"] == finding["test_id"] and row["line"] in candidate_lines
                    for row in remaining)
    return {"diff": diff, "diff_encoding": encoding, "applies": _applies_to_pin(staging, path, result.stdout, pinned),
            "touches_flagged_line": touched, "clean_rescan": clean, "remaining": remaining}
