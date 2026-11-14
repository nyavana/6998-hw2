"""Bandit discovery adapted from HW1's Workspace.discover and normalize."""

import glob
import importlib.metadata
import json
from pathlib import Path
import subprocess
import sys
import tempfile


class SourceSyntaxError(ValueError):
    """Bandit could not parse the source it was asked to scan."""


def scan_file(workspace: Path, path: str) -> list[dict]:
    """Run the pinned single-file rescan inside a private candidate workspace."""
    return scan_workspace(workspace, {"paths": [glob.escape(path)], "exclude": [],
                                      "min_severity": "MEDIUM", "bandit_version": "1.9.4"})


def scan_workspace(workspace: Path, scan: dict) -> list[dict]:
    """Scan the approved staged tree with the trusted packaged configuration."""
    root = workspace.resolve(strict=True)
    if importlib.metadata.version("bandit") != scan["bandit_version"]:
        raise ValueError("Bandit version does not match scan")

    paths = set()
    for pattern in scan["paths"]:
        matches = glob.glob(pattern, root_dir=root, recursive=True)
        if not matches:
            raise ValueError(f"scan path matched no files: {pattern}")
        paths.update(matches)
    excludes = sorted({path for pattern in scan["exclude"]
                       for path in glob.glob(pattern, root_dir=root, recursive=True)})

    with tempfile.TemporaryDirectory(dir=root.parent, prefix=".hw2-bandit-") as scratch:
        ini = Path(scratch) / "scanner.ini"
        ini.write_text("[bandit]\n", encoding="utf-8")
        command = [sys.executable, "-I", "-m", "bandit", "--ini", str(ini),
                   "-q", "-r", "--severity-level", scan["min_severity"].lower()]
        if excludes:
            command += ["-x", ",".join(excludes)]
        command += ["-f", "json", *sorted(paths)]
        result = subprocess.run(command, cwd=root, capture_output=True, timeout=60)
    if result.returncode not in (0, 1):
        raise ValueError(f"Bandit failed with exit {result.returncode}")
    data = json.loads(result.stdout)
    if not isinstance(data, dict) or not isinstance(data.get("results"), list):
        raise ValueError("Bandit reported scan errors or invalid results")
    errors = data.get("errors")
    if errors != []:
        if isinstance(errors, list) and all(
            isinstance(error, dict) and error.get("reason") == "syntax error while parsing AST from file"
            for error in errors
        ):
            raise SourceSyntaxError("Bandit reported scan errors: invalid Python syntax")
        raise ValueError("Bandit reported scan errors or invalid results")
    return normalize(data["results"], root)


def normalize(findings, root):
    rows = []
    for finding in findings:
        rel = Path(finding["filename"])
        if rel.is_absolute() or ".." in rel.parts:
            raise ValueError("invalid Bandit finding path")
        resolved = (root / rel).resolve(strict=True)
        if not resolved.is_relative_to(root) or ".git" in rel.parts or not resolved.is_file():
            raise ValueError("escaping Bandit finding path")
        row = {"path": rel.as_posix(), "line": finding["line_number"],
               "test_id": finding["test_id"], "severity": finding["issue_severity"],
               "confidence": finding["issue_confidence"], "message": finding["issue_text"]}
        if (type(row["line"]) is not int or row["line"] < 1
                or row["severity"] not in ("MEDIUM", "HIGH")
                or row["confidence"] not in ("LOW", "MEDIUM", "HIGH")
                or not isinstance(row["test_id"], str)
                or len(row["test_id"]) != 4 or row["test_id"][0] != "B"
                or any(c not in "0123456789" for c in row["test_id"][1:])
                or not isinstance(row["message"], str)):
            raise ValueError("invalid Bandit finding metadata")
        rows.append((row, json.dumps(finding, sort_keys=True)))
    rows.sort(key=lambda item: (item[0]["path"], item[0]["line"], item[0]["test_id"], item[1]))
    return [dict(row, alert_id=f"alert-{i:06d}") for i, (row, _) in enumerate(rows, 1)]
