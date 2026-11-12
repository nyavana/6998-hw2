"""Verify the saved first OWASP CodeAct finding against its pinned Git blob."""

import argparse
from io import BytesIO, TextIOWrapper
from pathlib import Path
import subprocess
import sys
from tokenize import detect_encoding

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from hw2_artifacts import check_saved_run


COMMIT = "f1291485808b66e20ddb6b01b10dc71b3df8c8ba"
PATH = "testcode/BenchmarkTest00011.py"


def check(run_dir, checkout):
    report, events = check_saved_run(run_dir)
    assert report["terminal_status"] == "completed" and report["accounting_complete"]
    assert report["discovery_complete"] and report["target"]["commit"] == COMMIT
    row, = report["alerts"]
    assert (row["alert_id"], row["path"], row["line"], row["test_id"]) == (
        "alert-000001", PATH, 47, "B608"
    ), "unexpected finding"
    assert row["status"] == "classified"
    case = [e for e in events if e["alert_id"] == row["alert_id"]]
    settlement, = [e["step"] for e in case if "alert_status" in e]
    calls = [e for e in case if e["kind"] == "model_call"]
    assert calls and all(min(e["usage"]["input"], e["usage"]["output"]) > 0 for e in calls)
    classifier = [e["step"] for e in calls if e["role"] == "classifier" and e["step"] < settlement]
    assert len(classifier) >= 2, "expected classifier calls before and after tool use"

    seen = set()
    observed_stdout = False
    for request, result in zip(case, case[1:]):
        if request["kind"] != "tool_request" or request["tool"] != "python" or not result["ok"]:
            continue
        if not classifier[0] < request["step"] < result["step"] < classifier[-1]:
            continue
        assert request["via"] == "codeact" and request.get("call_id")
        assert request["call_id"] == result["call_id"]
        args = request["args"]
        script = args.get("code", args.get("script"))
        assert isinstance(script, str) and script.strip(), "missing executed Python"
        payload = result.get("result", result)
        stdout = payload.get("stdout")
        if isinstance(stdout, str) and stdout.strip():
            observed_stdout = True
        for line in payload.get("lines", result.get("lines", [])):
            if line["path"] == PATH and type(line["line"]) is int:
                seen.add((line["line"], line["text"]))
    assert observed_stdout, "no successful Python response produced stdout before classification"

    blob = subprocess.check_output(["git", "--no-replace-objects", "-C", checkout,
                                    "show", f"{COMMIT}:{PATH}"])
    stream = BytesIO(blob)
    encoding, _ = detect_encoding(stream.readline)
    stream.seek(0)
    with TextIOWrapper(stream, encoding=encoding, newline="") as source:
        lines = source.readlines()
    for span in row["evidence"]:
        start, end = span["start_line"], span["end_line"]
        assert span["path"] == PATH and 1 <= start <= end <= len(lines), "invalid evidence span"
        for number in range(start, end + 1):
            assert (number, lines[number - 1]) in seen, f"missing pristine evidence at {PATH}:{number}"

    remediation = row["remediation"]
    if row["label"] == 1:
        checks = list(remediation["checks"].values())
        assert all(type(v) is bool for v in checks), "incomplete remediation checks"
        assert remediation["status"] == ("accepted" if all(checks) else "rejected")
    else:
        assert remediation["status"] == "skipped"
    print(f"Verified {PATH}:{row['line']} at {COMMIT}, {len(calls)} recorded model calls, "
          f"{len(row['evidence'])} evidence spans, remediation {remediation['status']}.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run_dir", type=Path)
    parser.add_argument("pinned_owasp_git_checkout", type=Path)
    args = parser.parse_args()
    check(args.run_dir, args.pinned_owasp_git_checkout)
