from unittest.mock import Mock, call

import pytest

from hw2_host import route_remediation


@pytest.mark.parametrize("status,label", [("classified", 0), ("error", None), ("budget_exhausted", None)])
def test_skipping_remediation_leaves_classification_settled_once(status, label):
    row = {"alert_id": "a", "status": status, "label": label}
    emit = Mock()
    assert not route_remediation(row, emit)
    checks = {"applies": None, "touches_flagged_line": None, "clean_rescan": None}
    assert row["remediation"] == {"status": "skipped", "diff": "", "checks": checks}
    assert emit.call_args_list == [
        call("routing", "a", decision="skip_remediation", by="runtime"),
        call("state_change", "a", node="remediation", checks=checks),
    ]


def test_positive_classification_routes_to_patch_stage():
    row = {"alert_id": "a", "status": "classified", "label": 1}
    emit = Mock()
    assert route_remediation(row, emit)
    emit.assert_called_once_with("routing", "a", decision="remediate", by="runtime")
    assert "remediation" not in row
