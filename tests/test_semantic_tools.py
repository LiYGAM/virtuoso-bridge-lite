import hashlib
from types import SimpleNamespace
import pytest
from virtuoso_bridge.semantic_tools import catalogue, invoke_tool, verify_rectangles, validate
from virtuoso_bridge.models import VirtuosoResult, ExecutionStatus, CompletionStatus


PLAN = '("signature" ("M2" "drawing") ("epoch" 1 "cv") (("a" "rect" ("M1" "drawing") ((0 0) (1 1)) nil)) (("b" "rect" ("M1" "drawing") ((2 2) (3 3)) nil)) nil)'


def plan():
    return {"schema_version": 1, "skill_plan": PLAN, "sha256": hashlib.sha256(PLAN.encode()).hexdigest()}


def test_catalogue_names_have_strict_executable_schemas():
    names = [t["name"] for t in catalogue()["tools"]]
    assert len(names) == len(set(names)) == 11
    for name in names:
        with pytest.raises(ValueError):
            validate(name, {"unexpected": "value"})


def test_plan_read_and_application_outcomes_are_distinct():
    calls = []
    client = SimpleNamespace(_profile="vm", execute_skill=lambda code, **kw: (calls.append((code, kw)),
        VirtuosoResult(status=ExecutionStatus.SUCCESS, completion=CompletionStatus.CONFIRMED, output=PLAN))[1])
    result = invoke_tool(client, "rectangles.plan", {"layer": "M2", "purpose": "drawing"})
    assert result["plan"]["candidates"][0][0] == "a"
    assert calls[0][1]["operation_class"].value == "read_only"
    assert "VBRectLayerApply" not in calls[0][0]


def test_independent_readback_checks_unselected_and_bbox():
    rows = [["a", "rect", ["M2", "drawing"], [["0", "0"], ["1", "1"]], None],
            ["b", "rect", ["M1", "drawing"], [["2", "2"], ["3", "3"]], None]]
    assert verify_rectangles(plan(), rows)["status"] == "passed"
    rows[1][2] = ["M2", "drawing"]
    result = verify_rectangles(plan(), rows)
    assert result["status"] == "failed" and result["drc"] == "not-run"


def test_create_checks_existence_in_dispatch_and_explicit_replace_does_not():
    calls = []
    client = SimpleNamespace(execute_skill=lambda code, **kw: (calls.append(code),
        VirtuosoResult(status=ExecutionStatus.SUCCESS, completion=CompletionStatus.CONFIRMED, output='("l" "c" "v")'))[1])
    values = {"library": "l", "cell": "c", "view": "v", "view_type": "maskLayout",
        "environment": {"schema_version": 1, "ciw_pid": 1, "start_ticks": 2, "daemon_epoch": "e", "runtime_build": "IC23.1-64b.43", "display": ":1"}}
    invoke_tool(client, "cellview.create-missing", values)
    invoke_tool(client, "cellview.replace", values)
    assert calls[0].index("cellview-already-exists") < calls[0].index("dbOpenCellViewByType")
    assert "cellview-already-exists" not in calls[1]
    assert all("cellview-already-open" in code for code in calls)
    assert all('dbFindOpenCellViewByName("l" "c" "v")' in code for code in calls)


def test_export_does_not_overwrite_or_create_new_validation(tmp_path):
    path = tmp_path / "report.json"
    result = invoke_tool(None, "report.export", {"path": str(path), "report": {"drc": "not-run"}})
    assert "not new validation" in result["source"]
    with pytest.raises(FileExistsError):
        invoke_tool(None, "report.export", {"path": str(path), "report": {}})


def test_invalid_application_payload_keeps_confirmed_request_evidence():
    client = SimpleNamespace(execute_skill=lambda *a, **kw: VirtuosoResult(
        status="success", completion="confirmed", output="t", request_id="original-request"))
    environment = {"schema_version": 1, "ciw_pid": 1, "start_ticks": 2, "daemon_epoch": "e",
                   "runtime_build": "IC23.1-64b.43", "display": ":1"}
    result = invoke_tool(client, "rectangles.apply", {"plan": plan(), "environment": environment, "save": False})
    assert result["status"] == "error" and result["completion"] == "confirmed"
    assert result["request_id"] == "original-request" and "semantic-result-invalid" in result["errors"][0]
