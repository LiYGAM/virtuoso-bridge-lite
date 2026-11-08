"""Executable domain-tool catalogue shared by Python and CLI clients."""
from __future__ import annotations
from copy import deepcopy
import hashlib
import json
from pathlib import Path

from virtuoso_bridge.models import OperationClass
from virtuoso_bridge.virtuoso.development import skill_string
from virtuoso_bridge.virtuoso.environment import environment_context, guard_environment
from virtuoso_bridge.virtuoso.skill_output import parse_sexpr, is_single_complete_skill_list


def _tool(name, properties, required, operation, effects, validation, preconditions=()):
    string, obj, array = {"type": "string"}, {"type": "object"}, {"type": "array"}
    fields = {"status": string, "completion": string, "request_id": {"type": ["string", "null"]},
              "errors": array, "metadata": obj}
    output_required = ["status", "completion"]
    if name == "environment":
        fields = {"schema_version": {"const": 1}, "runtime_build": string, "runtime_build_raw": string,
                  "release": string, "ciw_pid": {"type": "integer"}, "start_ticks": {"type": ["integer", "null"]},
                  "daemon_epoch": string, "display": string, "host": string, "os": obj, "observed_at": string}
        output_required = ["schema_version", "runtime_build", "ciw_pid", "daemon_epoch", "start_ticks"]
    elif name in {"context", "selection"}:
        fields = {"schema_version": {"const": 1}, "selection": array, "selection_count": {"type": "integer"},
                  "truncated": {"type": "boolean"}, "edit_cellview": {"type": ["object", "null"]},
                  "daemon_epoch": string, "ciw_pid": {"type": "integer"}}
        output_required = ["schema_version", "selection", "selection_count", "truncated"]
    elif name == "loaded-scripts":
        fields, output_required = {"daemon_epoch": string, "latest": array, "history": array}, ["daemon_epoch", "latest", "history"]
    elif name == "report.export":
        fields, output_required = {"schema_version": {"const": 1}, "path": string, "source": string}, ["schema_version", "path", "source"]
    elif name == "rectangles.plan":
        fields["plan"] = {"type": "object", "required": ["schema_version", "skill_plan", "sha256", "candidates", "noncandidates", "skipped"],
                          "properties": {"skill_plan": string, "sha256": string, "candidates": array, "noncandidates": array, "skipped": array}}
    elif name == "rectangles.apply":
        fields["application"] = {"type": "object", "required": ["completed", "failed", "unattempted", "saved", "atomic_rollback"],
            "properties": {"completed": array, "failed": array, "unattempted": array, "saved": {"type": "boolean"}, "atomic_rollback": {"const": False}}}
    elif name == "rectangles.verify":
        fields["verification"] = {"type": "object", "required": ["status", "failures", "candidate_count", "noncandidate_count", "drc", "lvs"],
                                  "properties": {"status": {"enum": ["passed", "failed"]}, "failures": array}}
    return {"name": name, "input_schema": {"type": "object", "properties": properties, "required": required,
             "additionalProperties": False}, "output_schema": {"type": "object", "required": output_required, "properties": fields}, "operation_class": operation,
            "gui_effects": effects, "preconditions": list(preconditions), "validation": validation,
            "route": "virtuoso_bridge.semantic_tools.invoke_tool", "version": 1,
            "runtime_requirements": "Observed environment and callable functions; see preconditions and per-release evidence"}


S = {"type": "string"}
O = {"type": "object"}
B = {"type": "boolean"}
TOOLS = [
    _tool("environment", {}, [], "read_only", "none", "Confirmed CIW identity and response epoch"),
    _tool("context", {}, [], "read_only", "none", "Bounded current editor context"),
    _tool("selection", {}, [], "read_only", "none", "Explicit count and truncation"),
    _tool("load", {"path": S, "sha256": S, "environment": O}, ["path", "sha256", "environment"], "mutating", "script-dependent", "Immutable receipt; incremental log check is caller-owned"),
    _tool("loaded-scripts", {}, [], "read_only", "none", "Current epoch and managed load markers"),
    _tool("rectangles.plan", {"layer": S, "purpose": S}, ["layer", "purpose"], "read_only", "none", "Candidates, skips and original geometry", ["semantic_development.il loaded", "writable layout", "at most 2000 shapes"]),
    _tool("rectangles.apply", {"plan": O, "environment": O, "save": B}, ["plan", "environment", "save"], "mutating", "LPP change", "Same-request plan guard; explicit partial result", ["semantic_development.il loaded"]),
    _tool("rectangles.verify", {"plan": O}, ["plan"], "read_only", "none", "Independent target LPP, count, bbox and noncandidate readback"),
    _tool("cellview.create-missing", {"library": S, "cell": S, "view": S, "view_type": S, "environment": O}, ["library", "cell", "view", "view_type", "environment"], "mutating", "new database view", "Existence check in same dispatch; save and close owned view"),
    _tool("cellview.replace", {"library": S, "cell": S, "view": S, "view_type": S, "environment": O}, ["library", "cell", "view", "view_type", "environment"], "mutating", "replace database view", "Explicit replacement; refuses an already open view"),
    _tool("report.export", {"report": O, "path": S}, ["report", "path"], "read_only", "local file only", "Exclusive output creation; supplied evidence levels preserved"),
]


def catalogue():
    return {"schema_version": 1, "tools": deepcopy(TOOLS), "runtime_support": "Capability/load checks and live evidence, not inferred from a release name"}


def validate(name, values):
    tool = next((t for t in TOOLS if t["name"] == name), None)
    if tool is None:
        raise ValueError("Unknown semantic tool: " + name)
    schema = tool["input_schema"]
    if not isinstance(values, dict) or set(values) - set(schema["properties"]) or set(schema["required"]) - set(values):
        raise ValueError("Tool inputs do not match its schema")
    types = {"string": str, "object": dict, "boolean": bool}
    for key, value in values.items():
        if not isinstance(value, types[schema["properties"][key]["type"]]) or isinstance(value, str) and not value.strip():
            raise ValueError("Invalid tool argument: " + key)
    return tool


def _list_result(result):
    if not result.ok or result.completion.value != "confirmed" or not is_single_complete_skill_list(result.output):
        raise RuntimeError("Semantic read not confirmed: " + str(result.errors))
    return parse_sexpr(result.output)


def _plan(values):
    plan = values["plan"]
    if plan.get("schema_version") != 1 or not isinstance(plan.get("skill_plan"), str):
        raise ValueError("Invalid rectangle plan")
    if hashlib.sha256(plan["skill_plan"].encode()).hexdigest() != plan.get("sha256"):
        raise ValueError("Rectangle plan content changed")
    if not is_single_complete_skill_list(plan["skill_plan"]):
        raise ValueError("Malformed rectangle plan")
    # Serialize as a string and read, never concatenate untrusted SKILL syntax.
    return f"car(linereadstring({skill_string(plan['skill_plan'])}))"


def verify_rectangles(plan, rows):
    before = parse_sexpr(plan["skill_plan"])
    candidates, others, target = before[3] or [], before[4] or [], before[1]
    current = {r[0]: r for r in rows or []}
    failures = []
    expected = {r[0]: r for r in candidates + others}
    if set(current) != set(expected):
        failures.append("shape-set-changed")
    for row in candidates:
        after = current.get(row[0])
        if after != [row[0], row[1], target, row[3], row[4]]:
            failures.append("candidate-readback-mismatch:" + row[0])
    for row in others:
        if current.get(row[0]) != row:
            failures.append("noncandidate-changed:" + row[0])
    return {"status": "passed" if not failures else "failed", "failures": failures,
            "candidate_count": len(candidates), "noncandidate_count": len(others), "drc": "not-run", "lvs": "not-run",
            "boundary": "Object IDs, types, LPPs, bboxes and pin marker only"}


def invoke_tool(client, name, values, *, timeout=30, request_id=None):
    validate(name, values)
    if name == "environment":
        return environment_context(client, timeout=timeout)
    if name in {"context", "selection"}:
        context = client.editor_context(timeout=timeout)
        return context if name == "context" else {key: context[key] for key in
            ("schema_version", "profile", "daemon_epoch", "ciw_pid", "selection", "selection_count", "truncated", "request_id")}
    if name == "loaded-scripts":
        return client.loaded_scripts(timeout=timeout)
    if name == "load":
        return client.load_il(values["path"], timeout=timeout, expected_sha256=values["sha256"],
                              expected_environment=values["environment"], request_id=request_id).model_dump(mode="json")
    if name == "report.export":
        destination = Path(values["path"])
        destination.parent.mkdir(parents=True, exist_ok=True)
        with destination.open("x", encoding="utf-8") as stream:
            json.dump(values["report"], stream, ensure_ascii=False, indent=2)
        return {"schema_version": 1, "path": str(destination.resolve()), "source": "caller-supplied report; not new validation"}
    op = OperationClass.READ_ONLY
    if name == "rectangles.plan":
        expression = f"VBRectLayerPlan(list({skill_string(values['layer'])} {skill_string(values['purpose'])}))"
    elif name in {"rectangles.apply", "rectangles.verify"}:
        plan_expr = _plan(values)
        expression = f"VBRectLayerRead({plan_expr})"
        if name == "rectangles.apply":
            expression = guard_environment(f"VBRectLayerApply({plan_expr} {'t' if values['save'] else 'nil'})", values["environment"])
            op = OperationClass.MUTATING
    else:
        lib, cell, view, vt = [skill_string(values[k]) for k in ("library", "cell", "view", "view_type")]
        # Existing views in memory may contain unsaved work; never replace those.
        exists = f"when(ddGetObj({lib} {cell} {view}) error(\"cellview-already-exists\\n\"))" if name.endswith("create-missing") else ""
        expression = guard_environment(f'''let((cv)
          {exists}
          when(dbFindOpenCellViewByName({lib} {cell} {view}) error("cellview-already-open\\n"))
          cv=dbOpenCellViewByType({lib} {cell} {view} {vt} "w")
          unless(cv error("create-cellview-failed\\n"))
          unless(dbSave(cv) error("create-save-failed\\n"))
          dbClose(cv) list({lib} {cell} {view}))''', values["environment"])
        op = OperationClass.MUTATING
    result = client.execute_skill(expression, timeout=timeout, operation_class=op,
                                  **({"request_id": request_id} if request_id else {}))
    payload = result.model_dump(mode="json")
    if result.ok and result.completion.value == "confirmed":
        try:
            parsed = _list_result(result)
            expected_length = {"rectangles.plan": 6, "rectangles.apply": 4}.get(name)
            if expected_length is not None and len(parsed) != expected_length:
                raise ValueError("Unexpected semantic result field count")
        except (ValueError, TypeError, RuntimeError) as exc:
            # A decoding failure must not discard the confirmed execution receipt.
            payload["status"] = "error"
            payload["errors"].append("semantic-result-invalid: " + str(exc))
            return payload
        if name == "rectangles.plan":
            payload["plan"] = {"schema_version": 1, "skill_plan": result.output,
                "sha256": hashlib.sha256(result.output.encode()).hexdigest(), "target_lpp": parsed[1],
                "candidates": parsed[3] or [], "noncandidates": parsed[4] or [], "skipped": parsed[5] or [],
                "request_id": result.request_id, "profile": getattr(client, "_profile", None)}
        elif name == "rectangles.verify":
            payload["verification"] = verify_rectangles(values["plan"], parsed)
        elif name == "rectangles.apply":
            payload["application"] = dict(zip(("completed", "failed", "unattempted", "saved"), parsed))
            for key in ("completed", "failed", "unattempted"):
                payload["application"][key] = payload["application"][key] or []
            payload["application"]["saved"] = bool(payload["application"]["saved"])
            payload["application"]["atomic_rollback"] = False
    return payload
