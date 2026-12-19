"""Layout read/parse utilities."""

from __future__ import annotations

import re
import math
from typing import Any

from virtuoso_bridge.virtuoso.skill_output import (
    _is_single_complete_skill_string,
    parse_sexpr,
)


def _decode_skill_output(raw: str) -> str:
    text = (raw or "").strip()
    if _is_single_complete_skill_string(text):
        return parse_sexpr(text)
    return text


def _decode_skill_string(value: Any) -> Any:
    if isinstance(value, str) and _is_single_complete_skill_string(value):
        return parse_sexpr(value)
    return value


_SKILL_NUMBER_RE = re.compile(r"[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?")


def _parse_skill_numbers(value: str) -> list[float]:
    number = r"[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?"
    text = value or ""
    if not re.fullmatch(r"[\s():]*(?:" + number + r"(?:[\s():]+" + number + r")*)?[\s():]*", text):
        raise ValueError(f"Invalid SKILL numeric geometry: {value!r}")
    numbers = [float(token) for token in re.findall(number, text)]
    if not all(math.isfinite(n) for n in numbers):
        raise ValueError("Non-finite SKILL geometry")
    return numbers


def _parse_skill_point(value: str) -> tuple[float, float] | None:
    numbers = _parse_skill_numbers(value)
    if len(numbers) != 2:
        raise ValueError(f"Expected exactly two coordinates: {value!r}")
    return (numbers[0], numbers[1])


def _parse_skill_point_list(value: str) -> list[tuple[float, float]] | None:
    numbers = _parse_skill_numbers(value)
    if len(numbers) < 2 or len(numbers) % 2 != 0:
        raise ValueError(f"Expected coordinate pairs: {value!r}")
    return [(numbers[i], numbers[i + 1]) for i in range(0, len(numbers), 2)]


def parse_layout_geometry_output(raw: str) -> list[dict[str, Any]]:
    """Parse the line-oriented geometry dump returned by ``layout_read_geometry``."""
    decoded = _decode_skill_output(raw)
    if decoded.lstrip().startswith("ERROR:"):
        raise ValueError(decoded.strip())
    objects: list[dict[str, Any]] = []
    for line in decoded.splitlines():
        if not line.strip():
            continue
        fields = line.split("\t")
        if fields[0] == "groups":
            from virtuoso_bridge.virtuoso.layout.groups import parse_layout_groups_output

            if len(fields) != 2 or not fields[1].startswith("data="):
                raise ValueError("invalid geometry groups row")
            objects.extend(parse_layout_groups_output(fields[1][5:]))
            continue
        obj: dict[str, Any] = {"kind": fields[0]}
        for field in fields[1:]:
            if "=" not in field:
                continue
            key, value = field.split("=", 1)
            obj[key] = None if value == "nil" else value
        if "bbox" in obj and isinstance(obj["bbox"], str):
            points = _parse_skill_point_list(obj["bbox"])
            if len(points) != 2:
                raise ValueError(f"Expected two bbox corners: {obj['bbox']!r}")
            obj["bbox"] = points
        if "points" in obj and isinstance(obj["points"], str):
            obj["points"] = _parse_skill_point_list(obj["points"])
        if "xy" in obj and isinstance(obj["xy"], str):
            obj["xy"] = _parse_skill_point(obj["xy"])
        for key in ("orient", "text"):
            if key in obj:
                obj[key] = _decode_skill_string(obj[key])
        if obj["kind"] == "mosaic":
            for key in ("rows", "columns"):
                value = obj.get(key)
                if isinstance(value, str) and re.fullmatch(r"\d+", value):
                    obj[key] = int(value)
            for key in ("lib", "cell", "view"):
                if key in obj:
                    obj[key] = _decode_skill_string(obj[key])
        objects.append(obj)
    return objects
