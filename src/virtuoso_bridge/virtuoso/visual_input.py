"""Optional image matching with process-scoped capture and one-shot input."""
from __future__ import annotations

import math
import tempfile
import time
from pathlib import Path

from . import x11


def _opencv():
    try:
        import cv2
        import numpy as np
    except ImportError as exc:
        raise RuntimeError("Image matching requires the optional 'visual' extra: pip install 'virtuoso-bridge[visual]'") from exc
    return cv2, np


def locate_image(image, template, *, threshold=0.95):
    """Find one unambiguous template at its original scale; reject flat templates."""
    cv2, np = _opencv()
    if not math.isfinite(threshold) or not 0.8 <= threshold <= 1:
        raise ValueError("threshold must be between 0.8 and 1")
    def read(value):
        if isinstance(value, (str, Path)):
            value = cv2.imdecode(np.fromfile(str(value), dtype=np.uint8), cv2.IMREAD_GRAYSCALE)
        if value is None or value.ndim != 2 or value.dtype != np.uint8 or not value.size:
            raise ValueError("Images must be nonempty grayscale uint8 arrays or image paths")
        return value
    screen, needle = read(image), read(template)
    h, w = needle.shape
    if min(h, w) < 3 or h > screen.shape[0] or w > screen.shape[1]:
        raise ValueError("Template dimensions do not fit capture")
    if float(needle.std()) < 2:
        raise ValueError("Template has insufficient visual detail")
    scores = cv2.matchTemplate(screen, needle, cv2.TM_CCOEFF_NORMED)
    if not np.isfinite(scores).all():
        raise ValueError("Template matching produced invalid scores")
    _, score, _, (left, top) = cv2.minMaxLoc(scores)
    if score < threshold:
        raise ValueError("No image match above threshold")
    # Suppress only the neighborhood of this peak, not unrelated copies.
    scores[max(0, top - h // 2):top + h // 2 + 1,
           max(0, left - w // 2):left + w // 2 + 1] = -1
    if float(scores.max()) >= threshold:
        raise ValueError("Ambiguous image matches; use a more distinctive template")
    return {"x": left + w // 2, "y": top + h // 2,
            "bounds": {"x": left, "y": top, "w": w, "h": h}, "score": float(score)}


def _fingerprint(target):
    return {"window_id": target["window_id"], "frame_id": target.get("frame_id"),
            "title": target.get("title") or "", "class": list(target.get("class") or []),
            "pid": target.get("pid"), "transient_for": target.get("transient_for")}


def click_image(runner, user, *, pid, expect_title, template, window_id=None,
                expected_parent=None, threshold=0.95, timeout=10, dry_run=True,
                allow_live=False, display=None, profile=None, max_capture_age=10, **options):
    """Capture the client area, match uniquely, recheck state, and click once.

    Matching is pixel based, not semantic recognition. Application effect still
    needs an explicit postcondition. No input is retried on a failed observation.
    """
    cv2, np = _opencv()
    if not math.isfinite(max_capture_age) or not 0 < max_capture_age <= 30:
        raise ValueError("max_capture_age must be positive and at most 30 seconds")
    if not dry_run and not allow_live:
        raise ValueError("allow_live=True is required")
    reserved = {"action", "x", "y", "expected_pid", "expected_geometry", "expected_fingerprint"}
    if reserved.intersection(options):
        raise ValueError("Image input owns action, coordinates, PID and capture guards")
    before = x11.wait_for_window(runner, user, pid=pid, expect_title=expect_title,
                                timeout=timeout, window_id=window_id, expected_parent=expected_parent,
                                display=display, profile=profile)
    with tempfile.TemporaryDirectory(prefix="vb-image-input-") as folder:
        capture = Path(folder) / "client.png"
        captured_at = time.monotonic()
        x11.capture_screen(runner, user, capture, window_id=before["window_id"],
                           expected_pid=pid, client_area=True, display=display, profile=profile)
        pixels = cv2.imdecode(np.fromfile(str(capture), dtype=np.uint8), cv2.IMREAD_GRAYSCALE)
        geometry = before["geometry"]
        if pixels is None or pixels.shape != (geometry["h"], geometry["w"]):
            raise ValueError("Capture dimensions differ from client geometry")
        match = locate_image(pixels, template, threshold=threshold)
    after = x11.wait_for_window(runner, user, pid=pid, expect_title=expect_title,
                               timeout=0, window_id=before["window_id"], expected_parent=expected_parent,
                               display=display, profile=profile)
    if _fingerprint(before) != _fingerprint(after) or before.get("geometry") != after.get("geometry"):
        raise ValueError("Window changed during image capture; refusing stale coordinates")
    if time.monotonic() - captured_at > max_capture_age:
        raise ValueError("Image capture is stale; no input was sent")
    receipts = x11.window_input(runner, user, before["window_id"], action="click",
                                expect_title=expect_title, x=match["x"], y=match["y"],
                                expected_pid=pid, expected_parent=expected_parent,
                                expected_geometry=after["geometry"], expected_fingerprint=_fingerprint(after),
                                dry_run=dry_run, allow_live=allow_live,
                                display=display, profile=profile, **options)
    for receipt in receipts:
        receipt["image_match"] = match
    return receipts
