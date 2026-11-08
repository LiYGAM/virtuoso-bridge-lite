import copy
from types import SimpleNamespace

import pytest

from virtuoso_bridge.virtuoso import x11, visual_input as visual


def image_fixture():
    np = pytest.importorskip("numpy")
    pytest.importorskip("cv2")
    random = np.random.default_rng(7)
    template = random.integers(0, 256, (12, 16), dtype=np.uint8)
    screen = random.integers(0, 256, (80, 100), dtype=np.uint8)
    screen[20:32, 30:46] = template
    return screen, template


def test_unique_image_and_duplicate_refusal():
    screen, template = image_fixture()
    result = visual.locate_image(screen, template)
    assert (result["x"], result["y"]) == (38, 26)
    screen[50:62, 60:76] = template
    with pytest.raises(ValueError, match="Ambiguous"):
        visual.locate_image(screen, template)


def test_flat_missing_and_invalid_images():
    screen, template = image_fixture()
    with pytest.raises(ValueError, match="detail"):
        visual.locate_image(screen, template * 0)
    with pytest.raises(ValueError, match="No image match"):
        visual.locate_image(screen[:18], template)
    with pytest.raises(ValueError, match="threshold"):
        visual.locate_image(screen, template, threshold=float("nan"))


@pytest.mark.parametrize("change", [False, True, "stale", "dimensions"])
def test_image_click_guards_client_geometry_and_defaults_to_dry_run(monkeypatch, change):
    screen, template = image_fixture()
    cv2, _ = visual._opencv()
    target = {"window_id": "0x1", "frame_id": "0x2", "pid": 123, "class": ["Virtuoso"],
              "title": "Popup", "geometry": {"x": 10, "y": 20, "w": 100, "h": 80}}
    after = copy.deepcopy(target)
    if change is True:
        after["geometry"]["x"] += 1
    stamp = [0]
    if change == "stale":
        monkeypatch.setattr(visual.time, "monotonic", lambda: stamp[0])
    sequence = iter([target, after])
    monkeypatch.setattr(x11, "wait_for_window", lambda *a, **k: next(sequence))
    def capture(runner, user, output, **kw):
        assert kw["client_area"] and kw["expected_pid"] == 123
        cv2.imwrite(str(output), screen[:-1] if change == "dimensions" else screen)
        stamp[0] = 11
    monkeypatch.setattr(x11, "capture_screen", capture)
    calls = []
    monkeypatch.setattr(x11, "window_input", lambda *a, **k: calls.append(k) or [{"sent": False}])
    if change:
        with pytest.raises(ValueError, match="changed|stale|dimensions"):
            visual.click_image(None, "u", pid=123, expect_title="Popup", template=template)
        assert not calls
    else:
        receipts = visual.click_image(None, "u", pid=123, expect_title="Popup", template=template)
        assert len(calls) == 1 and calls[0]["dry_run"] and not calls[0]["allow_live"]
        assert calls[0]["expected_geometry"] == target["geometry"]
        assert calls[0]["expected_fingerprint"]["pid"] == 123
        assert receipts[0]["image_match"]["x"] == 38


def test_client_capture_uses_client_id_and_exact_process_env(monkeypatch, tmp_path):
    from .test_x11_screen import Runner, prepare
    prepare(monkeypatch)
    monkeypatch.setattr(x11, "input_targets", lambda *a, **k: [
        {"window_id": "0x1", "frame_id": "0x2", "mapped": True}])
    runner = Runner()
    x11.capture_screen(runner, "u", tmp_path / "client.png", window_id="0x1", expected_pid=123, client_area=True)
    assert "window_foreign_new(1)" in runner.code
    assert "_read_process_x11_env'](123)" in runner.code
    assert "find_x11_env']" not in runner.code


def test_no_input_without_opt_in(monkeypatch):
    monkeypatch.setattr(visual, "_opencv", lambda: (None, None))
    monkeypatch.setattr(x11, "wait_for_window", lambda *a, **k: pytest.fail("must validate opt-in first"))
    with pytest.raises(ValueError, match="allow_live"):
        visual.click_image(None, "u", pid=123, expect_title="Popup", template="unused", dry_run=False)
