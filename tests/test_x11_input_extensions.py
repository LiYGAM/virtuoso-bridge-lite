import base64
import json
import shlex
from types import SimpleNamespace

import pytest

from virtuoso_bridge import cli
from virtuoso_bridge.virtuoso import x11
from .test_x11_window_discovery import _load_helper_module, _input_windows, _input_info
from .test_x11_dialog_inspection import _record, _install_inventory
from .test_x11_keyboard_input import fake_keyboard


@pytest.mark.parametrize('action,key', [('key','Return'),('click',None)])
def test_separate_observation_is_generic_and_process_scoped(monkeypatch,action,key):
    h=_load_helper_module()
    _install_inventory(monkeypatch,h,[
        _record('0x10',pid=123,title='Delivery'),
        _record('0x20',pid=123,title='Observed'),
        _record('0x30',pid=456,title='Foreign')])
    captured=[]
    def send(display,prepared,*a,**kw):
        captured.append(prepared['window_id'])
        return dict(completion='events-sent',sent=True,events_sent=2)
    monkeypatch.setattr(h,'send_keyboard_input',send)
    monkeypatch.setattr(h,'send_window_input',send)
    monkeypatch.setattr(h,'_capture_window_input_state',lambda display,xid,pid: captured.append(xid) or {'found':False})
    args=dict(key=key) if key else dict(x=1,y=1)
    result=h.window_input(':7','0x10','Delivery',action,postcondition='unmapped',**args,
                          input_options=dict(expected_pid=123,observe_window_id='0x20',observe_title='Observed'))
    assert result['verified'] and captured==['0x10','0x20']
    result=h.window_input(':7','0x10','Delivery',action,postcondition='unmapped',**args,
                          input_options=dict(expected_pid=123,observe_window_id='0x30',observe_title='Foreign'))
    assert result['completion']=='not-sent' and len(captured)==2


@pytest.mark.parametrize('fault',[None,'foreign-pid','foreign-host','transient-cycle','metadata-error','mapped-sentinel','missing-pid'])
def test_qt_self_leader_requires_independent_unambiguous_pid(fault):
    h=_load_helper_module()
    target=_record('0x10',pid=123,client_leader='0x20')
    leader=_record('0x20',pid=None,client_leader='0x20',classes=[])
    leader.update(metadata_only=True,mapped=False)
    if fault=='foreign-pid': leader['pid']=456
    if fault=='foreign-host': leader['client_machine']='foreign.example'
    if fault=='transient-cycle': leader['transient_for']='0x10'
    if fault=='metadata-error': leader['metadata_error']='unreadable property'
    if fault=='mapped-sentinel': leader['mapped']=True
    if fault=='missing-pid': target['pid']=None
    owner,reason=h._resolve_window_owner('0x10',{'0x10':target,'0x20':leader},123,{'local'})
    assert (owner==123)==(fault is None)


@pytest.mark.parametrize("options", [
    {"backend": "auto"}, {"expected_pid": True}, {"expected_pid": -1},
    {"expected_parent": "0x1"}, {"modifiers": "Ctrl+Ctrl"}, {"modifiers": "Hyper"},
    {"scroll_steps": 0}, {"scroll_steps": 101}, {"scroll_steps": 1.5},
    {"post_timeout_ms": 10001}, {"post_timeout_ms": float("nan")},
    {"click_interval_ms": 0}, {"other": 1}, [],
])
def test_reject_invalid_options(options):
    with pytest.raises(ValueError):
        _load_helper_module().validate_input_options(options)


def test_scoped_popup_ownership_and_parent_guard(monkeypatch):
    h = _load_helper_module()
    _install_inventory(monkeypatch, h, [
        _record("0x10", pid=123, title="Main"),
        _record("0x20", transient_for="0x10", title="Popup", classes=[]),
        _record("0x30", pid=456, title="Foreign"),
        _record("0x40", title="Unknown"),
    ])
    targets = h.input_targets(123, ":7")
    assert [t["window_id"] for t in targets] == ["0x10", "0x20"]
    result = h.window_input(":7", "0x20", "Popup", "double-click", 5, 6, dry_run=True,
                            input_options={"expected_pid": 123, "expected_parent": "0x10"})
    assert result["fingerprint"]["pid"] == 123
    assert len(result["planned_events"]) == 5 and not result["sent"]
    refused = h.window_input(":7", "0x20", "Popup", "click", 5, 6, dry_run=True,
                        input_options={"expected_pid": 123, "expected_parent": "0x30"})
    assert 'parent' in refused['error'] and refused['completion']=='not-sent'
    assert refused['sent'] is False and refused['events_sent']==0
    with pytest.raises(ValueError, match="DISPLAY"):
        h.input_targets(123, ":8")


@pytest.mark.parametrize("key,expected", [("F1", "F1"), ("Ctrl+F12", "F12"),
                                          ("PageDown", "Next"), ("PageUp", "Prior")])
def test_named_keys(key, expected):
    assert _load_helper_module().keyboard_chords("key", key=key)[0][-1] == expected


def pointer_fixture(monkeypatch, fail_motion=False):
    h = _load_helper_module()
    events = []
    lib = SimpleNamespace(XOpenDisplay=lambda _: 7, XFlush=lambda _: None,
                          XCloseDisplay=lambda _: None, XSync=lambda *a: 1,
                          XSetErrorHandler=lambda *a: None, XRaiseWindow=lambda *a: 1,
                          XSetInputFocus=lambda *a: 1,
                          XKeycodeToKeysym=lambda *a: 65507,
                          XKeysymToString=lambda *a: b"Control_L")
    def motion(dpy, screen, x, y, delay):
        events.append(("motion", x, y))
        return not (fail_motion and sum(e[0] == "motion" for e in events) == 2)
    def edge(kind, code, down):
        events.append((kind, code, down))
        return 1
    xtst = SimpleNamespace(XTestFakeMotionEvent=motion,
                           XTestFakeButtonEvent=lambda d, c, v, t: edge("button", c, v),
                           XTestFakeKeyEvent=lambda d, c, v, t: edge("key", c, v))
    monkeypatch.setattr(h.ctypes.util, "find_library", lambda n: n)
    monkeypatch.setattr(h.ctypes.cdll, "LoadLibrary", lambda n: lib if n == "X11" else xtst)
    for name in ("_configure_pointer_x11", "_configure_keyboard_x11", "_keyboard_idle", "_pointer_geometry_guard"):
        monkeypatch.setattr(h, name, lambda *a, **k: None)
    monkeypatch.setattr(h, "_keyboard_focus", lambda *a: 0x4203583)
    monkeypatch.setattr(h, "_keyboard_codes", lambda *a: [[37, 38]])
    return h, events


@pytest.mark.parametrize('modifier', ['Ctrl', 'Super'])
def test_modifier_drag_partial_failure_releases_key_and_button(monkeypatch, modifier):
    h, events = pointer_fixture(monkeypatch, fail_motion=True)
    prepared = h.preflight_window_input(_input_windows(), "0x4203583", "Explorer", "drag",
                                         2, 3, to_x=4, to_y=5, window_info=_input_info())
    prepared["input_options"] = h.validate_input_options({"modifiers": modifier})
    result = h.send_window_input(":1", prepared, timing=h._validate_window_input_timing(settle_ms=0))
    assert result["completion"] == "unknown" and not result["retry_safe"]
    assert result["events_sent"] == 5  # Includes both successful cleanup releases.
    assert events[-2:] == [("button", 1, False), ("key", 37, False)]
    assert sum(e == ("key", 37, True) for e in events) == 1


@pytest.mark.parametrize("action,options,expected", [
    ("double-click", {}, [(1, True), (1, False), (1, True), (1, False)]),
    ("scroll", {"scroll_steps": -2}, [(5, True), (5, False), (5, True), (5, False)]),
])
def test_new_actions_dispatch_exactly_once(monkeypatch, action, options, expected):
    h, events = pointer_fixture(monkeypatch)
    p = h.preflight_window_input(_input_windows(), "0x4203583", "Explorer", action,
                                 2, 3, window_info=_input_info())
    p["input_options"] = h.validate_input_options(options)
    result = h.send_window_input(":1", p, timing=h._validate_window_input_timing(settle_ms=0), sleeper=lambda _: None)
    assert result["completion"] == "events-sent"
    assert [e[1:] for e in events if e[0] == "button"] == expected


def test_xdotool_failure_has_no_native_fallback(monkeypatch):
    h, native = pointer_fixture(monkeypatch)
    commands = []
    def command(argv, **kwargs):
        commands.append(argv)
        assert kwargs["env"]["DISPLAY"] == ":1" and kwargs["timeout"] <= 2
        if "mousedown" in argv:
            raise RuntimeError("receipt lost")
        return "ok"
    monkeypatch.setattr(h, "_bounded_check_output", command)
    p = h.preflight_window_input(_input_windows(), "0x4203583", "Explorer", "click",
                                 2, 3, window_info=_input_info())
    p["input_options"] = h.validate_input_options({"backend": "xdotool"})
    result = h.send_window_input(":1", p, timing=h._validate_window_input_timing(settle_ms=0))
    assert result["completion"] == "unknown" and native == []
    assert [c[1] for c in commands] == ["version", "mousemove", "mousedown", "mouseup"]


def test_backend_missing_fails_before_input(monkeypatch):
    h, events = pointer_fixture(monkeypatch)
    monkeypatch.setattr(h, "_bounded_check_output", lambda *a, **k: (_ for _ in ()).throw(OSError("not found")))
    p = h.preflight_window_input(_input_windows(), "0x4203583", "Explorer", "click", 2, 3, window_info=_input_info())
    p["input_options"] = {"backend": "xdotool"}
    result = h.send_window_input(":1", p)
    assert not result["sent"] and result["completion"] == "not-sent" and events == []


def test_xdotool_keyboard_uses_keysyms_and_reverse_release(monkeypatch):
    h, p, events = fake_keyboard(monkeypatch)
    lib = h.ctypes.cdll.LoadLibrary("X11")
    lib.XKeycodeToKeysym = lambda d, c, level: c
    lib.XKeysymToString = lambda c: b"Control_L" if c == 37 else b"a"
    commands = []
    monkeypatch.setattr(h, "_bounded_check_output", lambda argv, **kw: commands.append(argv) or "")
    p["input_options"] = {"backend": "xdotool"}
    result = h.send_keyboard_input(":1", p, {"settle_ms": 0}, lambda: p)
    assert result["completion"] == "events-sent"
    assert commands[1:] == [["xdotool", "keydown", "Control_L"], ["xdotool", "keydown", "a"],
                             ["xdotool", "keyup", "a"], ["xdotool", "keyup", "Control_L"]]
    assert events == ["close"]


def test_mouse_transport_never_retries_and_options_are_data(monkeypatch):
    monkeypatch.setattr(x11, "load_vb_env", lambda: None)
    monkeypatch.setattr(x11, "_ensure_helper", lambda *a: "/tmp/my helper.py")
    monkeypatch.setattr(x11, "_detect_remote_python", lambda *a: "python3")
    monkeypatch.setattr(x11, "_get_display", lambda *a: ":1")
    calls = []
    def run(command, **kwargs):
        calls.append((shlex.split(command), kwargs))
        raise TimeoutError("unknown")
    result = x11.window_input(SimpleNamespace(run_command=run), "u", "0x1", expect_title="Probe",
                               action="click", x=1, y=2, allow_live=True, backend="xdotool", expected_pid=123)
    assert len(calls) == 1 and not calls[0][1]["retry_transport_errors"]
    args = calls[0][0]
    assert args[1] == "/tmp/my helper.py"
    assert json.loads(base64.b64decode(args[args.index("--input-options-base64") + 1])) == {"backend": "xdotool", "expected_pid": 123}
    assert result[0]["completion"] == "unknown"


def test_wait_ambiguity_never_sends(monkeypatch):
    monkeypatch.setattr(x11, "input_targets", lambda *a, **k: [
        {"window_id": "0x1", "title": "Popup"}, {"window_id": "0x2", "title": "Popup"}])
    monkeypatch.setattr(x11, "window_input", lambda *a, **k: pytest.fail("must not send"))
    with pytest.raises(ValueError, match="Ambiguous"):
        x11.wait_and_input(None, "u", pid=123, expect_title="Popup", action="click", x=1, y=2)


def test_postcondition_polling_never_replays(monkeypatch):
    h = _load_helper_module()
    monkeypatch.setattr(h, "discover_windows", lambda _: _input_windows())
    monkeypatch.setattr(h, "_read_window_info", lambda _: _input_info())
    sent = []
    monkeypatch.setattr(h, "send_window_input", lambda *a, **k: sent.append(1) or {"sent": True, "completion": "events-sent"})
    states = iter([{"found": True, "mapped": True}, {"found": False}])
    monkeypatch.setattr(h, "_capture_window_input_state", lambda *a: next(states))
    monkeypatch.setattr(h.time, "sleep", lambda _: None)
    r = h.window_input(":1", "0x4203583", "Explorer", "click", 1, 2,
                        postcondition="unmapped", input_options={"post_timeout_ms": 1000})
    assert r["verified"] and sent == [1]


def test_cli_routes_new_actions_and_options(monkeypatch):
    calls = []
    monkeypatch.setattr(cli, "cli_window_input", lambda **kw: calls.append(kw) or 0)
    assert cli.main(["window-input", "0x2", "--expect-title", "Probe", "--action", "scroll",
                     "--x", "2", "--y", "3", "--scroll-steps", "-2", "--expected-pid", "123",
                     "--backend", "xdotool", "--dry-run"]) == 0
    assert calls[0]["backend"] == "xdotool" and calls[0]["scroll_steps"] == -2
    monkeypatch.setattr(cli, "cli_input_targets", lambda pid: calls.append(pid) or 0)
    assert cli.main(["input-targets", "--pid", "123"]) == 0
    assert calls[-1] == 123


@pytest.mark.parametrize("covered,moved", [(False, False), (True, False), (False, True)])
def test_native_geometry_and_occlusion_guard(covered, moved):
    h = _load_helper_module()
    def attributes(dpy, target, pointer):
        attrs = pointer._obj
        attrs.map_state, attrs.root, attrs.width, attrs.height = 2, 1, 100, 80
        return 1
    def translate(dpy, target, root, x, y, out_x, out_y, child):
        out_x._obj.value, out_y._obj.value = 11 if moved else 10, 20
        return 1
    def query(dpy, current, root, child, *other):
        child._obj.value = (99 if covered else 2) if current == 1 else 0
        return 1
    lib = SimpleNamespace(XGetWindowAttributes=attributes, XTranslateCoordinates=translate, XQueryPointer=query)
    if covered or moved:
        with pytest.raises(RuntimeError, match="geometry changed|another window"):
            h._pointer_geometry_guard(lib, 7, 2, {"x": 10, "y": 20, "w": 100, "h": 80}, True)
    else:
        h._pointer_geometry_guard(lib, 7, 2, {"x": 10, "y": 20, "w": 100, "h": 80}, True)


def test_postinspection_failure_preserves_execution_receipt(monkeypatch):
    h = _load_helper_module()
    monkeypatch.setattr(h, "discover_windows", lambda _: _input_windows())
    monkeypatch.setattr(h, "_read_window_info", lambda _: _input_info())
    monkeypatch.setattr(h, "send_window_input", lambda *a, **k: {"sent": True, "completion": "events-sent", "retry_safe": False})
    monkeypatch.setattr(h, "_capture_window_input_state", lambda *a: (_ for _ in ()).throw(RuntimeError("inspection unavailable")))
    result = h.window_input(":1", "0x4203583", "Explorer", "click", 1, 2, postcondition="unmapped")
    assert result["sent"] and result["completion"] == "events-sent"
    assert not result["verified"] and not result["retry_safe"] and "error" in result


def test_client_uses_gui_host_for_input(monkeypatch):
    from virtuoso_bridge.virtuoso.basic.bridge import VirtuosoClient
    client = object.__new__(VirtuosoClient)
    gui = SimpleNamespace(user="gui-user")
    client._tunnel = SimpleNamespace(gui_runner=gui, _profile="fixture")
    calls = []
    monkeypatch.setattr(x11, "window_input", lambda *a, **k: calls.append((a, k)) or [])
    client.window_input("0x20", expect_title="Popup", action="click", x=2, y=3, dry_run=True)
    assert calls[0][0] == (gui, "gui-user", "0x20")
    assert calls[0][1]["profile"] == "fixture" and calls[0][1]["dry_run"]


def test_title_transport_preserves_whitespace_and_unicode(monkeypatch):
    monkeypatch.setattr(x11, "load_vb_env", lambda: None)
    monkeypatch.setattr(x11, "_ensure_helper", lambda *a: "/tmp/helper.py")
    monkeypatch.setattr(x11, "_detect_remote_python", lambda *a: "python3")
    monkeypatch.setattr(x11, "_get_display", lambda *a: ":1")
    title = 'Schematic  Config: 中文\t"quoted"'
    observed = []
    def run(command, **kwargs):
        # Some EDA interpreter launchers normalize whitespace in argv.
        argv = [" ".join(arg.split()) for arg in shlex.split(command)]
        for flag in ("--expect-title-base64", "--post-expect-title-base64"):
            observed.append(base64.b64decode(argv[argv.index(flag) + 1]).decode("utf-8"))
        return SimpleNamespace(returncode=0, stdout='{"sent":false,"dry_run":true}', stderr="")
    x11.window_input(SimpleNamespace(run_command=run), "u", "0x1", expect_title=title,
                      post_expect_title=title, postcondition="title-contains", action="move", x=1, y=2, dry_run=True)
    assert observed == [title, title]


def test_helper_decodes_title_arguments(monkeypatch, capsys):
    h = _load_helper_module()
    title = 'Schematic  Config: \u4e2d\u6587'
    encoded = base64.b64encode(title.encode()).decode()
    monkeypatch.setattr(h.sys, "argv", ["helper", ":1", "--window-input", "0x1",
        "--expect-title-base64", encoded, "--post-expect-title-base64", encoded,
        "--action", "move", "--x", "1", "--y", "1", "--dry-run"])
    monkeypatch.setattr(h, "_unique_window_env", lambda *a: ":1")
    def accept(*args):
        assert args[2] == title and args[15] == title
        return {"sent": False, "dry_run": True}
    monkeypatch.setattr(h, "window_input", accept)
    with pytest.raises(SystemExit) as exc:
        h.main()
    assert exc.value.code == 0
    assert json.loads(capsys.readouterr().out)["sent"] is False


def test_postcondition_tolerates_disappearing_frame_without_replaying(monkeypatch):
    h = _load_helper_module()
    monkeypatch.setattr(h, "discover_windows", lambda _: _input_windows())
    monkeypatch.setattr(h, "_read_window_info", lambda _: _input_info())
    sent, observed = [], []
    monkeypatch.setattr(h, "send_window_input", lambda *a, **k: sent.append(1) or {"sent": True, "completion": "events-sent"})
    def capture(*args):
        observed.append(1)
        if len(observed) == 1:
            raise h._InspectionFailure("WM frame disappeared during enumeration")
        return {"found": False}
    monkeypatch.setattr(h, "_capture_window_input_state", capture)
    monkeypatch.setattr(h.time, "sleep", lambda _: None)
    result = h.window_input(":1", "0x4203583", "Explorer", "click", 1, 2,
                            postcondition="unmapped", input_options={"post_timeout_ms": 1000})
    assert result["verified"] and sent == [1] and len(observed) == 2
    assert result["postcondition_observation_errors"] == ["WM frame disappeared during enumeration"]


def test_failed_inspection_never_means_unmapped(monkeypatch):
    h = _load_helper_module()
    monkeypatch.setattr(h, "discover_windows", lambda _: _input_windows())
    monkeypatch.setattr(h, "_read_window_info", lambda _: _input_info())
    monkeypatch.setattr(h, "send_window_input", lambda *a, **k: {"sent": True, "completion": "events-sent"})
    monkeypatch.setattr(h, "_capture_window_input_state", lambda *a: (_ for _ in ()).throw(h._InspectionFailure("X11 unavailable")))
    result = h.window_input(":1", "0x4203583", "Explorer", "click", 1, 2, postcondition="unmapped")
    assert not result["verified"] and result["sent"] and "inspection failed" in result["error"]
