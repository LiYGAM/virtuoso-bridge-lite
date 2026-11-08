import pytest
from types import SimpleNamespace
from .test_x11_input_extensions import pointer_fixture
from .test_x11_window_discovery import _load_helper_module, _input_windows, _input_info


@pytest.mark.parametrize('relation',['transient','menu','unrelated','gone'])
def test_route_only_live_related_owned_popup(monkeypatch,relation):
    h=_load_helper_module()
    source=dict(window_id='0x10',owner_verified=True,client_leader='0x1',pid=123)
    popup=dict(window_id='0x20',owner_verified=True,mapped=relation!='gone',pid=123,
               transient_for='0x10' if relation=='transient' else None,
               popup_menu=relation=='menu',client_leader='0x1')
    monkeypatch.setattr(h,'input_targets',lambda *a:[source,popup])
    prepared=dict(window_id='0x10',fingerprint=h._input_fingerprint(source),input_options={'expected_pid':123})
    result=h._related_pointer_popup(':1',prepared,[1,0x20,0x21])
    assert bool(result)==(relation in ('transient','menu'))


def test_pointer_only_refusal_is_terminal_without_button(monkeypatch):
    h,events=pointer_fixture(monkeypatch)
    def guard(*a,**kw):
        if kw.get('hit_test'): raise h.PointerTargetMismatch('foreign window')
    monkeypatch.setattr(h,'_pointer_geometry_guard',guard)
    p=h.preflight_window_input(_input_windows(),'0x4203583','Explorer','click',2,3,window_info=_input_info())
    result=h.send_window_input(':1',p,timing=h._validate_window_input_timing(settle_ms=0))
    assert result['completion']=='events-sent' and result['action_completion']=='not-sent'
    assert result['events_sent']==1 and result['button_press_attempted'] is False
    assert all(e[0]!='button' for e in events)


def test_coordinate_hit_test_does_not_move_pointer():
    h = _load_helper_module()
    def attrs(dpy, xid, out):
        out._obj.root, out._obj.map_state = 1, 2
        return 1
    def translate(dpy, root, current, x, y, out_x, out_y, child):
        assert (root, x, y) == (1, 80, 90)
        child._obj.value = {1: 0x20, 0x20: 0x21, 0x21: 0}[current]
        return 1
    lib = SimpleNamespace(XGetWindowAttributes=attrs, XTranslateCoordinates=translate)
    assert h._point_window_chain(lib, 7, 0x10, {'x': 80, 'y': 90}) == [1, 0x20, 0x21]


def popup_fixture(monkeypatch, direct=False):
    h, events = pointer_fixture(monkeypatch)
    p = h.preflight_window_input(_input_windows(), '0x4203583', 'Explorer', 'click', 2, 3,
                                 window_info=_input_info())
    p['input_options'] = dict(expected_pid=123)
    source = dict(_input_windows()[0], pid=123, mapped=True, owner_verified=True,
                  popup_menu=direct, geometry=p['geometry'])
    # Preserve the exact discovered fields used by the source fingerprint.
    source.update(p['fingerprint'])
    source.update(pid=123)
    p['fingerprint'] = h._input_fingerprint(source)
    popup = dict(window_id='0x20', mapped=True, owner_verified=True, pid=123,
                 transient_for=p['window_id'], popup_menu=True, geometry=p['geometry'])
    windows = [source] if direct else [source, popup]
    monkeypatch.setattr(h, 'input_targets', lambda *a: windows)
    chain = [1, int(p['window_id'], 0)] if direct else [1, 0x20]
    monkeypatch.setattr(h, '_point_window_chain', lambda *a: chain)
    lib = h.ctypes.cdll.LoadLibrary('X11')
    lib.XRaiseWindow = lambda *a: pytest.fail('must preserve the popup stack')
    lib.XSetInputFocus = lambda *a: pytest.fail('must preserve popup focus/grab')
    monkeypatch.setattr(h, '_keyboard_focus', lambda *a: pytest.fail('plain mouse does not need keyboard focus'))
    return h, events, p, popup


@pytest.mark.parametrize('direct', [False, True])
def test_popup_click_preserves_focus_and_routes_before_motion(monkeypatch, direct):
    h, events, p, popup = popup_fixture(monkeypatch, direct)
    result = h.send_window_input(':1', p, timing=h._validate_window_input_timing(settle_ms=0))
    assert result['completion'] == result['action_completion'] == 'events-sent'
    assert result['focus_policy'] == 'preserve-popup'
    assert result['delivery_window_id'] == (p['window_id'] if direct else popup['window_id'])
    assert [e[0] for e in events] == ['motion', 'button', 'button']
    assert result['button_press_attempted'] is True


@pytest.mark.parametrize('fault', ['disappeared', 'geometry', 'occluded'])
def test_popup_change_after_motion_is_definite_no_click(monkeypatch, fault):
    h, events, p, popup = popup_fixture(monkeypatch)
    def guard(*args, **kwargs):
        if events and args[2] == 0x20:
            raise h.PointerPreconditionError(fault)
    monkeypatch.setattr(h, '_pointer_geometry_guard', guard)
    result = h.send_window_input(':1', p, timing=h._validate_window_input_timing(settle_ms=0))
    assert result['completion'] == 'events-sent'
    assert result['action_completion'] == 'not-sent'
    assert result['button_press_attempted'] is False
    assert len(events) == 1 and events[0][0] == 'motion'


def test_popup_disappears_before_motion_without_touching_desktop(monkeypatch):
    h, events, p, popup = popup_fixture(monkeypatch)
    def guard(*args, **kwargs):
        if args[2] == 0x20: raise h.PointerPreconditionError('gone')
    monkeypatch.setattr(h, '_pointer_geometry_guard', guard)
    result = h.send_window_input(':1', p, timing=h._validate_window_input_timing(settle_ms=0))
    assert result['completion'] == 'not-sent' and result['sent'] is False
    assert result['action_completion'] == 'not-sent' and not events


def test_guard_refusal_with_x11_error_stays_unknown(monkeypatch):
    h, events, p, popup = popup_fixture(monkeypatch)
    def guard(*args, **kwargs):
        if events:
            h._InputBackend.check = lambda *_: (_ for _ in ()).throw(RuntimeError('X connection failed'))
            raise h.PointerTargetMismatch('gone')
    monkeypatch.setattr(h, '_pointer_geometry_guard', guard)
    result = h.send_window_input(':1', p, timing=h._validate_window_input_timing(settle_ms=0))
    assert result['completion'] == 'unknown' and 'verification_error' in result


def test_second_click_rejection_stays_partial_unknown(monkeypatch):
    h, events, p, popup = popup_fixture(monkeypatch)
    p['action'] = 'double-click'
    def guard(*args, **kwargs):
        if len(events) >= 3: raise h.PointerTargetMismatch('popup closed after first click')
    monkeypatch.setattr(h, '_pointer_geometry_guard', guard)
    result = h.send_window_input(':1', p, timing=h._validate_window_input_timing(settle_ms=0), sleeper=lambda _: None)
    assert result['completion'] == 'unknown' and result['button_press_attempted'] is True
    assert len([e for e in events if e[0] == 'button' and e[2]]) == 1


def test_no_modifier_injected_before_click_target_is_validated(monkeypatch):
    h, events = pointer_fixture(monkeypatch)
    p = h.preflight_window_input(_input_windows(), '0x4203583', 'Explorer', 'click', 2, 3,
                                 window_info=_input_info())
    p['input_options'] = {'modifiers': 'Ctrl'}
    def guard(*args, **kwargs):
        if kwargs.get('hit_test'): raise h.PointerTargetMismatch('unrelated cover')
    monkeypatch.setattr(h, '_pointer_geometry_guard', guard)
    result = h.send_window_input(':1', p, timing=h._validate_window_input_timing(settle_ms=0))
    assert result['action_completion'] == 'not-sent' and result['completion'] == 'events-sent'
    assert [e[0] for e in events] == ['motion']


def test_second_click_cannot_adopt_a_new_popup(monkeypatch):
    h, events = pointer_fixture(monkeypatch)
    p = h.preflight_window_input(_input_windows(), '0x4203583', 'Explorer', 'double-click', 2, 3,
                                 window_info=_input_info())
    monkeypatch.setattr(h, '_related_pointer_popup', lambda *a: pytest.fail('must not switch target after a press'))
    def guard(*args, **kwargs):
        if len(events) >= 3 and kwargs.get('hit_test'):
            assert not kwargs['related']([1, 0x20])
            raise h.PointerTargetMismatch('new popup after first click')
    monkeypatch.setattr(h, '_pointer_geometry_guard', guard)
    result = h.send_window_input(':1', p, timing=h._validate_window_input_timing(settle_ms=0), sleeper=lambda _: None)
    assert result['completion'] == 'unknown' and result['button_press_attempted'] is True
    assert len([e for e in events if e[0] == 'button' and e[2]]) == 1
