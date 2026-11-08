"""Business refusals and explicit transient-parent keyboard routing."""
import pytest
from .test_x11_window_discovery import _load_helper_module


def test_audit_preflight_refusal_has_structured_success_transport(monkeypatch):
    h=_load_helper_module()
    def reject(payload): raise ValueError('admission changed')
    monkeypatch.setattr(h,'audited_window_input',reject)
    result,code=h.audited_input_response({})
    assert code==0 and result['completion']=='not-sent' and result['events_sent']==0
    assert result['receipt_protocol']=='audited-input-v2' and result['business_status']=='rejected'
    assert result['result_sha256']


@pytest.mark.parametrize('fault',[None,'no-parent','different-parent','unmapped','changed','unrelated-focus'])
def test_popup_routes_only_to_explicit_mapped_owned_parent(monkeypatch,fault):
    h=_load_helper_module()
    prepared=dict(window_id='0x20',fingerprint={'transient_for':'0x10'},
                  input_options={'expected_pid':123,'expected_parent':'0x10'})
    if fault=='no-parent': prepared['input_options'].pop('expected_parent')
    if fault=='different-parent': prepared['fingerprint']['transient_for']='0x30'
    calls=[]
    def focus(x,d,target):
        calls.append(target)
        if target==0x20 or fault=='unrelated-focus': raise h.KeyboardFocusError(0x99,target,[])
        return 0x10
    monkeypatch.setattr(h,'_keyboard_focus',focus)
    monkeypatch.setattr(h,'input_targets',lambda pid,display: [dict(window_id='0x10',mapped=fault!='unmapped')])
    monkeypatch.setattr(h,'_input_child_candidate',lambda rows,key: next((r for r in rows if r['window_id']==key),None))
    refresh=lambda: dict(prepared,fingerprint={} if fault=='changed' else prepared['fingerprint'])
    if fault:
        with pytest.raises(RuntimeError): h._keyboard_input_focus(None,None,prepared,':2',refresh)
    else:
        assert h._keyboard_input_focus(None,None,prepared,':2',refresh)==0x10
        assert calls==[0x20,0x10]
