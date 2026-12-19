"""Offline fault injection for managed input evidence; no X server required."""
import base64
import json
import hashlib
import io
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from virtuoso_bridge.virtuoso import x11
from .test_x11_window_discovery import _load_helper_module
from .test_x11_input_extensions import pointer_fixture
from .test_x11_dialog_inspection import _record


@pytest.mark.parametrize('completion',['not-sent','events-sent','unknown'])
def test_durable_business_result_is_not_transport_exit_failure(monkeypatch,completion):
    h=_load_helper_module()
    receipt=h._input_seal(dict(error='guard rejected' if completion=='not-sent' else 'fixture',
                              completion=completion,receipt_protocol='audited-input-v2'))
    monkeypatch.setattr(h,'audited_window_input',lambda payload:receipt)
    result,code=h.audited_input_response({})
    assert code==0 and result==receipt


def test_failed_audit_persistence_remains_transport_failure(monkeypatch):
    h=_load_helper_module()
    def fail(payload): raise h._InputAuditUncertain('fsync failed')
    monkeypatch.setattr(h,'audited_window_input',fail)
    result,code=h.audited_input_response({})
    assert code==1 and result['completion']=='unknown'


@pytest.mark.parametrize('change', [
    {'key':'F4','modifiers':'Alt'}, {'key':''}, {'key':'Alt+Alt+F4'},
    {'key':'F13'}, {'key':'Tab','x':3}, {'key':'Tab','to_x':2},
    {'key':'Tab','postcondition':'title-contains'}, {'key':'Tab','hold_ms':-1},
    {'key':'Tab','drag_steps':101}, {'key':'Tab','scroll_steps':0},
    {'key':'Tab','post_timeout_ms':10001}, {'key':'Tab','button':True},
    {'key':'Tab','text':'abc'},
])
def test_bad_grammar_precedes_helper_dispatch(monkeypatch,change):
    monkeypatch.setattr(x11,'_ensure_helper',lambda *a: pytest.fail('must not contact helper'))
    result=x11.window_input(None,'u','0x123',expect_title='Test',action='key',allow_live=True,**change)[0]
    assert result['completion']=='not-sent'
    assert result['sent'] is False and result['events_sent']==0 and not result['retry_safe']


def test_core_failure_before_dispatch_is_not_sent(monkeypatch):
    h=_load_helper_module()
    monkeypatch.setattr(h,'discover_windows',lambda *a: (_ for _ in ()).throw(RuntimeError('missing target')))
    result=h.window_input(':1','0x123','Test','key',key='Alt+F4')
    assert result['completion']=='not-sent' and result['events_sent']==0


def test_focus_attempt_failure_stays_unknown(monkeypatch):
    h,events=pointer_fixture(monkeypatch)
    lib=h.ctypes.cdll.LoadLibrary('X11')
    lib.XRaiseWindow=lambda *a: (_ for _ in ()).throw(RuntimeError('focus disconnect'))
    p=dict(window_id='0x123',input_options={})
    evidence=h._InputEvidence()
    result=h.send_window_input(':1',p,evidence=evidence)
    assert result['completion']=='unknown' and evidence.sent
    assert result['events_sent']==0


def test_partial_dispatch_remains_unknown(monkeypatch):
    h,events=pointer_fixture(monkeypatch,fail_motion=True)
    from .test_x11_window_discovery import _input_windows,_input_info
    p=h.preflight_window_input(_input_windows(),'0x4203583','Explorer','drag',2,3,1,8,9,_input_info())
    evidence=h._InputEvidence()
    result=h.send_window_input(':1',p,timing=h._validate_window_input_timing(settle_ms=0,drag_steps=2),evidence=evidence)
    assert result['completion']=='unknown' and result['events_sent']>0
    assert evidence.sent and evidence.events_sent==result['events_sent']


@pytest.mark.parametrize('failure',['empty','disconnect'])
def test_stdout_loss_and_mux_failure_never_retry(monkeypatch,failure):
    monkeypatch.setattr(x11,'load_vb_env',lambda: None)
    monkeypatch.setattr(x11,'_ensure_helper',lambda *a:'/mock/helper.py')
    monkeypatch.setattr(x11,'_detect_remote_python',lambda *a:'python3')
    monkeypatch.setattr(x11,'_get_display',lambda *a:':2')
    calls=[]
    def run(command,**kw):
        calls.append(kw)
        return SimpleNamespace(returncode=0 if failure=='empty' else 255,stdout='',
            stderr='' if failure=='empty' else 'mm_send_fd: sendmsg: Connection reset by peer')
    result=x11.window_input(SimpleNamespace(run_command=run),'u','0x123',expect_title='Test',
                            action='key',key='Alt+F4',allow_live=True)[0]
    assert len(calls)==1 and calls[0]['retry_transport_errors'] is False
    assert result['completion']=='unknown' and result['retry_safe'] is False


@pytest.mark.parametrize('records',[
    [_record('0x10',pid=123,transient_for='0x20'),_record('0x20',transient_for='0x10')],
    [_record('0x10',pid=123,client_leader='0x20'),_record('0x20',pid=456)],
    [_record('0x10',pid=123,client_machine='foreign.invalid')],
])
def test_direct_pid_does_not_override_cycles_or_conflicts(records):
    h=_load_helper_module()
    owner,reason=h._resolve_window_owner('0x10',{r['id']:r for r in records},123,{'localhost'})
    assert owner!=123


def test_parameter_hash_is_stable_across_cli_defaults():
    h=_load_helper_module()
    request=dict(window_id='0x123',expect_title='Test',action='key',key='Alt+F4',expected_pid=123)
    expanded=dict(request,button=1,settle_ms=50,hold_ms=0,drag_duration_ms=0,drag_steps=1,
                  postcondition='none',backend='xtest',scroll_steps=1,post_timeout_ms=0,click_interval_ms=100,modifiers='')
    assert h.input_parameters_sha256(request)==h.input_parameters_sha256(expanded)


@pytest.mark.parametrize('lose_final',[False,True])
def test_audited_helper_persists_exact_result_or_unknown_without_replay(monkeypatch,tmp_path,lose_final):
    h=_load_helper_module()
    request=dict(window_id='0x123',expect_title='Test',action='key',key='Alt+F4',expected_pid=123)
    process=dict(pid=123,start_ticks='77',boot_id='boot',uid=tmp_path.stat().st_uid)
    import contextlib
    monkeypatch.setattr(h,'_input_fence',lambda path:contextlib.nullcontext())
    def sync_directory(path):
        with (tmp_path/'directory-sync-surrogate').open('ab') as stream: os.fsync(stream.fileno())
    monkeypatch.setattr(h,'_input_sync_directory',sync_directory)
    context=dict(operation_id='a'*32,session_id='a',owner='owner-a',config_digest='config',
        daemon_epoch='epoch',pid=123,process=process,display=':2',run_dir=str(tmp_path),dry_run=False,input_fence='flock-v1',
        helper_sha256=hashlib.sha256(Path(h.__file__).read_bytes()).hexdigest(),
        parameters_sha256=h.input_parameters_sha256(request))
    state=dict(owner='owner-a',config_digest='config',pending={'input':context},
               binding={'daemon_epoch':'epoch'},process=process)
    opened=open
    def fake_open(path,*a,**kw):
        if str(path).endswith('/.virtuoso-sessions/a.json'): return io.StringIO(json.dumps(state))
        if str(path)=='/proc/123/stat': return io.StringIO('123 (fixture) '+' '.join(['S']+['0']*18+['77']))
        if str(path)=='/proc/sys/kernel/random/boot_id': return io.StringIO('boot')
        return opened(path,*a,**kw)
    monkeypatch.setattr(h,'open',fake_open,raising=False)
    stat=os.stat
    folder=tmp_path/'.x11-input-results'
    def fake_stat(path,*a,**kw):
        if str(path)=='/proc/123': return SimpleNamespace(st_uid=process['uid'])
        actual=stat(path,*a,**kw)
        if Path(path)==folder:
            return SimpleNamespace(st_uid=actual.st_uid,st_mode=actual.st_mode & ~0o077)
        return actual
    monkeypatch.setattr(h.os,'stat',fake_stat)
    monkeypatch.setattr(h.os,'getuid',lambda:process['uid'],raising=False)
    readlink=os.readlink
    monkeypatch.setattr(h.os,'readlink',lambda path,*a,**kw: str(tmp_path) if path=='/proc/123/cwd' else readlink(path,*a,**kw))
    monkeypatch.setattr(h,'_read_process_x11_env',lambda pid:{'DISPLAY':':2'})
    monkeypatch.setattr(h,'_apply_x11_env',lambda env:':2')
    calls=[]
    def input_once(*a,**kw):
        calls.append(True)
        evidence=kw['evidence']; evidence.phase('prepared'); evidence.attempt(); evidence.event_done()
        return dict(completion='events-sent',sent=True,events_sent=1,retry_safe=False,stage='dispatch-attempted')
    monkeypatch.setattr(h,'window_input',input_once)
    atomic=h._input_atomic
    def write(path,value):
        if lose_final and value['completion']=='events-sent': raise OSError('lost final write')
        atomic(path,value)
    monkeypatch.setattr(h,'_input_atomic',write)
    payload=dict(context=context,request=request,dry_run=False,display=context["display"])
    if lose_final:
        with pytest.raises(h._InputAuditUncertain): h.audited_window_input(payload)
    else:
        result=h.audited_window_input(payload)
        assert result['helper_sha256']==context['helper_sha256']
    ledger=json.loads((folder/(('a'*32)+'.json')).read_text(encoding='utf-8'))
    assert ledger['context']==context and ledger['events_sent']==1
    assert ledger['completion']==('unknown' if lose_final else 'events-sent')
    with pytest.raises(h._InputAuditUncertain,match='never replay'): h.audited_window_input(payload)
    assert calls==[True]
