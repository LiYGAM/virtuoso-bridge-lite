import hashlib
import json
from types import SimpleNamespace

import pytest
from virtuoso_bridge.virtuoso import recording as rec


@pytest.fixture
def backend(monkeypatch):
    calls = []
    monkeypatch.setattr(rec, '_deploy', lambda *a: '/fixture/record.py')
    monkeypatch.setattr(rec, '_detect_remote_python', lambda *a: 'python')
    monkeypatch.setattr(rec, 'resolve_client_id', lambda profile: 'client')
    scope = hashlib.sha256(json.dumps(['client', 'a'], separators=(',', ':')).encode()).hexdigest()
    value = dict(recording_id='a'*32, scope=scope, status='running')
    def run(*args, **kwargs):
        calls.append((args, kwargs))
        return SimpleNamespace(returncode=0, stdout=json.dumps(value), stderr='')
    monkeypatch.setattr(rec, '_run', run)
    return calls, value


@pytest.mark.parametrize('params', [{'fps':0}, {'duration':3601}, {'max_mib':513}, {'display':':2;bad'}, {'expected_pid':-1}])
def test_invalid_start_never_dispatches(backend, params):
    options=dict(profile='a', recording_id='a'*32, display=':2')
    options.update(params)
    with pytest.raises(ValueError):
        rec.record(None, 'user', 'start', **options)
    assert not backend[0]


def test_start_uses_nonretryable_dispatch_and_profile(backend):
    rec.record(None, 'user', 'start', profile='a', recording_id='a'*32, display=':2', expected_pid=123)
    call=backend[0][0]
    assert call[1]['retry_transport_errors'] is False
    assert '--display :2' in call[0][1] and '--pid 123' in call[0][1]


def test_wrong_scope_receipt_rejected(backend):
    backend[1]['scope']='other'
    with pytest.raises(RuntimeError, match='identity mismatch'):
        rec.record(None, 'user', 'status', profile='a', recording_id='a'*32)


def test_fetch_hash_and_no_overwrite(backend, tmp_path):
    source=tmp_path/'remote.webm'; source.write_bytes(b'video-fixture')
    backend[1].update(status='completed', sha256=hashlib.sha256(source.read_bytes()).hexdigest(), bytes=source.stat().st_size, remote_video=str(source))
    output=tmp_path/'local.webm'
    rec.record(None, 'user', 'fetch', profile='a', recording_id='a'*32, output=output)
    assert output.read_bytes()==source.read_bytes()
    assert (tmp_path/'local.webm.json').exists()
    with pytest.raises(ValueError, match='new .webm'):
        rec.record(None, 'user', 'fetch', profile='a', recording_id='a'*32, output=output)


def test_fetch_corruption_not_published(backend, tmp_path):
    source=tmp_path/'remote.webm'; source.write_bytes(b'bad')
    backend[1].update(status='completed', sha256='0'*64, bytes=3, remote_video=str(source))
    output=tmp_path/'local.webm'
    with pytest.raises(RuntimeError, match='mismatch'):
        rec.record(None, 'user', 'fetch', profile='a', recording_id='a'*32, output=output)
    assert not output.exists()


def test_in_progress_fetch_refused(backend, tmp_path):
    with pytest.raises(RuntimeError, match='finalized'):
        rec.record(None, 'user', 'fetch', profile='a', recording_id='a'*32, output=tmp_path/'x.webm')


def test_helper_error_not_hidden_by_ssh_warning(backend, monkeypatch):
    monkeypatch.setattr(rec, '_run', lambda *a, **kw: SimpleNamespace(returncode=1, stdout='{"error":"wrong profile"}', stderr='SSH warning'))
    with pytest.raises(RuntimeError, match='wrong profile'):
        rec.record(None, 'user', 'stop', profile='a', recording_id='a'*32)
