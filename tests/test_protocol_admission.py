"""Regression tests for admission shared by the two standalone daemons."""
from __future__ import annotations

import ast
import io
import json
import threading
import uuid
from pathlib import Path
from types import SimpleNamespace

import pytest

from tests.test_recoverable_daemon import (
    TOKEN, _decode_reply, _exchange, _import_daemon, _payload, _request_id,
)
from tests.test_request_recovery_transport import daemon_transport  # noqa: F401
from tests.test_signed_v3_integration import Connection as BaseConnection, signed_request
from virtuoso_bridge import CompletionStatus, OperationClass, VirtuosoClient, daemon_auth
from virtuoso_bridge.virtuoso.basic.resources import ramic_request_recovery as recovery


class Connection(BaseConnection):
    def shutdown(self, direction):
        pass


def _framed(module, **fields):
    request = signed_request(TOKEN, uuid.uuid4().hex)
    request["daemon_instance"] = module._RECOVERY.instance_id
    request.update(fields)
    request["mac"] = request["frame_mac"] = daemon_auth.v3_request_mac(TOKEN, request)
    return request


def _legacy(module):
    nonce = uuid.uuid4().hex
    payload = dict(proto=1, nonce=nonce, op="execute", skill="legacy()", timeout=2,
                   daemon_instance=module._RECOVERY.instance_id)
    payload["mac"] = daemon_auth.bound_request_mac(
        TOKEN, nonce=nonce, daemon_instance=payload["daemon_instance"], skill="legacy()", timeout=2,
    )
    return payload


def _submit(module, request_id):
    request = _payload(module, "submit", request_id, skill="submit()")
    return _decode_reply(_exchange(module, request), request["nonce"])


def test_registered_mutation_keeps_id_and_complete_v3_frame(monkeypatch, tmp_path):
    module = _import_daemon(monkeypatch, tmp_path)
    module._INSTANCE_LEASE = SimpleNamespace(metadata={"pid": 42})
    assert 3 in json.loads(module._capabilities_body())["bridge_protocol_versions"]
    calls = []
    monkeypatch.setattr(module, "_transmit_and_read", lambda code: calls.append(code) or b"\x02ok")
    for wrong in [None, "a" * 32]:
        request = _framed(module, daemon_instance=wrong)
        assert not module._admit_external_connection(Connection(), None, request)
    request = _framed(module, request_id="registered-write", skill="save()")
    conn = Connection()
    assert module._admit_external_connection(conn, None, request)
    item = module._REQUEST_QUEUE.get_nowait()
    module._execute_admitted(item)
    assert module._finish_exclusive_request(item[4], item[8])
    verified = daemon_auth.verify_response_bytes(conn.output, TOKEN, request["nonce"])
    assert verified.startswith(b"\x02VBR3\x00")
    assert module._REQUESTS["registered-write"]["terminal_proof"]["complete_frame"]
    assert calls == ["save()"]


@pytest.mark.parametrize("channel", ["submit", "legacy"])
def test_exclusive_gate_cannot_be_overtaken_or_reopened_after_retirement(monkeypatch, tmp_path, channel):
    module = _import_daemon(monkeypatch, tmp_path)
    calls = []
    monkeypatch.setattr(module, "_transmit_and_read", lambda *a: calls.append(a) or b"\x02ok")
    assert module._admit_external_connection(Connection(), None, _framed(module))
    item = module._REQUEST_QUEUE.get_nowait()
    for retired in (False, True):
        if retired:
            assert not module._finish_exclusive_request(item[4], item[8])
            assert module._RETIRE_EVENT.is_set()
            # Even without the exclusive flag, retirement must close every entry.
            module._EXCLUSIVE_REQUEST_ID = None
            assert not module._admit_external_connection(
                Connection(), None, _framed(module, request_id="other", exclusive=False))
        if channel == "submit":
            # A busy ID is permanently refused within the receipt window.
            # Use a fresh ID to test retirement even on a sub-millisecond run.
            key = _request_id(suffix=uuid.uuid4().hex[:20])
            assert _submit(module, key)["state"] == ("rejected" if retired else "busy")
        else:
            req = _legacy(module)
            response = daemon_auth.verify_response_bytes(_exchange(module, req), TOKEN, req["nonce"])
            assert response.startswith(b"\x15") and b"ok" not in response
    module._execute_admitted(item)
    assert not calls
    assert set(module._REQUESTS) == {"signed-request"}


@pytest.mark.parametrize("channel", ["submit", "legacy"])
def test_active_direct_request_keeps_exclusive_out_and_records_ledger(monkeypatch, tmp_path, channel):
    module = _import_daemon(monkeypatch, tmp_path)
    module.REQUEST_STATE_FILE = str(tmp_path / "requests.json")
    entered, release = threading.Event(), threading.Event()
    calls = []

    def transmit(code, *args):
        calls.append(code)
        entered.set()
        assert release.wait(5)
        return b"\x02ok"

    monkeypatch.setattr(module, "_transmit_and_read", transmit)
    req = _legacy(module)
    key = _request_id() if channel == "submit" else req["nonce"]
    if channel == "submit":
        assert _submit(module, key)["state"] == "running"
    else:
        worker = threading.Thread(target=_exchange, args=(module, req))
        worker.start()
    try:
        assert entered.wait(2)
        entry = json.loads(Path(module.REQUEST_STATE_FILE).read_text())["requests"][-1]
        assert entry["request_id"] == key and entry["state"] == "running"
        assert not module._admit_external_connection(Connection(), None, _framed(module))
        assert module._REQUEST_QUEUE.empty()
    finally:
        release.set()
        if channel == "legacy":
            worker.join(5)
    if channel == "submit":
        assert module._RECOVERY.wait(key, 2)["state"] == "completed"
        assert _submit(module, key)["state"] == "completed"
    assert module._REQUESTS[key]["state"] == "succeeded"
    assert calls == [channel + "()"]


@pytest.mark.parametrize("operation,exclusive", [
    ("mutating", False), ("unknown", False), ("read_only", True),
])
def test_no_discarded_request_identity_on_legacy_downgrade(monkeypatch, operation, exclusive):
    client = VirtuosoClient(daemon_token=TOKEN)
    client._daemon_caps = {"proto": 1, "auth": "on"}
    monkeypatch.setattr(client, "_exchange_payload", lambda *a: pytest.fail("unexpected dispatch"))
    result = client.execute_skill("save()", request_id="fixed-id", operation_class=operation, exclusive=exclusive)
    assert result.completion == CompletionStatus.NOT_DISPATCHED
    assert result.request_id == "fixed-id" and not result.ok


@pytest.mark.parametrize("reason", ["IPC stream lost", "BRIDGE_BUSY after sending", "failed reading response"])
def test_legacy_uncertain_nak_is_never_confirmed(reason):
    result = VirtuosoClient._parse_response("\x15" + reason, 0, operation_class=OperationClass.MUTATING)
    assert not result.ok and result.completion == CompletionStatus.TIMED_OUT_UNKNOWN


@pytest.mark.parametrize("overflow", [True, False])
def test_verified_busy_retries_same_id_but_only_one_write(daemon_transport, monkeypatch, overflow):
    module, port = daemon_transport
    client = VirtuosoClient(host="127.0.0.1", port=port, daemon_token=TOKEN)
    seen, calls = [], []
    admit = module._admit_external_connection

    def intercept(conn, addr, request):
        seen.append(request["request_id"])
        if len(seen) == 1:
            if overflow:
                conn.sendall(module._signed_response(request["nonce"], module._BUSY_LIMIT_REPLY))
            else:
                module._EXCLUSIVE_REQUEST_ID = "reserved"
                try:
                    return admit(conn, addr, request)
                finally:
                    module._EXCLUSIVE_REQUEST_ID = None
            return False
        assert admit(conn, addr, request)
        module._execute_admitted(module._REQUEST_QUEUE.get_nowait())
        return True

    monkeypatch.setattr(module, "_admit_external_connection", intercept)
    monkeypatch.setattr(module, "_transmit_and_read", lambda code: calls.append(code) or b"\x02ok")
    result = client.execute_skill("save()", timeout=2, request_id="stable", operation_class="mutating")
    assert result.ok and result.metadata["busy_retries"] == 1
    assert seen == ["stable", "stable"] and calls == ["save()"]


def test_frame_limit_above_legacy_eight_mib_and_complete_drain():
    assert recovery.DEFAULT_MAX_FRAME_BYTES == 16 * 1024 * 1024
    large = b"\x02" + b"x" * (8 * 1024 * 1024)
    stream = io.BytesIO(large + b"\x1e\x15" + b"x" * 512 + b"\x1e\x02next\x1e")
    read_one = lambda: stream.read(1)
    assert recovery.read_response_frame(read_one) == large
    with pytest.raises(recovery.FrameTooLarge) as exc:
        recovery.read_response_frame(read_one, 128)
    assert exc.value.size == 513 and len(exc.value.prefix) <= 17
    assert recovery.read_response_frame(read_one, 128) == b"\x02next"


def test_configured_limit_in_daemon_and_recovery(monkeypatch, tmp_path):
    monkeypatch.setenv("VB_MAX_RESPONSE_BYTES", "1024")
    module = _import_daemon(monkeypatch, tmp_path)
    assert module._MAX_RESPONSE_BYTES == module._RECOVERY.max_frame_bytes == 1024
    data = io.BytesIO(b"\x02" + b"x" * 1024 + b"\x1e\x02next\x1e")
    monkeypatch.setattr(module, "sys", SimpleNamespace(
        stdin=SimpleNamespace(buffer=data), stdout=SimpleNamespace(buffer=io.BytesIO())))
    with pytest.raises(module.FrameTooLarge):
        module._transmit_and_read("1+1")
    assert module._transmit_and_read("1+2") == b"\x02next"


def test_both_daemons_share_the_same_admission_logic():
    base = Path(recovery.__file__).parent
    names = {"_record_request", "_reserve_direct", "_submit_admitted", "_admit_legacy", "_finish_exclusive_request"}
    implementations = []
    for version in ("3", "27"):
        tree = ast.parse((base / ("ramic_bridge_daemon_" + version + ".py")).read_text(encoding="utf-8"))
        entries = {node.name: ast.dump(node) for node in tree.body
                   if isinstance(node, ast.FunctionDef) and node.name in names}
        assert set(entries) == names
        implementations.append(entries)
    assert implementations[0] == implementations[1]


def test_oversized_queued_result_has_no_terminal_proof_and_next_frame_is_aligned(monkeypatch, tmp_path):
    monkeypatch.setenv("VB_MAX_RESPONSE_BYTES", "1024")
    module = _import_daemon(monkeypatch, tmp_path)
    data = io.BytesIO(b"\x02" + b"x" * 1024 + b"\x1e\x02next\x1e")
    monkeypatch.setattr(module, "sys", SimpleNamespace(
        stdin=SimpleNamespace(buffer=data), stdout=SimpleNamespace(buffer=io.BytesIO())))
    for key in ("large", "next"):
        request = _framed(module, request_id=key, exclusive=False)
        conn = Connection()
        assert module._admit_external_connection(conn, None, request)
        module._execute_admitted(module._REQUEST_QUEUE.get_nowait())
        response = daemon_auth.verify_response_bytes(conn.output, TOKEN, request["nonce"])
        entry = module._REQUESTS[key]
        if key == "large":
            assert entry["state"] == "response_too_large" and "terminal_proof" not in entry
            assert entry["response_size_bytes"] == 1024 and b"RESPONSE_TOO_LARGE" in response
        else:
            assert entry["state"] == "succeeded" and entry["terminal_proof"]["complete_frame"]
            result = VirtuosoClient._parse_response(
                response[1:], 0, request_id=key, request_digest_sha256=entry["request_digest_sha256"],
            )
            assert result.ok and result.output == "next"


@pytest.mark.parametrize("channel", ["legacy", "submit"])
def test_direct_reservation_rolls_back_on_disk_error(monkeypatch, tmp_path, channel):
    module = _import_daemon(monkeypatch, tmp_path)
    module.REQUEST_STATE_FILE = str(tmp_path / "ledger.json")
    module._MAX_REQUESTS = 1
    module._record_request("old", "succeeded")
    module._RESPONSE_CACHE["old"] = b"result"
    module._RESPONSE_CACHE_BYTES = 6
    key = _request_id()
    calls = []
    monkeypatch.setattr(module, "_transmit_and_read", lambda *a: calls.append(a) or b"\x02ok")

    def fail():
        raise IOError("disk full")

    with monkeypatch.context() as patch:
        patch.setattr(module, "_write_request_state", fail)
        with pytest.raises(IOError, match="disk full"):
            if channel == "legacy":
                module._admit_legacy(key, "legacy()")
            else:
                module._submit_admitted(key, "submit()")
    assert not calls and module._ACTIVE_REQUEST_ID is None
    assert module._REQUEST_ORDER == list(module._REQUESTS) == ["old"]
    assert module._RESPONSE_CACHE == {"old": b"result"} and module._RESPONSE_CACHE_BYTES == 6
    assert not module._RECOVERY.has_submission(key)
    assert module._RECOVERY.lane_state()["state"] == "idle"
    assert module._admit_external_connection(Connection(), None, _framed(module))
    assert module._REQUEST_QUEUE.qsize() == 1


@pytest.mark.parametrize("busy", [False, True])
def test_submit_receipt_fences_v3_and_legacy_even_after_history_eviction(monkeypatch, tmp_path, busy):
    module = _import_daemon(monkeypatch, tmp_path)
    key = _request_id()
    calls = []
    monkeypatch.setattr(module, "_transmit_and_read", lambda code: calls.append(code) or b"\x02ok")
    if busy:
        module._EXCLUSIVE_REQUEST_ID = "reserved"
        assert _submit(module, key)["state"] == "busy"
        assert module._RECOVERY.receipt(key)["state"] == "unknown"
        module._EXCLUSIVE_REQUEST_ID = None
    else:
        assert _submit(module, key)["state"] in ("running", "completed")
        assert module._RECOVERY.wait(key, 2)["state"] == "completed"
    for index in range(64):
        module._record_request("later-%d" % index, "succeeded")
    assert len(module._REQUESTS) == 64 and key not in module._REQUESTS
    assert _submit(module, key)["state"] == ("busy" if busy else "completed")
    assert module._admit_legacy(key, "legacy()")[0] is None
    for code in ("submit()", "other()"):
        conn = Connection()
        request = _framed(module, request_id=key, skill=code, exclusive=False)
        assert not module._admit_external_connection(conn, None, request)
        signed = daemon_auth.verify_response_bytes(conn.output, TOKEN, request["nonce"])
        assert b"REQUEST_ALREADY_SEEN_NO_CACHED_RESPONSE" in signed
    assert module._REQUEST_QUEUE.empty()
    assert calls == ([] if busy else ["submit()"])
