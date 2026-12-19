"""Exercise signed frames through the daemon queue with a simulated CIW."""
from __future__ import annotations

import json
import threading

import pytest

from tests.test_recoverable_daemon import TOKEN
from tests.test_request_recovery_transport import daemon_transport  # noqa: F401
from virtuoso_bridge import CompletionStatus, OperationClass, VirtuosoClient, daemon_auth


@pytest.mark.parametrize("project", [False, True])
@pytest.mark.parametrize("uncertain", [False, True])
def test_signed_ledger_execution_is_bound_and_never_replayed(
    daemon_transport, tmp_path, monkeypatch, project, uncertain
):
    daemon, port = daemon_transport
    ledger = tmp_path / "request-status.json"
    daemon.REQUEST_STATE_FILE = str(ledger)
    daemon._RECOVERY.set_resync(None)
    client = VirtuosoClient(host="127.0.0.1", port=port, daemon_token=TOKEN)
    if project:
        profile = next(iter(daemon_auth.PROJECT_PORTS))
        monkeypatch.setitem(daemon_auth.PROJECT_PORTS, profile, port - 2)
        monkeypatch.setenv("VB_PROFILE_SIGNING_" + profile, "1")
        monkeypatch.setattr(daemon, "_project_key", lambda: TOKEN)
        daemon.PROJECT = True
        daemon.PROFILE = client._profile = profile
    calls = []
    requests = []
    original = daemon._authenticate_connection

    def inspect(conn, request):
        if "skill" in request:
            requests.append(request)
        return original(conn, request)

    def transmit(skill):
        calls.append(skill)
        if uncertain:
            raise daemon.ExecutionUncertain("CIW stream lost")
        return b"\x022"

    monkeypatch.setattr(daemon, "_authenticate_connection", inspect)
    monkeypatch.setattr(daemon, "_transmit_and_read", transmit)

    def once():
        admitted = daemon._REQUEST_QUEUE.get(timeout=4)
        try:
            daemon._execute_admitted(admitted)
        finally:
            daemon._REQUEST_QUEUE.task_done()

    worker = threading.Thread(target=once)
    worker.start()
    options = dict(timeout=3, request_id="signed-merged", operation_class=OperationClass.MUTATING)
    first = client.execute_skill("1+1", **options)
    worker.join(5)
    assert not worker.is_alive()
    assert len(requests) == 1, first.errors
    assert requests[0]["daemon_instance"] == daemon._RECOVERY.instance_id
    assert requests[0]["frame_mac"] == daemon_auth.v3_request_mac(TOKEN, requests[0])
    assert first.protocol_version == 3, first.errors
    record = json.loads(ledger.read_text(encoding="utf-8"))["requests"][-1]
    if uncertain:
        assert first.completion == CompletionStatus.TIMED_OUT_UNKNOWN
        assert "terminal_proof" not in record
        assert record["state"] == "transport_unknown"
        assert daemon._RECOVERY.lane_state()["state"] == "poisoned"
    else:
        assert first.ok and first.output == "2"
        assert record["terminal_proof"]["complete_frame"]
        assert record["terminal_proof"]["request_id"] == first.request_id
    duplicate = client.execute_skill("1+1", **options)
    assert duplicate.completion == first.completion
    assert duplicate.ok == first.ok
    assert duplicate.output == first.output
    assert len(requests) == 2
    assert requests[0]["nonce"] != requests[1]["nonce"]
    assert daemon._REQUEST_QUEUE.empty()
    assert calls == ["1+1"]



@pytest.mark.parametrize("operation", [OperationClass.READ_ONLY, OperationClass.MUTATING])
def test_bound_daemon_cannot_confirm_with_bare_signed_stx(
    daemon_transport, monkeypatch, operation
):
    daemon, port = daemon_transport
    client = VirtuosoClient(host="127.0.0.1", port=port, daemon_token=TOKEN)
    requests = []

    def unframed(conn, addr, request):
        requests.append(request)
        daemon._AuthenticatedConnection(conn, request["nonce"]).sendall(b"\x022")
        return False

    monkeypatch.setattr(daemon, "_admit_external_connection", unframed)
    result = client.execute_skill("1+1", timeout=2, operation_class=operation)
    assert len(requests) == 1
    assert requests[0]["daemon_instance"] == daemon._RECOVERY.instance_id
    assert not result.ok and result.completion == CompletionStatus.TIMED_OUT_UNKNOWN


def test_stale_daemon_instance_is_rejected_before_admission(daemon_transport, monkeypatch):
    daemon, port = daemon_transport
    client = VirtuosoClient(host="127.0.0.1", port=port, daemon_token=TOKEN)
    capabilities = json.loads(daemon._capabilities_body())
    capabilities["daemon_instance"] = "0" * 32
    monkeypatch.setattr(daemon, "_capabilities_body", lambda: json.dumps(capabilities))
    result = client.execute_skill("1+1", timeout=2, operation_class=OperationClass.MUTATING)
    assert not result.ok
    assert daemon._REQUEST_QUEUE.empty()
    assert not daemon._REQUESTS
