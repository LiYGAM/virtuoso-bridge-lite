import json
from types import SimpleNamespace

import pytest

from virtuoso_bridge.transport.tunnel import SSHClient, heartbeat_is_fresh


def _install_ledger_runner(monkeypatch, run):
    client = SimpleNamespace(_require_runner=lambda: SimpleNamespace(run_command=run), close=lambda: None)
    monkeypatch.setattr(SSHClient, "read_state", classmethod(lambda cls, profile=None: {
        "mode": "remote", "request_state_path": "/new/request-status.json",
        "previous_setup_path": "/old/setup.il"}))
    monkeypatch.setattr(SSHClient, "from_env", classmethod(lambda cls, **kw: client))


def test_remote_ledger_uses_only_recorded_predecessor(monkeypatch):
    commands = []

    def run(command, timeout=None):
        commands.append(command)
        if "/new/" in command:
            return SimpleNamespace(returncode=1)
        return SimpleNamespace(returncode=0, stdout=json.dumps({
            "requests": [{"request_id": "r", "state": "succeeded"}],
            "daemon_epoch": "epoch", "heartbeat_at_epoch": 999.75}) + "\n1000.0\n")

    _install_ledger_runner(monkeypatch, run)
    result = SSHClient.read_request_status("v231", "r")
    assert result["ledger_source_path"] == "/old/request-status.json"
    assert len(commands) == 2
    assert result["request"]["request_id"] == "r"
    assert heartbeat_is_fresh(result)


@pytest.mark.parametrize(
    "host_offset,request_id,heartbeat,delay,expected_age",
    [
        (7.7, None, 999.5, 0.25, 0.75),
        (-7.7, "r", 999.5, 0.25, 0.75),
        (7.7, "missing", 999.5, 0.25, 0.75),
        (-7.7, "r", 990.0, 0.25, 10.25),
        (7.7, None, 999.5, 5.25, 5.75),
        (7.7, "r", 1002.0, 2.25, None),
        (7.7, None, None, 0.0, None),
    ],
)
def test_remote_heartbeat_uses_ledger_host_and_accounts_for_transit(
    monkeypatch, host_offset, request_id, heartbeat, delay, expected_age
):
    remote_now = 1000.0
    elapsed = 0.0
    monkeypatch.setattr("virtuoso_bridge.transport.tunnel.time.time", lambda: remote_now + host_offset)
    monkeypatch.setattr("virtuoso_bridge.transport.tunnel.time.monotonic", lambda: elapsed)
    ledger = {
        "heartbeat_at_epoch": heartbeat,
        "heartbeat_age_seconds": 0,
        "requests": [{"request_id": "r"}],
    }

    def run(command, timeout=None):
        nonlocal elapsed
        assert "/new/request-status.json" in command and "date " in command
        elapsed += delay
        return SimpleNamespace(returncode=0, stdout=json.dumps(ledger) + "\n1000.0\n")

    _install_ledger_runner(monkeypatch, run)
    result = SSHClient.read_request_status("v231", request_id)
    assert result["heartbeat_age_seconds"] == expected_age
    assert heartbeat_is_fresh(result) is (expected_age is not None and expected_age <= 5)


@pytest.mark.parametrize("clock_line", ["", "NaN", "not-a-clock"])
def test_unavailable_sample_time_cannot_certify_freshness(monkeypatch, clock_line):
    payload = json.dumps({"heartbeat_at_epoch": 1000.0, "heartbeat_age_seconds": 0, "requests": []})

    def run(command, timeout=None):
        return SimpleNamespace(returncode=0, stdout=payload + "\n" + clock_line + "\n")

    _install_ledger_runner(monkeypatch, run)
    result = SSHClient.read_request_status("v231")
    assert not heartbeat_is_fresh(result or {})


@pytest.mark.parametrize("clock_line", ["1000.N", "1000.%N", "1000"])
def test_seconds_only_sample_includes_precision_in_age_upper_bound(monkeypatch, clock_line):
    monkeypatch.setattr("virtuoso_bridge.transport.tunnel.time.monotonic", lambda: 30.0)
    payload = json.dumps({"heartbeat_at_epoch": 995.75, "requests": []})

    def run(command, timeout=None):
        return SimpleNamespace(returncode=0, stdout=payload + "\n" + clock_line + "\n")

    _install_ledger_runner(monkeypatch, run)
    result = SSHClient.read_request_status("v231")
    assert result["heartbeat_age_seconds"] == 5.25
    assert not heartbeat_is_fresh(result)


def test_sample_can_expire_while_waiting_for_other_checks():
    ledger = {"heartbeat_age_seconds": 4.75}
    assert heartbeat_is_fresh(ledger, elapsed=0.25)
    assert not heartbeat_is_fresh(ledger, elapsed=0.5)
