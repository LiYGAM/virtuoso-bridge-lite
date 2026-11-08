"""Development evidence is durable before dispatch, and never implies replay."""
import hashlib
import json
from types import SimpleNamespace

import pytest

from virtuoso_bridge import VirtuosoClient
from virtuoso_bridge.models import VirtuosoResult
from virtuoso_bridge.script_loading import prepare_script


@pytest.fixture(autouse=True)
def isolated_state(tmp_path, monkeypatch):
    monkeypatch.setenv("VB_HOME", str(tmp_path / "state"))


def test_prepared_receipt_precedes_dispatch_and_is_not_replaced(tmp_path, monkeypatch):
    source = tmp_path / "source.il"
    source.write_text("t", encoding="utf-8")
    receipt = tmp_path / "prepared.json"
    client = VirtuosoClient(log_to_ciw=False)
    calls = []
    def execute(code, **options):
        bound = json.loads(receipt.read_text(encoding="utf-8"))
        assert bound["request_id"] == options["request_id"] == "a" * 32
        assert bound["request_digest_sha256"] == hashlib.sha256(("mutating\0" + code).encode()).hexdigest()
        calls.append(code)
        return VirtuosoResult(status="success", completion="confirmed", request_id=options["request_id"])
    monkeypatch.setattr(client, "execute_skill", execute)
    first = client.load_il(source, request_id="a" * 32, prepared_receipt_path=receipt)
    original = receipt.read_bytes()
    second = client.load_il(source, request_id="b" * 32, prepared_receipt_path=receipt)
    assert first.ok and len(calls) == 1
    assert second.completion.value == "not_dispatched" and second.request_id == "b" * 32
    assert receipt.read_bytes() == original


def test_bundle_superset_accepts_known_files_but_rejects_changed_dependency(tmp_path):
    source, sibling = tmp_path / "a.il", tmp_path / "b.il"
    source.write_text('; Dependency: sibling b.il\nt', encoding="utf-8")
    sibling.write_text("t", encoding="utf-8")
    expected = {str(path): hashlib.sha256(path.read_bytes()).hexdigest() for path in (source, sibling)}
    expected[str(tmp_path / "unrelated.il")] = "c" * 64
    client = SimpleNamespace(_tunnel=None)
    assert len(prepare_script(client, source, expected_files=expected)["captured_files"]) == 2
    sibling.write_text("nil", encoding="utf-8")
    with pytest.raises(ValueError, match="bundle-changed"):
        prepare_script(client, source, expected_files=expected)


def test_bootstrap_passes_the_compatibility_entrypoint(monkeypatch):
    from virtuoso_bridge import cli
    from virtuoso_bridge.transport.tunnel import SSHClient
    from virtuoso_bridge.virtuoso import x11
    monkeypatch.setattr(cli, "_load_cli_env", lambda: None)
    monkeypatch.setattr(cli, "_make_ssh_runner", lambda: (object(), "test"))
    monkeypatch.setattr(SSHClient, "read_state", lambda *a: {
        "bootstrap_path": "/owned/virtuoso_setup.il", "setup_path": "/owned/setup_hash.il"})
    calls = []
    monkeypatch.setattr(x11, "bootstrap_ciw", lambda *a, **k: (calls.append(a), [{"error": "test stop before input"}])[1])
    assert cli.cli_bootstrap(window_id="0x1") == 1
    assert calls[0][3] == "/owned/virtuoso_setup.il"


def test_eval_binds_environment_before_user_code(tmp_path, monkeypatch):
    from virtuoso_bridge import cli
    import virtuoso_bridge
    expected = {"schema_version": 1, "ciw_pid": 123, "start_ticks": 456, "daemon_epoch": "epoch",
                "runtime_build": "IC26.1-64b.42", "display": ":1"}
    path = tmp_path / "environment.json"
    path.write_text(json.dumps(expected), encoding="utf-8")
    calls = []
    fake = SimpleNamespace(execute_skill=lambda code, **kwargs: (calls.append(code), VirtuosoResult(status="success", completion="confirmed"))[1])
    monkeypatch.setattr(virtuoso_bridge.VirtuosoClient, "from_env", lambda **kwargs: fake)
    monkeypatch.setattr(cli, "_load_cli_env", lambda: None)
    assert cli.cli_eval(skill="OwnedMutation()", stdin=False, expected_environment=str(path)) == 0
    assert calls[0].index("runtime-start-ticks-changed") < calls[0].index("OwnedMutation()")
