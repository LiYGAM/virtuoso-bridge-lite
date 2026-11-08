from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
import hashlib

from virtuoso_bridge.virtuoso import x11


class _FakeRunner:
    def __init__(self) -> None:
        self.commands: list[str] = []
        self.uploads: list[tuple[Path, str]] = []

    def run_command(self, command: str, timeout=None):
        self.commands.append(command)
        return SimpleNamespace(returncode=0)

    def upload(self, local_path: Path, remote_path: str, timeout=None):
        self.uploads.append((local_path, remote_path))
        return SimpleNamespace(returncode=0)


def test_x11_helper_uses_client_scoped_bridge_dir(monkeypatch) -> None:
    monkeypatch.setattr("virtuoso_bridge.transport.remote_paths.load_vb_env", lambda: None)
    monkeypatch.delenv("VB_REMOTE_SCRATCH_ROOT", raising=False)
    monkeypatch.delenv("VB_CLIENT_ID_t28_io", raising=False)
    monkeypatch.setenv("VB_CLIENT_ID", "90590")
    runner = _FakeRunner()

    remote_path = x11._ensure_helper(runner, "designer")

    digest = hashlib.sha256(x11._HELPER_SCRIPT.read_bytes()).hexdigest()[:16]
    assert remote_path == f"/tmp/virtuoso_bridge_designer/90590/x11/x11_{digest}.py"
    assert runner.commands[0] == "mkdir -p /tmp/virtuoso_bridge_designer/90590/x11"
    assert runner.uploads[0][1].startswith(remote_path + ".")
    assert runner.commands[1].endswith(" " + remote_path)


def test_x11_helper_uses_profile_scoped_client_id(monkeypatch) -> None:
    monkeypatch.setattr("virtuoso_bridge.transport.remote_paths.load_vb_env", lambda: None)
    monkeypatch.delenv("VB_REMOTE_SCRATCH_ROOT", raising=False)
    monkeypatch.setenv("VB_CLIENT_ID", "90590")
    monkeypatch.setenv("VB_CLIENT_ID_t28_io", "workstation_a")
    runner = _FakeRunner()

    remote_path = x11._ensure_helper(runner, "designer", profile="t28_io")

    digest = hashlib.sha256(x11._HELPER_SCRIPT.read_bytes()).hexdigest()[:16]
    assert remote_path == f"/tmp/virtuoso_bridge_designer/workstation_a/x11/x11_{digest}.py"
    assert runner.commands[0] == "mkdir -p /tmp/virtuoso_bridge_designer/workstation_a/x11"
    assert runner.uploads[0][1].startswith(remote_path + ".")
    assert runner.commands[1].endswith(" " + remote_path)
    assert x11._ensure_helper(runner, "designer", profile="t28_io") == remote_path
    assert len(runner.uploads) == 1


def test_helper_upload_failure_cannot_execute_stale_code(monkeypatch):
    import pytest
    runner = _FakeRunner()
    monkeypatch.setattr(runner, "upload", lambda *a, **k: SimpleNamespace(returncode=1, stderr="upload failed"))
    with pytest.raises(RuntimeError, match="upload failed"):
        x11._ensure_helper(runner, "designer")
    assert not any("mv -f" in command for command in runner.commands)
    assert runner.commands[-1].startswith("rm -f -- ")
    assert not hasattr(runner, "_vb_x11_helper")
