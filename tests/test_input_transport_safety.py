"""Only one X11 dispatch is allowed, including during SSH failure."""
from __future__ import annotations

import base64
import json
import shlex
from types import SimpleNamespace

import pytest

from virtuoso_bridge import cli, daemon_auth
from virtuoso_bridge.resources import x11_dismiss_dialog as helper
from virtuoso_bridge.transport import ssh, tunnel
from virtuoso_bridge.virtuoso import x11, x11_gui

PROJECT = "centos7_v231_tsmc28"


@pytest.mark.parametrize("create", [False, True])
def test_project_missing_token_is_not_an_environment_fallback(tmp_path, monkeypatch, create):
    monkeypatch.setattr(tunnel, "load_vb_env", lambda: None)
    monkeypatch.setattr(tunnel, "config_dir", lambda: tmp_path)
    monkeypatch.setenv("VB_PROFILE_SIGNING_" + PROJECT, "1")
    keys = ("VB_AUTH_TOKEN", "VB_AUTH_TOKEN_" + PROJECT)
    for key in keys:
        monkeypatch.delenv(key, raising=False)
    path = tmp_path / "auth" / ("auth_" + PROJECT + ".token")
    for key in keys:
        monkeypatch.setenv(key, "forbidden")
        with pytest.raises(daemon_auth.DaemonTokenError):
            tunnel.resolve_auth_token(PROJECT, create=create)
        monkeypatch.delenv(key)
        assert not path.exists()
    token = tunnel.resolve_auth_token(PROJECT, create=create)
    assert bool(token) == path.exists() == create
    assert tunnel.resolve_auth_token(PROJECT, create=False) == token
    if create:
        assert path.read_text().strip() == token
        assert tunnel.resolve_auth_token(PROJECT, create=True) == token


@pytest.mark.parametrize("action", ["pin", "click", "type", "key", "shot", "windows"])
def test_project_gui_refuses_before_connect_or_display_lookup(monkeypatch, action):
    monkeypatch.setattr(cli, "_load_cli_env", lambda: None)
    monkeypatch.setattr(cli, "_get_cli_profile", lambda: PROJECT)
    monkeypatch.setattr(cli, "_make_ssh_runner", lambda: pytest.fail("SSH attempted"))
    monkeypatch.setattr(x11_gui, "_run", lambda *a, **kw: pytest.fail("X11 attempted"))
    assert cli.cli_gui(action=action, window=".*", display=":9") == 1
    with pytest.raises(x11_gui.GuiActionError, match="--allow-live"):
        x11_gui.X11Gui(None, profile=PROJECT)
    monkeypatch.setenv("VB_PROFILE", PROJECT)
    with pytest.raises(x11_gui.GuiActionError):
        x11_gui.X11Gui(None)


@pytest.mark.parametrize("action", ["raise", "pin", "click", "set_text", "key"])
def test_gui_failed_action_is_unknown_and_one_shot(monkeypatch, action):
    calls = []

    def run(command, **kw):
        calls.append((command, kw))
        if "wmctrl -i -a" in command and action != "raise":
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        raise ConnectionResetError("reply lost")

    gui = x11_gui.X11Gui(SimpleNamespace(run_command=run), display=":8")
    window = x11_gui.GuiWindow("0x20", "demo", 0, 0, 40, 40)
    monkeypatch.setattr(gui, "find", lambda title: window)
    with pytest.raises(x11_gui.GuiOutcomeUnknown) as exc:
        {"raise": lambda: gui.raise_window(window), "pin": lambda: gui.pin("demo", 1, 1, 20, 20),
         "click": lambda: gui.click("demo", 1, 1), "set_text": lambda: gui.set_text("demo", 1, 1, "ok"),
         "key": lambda: gui.key("demo", "Return")}[action]()
    assert exc.value.completion == "unknown" and not exc.value.retry_safe
    assert all(kw["retry_transport_errors"] is False for _, kw in calls)
    assert len(calls) == (1 if action in ("raise", "pin") else 2)


def _runner(monkeypatch, calls):
    monkeypatch.setattr(x11, "load_vb_env", lambda: None)
    monkeypatch.setattr(x11, "_ensure_helper", lambda *a, **kw: "/private/script.py")
    monkeypatch.setattr(x11, "_detect_remote_python", lambda *a, **kw: "python3")

    def run(command, **kw):
        calls.append((command, kw))
        return SimpleNamespace(returncode=255, stdout="", stderr="reply lost")

    return SimpleNamespace(run_command=run)


@pytest.mark.parametrize("action", ["dismiss_window", "dismiss_dialogs", "bootstrap"])
def test_legacy_actions_never_repeat_after_disconnect(monkeypatch, action):
    calls = []
    runner = _runner(monkeypatch, calls)
    result = {
        "dismiss_window": lambda: x11.dismiss_window(runner, "user", "0x20"),
        "dismiss_dialogs": lambda: x11.dismiss_dialogs(runner, "user", allow_legacy_bulk=True),
        "bootstrap": lambda: x11.bootstrap_ciw(runner, "user", "0x20", "/fixture.il"),
    }[action]()
    assert len(calls) == 1 and calls[0][1]["retry_transport_errors"] is False
    assert result[0]["completion"] == "unknown" and result[0]["sent"] is None
    assert not result[0]["retry_safe"]


@pytest.mark.parametrize("display", [None, ":7", ":8"])
def test_audited_input_carries_admitted_display_and_no_duplicate_command(monkeypatch, display):
    calls = []
    runner = _runner(monkeypatch, calls)
    monkeypatch.delenv("VB_DISPLAY", raising=False)
    context = dict(operation_id="a" * 32, parameters_sha256="b" * 64, display=":7")
    result = x11.window_input(runner, "user", "0x20", display=display, expect_title="demo",
                              action="click", x=1, y=2, allow_live=True, audit_context=context)[0]
    if display == ":8":
        assert not calls and result["completion"] == "not-sent"
        return
    assert len(calls) == 1 and calls[0][1]["retry_transport_errors"] is False
    args = shlex.split(calls[0][0])
    assert len(args) == 4 and args[2] == "--audited-input-base64"
    payload = json.loads(base64.b64decode(args[3]))
    assert payload["display"] == payload["context"]["display"] == ":7"
    assert result["completion"] == "unknown" and result["sent"] is None
    payload["display"] = ":8"
    with pytest.raises(ValueError, match="DISPLAY"):
        helper._audited_window_input_locked(payload)


@pytest.mark.parametrize("owned", [False, True])
def test_reuse_requires_both_process_and_kernel_listener_identity(monkeypatch, owned):
    client = tunnel.SSHClient(remote_host="example", port=65001, local_port=65002)
    state = dict(mode="remote", port=65002, remote_port=65001, daemon_host="example", tunnel_pid=42)
    runner = SimpleNamespace(tunnel_pid=None)
    monkeypatch.setattr(client, "_require_runner", lambda: runner)
    monkeypatch.setattr(client, "read_state", lambda *a, **kw: state)
    monkeypatch.setattr(client, "_saved_tunnel_identity_matches", lambda *a: True)
    monkeypatch.setattr(tunnel, "_pid_is_alive", lambda pid: True)
    monkeypatch.setattr(ssh.SSHRunner, "can_reach_port", lambda port: True)
    monkeypatch.setattr(tunnel, "_saved_tunnel_pid_matches", lambda pid, saved, **kw:
                        pid == 42 and kw == dict(local_port=65002, remote_port=65001))
    monkeypatch.setattr(tunnel, "_owns_loopback_listener",
                        lambda pid, port: owned and pid == 42 and port == 65002)
    assert client._adopt_saved_tunnel(65002) is owned
    assert client._state_is_live(state) is owned
    assert runner.tunnel_pid == (42 if owned else None)


@pytest.mark.parametrize("argv", [["--json-envelope", "status"], ["status", "--json-envelope"]])
def test_envelope_before_or_after_command(argv):
    assert cli.build_parser().parse_args(argv).json_envelope is True


def test_oneshot_ssh_bypasses_persistent_shell_and_mux_fallback(monkeypatch):
    calls = []
    monkeypatch.setattr(ssh, "load_vb_env", lambda: None)
    runner = ssh.SSHRunner("unused", backend="openssh", persistent_shell=True, control_master=True)
    monkeypatch.setattr(runner, "_run_via_persistent_shell_with_retry",
                        lambda *a, **kw: pytest.fail("unexpected shell reuse"))
    monkeypatch.setattr(runner, "_disable_cm_for_session",
                        lambda *a: pytest.fail("unexpected mux retry"))
    monkeypatch.setattr(runner, "_is_cm_failure", lambda *a: True)

    def lost(args, **kwargs):
        calls.append(kwargs["input"])
        return ssh.subprocess.CompletedProcess(args, 255, b"", b"Connection reset by peer")

    monkeypatch.setattr(ssh.subprocess, "run", lost)
    result = runner.run_command("xdotool key Return", retry_transport_errors=False)
    assert result.returncode == 255 and calls == [b"xdotool key Return"]
