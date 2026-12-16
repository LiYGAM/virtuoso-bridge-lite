"""Focused offline checks for private, persistent project profiles."""
import ast
import json
import os
import posixpath
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from virtuoso_bridge import cli, daemon_auth
from virtuoso_bridge.models import OperationClass
from virtuoso_bridge.transport import tunnel
from virtuoso_bridge.virtuoso import x11
from virtuoso_bridge.virtuoso.basic.bridge import VirtuosoClient

P = "centos7_v231_tsmc28"
KEY = "ab" * 32
DAEMON = Path(x11.__file__).parent / "basic/resources/ramic_bridge_daemon_3.py"


@pytest.fixture(autouse=True)
def project(monkeypatch):
    monkeypatch.setenv("VB_PROFILE_SIGNING_" + P, "1")
    monkeypatch.setenv("VB_DISPLAY_" + P, ":1")
    monkeypatch.setenv("VB_REMOTE_HOST_" + P, "lab")
    monkeypatch.delenv("VB_ALLOW_UNAUTHENTICATED_DAEMON", raising=False)
    monkeypatch.setattr(x11, "load_vb_env", lambda: None)
    monkeypatch.setattr(tunnel, "load_vb_env", lambda: None)


@pytest.mark.parametrize("case", ["missing", "disabled", "permissive", "wrongcase"])
def test_signing_config_denied_before_ssh(monkeypatch, case):
    profile = P
    if case == "missing":
        monkeypatch.delenv("VB_PROFILE_SIGNING_" + P)
    elif case == "disabled":
        monkeypatch.setenv("VB_PROFILE_SIGNING_" + P, "0")
    elif case == "permissive":
        monkeypatch.setenv("VB_ALLOW_UNAUTHENTICATED_DAEMON", "1")
    else:
        profile = P.upper()
    with pytest.raises(daemon_auth.DaemonTokenError):
        tunnel._profile_signing_enabled(profile)
    with pytest.raises(daemon_auth.DaemonTokenError):
        cli._state_or_local_daemon_token({"remote_host": "lab", "profile": profile}, profile)
    assert not tunnel._profile_signing_enabled("legacy")


@pytest.mark.parametrize("case", ["missing-key", "unsigned", "auth-off", "wrong-profile",
                                  "v1", "bad-signature", "missing-pid", "permissive"])
def test_zero_skill_dispatch(monkeypatch, case):
    vc = VirtuosoClient(host="127.0.0.1", port=65312, profile=P, auth_token="compat",
                         daemon_token=None if case == "missing-key" else KEY)
    vc._daemon_caps = {"auth": "on"}
    if case == "permissive":
        monkeypatch.setenv("VB_ALLOW_UNAUTHENTICATED_DAEMON", "1")
    calls = []

    def exchange(payload, deadline):
        calls.append(payload["op"])
        assert "skill" not in payload
        caps = dict(auth="off" if case in ("unsigned", "auth-off") else "on", proto=1,
                    profile="other" if case == "wrong-profile" else P,
                    virtuoso_pid=None if case == "missing-pid" else 12,
                    bridge_protocol_versions=[1] if case == "v1" else [3])
        body = json.dumps(caps)
        sig = daemon_auth.response_mac("cd"*32 if case == "bad-signature" else KEY,
                                       nonce=payload["nonce"], marker="\x02", body=body)
        return ("\x02" + ("" if case == "unsigned" else sig) + body).encode()

    monkeypatch.setattr(vc, "_exchange_payload", exchange)
    monkeypatch.setattr("socket.socket", lambda *a: pytest.fail("SKILL dispatch"))
    with pytest.raises((daemon_auth.DaemonAuthError, daemon_auth.DaemonTokenError)):
        vc._execute_skill_once("1+1", 5, time.monotonic()+5, request_id="a",
                               operation_class=OperationClass.READ_ONLY)
    assert calls == ([] if case in ("permissive", "missing-key") else ["hello"])


def test_no_global_auth_override(monkeypatch):
    monkeypatch.setenv("VB_AUTH_TOKEN", "compat")
    assert tunnel.resolve_auth_token("legacy") == "compat"
    with pytest.raises(daemon_auth.DaemonTokenError):
        tunnel.resolve_auth_token(P)


def test_daemon_does_not_admit_compatibility_requests():
    # Extract the actual admission function without starting the daemon.
    tree = ast.parse(DAEMON.read_text(encoding="utf-8"))
    selected = [n for n in tree.body if (
        isinstance(n, ast.FunctionDef) and n.name == "_authenticate_connection"
        or isinstance(n, ast.Assign) and getattr(n.targets[0], "id", "") == "_PROJECT_PORTS")]
    replies = []
    ns = dict(PROJECT=True, PROFILE=P, BRIDGE_TOKEN=KEY, AUTH_TOKEN="compat",
              _hmac=__import__("hmac"), _project_key=lambda: KEY, virtuoso_pid=12,
              _safe_sendall=lambda conn, msg: replies.append(msg))
    exec(compile(ast.Module(body=selected, type_ignores=[]), "daemon", "exec"), ns)
    assert ns["_PROJECT_PORTS"] == daemon_auth.PROJECT_PORTS
    for req in ({"auth_token": "compat"}, {"proto": 1}, {"protocol_version": 3},
                {"profile": P, "protocol_version": 3, "virtuoso_pid": 13, "frame_mac": "x"}):
        assert ns["_authenticate_connection"](None, req)[2] is True
        assert replies.pop().startswith(b"\x15")


@pytest.mark.parametrize("pid,display", [(None, None), (11, ":2"), (11, ":1")])
def test_no_input_for_wrong_identity(monkeypatch, pid, display):
    runner = SimpleNamespace(host="lab", user="userone")
    ssh = SimpleNamespace(ensure_daemon_token=lambda timeout: KEY, close=lambda: None)
    monkeypatch.setattr(tunnel.SSHClient, "from_env", lambda **kw: ssh)
    monkeypatch.setattr(tunnel.SSHClient, "read_state", lambda p: {"port": 65312})
    monkeypatch.setattr(tunnel.SSHClient, "require_project_state", lambda p, state: None)
    monkeypatch.setattr(VirtuosoClient, "_ensure_daemon_capabilities", lambda *a: {"virtuoso_pid": 12})
    monkeypatch.setattr(x11, "_detect_remote_python", lambda r: "python3")
    monkeypatch.setattr(x11, "_ensure_helper", lambda *a: pytest.fail("helper dispatch"))
    result = x11.window_input(runner, "userone", "0x123", action="click", x=1, y=1,
                              expect_title="CIW", profile=P, allow_live=True,
                              expected_pid=pid, display=display)[0]
    assert result["sent"] is False and result["events_sent"] == 0
    assert "PID" in result["error"] or "DISPLAY" in result["error"]
    with pytest.raises(ValueError):
        x11.dismiss_window(runner, "userone", "0x123", profile=P)


def test_live_tunnel_missing_files_refreshes_only_explicit_start(monkeypatch):
    calls = []
    client = SimpleNamespace(warm=lambda: calls.append("stage"), close=lambda: None)
    cls = tunnel.SSHClient
    monkeypatch.setattr(cli, "_load_cli_env", lambda: None)
    monkeypatch.setattr(cls, "is_running", lambda p: True)
    monkeypatch.setattr(cls, "read_state", lambda p: {"port": 65312})
    monkeypatch.setattr(cls, "require_project_state", lambda *a: None)
    monkeypatch.setattr(cls, "staged_profile_config_matches_current", lambda p: True)
    monkeypatch.setattr(cls, "staged_resources_match_current", lambda p: True)
    monkeypatch.setattr(cls, "verify_staged_files", lambda *a, **kw: (False, "missing IL"))
    monkeypatch.setattr(cls, "from_env", lambda **kw: client)
    assert cli._start_one_profile(P) == 0
    assert calls == ["stage"]
    copy = SimpleNamespace(_profile=P, read_state=cls.read_state,
                           require_project_state=cls.require_project_state,
                           verify_staged_files=cls.verify_staged_files)
    with pytest.raises(RuntimeError, match="missing IL"):
        cls.connect(copy)
    assert calls == ["stage"]



def test_local_project_rejects_shared_key(monkeypatch):
    monkeypatch.setattr(daemon_auth, "local_token_or_raise", lambda: pytest.fail("global key"))
    with pytest.raises(daemon_auth.DaemonTokenError):
        VirtuosoClient.local(profile=P, auth_token="compat")


def test_private_daemon_key_missing_or_unsafe(monkeypatch):
    import stat
    tree = ast.parse(DAEMON.read_text(encoding="utf-8"))
    body = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "_project_key"]
    root = daemon_auth.project_directory(P)
    path = root.removesuffix("/deployment") + "/bridge_token"
    monkeypatch.setenv("VIRTUOSO_BRIDGE_PROFILE", P)
    monkeypatch.setenv("RB_PROFILE", P)
    monkeypatch.setenv("RB_TOKEN_PATH", path)
    mock_os = SimpleNamespace(environ=os.environ, getenv=os.getenv, path=posixpath, getuid=lambda: 1,
                              lstat=lambda p: SimpleNamespace(st_uid=1, st_mode=stat.S_IFDIR | 0o700))
    ns = dict(os=mock_os, stat=stat, PROFILE=P, PORT=65310, HOST="127.0.0.1",
              AUTH_TOKEN_FILE=root+"/auth.token", REQUEST_STATE_FILE=root+"/request-status.json",
              _PROJECT_PORTS=daemon_auth.PROJECT_PORTS, TOKEN_PATH_ENV="RB_TOKEN_PATH",
              _opted_out_of_auth=lambda: False, open=lambda *a: pytest.fail("unexpected key read"))
    exec(compile(ast.Module(body=body, type_ignores=[]), "daemon", "exec"), ns)
    with pytest.raises(SystemExit, match="Unsafe"):
        ns["_project_key"]()
    monkeypatch.delenv("RB_TOKEN_PATH")
    with pytest.raises(SystemExit, match="configuration"):
        ns["_project_key"]()
    monkeypatch.setenv("RB_TOKEN_PATH", "/other/bridge_token")
    with pytest.raises(SystemExit, match="configuration"):
        ns["_project_key"]()


def test_staged_files_include_stable_setup_and_private_auth(monkeypatch):
    root = daemon_auth.project_directory(P)
    digest = "a" * 64
    state = dict(profile=P, mode="remote", remote_host="lab", remote_port=65310, port=65312,
                 auth_enabled=True, bind_policy="loopback", compat_setup_path=root+"/virtuoso_setup.il",
                 identity_path=root+"/daemon_identity.txt", request_state_path=root+"/request-status.json",
                 setup_path=f"{root}/virtuoso_setup.{digest}.il",
                 deployed_daemon_path=f"{root}/ramic_bridge_daemon_3.{digest}.py",
                 deployed_il_path=f"{root}/ramic_bridge.{digest}.il", deployed_setup_sha256=digest,
                 deployed_daemon_sha256=digest, deployed_il_sha256=digest)
    cls = tunnel.SSHClient
    monkeypatch.setattr(cls, "staged_profile_config_matches_current", lambda p: True)

    def run(cmd, **kw):
        return SimpleNamespace(returncode=int(missing in cmd), stdout=digest, stderr="")

    client = SimpleNamespace(_require_runner=lambda: SimpleNamespace(run_command=run), close=lambda: None)
    monkeypatch.setattr(cls, "from_env", lambda **kw: client)
    for missing in ["auth.token", state["compat_setup_path"], state["setup_path"],
                    state["deployed_il_path"], state["deployed_daemon_path"]]:
        assert not cls.verify_staged_files(P, state)[0]
    missing = "no-file-missing"
    assert cls.verify_staged_files(P, state)[0]
    for broken in (dict(auth_enabled=False), dict(port=65322), dict(profile="legacy"),
                   dict(compat_setup_path="/tmp/stale")):
        assert not cls.verify_staged_files(P, dict(state, **broken))[0]


def test_profile_display_overrides_global(monkeypatch):
    monkeypatch.setenv("VB_DISPLAY", ":2")
    assert x11._get_display(None, P) == ":1"
    assert x11._get_display(None, "legacy") == ":2"
    with pytest.raises(ValueError):
        x11._get_display(":2", P)


def test_no_project_home_autoload_and_guidance(monkeypatch, capsys):
    assert cli._autoload_one(P, "install") == 1
    text = capsys.readouterr().out
    assert "pending requests" in text and "connect" in text and "./start.sh" in text
    assert not any(t in text for t in ("restart", ".cdsinit", "load("))
