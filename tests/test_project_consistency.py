"""Offline project CIW, capture, deployment and SSH ownership checks."""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
from types import SimpleNamespace as Box

import pytest

from virtuoso_bridge import cli, daemon_auth
from virtuoso_bridge.models import ExecutionStatus, OperationClass
from virtuoso_bridge.transport import ssh, tunnel
from virtuoso_bridge.virtuoso import x11
from virtuoso_bridge.virtuoso.basic import bridge

P = "centos7_v231_tsmc28"
WORK = "/home/userone/ic_work/tsmc28_work/work"
VC = bridge.VirtuosoClient
SSH = tunnel.SSHClient
KEY = "ab" * 32


@pytest.fixture
def project(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".env").write_text(f"VB_REMOTE_HOST_{P}=lab\nVB_PROFILE=other\n")
    for key, value in {"VB_REMOTE_HOST": "lab", "VB_DISPLAY": ":1", "VB_REMOTE_USER": "userone",
                       "VB_PROFILE_SIGNING": "1", "VB_LOCAL_PORT": "65312",
                       "VB_REMOTE_PORT": "65310"}.items():
        monkeypatch.setenv(key + "_" + P, value)
    monkeypatch.setenv("VB_PROFILE", "other")
    monkeypatch.setenv("VB_DISPLAY", ":7")
    monkeypatch.delenv("VB_ALLOW_UNAUTHENTICATED_DAEMON", raising=False)
    monkeypatch.setattr(SSH, "staged_profile_config_matches_current", lambda p: p == P)
    monkeypatch.setattr(SSH, "is_running", lambda p: p == P)
    root = daemon_auth.project_directory(P)
    digest = hashlib.sha256(b"fixture").hexdigest()
    state = dict(profile=P, mode="remote", remote_host="lab", remote_port=65310, port=65312,
                 auth_enabled=True, bind_policy="loopback", compat_setup_path=root+"/virtuoso_setup.il",
                 identity_path=root+"/daemon_identity.txt", request_state_path=root+"/request-status.json",
                 setup_path=f"{root}/virtuoso_setup.{digest}.il", deployment_id=digest,
                 deployed_daemon_path=f"{root}/ramic_bridge_daemon_3.{digest}.py",
                 deployed_il_path=f"{root}/ramic_bridge.{digest}.il", deployed_setup_sha256=digest,
                 deployed_daemon_sha256=digest, deployed_il_sha256=digest,
                 tunnel_pid=321, started_at=1234)
    monkeypatch.setattr(SSH, "read_state", staticmethod(lambda p: dict(state) if p == P else None))
    monkeypatch.setattr("socket.socket", lambda *a, **kw: pytest.fail("unexpected network"))
    return state


def signed_hello(monkeypatch, pid, calls):
    def exchange(client, payload, deadline):
        assert payload["op"] == "hello" and "skill" not in payload
        calls.append(("hello", client._profile))
        body = json.dumps(dict(auth="on", proto=1, profile=P, virtuoso_pid=pid, bridge_protocol_versions=[3]))
        mac = daemon_auth.response_mac(KEY, nonce=payload["nonce"], marker="\x02", body=body)
        return ("\x02" + mac + body).encode()
    monkeypatch.setattr(VC, "_exchange_payload", exchange)


@pytest.mark.parametrize("case", ["ok", "owner", "pid", "state", "key", "protocol", "disconnect"])
def test_probe_cli_once(project, monkeypatch, case):
    calls = []
    signed_hello(monkeypatch, None if case == "pid" else 33, calls)
    if case == "state":
        project["remote_host"] = "wrong"

    def owner(cmd, **kw):
        assert "/proc/33" in cmd and not kw["retry_transport_errors"]
        return Box(returncode=int(case == "owner"))

    def dispatch(client, skill, *args, **kw):
        assert skill == "1+1" and kw["operation_class"] == OperationClass.READ_ONLY
        assert client._profile == P and client._expected_ciw_pid == 33
        calls.append(("dispatch", kw["protocol_version"]))
        if case == "disconnect":
            raise ConnectionResetError("fixture")
        return b"\x15PROTOCOL_V2_REQUIRED" if case == "protocol" else b"\x022"

    fake = Box(close=lambda: None, ssh_runner=Box(run_command=owner))
    monkeypatch.setattr(SSH, "from_env", lambda **kw: fake)
    monkeypatch.setattr(cli, "_state_or_local_daemon_token", lambda *a, **kw: None if case == "key" else KEY)
    monkeypatch.setattr(VC, "_execute_skill_once", dispatch)
    monkeypatch.setattr(VC, "from_env", lambda **kw: pytest.fail("implicit user eval"))
    rc = cli.main(["--json-envelope", "eval", "1+1", "--ciw-probe", "--operation-class", "read_only", "-p", P])
    assert [x for x in calls if x[0] == "dispatch"] == (
        [("dispatch", 3)] if case in ("ok", "protocol", "disconnect") else [])
    assert (rc == 0) == (case == "ok")


@pytest.mark.parametrize("pid", [33, 34])
def test_screenshot_real_cli_profile_and_signed_pid(project, monkeypatch, pid):
    calls = []
    signed_hello(monkeypatch, 33, calls)
    monkeypatch.setattr(SSH, "from_env", lambda **kw: Box(auth_token="", _profile=kw["profile"]))
    monkeypatch.setattr(bridge, "_acquire_daemon_token", lambda ssh: KEY)
    monkeypatch.setattr(VC, "_reject_cross_user_daemon_if_reachable",
                        lambda self, **kw: calls.append(("user", self._profile)))

    def capture(client, *, output, target):
        calls.append(("capture", client._profile, target))
        return Box(status=ExecutionStatus.SUCCESS, output="fixture")

    monkeypatch.setattr(VC, "screenshot", capture)
    rc = cli.main(["--json-envelope", "screenshot", "31", "-p", P, "--expected-pid", str(pid)])
    assert os.environ["VB_PROFILE"] == "other"
    assert calls == [("hello", P)] + ([("user", P), ("capture", P, 31)] if pid == 33 else [])
    assert (rc == 0) == (pid == 33)


@pytest.mark.parametrize("profile", [P, "v231"])
def test_screenshot_explicit_profile_without_pid(project, monkeypatch, profile):
    clients = []
    fake = Box(screenshot=lambda **kw: Box(status=ExecutionStatus.SUCCESS, output="fixture"))
    monkeypatch.setattr(VC, "from_env", lambda **kw: clients.append(kw) or contextlib.nullcontext(fake))
    assert cli.main(["screenshot", "ciw", "-p", profile]) == 0
    assert clients == [{"profile": profile}]


@pytest.mark.parametrize("case", ["desktop", "window", "missing", "wrong-pid", "wrong-host", "bad-owner",
                                  "wrong-display", "wrong-cwd", "wrong-lib", "wrong-profile", "other-screen",
                                  "other-window", "other-owner", "unmapped"])
def test_screen_guard_and_no_skill(project, monkeypatch, tmp_path, case):
    scripts = []
    runner = Box(host="wrong" if case == "wrong-host" else "lab", user="userone")
    result = Box(returncode=0, stdout="", stderr="")
    out = tmp_path / "screen.png"
    monkeypatch.setattr(cli, "_make_ssh_runner", lambda: (runner, "userone"))
    monkeypatch.setattr(VC, "from_env", lambda **kw: pytest.fail("screen used CIW"))
    monkeypatch.setattr(x11, "_ensure_helper", lambda *a: "/fake/helper.py")
    monkeypatch.setattr(x11, "_detect_remote_python", lambda r: "python")
    monkeypatch.setattr(x11, "input_targets", lambda *a, **kw: [
        dict(window_id="0x2" if case == "other-window" else "0x1", owner_verified=True,
             pid=34 if case == "other-owner" else 33, mapped=case != "unmapped", display=":1.0")])

    def upload(path, remote):
        code = Path(path).read_text()
        compile(code, "fixture", "exec")
        assert "_read_process_x11_env'](33)" in code and "find_x11_env" not in code
        assert "actual_display != ':1.0'" in code
        if case == "window":
            assert "m['input_targets'](33, actual_display)" in code
        scripts.append(code)
        return result

    def download(remote, local, timeout):
        Path(local).write_bytes(b"\x89PNG\r\n\x1a\n")
        return result

    def run(r, cmd, *a, **kw):
        if not cmd.startswith("python -c "):
            return result
        code = shlex.split(cmd)[2]
        env = [b"DISPLAY=:2" if case == "wrong-display" else b"DISPLAY=:1.0", b"VIRTUOSO_BRIDGE_PID=33",
               b"VIRTUOSO_BRIDGE_PROFILE=" + (b"other" if case == "wrong-profile" else P.encode())]
        argv = [b"virtuoso", b"-cdslib", b"wrong" if case == "wrong-lib" else (WORK + "/cds.lib").encode()]
        fake_os = Box(getuid=lambda: 1, stat=lambda p: Box(st_uid=2 if case == "bad-owner" else 1),
                      readlink=lambda path: "/bin/virtuoso" if path.endswith("exe") else
                      ("wrong" if case == "wrong-cwd" else WORK))
        scope = dict(os=fake_os, open=lambda p, m: io.BytesIO(b"\0".join(env if p.endswith("environ") else argv)))
        try:
            exec(code.replace("import os\n", ""), scope)
        except ValueError:
            return Box(returncode=1, stdout="")
        return Box(returncode=0, stdout=scope["actual_display"])

    runner.upload, runner.download = upload, download
    monkeypatch.setattr(x11, "_run", run)
    args = ["--json-envelope", "screen", "-p", P, "--display", ":1.1" if case == "other-screen" else ":1",
            "--output", str(out)]
    if case != "missing":
        args += ["--expected-pid", "99" if case == "wrong-pid" else "33"]
    if case != "desktop":
        args += ["--window-id", "0x1"]
    rc = cli.main(args)
    ok = case in ("desktop", "window")
    assert len(scripts) == int(ok) and out.exists() == ok and (rc == 0) == ok


@pytest.mark.parametrize("case", ["ok", "wrong-user", "mode", "hardlink", "symlink", "directory", "missing",
                                  "empty", "hash", "wrong-root", "auth-mode", "path"])
def test_staged_real_shell_offline(project, monkeypatch, tmp_path, case):
    bash = r"C:\Program Files\Git\usr\bin\bash.exe" if os.name == "nt" else shutil.which("bash")
    if not bash or not Path(bash).is_file():
        pytest.skip("needs Bash")
    root = daemon_auth.project_directory(P)
    work = tmp_path / "deployment"
    work.mkdir()
    for item in ("deployed_il_path", "setup_path", "compat_setup_path", "deployed_daemon_path"):
        (work / Path(project[item]).name).write_bytes(b"fixture")
    (work / "auth.token").write_bytes(b"synthetic")
    target = work / Path(project["deployed_il_path"]).name
    if case in ("directory", "missing"):
        target.unlink()
        if case == "directory":
            target.mkdir()
    if case in ("empty", "hash"):
        target.write_bytes(b"" if case == "empty" else b"different")
    if case == "path":
        project["setup_path"] = project["setup_path"].replace("virtuoso_setup", "decoy")

    # Git Bash on NTFS cannot model Linux uid, mode or link metadata.
    # All file existence/type, size and digest commands run in a temporary tree.
    prelude = r"""
PATH="/usr/bin:$PATH"
id() { echo 1000; }
stat() {
    if [ "$3" = "$PWD/deployment" ]; then echo 1000:700; return; fi
    case "$3" in
      */ramic_bridge.*.il)
        case "$CASE" in
          wrong-user) echo 1001:600:1; return;;
          mode) echo 1000:644:1; return;;
          hardlink) echo 1000:600:2; return;;
        esac;;
      */auth.token) if [ "$CASE" = auth-mode ]; then echo 1000:640:1; return; fi;;
    esac
    echo 1000:600:1
}
readlink() { if [ "$CASE" = wrong-root ]; then echo elsewhere; else echo "$2"; fi; }
"""
    calls = []

    def check(cmd, **kw):
        assert root in cmd and "chmod" not in cmd and "mkdir" not in cmd
        cmd = cmd.replace(root, '"$PWD"/deployment')
        if case == "symlink" and target.name in cmd:
            assert '[ ! -L "$f" ]' in cmd
            cmd = cmd.replace('[ ! -L "$f" ]', "false")
        calls.append(cmd)
        return subprocess.run([bash, "--noprofile", "--norc", "-c", prelude + cmd],
                              cwd=tmp_path, env=dict(os.environ, CASE=case),
                              text=True, capture_output=True, timeout=10)

    runner = Box(run_command=check)
    fake = Box(_require_runner=lambda: runner, close=lambda: None)
    monkeypatch.setattr(SSH, "from_env", lambda **kw: fake)
    valid, reason = SSH.verify_staged_files(P, project)
    assert valid == (case == "ok"), reason
    if case == "ok":
        assert len(calls) == 5
    if case == "missing":
        assert reason.startswith("missing ")
    if case == "path":
        assert not calls


def test_unsafe_existing_tunnel_not_refreshed(project, monkeypatch):
    monkeypatch.setattr(SSH, "staged_resources_match_current", lambda p: True)
    monkeypatch.setattr(SSH, "verify_staged_files", lambda *a, **kw: (False, "unsafe project resource"))
    monkeypatch.setattr(SSH, "from_env", lambda **kw: pytest.fail("unexpected deployment"))
    assert cli._start_one_profile(P) == 1


def test_forward_process_guard_simulated_only():
    """Run the production decisions on inert objects, with no process or port access."""
    guard = ssh._STOP_PROJECT_FORWARD
    guard = guard.replace("[Console]::In.ReadToEnd() | ConvertFrom-Json", "$fixture")
    for real, fake in [("Get-Process", "Read-FakeProc"), ("Get-CimInstance", "Read-FakeCim"),
                       ("Get-NetTCPConnection", "Read-FakeListener"), (".Kill()", ".SimulateExit()")]:
        assert real in guard
        guard = guard.replace(real, fake)
    cases = ["ok", "reused", "exited", "no-handle", "no-process", "wrong-pid", "wrong-image", "wrong-exe",
             "wrong-command", "wrong-owner", "wrong-ip", "missing", "second-listener", "race", "held", "rebound"]
    script = r"""
$ErrorActionPreference='Stop'
function Read-FakeProc {
    if ($case -eq 'no-process') { throw 'absent' }
    $script:item
}
function Read-FakeCim { $script:rowFake }
function Read-FakeListener {
    if ($script:count -and $case -ne 'rebound') { return }
    if ($case -eq 'missing') { return }
    if ($case -eq 'race') { $script:item.HasExited=$true }
    if ($case -eq 'second-listener') { [pscustomobject]@{LocalPort=65312;LocalAddress='::1';OwningProcess=456} }
    $script:listener
}
$fixture=[pscustomobject]@{pid=321;port=65312;exe='fake/ssh.exe';command='ssh -N -L 65312:127.0.0.1:65310 userone@lab';saved=200}
foreach ($case in (__CASES__ | ConvertFrom-Json)) {
    $script:count=0
    $script:item=[pscustomobject]@{Handle=42;StartTime=[DateTimeOffset]::FromUnixTimeSeconds(100);HasExited=$false}
    $script:item | Add-Member ScriptMethod SimulateExit { $script:count++; $this.HasExited=($case -ne 'held') }
    $script:item | Add-Member ScriptMethod WaitForExit { return $this.HasExited }
    $script:item | Add-Member ScriptMethod Dispose {}
    $script:rowFake=[pscustomobject]@{ProcessId=321;Name='ssh.exe';ExecutablePath=$fixture.exe;CommandLine=$fixture.command}
    $script:listener=[pscustomobject]@{LocalPort=65312;LocalAddress='127.0.0.1';OwningProcess=321}
    switch ($case) {
        reused { $script:item.StartTime=[DateTimeOffset]::FromUnixTimeSeconds(300) }
        exited { $script:item.HasExited=$true }
        no-handle { $script:item.Handle=$null }
        wrong-pid { $script:rowFake.ProcessId=456 }
        wrong-image { $script:rowFake.Name='other.exe' }
        wrong-exe { $script:rowFake.ExecutablePath='other/ssh.exe' }
        wrong-command { $script:rowFake.CommandLine=$fixture.command.Replace('65310','65320') }
        wrong-owner { $script:listener.OwningProcess=456 }
        wrong-ip { $script:listener.LocalAddress='0.0.0.0' }
    }
    try { $status = & { __GUARD__ } } catch { $status='refused' }
    "$case $status $script:count"
}
"""
    script = script.replace("__CASES__", "'" + json.dumps(cases) + "'").replace("__GUARD__", guard)
    result = subprocess.run(["pwsh", "-NoProfile", "-NonInteractive", "-Command", script],
                            capture_output=True, text=True, check=True, timeout=20)
    assert result.stdout.splitlines() == [
        f"{case} " + ("stopped 1" if case == "ok" else "refused 1" if case in ("held", "rebound") else "refused 0")
        for case in cases]


@pytest.mark.parametrize("case", ["ok", "missing", "mismatch", "stale", "changed", "wrong-profile", "corrupt", "legacy"])
def test_stop_retains_unconfirmed_state(project, monkeypatch, tmp_path, case):
    path = tmp_path / "state.json"
    if case != "missing":
        path.write_text(json.dumps(project))
    if case == "corrupt":
        path.write_text("{")
    if case == "legacy":
        path.write_text("{}")
    if case == "wrong-profile":
        project["profile"] = "other"
    calls = []

    def stop(*args):
        assert args == (321, 65312, 65310, 1234)
        calls.append(args)
        if case == "stale":
            raise RuntimeError("stale")
        if case == "changed":
            path.write_text(json.dumps(dict(project, tunnel_pid=456)))

    runner = Box(stop_project_forward=stop)
    target = Box(_profile=P, _port=65310, _local_port=65312, _require_runner=lambda: runner,
                 _saved_tunnel_identity_matches=lambda state: case != "mismatch",
                 read_state=SSH.read_state, require_project_state=SSH.require_project_state, close=lambda: None)
    target.stop = lambda: SSH.stop(target)
    monkeypatch.setattr(tunnel, "_state_file", lambda p: path)
    monkeypatch.setattr(SSH, "from_env", lambda **kw: target)
    monkeypatch.setattr(SSH, "is_running", lambda p: False)
    rc = cli.main(["--json-envelope", "stop", "-p", P])
    assert (rc == 0) == (case == "ok")
    assert path.exists() == (case not in ("ok", "missing"))
    assert bool(calls) == (case in ("stale", "changed", "ok"))


def test_implicit_bulk_stop_refused_and_legacy_named_unchanged(project, monkeypatch):
    monkeypatch.setattr(cli, "_CLI_PROFILE", [None])
    monkeypatch.setattr(SSH, "from_env", lambda **kw: pytest.fail("tried stop"))
    monkeypatch.setattr(cli, "_discover_profiles", lambda: ["v231", P])
    assert cli.cli_stop() == 1
    assert cli.main(["stop", "-p", "v231"]) == 0


@pytest.mark.parametrize("case", ["ok", "bad-pid", "bad-time", "wrong-pid", "exit-failure", "no-proof"])
def test_forward_identity_handoff_no_external_commands(project, monkeypatch, case):
    runner = Box(_ssh_cmd="ssh.exe", _host="lab", _user="userone", _tunnel_pid=None,
                 _common_ssh_options=lambda **kw: ["-o", "BatchMode=yes"])
    runner._port_forward_command = lambda *a: ssh.SSHRunner._port_forward_command(runner, *a)
    calls = []

    def simulate(argv, **kw):
        assert argv[-1] == ssh._STOP_PROJECT_FORWARD
        request = json.loads(kw["input"])
        assert request["pid"] == 321 and request["saved"] == 1234 and request["port"] == 65312
        assert request["command"].endswith("-N -L 65312:127.0.0.1:65310 userone@lab")
        calls.append(request)
        return Box(returncode=int(case == "exit-failure"), stdout="" if case == "no-proof" else "stopped")

    monkeypatch.setattr(ssh, "shutil", Box(which=lambda name: "/fake/ssh.exe"))
    monkeypatch.setattr(ssh, "os", Box(name="nt"))
    monkeypatch.setattr(ssh, "_windows_no_window_kwargs", lambda: {})
    monkeypatch.setattr(ssh, "subprocess", Box(run=simulate, list2cmdline=subprocess.list2cmdline))
    if case == "wrong-pid":
        runner._tunnel_pid = 456
    args = (runner, None if case == "bad-pid" else 321, 65312, 65310, None if case == "bad-time" else 1234)
    if case == "ok":
        ssh.SSHRunner.stop_project_forward(*args)
    else:
        with pytest.raises(RuntimeError):
            ssh.SSHRunner.stop_project_forward(*args)
    assert len(calls) == int(case in ("ok", "exit-failure", "no-proof"))


@pytest.mark.parametrize("requested,actual", [(":1", ":1.0"), (":1.0", ":1")])
def test_input_inventory_uses_verified_process_spelling(project, monkeypatch, requested, actual):
    runner = Box(host="lab", user="userone")
    calls = []

    def run(runner, cmd, *args, **kw):
        calls.append(cmd)
        if len(calls) == 1:
            assert "/proc/33" in cmd and not kw["retry_transport_errors"]
            return Box(returncode=0, stdout=actual)
        assert cmd.endswith("--input-targets --pid 33 " + actual)
        return Box(returncode=0, stdout='{"windows":[]}')

    monkeypatch.setattr(x11, "_ensure_helper", lambda *args: "fixture")
    monkeypatch.setattr(x11, "_detect_remote_python", lambda *args: "python")
    monkeypatch.setattr(x11, "_run", run)
    assert x11.input_targets(runner, "userone", pid=33, display=requested, profile=P) == []
    assert len(calls) == 2
