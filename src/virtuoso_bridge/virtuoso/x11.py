"""X11 dialog detection and dismissal via SSH (bypasses SKILL channel).

When a modal dialog blocks the Virtuoso CIW event loop, all execute_skill()
calls time out.  This module uses direct SSH + remote Python3/Xlib to find
and dismiss those dialogs without touching the SKILL channel.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import shlex
import time
from pathlib import Path
from typing import Any

from virtuoso_bridge import daemon_auth
from virtuoso_bridge.env import load_vb_env
from virtuoso_bridge.transport.remote_paths import default_virtuoso_bridge_dir, resolve_client_id
from virtuoso_bridge.transport.ssh import SSHRunner

logger = logging.getLogger(__name__)

_HELPER_SCRIPT = Path(__file__).parent.parent / "resources" / "x11_dismiss_dialog.py"


def _project_process_check(runner, profile, pid, display):
    """Remote preflight shared by input and daemon-independent screen capture."""
    if (not daemon_auth.project_profile(profile) or type(pid) is not int or pid <= 0
            or runner is None or runner.host != os.getenv(f"VB_REMOTE_HOST_{profile}")
            or runner.user != "userone" or display not in (":1", ":1.0")):
        raise ValueError("Project requires its SSH host, DISPLAY and a positive expected PID")
    cwd = "/home/userone/ic_work/" + profile.split("_")[-1] + "_work/work"
    return f"""
import os
p = '/proc/{pid}'
env = open(p + '/environ', 'rb').read().split(b'\\0')
argv = open(p + '/cmdline', 'rb').read().split(b'\\0')
screens = [v[8:] for v in env if v.startswith(b'DISPLAY=')]
if not (os.stat(p).st_uid == os.getuid() and os.readlink(p + '/exe').endswith('/virtuoso')
        and os.readlink(p + '/cwd') == '{cwd}' and screens in ([b':1'], [b':1.0'])
        and b'VIRTUOSO_BRIDGE_PROFILE={profile}' in env and b'VIRTUOSO_BRIDGE_PID={pid}' in env
        and b'-nograph' not in argv and argv.count(b'-cdslib') == 1
        and argv[argv.index(b'-cdslib') + 1] == b'{cwd}/cds.lib'):
    raise ValueError('Unverified project CIW or DISPLAY')
actual_display = screens[0].decode('ascii')
"""


def _checked_display(runner, py, code):
    result = _run(runner, f"{py} -c {shlex.quote(code + 'print(actual_display)')}",
                  5, retry_transport_errors=False)
    if result.returncode or result.stdout.strip() not in (":1", ":1.0"):
        raise ValueError("Cannot verify the live project PID and DISPLAY")
    return result.stdout.strip()


def _project_input_identity(runner, profile, pid, display, py):
    """Check a fresh signed hello and live process, without sending SKILL."""
    from virtuoso_bridge.transport.tunnel import SSHClient
    from virtuoso_bridge.virtuoso.basic.bridge import VirtuosoClient

    check = _project_process_check(runner, profile, pid, display)
    state = SSHClient.read_state(profile) or {}
    SSHClient.require_project_state(profile, state)
    ssh = SSHClient.from_env(profile=profile, keep_remote_files=True, create_auth_token=False)
    try:
        vc = VirtuosoClient(host="127.0.0.1", port=state["port"], profile=profile,
                             daemon_token=ssh.ensure_daemon_token(timeout=5))
        caps = vc._ensure_daemon_capabilities(time.monotonic() + 5)
        if caps["virtuoso_pid"] != pid:
            raise ValueError("Signed CIW PID mismatch")
    finally:
        ssh.close()
    root = daemon_auth.project_directory(profile)
    check += f"""
import json, time
identity = dict(line.rstrip().split('=', 1) for line in open('{root}/daemon_identity.txt') if '=' in line)
ledger = json.load(open('{root}/request-status.json'))
ok = (identity.get('profile') == '{profile}' and identity.get('ciw_pid') == '{pid}'
      and identity.get('identity_complete') == '1' and ledger.get('profile') == '{profile}'
      and identity['epoch'] == ledger['daemon_epoch'] and int(identity['pid']) == ledger['daemon_pid']
      and -1 < time.time() - ledger['heartbeat_at_epoch'] < 12)
if not ok:
    raise ValueError('Project daemon identity mismatch')
"""
    return _checked_display(runner, py, check)


def _get_display(display: str | None, profile: str | None = None) -> str | None:
    """Resolve display: explicit arg > VB_DISPLAY env var > auto-detect (None)."""
    load_vb_env()
    if daemon_auth.project_profile(profile):
        expected = os.getenv(f"VB_DISPLAY_{profile}")
        if expected not in (":1", ":1.0") or display not in (None, ":1", ":1.0"):
            raise ValueError("Project DISPLAY mismatch")
        return display or expected
    if display:
        return display
    return os.getenv("VB_DISPLAY") or None


def _run(runner: SSHRunner | None, cmd: str, timeout: int, *, retry_transport_errors=True):
    """Dispatch a shell command via SSH or local subprocess.

    Returns an object exposing ``.returncode`` / ``.stdout`` / ``.stderr``
    so the call sites can be agnostic to mode.
    """
    if runner is not None:
        if not retry_transport_errors:
            return runner.run_command(cmd, timeout=timeout, retry_transport_errors=False)
        return runner.run_command(cmd, timeout=timeout)
    import subprocess
    from types import SimpleNamespace
    try:
        r = subprocess.run(
            ["sh", "-c", cmd],
            capture_output=True, text=True, timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return SimpleNamespace(returncode=124, stdout="", stderr="timeout")
    except FileNotFoundError:
        return SimpleNamespace(returncode=127, stdout="", stderr="no shell")
    return SimpleNamespace(
        returncode=r.returncode,
        stdout=r.stdout or "",
        stderr=r.stderr or "",
    )


def _detect_remote_python(runner: SSHRunner | None, timeout: float = 10) -> str:
    """Find a Python interpreter (remote host or local).

    The X11 helper is intentionally Python 2/3 compatible because older EDA
    hosts often only provide Python 2.7.
    """
    r = _run(
        runner,
        'python3 --version 2>/dev/null && echo "CMD:python3" || '
        '(python --version 2>&1 | grep -q "Python" && echo "CMD:python") || '
        '(python2 --version 2>&1 | grep -q "Python" && echo "CMD:python2") || '
        'echo "CMD:NONE"',
        timeout=timeout,
    )
    for line in (r.stdout or "").splitlines():
        if line.strip().startswith("CMD:") and line.strip() != "CMD:NONE":
            return line.strip()[4:]
    return "python3"  # fallback; callers surface stderr/returncode as an error


def _ensure_helper(
    runner: SSHRunner | None,
    user: str,
    profile: str | None = None,
) -> str:
    """Resolve the path to the helper script.

    Remote: upload under the client-scoped bridge scratch directory.
    Local: the helper file is part of the installed package — return its
    on-disk path directly, no copy needed.
    """
    if runner is None:
        return str(_HELPER_SCRIPT)
    import uuid
    digest = hashlib.sha256(_HELPER_SCRIPT.read_bytes()).hexdigest()[:16]
    remote_dir = default_virtuoso_bridge_dir(user, "x11", resolve_client_id(profile))
    key = (user, profile, digest, remote_dir)
    cached = getattr(runner, "_vb_x11_helper", None)
    if cached and cached[0] == key:
        return cached[1]
    remote_path = f"{remote_dir}/x11_{digest}.py"
    temporary = remote_path + "." + uuid.uuid4().hex + ".tmp"
    made = runner.run_command(f"mkdir -p {shlex.quote(remote_dir)}", timeout=15)
    if made.returncode:
        raise RuntimeError(made.stderr or "Cannot prepare X11 helper directory")
    try:
        uploaded = runner.upload(_HELPER_SCRIPT, temporary, timeout=20)
        if uploaded.returncode:
            raise RuntimeError(uploaded.stderr or "Cannot upload X11 helper")
        installed = runner.run_command(
            f"chmod 600 {shlex.quote(temporary)} && mv -f -- {shlex.quote(temporary)} {shlex.quote(remote_path)}",
            timeout=15)
        if installed.returncode:
            raise RuntimeError(installed.stderr or "Cannot install X11 helper")
    except Exception:
        runner.run_command(f"rm -f -- {shlex.quote(temporary)}", timeout=10)
        raise
    runner._vb_x11_helper = (key, remote_path)
    return remote_path


def capture_screen(runner, user, output, *, profile=None, display=None, window_id=None,
                   expected_pid=None, client_area=False):
    """Capture the X11 desktop over SSH, without creating a SKILL client."""
    import shutil
    import tempfile
    import uuid

    output = Path(output).resolve()
    if output.exists():
        raise ValueError(f"Output already exists: {output}")
    load_vb_env()
    project = daemon_auth.project_profile(profile)
    check = ""
    if project:
        display = _get_display(display, profile)
        check = _project_process_check(runner, profile, expected_pid, display)
    py = _detect_remote_python(runner)
    if project:
        display = _checked_display(runner, py, check)
    script = _ensure_helper(runner, user, profile)
    capture_id = None
    if client_area and (not window_id or expected_pid is None):
        raise ValueError("client_area capture requires window_id and expected_pid")
    if window_id:
        inventory = (input_targets(runner, user, pid=expected_pid, display=display, profile=profile)
                     if expected_pid is not None else list_windows(runner, user, display, profile))
        matches = [w for w in inventory
                   if w.get("window_id") == window_id and w.get("mapped")]
        if len(matches) != 1:
            raise ValueError("Target window is not uniquely mapped")
        if project and (matches[0].get("pid") != expected_pid or matches[0].get("owner_verified") is not True
                        or matches[0].get("display") not in (":1", ":1.0")):
            raise ValueError("Unverified project window ownership")
        capture_id = int(window_id if client_area else matches[0].get("frame_id") or window_id, 0)
        # Capture visible root pixels so transient popups are not black holes.
        py = "env -u LD_LIBRARY_PATH -u LD_PRELOAD /usr/bin/python"
    remote = "/tmp/vb-screen-" + uuid.uuid4().hex + ".png"
    # Reuse process-based DISPLAY/XAUTHORITY detection, including on blocked CIWs.
    code = (
        "import os,subprocess; m={'__name__':'vb_screen_x11'}; "
        f"exec(compile(open({script!r}).read(),{script!r},'exec'),m); e=m['find_x11_env']({user!r}); "
        "os.environ.update(dict((k,v) for k,v in e.items() if v)); "
        + (f"os.environ['DISPLAY']={display!r}; " if display else "")
        + "assert os.environ.get('DISPLAY'), 'Cannot detect DISPLAY'; "
        + "os.umask(0o077); "
        + "os.environ.pop('LD_LIBRARY_PATH',None); os.environ.pop('LD_PRELOAD',None); "
        + f"subprocess.check_call(['timeout','15','gnome-screenshot','-f',{remote!r}])"
    )
    if expected_pid is not None:
        code = code.replace(f"m['find_x11_env']({user!r})", f"m['_read_process_x11_env']({int(expected_pid)})")
    if project:
        # Repeat the process and window checks in the actual capture process.
        guard = check + f"""
if actual_display != {display!r} or e.get('DISPLAY') != actual_display:
    raise ValueError('Project display changed before capture')
"""
        if window_id:
            guard += f"""
items = m['input_targets']({expected_pid}, actual_display)
owned = [w for w in items if w.get('window_id') == {window_id!r} and w.get('owner_verified')
         and w.get('pid') == {expected_pid} and w.get('mapped')]
if len(owned) != 1 or int(({window_id!r} if {client_area!r} else owned[0].get('frame_id') or {window_id!r}), 0) != {capture_id}:
    raise ValueError('Project window changed before capture')
"""
        code = code.replace("os.environ.update(", guard + "os.environ.update(", 1)
    if capture_id is not None:
        code = code[:code.index("subprocess.check_call(")] + (
            "import gtk; "
            f"w=gtk.gdk.window_foreign_new({capture_id}); "
            "assert w is not None, 'Window disappeared'; "
            "width,height=w.get_size(); "
            "assert 0<width*height<=16000000, 'Capture is oversized'; "
            "root=gtk.gdk.get_default_root_window(); ox,oy=w.get_origin(); rw,rh=root.get_size(); "
            "assert ox>=0 and oy>=0 and ox+width<=rw and oy+height<=rh, 'Window is outside screen'; "
            "p=gtk.gdk.Pixbuf(gtk.gdk.COLORSPACE_RGB,False,8,width,height); "
            "assert p.get_from_drawable(root,root.get_colormap(),ox,oy,0,0,width,height), 'Cannot capture window'; "
            f"p.save({remote!r},'png')"
        )
    try:
        with tempfile.TemporaryDirectory(prefix="vb-capture-") as folder:
            launcher = Path(folder) / "capture.py"
            launcher.write_text(code, encoding="utf-8")
            if runner:
                uploaded = runner.upload(launcher, remote + ".py")
                if uploaded.returncode:
                    raise RuntimeError(uploaded.stderr or "Capture helper upload failed")
                launch_path = remote + ".py"
            else:
                launch_path = str(launcher)
            result = _run(runner, f"{py} {shlex.quote(launch_path)}", timeout=20,
                          retry_transport_errors=not project)
        if result.returncode:
            raise RuntimeError(result.stderr or result.stdout or "Desktop capture failed")
        if window_id:
            after = (input_targets(runner, user, pid=expected_pid, display=display, profile=profile)
                     if expected_pid is not None else list_windows(runner, user, display, profile))
            if [w for w in after if w.get('window_id')==window_id and w.get('mapped')] != matches:
                raise RuntimeError('Window changed during screenshot capture')
        output.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="vb-screen-") as folder:
            local = Path(folder) / "screen.png"
            if runner:
                result = runner.download(remote, local, timeout=20)
                if result.returncode:
                    raise RuntimeError(result.stderr or "Screenshot download failed")
            else:
                shutil.copyfile(remote, local)
            with local.open("rb") as source:
                if source.read(8) != b"\x89PNG\r\n\x1a\n":
                    raise RuntimeError("Screenshot is not a PNG")
                source.seek(0)
                with output.open("xb") as destination:
                    shutil.copyfileobj(source, destination)
        return {"status": "success", "output": str(output), "transport": "x11-ssh",
                "skill_executed": False, "window_id": window_id,
                "capture_scope": "visible-rectangle" if window_id else "desktop",
                "client_area": client_area, "may_include_overlapping_windows": True}
    finally:
        _run(runner, f"rm -f -- {shlex.quote(remote)} {shlex.quote(remote + '.py')}", timeout=10)


def find_dialogs(
    runner: SSHRunner | None,
    user: str,
    display: str | None = None,
    profile: str | None = None,
) -> list[dict[str, Any]]:
    """Find blocking dialog windows on the X11 display.

    Returns list of dicts: [{"window_id", "title", "x", "y", "w", "h"}, ...]
    """
    load_vb_env()
    script = _ensure_helper(runner, user, profile)
    py = _detect_remote_python(runner)
    resolved = _get_display(display, profile)
    cmd = f"{py} {script}"
    if resolved:
        cmd += f" {resolved}"
    result = _run(runner, cmd, timeout=15)
    return _parse_result(result)


def list_windows(
    runner: SSHRunner | None,
    user: str,
    display: str | None = None,
    profile: str | None = None,
    top_level: bool = False,
) -> list[dict[str, Any]]:
    """Enumerate Virtuoso-related X11 windows without dismissing anything."""
    load_vb_env()
    script = _ensure_helper(runner, user, profile)
    py = _detect_remote_python(runner)
    resolved = _get_display(display, profile)
    cmd = f"{py} {script} --list-windows --json"
    if top_level:
        cmd += " --top-level"
    if resolved:
        cmd += f" {resolved}"
    result = _run(runner, cmd, timeout=15)
    return _parse_result(result)


def inspect_dialogs(
    runner: SSHRunner | None, user: str, *, pid: int,
    display: str | None = None, ciw_window: str | None = None,
    profile: str | None = None, timeout: float = 15,
) -> dict[str, Any]:
    """Read-only inspection of one CIW process, without broad DISPLAY discovery."""
    import math

    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        raise ValueError("pid must be a positive integer")
    if isinstance(timeout, bool) or not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("timeout must be positive and finite")
    deadline = time.monotonic() + timeout

    def remaining() -> float:
        value = deadline - time.monotonic()
        if value <= 0:
            raise TimeoutError("X11 inspection budget exhausted")
        return value

    if runner is None:
        script = str(_HELPER_SCRIPT)
        py = _detect_remote_python(None, timeout=remaining())
    else:
        # A content-addressed helper cannot be overwritten by another installed
        # Bridge version sharing the same profile scratch directory.
        digest = hashlib.sha256(_HELPER_SCRIPT.read_bytes()).hexdigest()[:16]
        key = (user, profile, digest)
        cached = getattr(runner, "_vb_dialog_helper", None)
        if cached is not None and cached[0] == key:
            script, py = cached[1:]
        else:
            root = default_virtuoso_bridge_dir(user, "x11", resolve_client_id(profile))
            script = f"{root}/dialog_inspect_{digest}.py"
            made = runner.run_command(f"mkdir -p {shlex.quote(root)}", timeout=remaining())
            if made.returncode != 0:
                raise RuntimeError(made.stderr or "cannot prepare X11 helper directory")
            uploaded = runner.upload(_HELPER_SCRIPT, script, timeout=remaining())
            if uploaded.returncode != 0:
                raise RuntimeError(uploaded.stderr or "cannot upload X11 inspection helper")
            py = _detect_remote_python(runner, timeout=remaining())
            runner._vb_dialog_helper = (key, script, py)
    cmd = f"{shlex.quote(py)} {shlex.quote(script)} --inspect-dialogs --pid {pid}"
    if ciw_window is not None:
        cmd += f" --ciw-window {shlex.quote(ciw_window)}"
    if display is not None:
        cmd += f" {shlex.quote(display)}"
    execution_budget = remaining()
    cmd += f" --timeout {execution_budget}"
    result = _run(runner, cmd, timeout=execution_budget)
    items = _parse_result(result)
    reports = [item for item in items if isinstance(item, dict) and "status" in item]
    if getattr(result, "returncode", 0) not in (0, 1) or len(items) != 1 or len(reports) != 1:
        return {
            "status": "indeterminate",
            "target": {"pid": pid, "display": display, "ciw_window": ciw_window},
            "dialogs": [],
            "diagnostics": ["X11 helper failed or returned an invalid inspection: " + str(items)],
        }
    return reports[0]


def dismiss_window(
    runner: SSHRunner | None,
    user: str,
    window_id: str,
    *,
    action: str = "enter",
    display: str | None = None,
    profile: str | None = None,
) -> list[dict[str, Any]]:
    """Dismiss an explicit X11 window id with a requested key action."""
    load_vb_env()
    if daemon_auth.project_profile(profile):
        raise ValueError("Project requires PID-bound window-input. Launch only with ./start.sh.")
    script = _ensure_helper(runner, user, profile)
    py = _detect_remote_python(runner)
    resolved = _get_display(display, profile)
    cmd = (
        f"{py} {script} --dismiss-window {shlex.quote(window_id)} "
        f"--action {shlex.quote(action)}"
    )
    if resolved:
        cmd += f" {shlex.quote(resolved)}"
    result = _run(runner, cmd, timeout=15)
    return _parse_result(result)


def window_input(
    runner: SSHRunner | None,
    user: str,
    window_id: str,
    *,
    expect_title: str,
    action: str,
    x: int | None = None,
    y: int | None = None,
    text: str | None = None,
    key: str | None = None,
    button: int = 1,
    to_x: int | None = None,
    to_y: int | None = None,
    allow_live: bool = False,
    dry_run: bool = False,
    settle_ms: int = 50,
    hold_ms: int = 0,
    drag_duration_ms: int = 0,
    drag_steps: int = 1,
    postcondition: str = "none",
    post_expect_title: str | None = None,
    display: str | None = None,
    profile: str | None = None,
    **input_options: Any,
) -> list[dict[str, Any]]:
    """Send explicitly opted-in pointer or keyboard input to a child window.

    The remote helper repeats discovery and reads the target's current mapped
    geometry immediately before sending any XTest event.  Keeping the
    confirmation arguments in the command also makes direct helper use obey
    the same safety contract as the public CLI.
    """
    if not allow_live and not dry_run:
        return [{"error": "--allow-live is required", "sent": False, "completion": "not-sent",
                 "verified": False, "retry_safe": False}]
    audit_context = input_options.pop('audit_context', None)
    request = dict(window_id=window_id, expect_title=expect_title, action=action,
                   x=x, y=y, text=text, key=key, button=button, to_x=to_x, to_y=to_y,
                   settle_ms=settle_ms, hold_ms=hold_ms, drag_duration_ms=drag_duration_ms,
                   drag_steps=drag_steps, postcondition=postcondition, post_expect_title=post_expect_title)
    request.update(input_options)
    request = {k: v for k, v in request.items() if v is not None}
    try:
        import runpy
        runpy.run_path(str(_HELPER_SCRIPT))['validate_window_input_request'](request)
        load_vb_env()
        resolved = _get_display(display, profile)
        py = _detect_remote_python(runner)
        if daemon_auth.project_profile(profile):
            resolved = _project_input_identity(runner, profile, request.get("expected_pid"), resolved, py)
        script = _ensure_helper(runner, user, profile)
    except Exception as exc:
        result=dict(error=str(exc), stage='before-helper-dispatch', sent=False,
                    events_sent=0, completion='not-sent', retry_safe=False, verified=False,
                    helper_sha256=None)
        if audit_context is not None:
            result.update(context=audit_context,operation_id=audit_context['operation_id'],
                          parameters_sha256=audit_context['parameters_sha256'])
        return [result]
    import base64
    encoded_title = base64.b64encode(expect_title.encode("utf-8")).decode("ascii")
    cmd = (
        f"{py} {shlex.quote(script)} --window-input {shlex.quote(window_id)} "
        f"--expect-title-base64 {shlex.quote(encoded_title)} "
        f"--action {shlex.quote(action)} "
        f"--button {int(button)} --settle-ms {int(settle_ms)} "
        f"--hold-ms {int(hold_ms)} --drag-duration-ms {int(drag_duration_ms)} "
        f"--drag-steps {int(drag_steps)} --postcondition {shlex.quote(postcondition)}"
    )
    if x is not None:
        cmd += f" --x {int(x)}"
    if y is not None:
        cmd += f" --y {int(y)}"
    if text is not None:
        import base64
        encoded = base64.b64encode(text.encode("utf-8")).decode("ascii")
        cmd += f" --text-base64 {shlex.quote(encoded)}"
    if key is not None:
        cmd += f" --key {shlex.quote(key)}"
    if allow_live:
        cmd += " --allow-live"
    if dry_run:
        cmd += " --dry-run"
    if to_x is not None:
        cmd += f" --to-x {int(to_x)}"
    if to_y is not None:
        cmd += f" --to-y {int(to_y)}"
    if post_expect_title is not None:
        encoded_post_title = base64.b64encode(post_expect_title.encode("utf-8")).decode("ascii")
        cmd += f" --post-expect-title-base64 {shlex.quote(encoded_post_title)}"
    if input_options:
        import base64
        encoded = base64.b64encode(json.dumps(input_options, allow_nan=False).encode("utf-8")).decode("ascii")
        cmd += f" --input-options-base64 {shlex.quote(encoded)}"
    if resolved:
        cmd += f" {shlex.quote(resolved)}"
    if audit_context is not None:
        payload = dict(context=audit_context, request=request, dry_run=dry_run)
        encoded = base64.b64encode(json.dumps(payload).encode('utf-8')).decode('ascii')
        cmd = f"{py} {shlex.quote(script)} --audited-input-base64 {shlex.quote(encoded)}"
    try:
        wire = _run(runner, cmd, timeout=90, retry_transport_errors=False)
        results = _parse_result(wire)
        transport = dict(returncode=wire.returncode,stdout=wire.stdout,stderr=wire.stderr)
    except Exception as exc:
        results = [{"error": "input transport failed: %s" % exc}]
        transport = dict(returncode=None,exception=str(exc),stdout=None,stderr=None)
    if len(results) != 1 or not isinstance(results[0], dict):
        results = [{"error": "input helper returned no unambiguous receipt"}]
    for result in results:
        result['helper_receipt'] = dict(result)
        result['transport'] = transport
        if transport['returncode'] != 0:
            result.update(completion='unknown',sent=None,events_sent=None,verified=False,
                          stage='transport-uncertain',error='Input transport failed; inspect preserved helper receipt and exact ledger')
        if audit_context is not None:
            result.setdefault('context',audit_context)
            result.setdefault('operation_id',audit_context['operation_id'])
            result.setdefault('parameters_sha256',audit_context['parameters_sha256'])
            result.setdefault('helper_sha256',None)
            result.setdefault('sent',None)
            result.setdefault('events_sent',None)
            result.setdefault('stage','helper-dispatch-attempted')
        result["retry_safe"] = False
        if "error" in result:
            result["verified"] = False
        if "error" in result and "completion" not in result:
            result["completion"] = "unknown"
    return results


def input_targets(runner, user, *, pid: int, display=None, profile=None):
    """Inspect process-owned mapped windows, including transient popups."""
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        raise ValueError("pid must be a positive integer")
    script = _ensure_helper(runner, user, profile)
    py = _detect_remote_python(runner)
    cmd = f"{py} {shlex.quote(script)} --input-targets --pid {pid}"
    resolved = _get_display(display, profile)
    if daemon_auth.project_profile(profile):
        resolved = _checked_display(runner, py, _project_process_check(runner, profile, pid, resolved))
    if resolved:
        cmd += f" {shlex.quote(resolved)}"
    items = _parse_result(_run(runner, cmd, timeout=20))
    if len(items) != 1 or not isinstance(items[0], dict) or "windows" not in items[0]:
        raise RuntimeError(f"Cannot inspect input targets: {items}")
    return items[0]["windows"]


def wait_for_window(runner, user, *, pid: int, expect_title: str, timeout=10,
                    window_id=None, expected_parent=None, display=None, profile=None):
    """Wait read-only for exactly one process-owned window with an exact title."""
    import math
    if not expect_title or not math.isfinite(timeout) or not 0 <= timeout <= 60:
        raise ValueError("exact title and a finite timeout from 0 to 60 seconds are required")
    parent = hex(int(str(expected_parent), 0)) if expected_parent is not None else None
    target = hex(int(str(window_id), 0)) if window_id is not None else None
    deadline = time.monotonic() + timeout
    while True:
        matches = [w for w in input_targets(runner, user, pid=pid, display=display, profile=profile)
                   if w.get("title") == expect_title
                   and (target is None or w["window_id"] == target)
                   and (parent is None or w.get("transient_for") == parent)]
        if len(matches) > 1:
            raise ValueError("Ambiguous windows; specify window_id or expected_parent")
        if matches:
            return matches[0]
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("No matching mapped window before timeout")
        time.sleep(min(0.2, remaining))


def wait_and_input(runner, user, *, pid, expect_title, timeout=10, window_id=None,
                   expected_parent=None, display=None, profile=None, **options):
    """Wait for a unique target, dispatch once, then check the requested postcondition."""
    target = wait_for_window(runner, user, pid=pid, expect_title=expect_title,
                             timeout=timeout, window_id=window_id, expected_parent=expected_parent,
                             display=display, profile=profile)
    return window_input(runner, user, target["window_id"], expect_title=expect_title,
                        expected_pid=pid, expected_parent=expected_parent,
                        display=display, profile=profile, **options)


def dismiss_dialogs(
    runner: SSHRunner | None,
    user: str,
    display: str | None = None,
    profile: str | None = None,
    *,
    allow_legacy_bulk: bool = False,
) -> list[dict[str, Any]]:
    """Find and dismiss all blocking dialog windows.

    Returns list of result dicts (found dialogs + dismissal results).
    """
    load_vb_env()
    if daemon_auth.project_profile(profile):
        raise ValueError("Project requires PID-bound window-input. Launch only with ./start.sh.")
    if not allow_legacy_bulk:
        return [{"error": "Bulk dialog dismissal is disabled. Inspect one CIW and use an explicit window/action; legacy bulk requires allow_legacy_bulk=True."}]
    load_vb_env()
    script = _ensure_helper(runner, user, profile)
    py = _detect_remote_python(runner)
    resolved = _get_display(display, profile)
    env_prefix = ""
    for key in ("VB_SAVE_DIALOG_POLICY", "VB_SAVE_DIALOG_CONTEXT"):
        val = os.getenv(key)
        if val is not None and val != "":
            env_prefix += f"{key}={shlex.quote(val)} "

    cmd = f"{env_prefix}{py} {script} --dismiss"
    if resolved:
        cmd += f" {resolved}"
    result = _run(runner, cmd, timeout=15)
    return _parse_result(result)


def _parse_result(result) -> list[dict[str, Any]]:
    """Parse helper output and surface command failures as structured errors."""
    parsed = _parse_output(result.stdout)
    if parsed:
        return parsed

    returncode = getattr(result, "returncode", 0)
    stderr = (getattr(result, "stderr", "") or "").strip()
    if returncode:
        return [{
            "error": stderr or f"x11 helper command failed with return code {returncode}",
            "returncode": returncode,
        }]
    if stderr:
        return [{"error": stderr}]
    return []


def _parse_output(stdout: str) -> list[dict[str, Any]]:
    """Parse JSON-lines output from the helper script."""
    results = []
    for line in (stdout or "").strip().splitlines():
        line = line.strip()
        if line:
            try:
                results.append(json.loads(line))
            except (json.JSONDecodeError, ValueError):
                logger.debug("Non-JSON line from helper: %s", line)
    return results


def bootstrap_ciw(
    runner: SSHRunner | None,
    user: str,
    window_id: str,
    setup_path: str,
    *,
    display: str | None = None,
    profile: str | None = None,
) -> list[dict[str, Any]]:
    """Load the generated setup file in one explicit, verified CIW window."""
    load_vb_env()
    if daemon_auth.project_profile(profile):
        raise ValueError("Project requires PID-bound window-input. Launch only with ./start.sh.")
    script = _ensure_helper(runner, user, profile)
    py = _detect_remote_python(runner)
    resolved = _get_display(display, profile)
    cmd = (
        f"{py} {script} --bootstrap-window {shlex.quote(window_id)} "
        f"--setup-path {shlex.quote(setup_path)}"
    )
    if resolved:
        cmd += f" {resolved}"
    result = _run(runner, cmd, timeout=20)
    parsed = _parse_result(result)
    selected = [
        item for item in parsed
        if window_id in (
            item.get("requested_window_id"),
            item.get("window_id"),
            item.get("bootstrapped"),
        )
    ]
    # Auto-detection may probe stale or inaccessible DISPLAY values before it
    # reaches the selected CIW.  Keep those diagnostics, but never let them
    # mask the result for the window the caller explicitly requested.
    selected_success = [item for item in selected if "error" not in item]
    selected_error = [item for item in selected if "error" in item]
    remainder = [item for item in parsed if item not in selected]
    return selected_success + selected_error + remainder
