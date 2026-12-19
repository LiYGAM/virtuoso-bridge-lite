"""CLI entry points for virtuoso-bridge."""

from __future__ import annotations

import argparse
import concurrent.futures
import contextlib
import hashlib
import io
import json
import math
import os
import re
import shlex
import sys
import time
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path

from virtuoso_bridge.env import (
    default_user_env_path,
    is_parent_directory_env,
    load_vb_env,
    mark_env_reported,
    set_runtime_env_file,
)
from virtuoso_bridge.cadence_env import CadenceEnvironment
from virtuoso_bridge.models import OperationClass
from virtuoso_bridge.transport.remote_roles import remote_host_roles_from_os
from virtuoso_bridge.transport.ssh import (
    SSHRunner,
    remote_ssh_env_from_os,
    ssh_backend_env_from_os,
    ssh_proxy_url_from_os,
)


def _env_template_path() -> Path:
    return Path(__file__).with_name("resources") / ".env_template"


def _parse_user_host(s: str) -> tuple[str | None, str]:
    """Split ``user@host`` or ``host`` into ``(user, host)``."""
    if "@" in s:
        user, _, host = s.partition("@")
        return (user or None), host
    return None, s


def _generate_env_template(
    remote_user: str | None = None,
    remote_host: str | None = None,
    jump_user: str | None = None,
    jump_host: str | None = None,
) -> str:
    import getpass
    from virtuoso_bridge.virtuoso.basic.bridge import _default_remote_port

    # Keep a deterministic local-forward default, independent of the
    # OS-assigned daemon port. Use the remote user when supplied.
    port_user = remote_user
    if not port_user:
        try:
            port_user = getpass.getuser()
        except Exception:
            port_user = ""
    remote_port = _default_remote_port(port_user)
    local_port = remote_port + 1
    text = _env_template_path().read_text(encoding="utf-8").format(local_port=local_port)

    def _sub_line(pattern: str, replacement: str) -> str:
        return re.sub(
            pattern, lambda _m: replacement, text, count=1, flags=re.MULTILINE
        )

    if remote_host:
        text = _sub_line(r"^VB_REMOTE_HOST=$", f"VB_REMOTE_HOST={remote_host}")
    if remote_user:
        text = _sub_line(r"^VB_REMOTE_USER=$", f"VB_REMOTE_USER={remote_user}")
    if jump_host:
        text = _sub_line(r"^# VB_JUMP_HOST=$", f"VB_JUMP_HOST={jump_host}")
    if jump_user:
        text = _sub_line(r"^# VB_JUMP_USER=$", f"VB_JUMP_USER={jump_user}")
    return text


_PRINTED_ENV_PATH: Path | None = None


def _load_cli_env() -> Path | None:
    global _PRINTED_ENV_PATH
    env_path = load_vb_env(report_parent=False)
    if env_path is not None and env_path != _PRINTED_ENV_PATH:
        suffix = " (from a parent directory; --env FILE pins another)" if is_parent_directory_env(env_path) else ""
        print(f"using .env: {env_path}{suffix}", file=sys.stderr)
        _PRINTED_ENV_PATH = env_path
        mark_env_reported(env_path)
    return env_path


def cli_profile(*, action: str, profile: str | None = None, json_output: bool = False) -> int:
    """Inspect or edit profile bindings."""
    from virtuoso_bridge.profile import (
        bind_venv_profile,
        clear_venv_profile,
        read_venv_profile,
        resolve_profile_info,
    )

    if action == "list":
        import json
        from virtuoso_bridge.profile_inventory import list_profiles

        try:
            rows = list_profiles()
        except (OSError, ValueError) as exc:
            print(json.dumps({"error": str(exc)}) if json_output else f"profile list failed: {exc}")
            return 1
        if json_output:
            print(json.dumps(rows, ensure_ascii=False, indent=2))
        else:
            for row in rows:
                print(f"{row['profile'] or '(default)'}: {row['host']}:{row['port']} "
                      f"process={row['process']} version={row['process_version']} "
                      f"variant={row['process_variant']} resolved={row['resolved']}")
                for error in row["errors"]:
                    print(f"  {error}")
        return 0 if all(row["resolved"] for row in rows) else 1

    if action == "bind":
        if profile is None:
            print("profile bind requires a profile name")
            return 2
        try:
            path = bind_venv_profile(profile)
        except Exception as exc:
            print(f"profile bind failed: {exc}")
            return 1
        print(f"Bound current virtualenv to profile {profile!r}")
        print(f"  {path}")
        return 0

    if action == "clear":
        try:
            path = clear_venv_profile()
        except Exception as exc:
            print(f"profile clear failed: {exc}")
            return 1
        print("Cleared current virtualenv profile binding")
        print(f"  {path}")
        return 0

    info = resolve_profile_info()
    venv_path, venv_profile = read_venv_profile()
    print(f"resolved profile : {info.profile or '(default)'}")
    print(f"source           : {info.source}")
    if info.path:
        print(f"source path      : {info.path}")
    print(f"venv binding     : {venv_profile or '(none)'}")
    print(f"venv path        : {venv_path or '(no active virtualenv)'}")
    return 0


def _fmt(seconds: float) -> str:
    return f"{seconds:.3f}s"


# -- init -------------------------------------------------------------------

def cli_init(
    remote: str | None = None,
    jump: str | None = None,
    force: bool = False,
) -> int:
    remote_user = remote_host = None
    if remote:
        remote_user, remote_host = _parse_user_host(remote)
    jump_user = jump_host = None
    if jump:
        jump_user, jump_host = _parse_user_host(jump)

    env_path = default_user_env_path()
    env_path.parent.mkdir(parents=True, exist_ok=True)
    existed = env_path.exists()
    if existed and not force:
        print(f".env already exists at {env_path}")
        if remote or jump:
            print("  (arguments ignored; pass --force to overwrite)")
    else:
        content = _generate_env_template(
            remote_user=remote_user,
            remote_host=remote_host,
            jump_user=jump_user,
            jump_host=jump_host,
        )
        env_path.write_text(content, encoding="utf-8")
        print(f".env {'overwritten' if existed else 'created'} at {env_path}")

    if remote_host and not (existed and not force):
        print("\nNext: run `virtuoso-bridge start`")
    else:
        print("\nNext: edit .env, set VB_REMOTE_HOST, then run: virtuoso-bridge start")
    return 0


# -- start ------------------------------------------------------------------

def _format_ssh_failure(ssh_env) -> None:
    """Print a user-friendly hint after ``warm`` fails for SSH-shaped reasons."""
    print(f"SSH to {ssh_env.remote_host} failed.")
    print("  Check VB_DAEMON_HOST (or legacy VB_REMOTE_HOST) and VB_REMOTE_USER in your .env file.")
    if ssh_env.jump_host:
        jump_user = ssh_env.jump_user or ssh_env.remote_user
        print(
            f"  Verify: ssh -J {jump_user}@{ssh_env.jump_host} "
            f"{ssh_env.remote_user}@{ssh_env.remote_host}"
        )
    else:
        print(f"  Verify: ssh {ssh_env.remote_user}@{ssh_env.remote_host}")
    print("  For a local VM, use the VM's IP (run `ip addr` inside the VM).")


def _print_start_load_line(state: dict | None) -> None:
    """Print the CIW command that loads the deployed bridge setup."""
    setup_path = (state or {}).get("setup_path")
    if setup_path:
        print(f"  Load in Virtuoso CIW: load(\"{setup_path}\")")


def _print_replaced_setup_warning(ssh) -> None:
    """Warn when start rewrote a setup file that another port was using."""
    old_port = getattr(ssh, "replaced_setup_port", None)
    if old_port is None:
        return
    if getattr(ssh, "_discover_instances", False):
        print(f"  [warning] Replaced a setup for port {old_port}; {ssh.setup_path} now uses "
              "an OS-assigned port. The generated bootstrap is shared by this account.")
        return
    print(
        f"  [warning] This replaced {ssh.setup_path}, which started the daemon on port "
        f"{old_port}; anything that loads it, such as .cdsinit, now uses port {ssh.remote_port}. "
        "Give each configuration its own profile (-p) or VB_CLIENT_ID to keep both."
    )


def _start_one_profile(profile: str | None, selected_port: int | None = None, *, _deadline: float | None = None, replace_setup: bool = False) -> int:
    """Start tunnel for a single profile (thread-safe, uses explicit profile)."""
    suffix = f"_{profile}" if profile else ""
    roles = remote_host_roles_from_os(profile, load=False)
    remote_host = roles.daemon_host or ""
    if not remote_host:
        print(
            f"No daemon host is set (VB_DAEMON_HOST{suffix} or VB_REMOTE_HOST{suffix}). "
            "Use --env FILE, create ./.env, or run `virtuoso-bridge init` to create ~/.virtuoso-bridge/.env."
        )
        return 1

    from virtuoso_bridge.transport.tunnel import SSHClient, _is_localhost

    is_local = _is_localhost(remote_host)
    from virtuoso_bridge.daemon_auth import project_profile

    project = project_profile(profile)
    if (selected_port is None and not replace_setup and os.getenv(f"VB_AUTO_SESSIONS{suffix}") != "1"
            and SSHClient.is_running(profile)):
        profile_matcher = getattr(
            SSHClient,
            "staged_profile_config_matches_current",
            None,
        )
        if profile_matcher is not None:
            try:
                profile_matches = bool(profile_matcher(profile))
            except Exception:
                profile_matches = False
            if not profile_matches:
                if project:
                    print("Refusing to reuse a mismatched project endpoint.")
                    _project_hint(profile)
                    return 1
                print(
                    "[warning] Refusing to reuse the running Bridge endpoint: "
                    "the saved host/user/port identity does not match the current "
                    "profile. Stop the old profile tunnel before starting the "
                    "changed profile."
                )
                return 1
        # A running tunnel is reusable, but the packaged resources or profile
        # inputs may have changed since the last stage.  Refresh immutable
        # files/setup in place and leave CIW/daemon state untouched; only the
        # explicit ``restart`` command may activate the new setup.
        matches = True
        matcher = getattr(SSHClient, "staged_resources_match_current", None)
        if matcher is not None:
            try:
                matches = bool(matcher(profile))
            except Exception:
                matches = False
        if matches and project:
            matches, reason = SSHClient.verify_staged_files(profile, SSHClient.read_state(profile) or {})
            if not matches and not reason.startswith("missing "):
                print(f"Project deployment check failed: {reason}")
                _project_hint(profile)
                return 1
        if matches and project:
            _state_or_local_daemon_token(SSHClient.read_state(profile), profile)
            print("Project tunnel and staged files verified. CIW readiness not tested.")
            return 0
        if matches:
            msg = "Bridge already running." if is_local else "Tunnel already running."
            print(msg)
            return 0
        label = f" [{profile}]" if profile else ""
        print(
            f"Tunnel already running{label}; packaged resources/profile changed. "
            "Refreshing staged setup without restarting the daemon..."
        )
        ssh = SSHClient.from_env(
            keep_remote_files=True,
            profile=profile,
            allow_remote_bind=_CLI_ALLOW_REMOTE_BIND[0],
        )
        try:
            if _deadline is None:
                ssh.warm()
            else:
                ssh.warm(
                    timeout=_restart_remaining(_deadline, "resource staging")
                )
            if project:
                _project_hint(profile)
                return 0
            print(
                "Running daemon is unchanged; explicit `virtuoso-bridge restart` "
                "is required to activate the staged update."
            )
            return 0
        except Exception as exc:
            if is_local:
                print(f"Local bridge setup refresh failed: {exc}")
            else:
                _format_ssh_failure(remote_ssh_env_from_os(profile))
                print(f"  Details: {str(exc).splitlines()[0] if str(exc) else exc}")
            return 1
        finally:
            ssh.close()

    label = f" [{profile}]" if profile else ""
    if is_local:
        print(f"Setting up local bridge{label}...")
    else:
        print(f"Starting tunnel{label}...")
    ssh = SSHClient.from_env(
        keep_remote_files=True,
        profile=profile,
        selected_port=selected_port,
        allow_remote_bind=_CLI_ALLOW_REMOTE_BIND[0],
    )
    if replace_setup:
        ssh.allow_setup_replacement()
    try:
        started = time.monotonic()
        try:
            # No separate SSH precheck — ``warm()`` already performs the
            # real handshake we need.  Probing first doubled the handshake
            # count and, on jump-host setups where cold banner exchange
            # easily exceeds 5 s, made the precheck false-negative while
            # the actual tunnel would have succeeded.
            if _deadline is None:
                ssh.warm()
            else:
                ssh.warm(
                    timeout=_restart_remaining(_deadline, "resource staging")
                )
        except Exception as exc:
            from virtuoso_bridge.instance_discovery import InstanceConnectionError, InstanceSelectionError
            from virtuoso_bridge.transport.tunnel import RetainedTunnelStateError
            if isinstance(exc, (InstanceSelectionError, InstanceConnectionError)):
                print(str(exc))
                return 1
            if isinstance(exc, RetainedTunnelStateError):
                # A local state file, not SSH: say so instead of blaming the host.
                print(str(exc))
                print("  Inspect it with `virtuoso-bridge status --inspect-state`"
                      f"{' -p ' + profile if profile else ''}; a profile (-p NAME) keeps separate state.")
                return 1
            if not is_local:
                _format_ssh_failure(remote_ssh_env_from_os(profile))
                msg = str(exc).strip()
                if msg:
                    print(f"  Details: {msg.splitlines()[0]}")
            else:
                print(f"Local bridge setup failed: {exc}")
            return 1
        elapsed = time.monotonic() - started
        print(f"tunnel.warm = {_fmt(elapsed)}")
        if getattr(ssh, "daemon_compatibility", None):
            print(ssh.daemon_compatibility)
        record = getattr(ssh, "instance_record", None)
        if isinstance(record, dict):
            print("Connected to Virtuoso: port={port} pid={pid} working_dir={work_dir!r}".format(**record))
        if not is_local and elapsed >= 10:
            print(
                "  [hint] Slow setup includes deployment as well as SSH. If plain SSH "
                "also stalls before authentication, ask the server administrator to check "
                "reverse DNS, /etc/hosts and sshd UseDNS (common on local VM networks)."
            )

        if is_local:
            _print_start_load_line(SSHClient.read_state(profile))
            _print_replaced_setup_warning(ssh)
            return 0

        if not (_wait_for_tunnel_running(profile) if _deadline is None else
                _wait_for_tunnel_running(profile, timeout=min(5.0, _restart_remaining(_deadline, "tunnel settle")))):
            print("[warning] Tunnel process exited shortly after start.")
            print("For foreground SSH diagnosis (stop it before retrying `start`):")
            ssh_env = remote_ssh_env_from_os(profile)
            local_port = ssh.port
            remote_port = ssh.remote_port
            manual_cmd = (
                "ssh -o BatchMode=yes -o ExitOnForwardFailure=yes -N "
                f"-L {local_port}:127.0.0.1:{remote_port}"
            )
            if ssh_env.jump_host:
                jump = f"{ssh_env.jump_user or ssh_env.remote_user}@{ssh_env.jump_host}" if (ssh_env.jump_user or ssh_env.remote_user) else ssh_env.jump_host
                manual_cmd += f" -J {jump}"
            target = f"{ssh_env.remote_user}@{ssh_env.remote_host}" if ssh_env.remote_user else ssh_env.remote_host
            manual_cmd += f" {target}"
            print(f"  {manual_cmd}")
            return 1

        _print_start_load_line(SSHClient.read_state(profile))
        _print_replaced_setup_warning(ssh)
        return 0
    finally:
        ssh.close()


def _wait_for_tunnel_running(profile: str | None, timeout: float = 5.0) -> bool:
    """Allow a freshly detached SSH listener time to become observable."""
    from virtuoso_bridge.transport.tunnel import SSHClient

    deadline = time.monotonic() + max(timeout, 0.0)
    while True:
        if SSHClient.is_running(profile):
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.25)


def _start_one() -> int:
    """Start tunnel for the current profile (read from _CLI_PROFILE)."""
    return _start_one_profile(_get_cli_profile())


def cli_start(selected_port: int | None = None, *, replace_setup: bool = False) -> int:
    _load_cli_env()
    profile = _get_cli_profile()
    if profile is None:
        profiles = _discover_profiles()
        if len(profiles) > 1:
            if selected_port is not None:
                print("Select a profile with -p when using --port with multiple profiles.")
                return 1
            with concurrent.futures.ThreadPoolExecutor(max_workers=len(profiles)) as ex:
                results = list(ex.map(lambda p: _start_one_profile(p, replace_setup=replace_setup), profiles))
            if any(results):
                return 1
            return cli_status()
    return _start_one_profile(profile, selected_port, replace_setup=replace_setup)


# -- stop -------------------------------------------------------------------

def cli_connect(*, timeout: float = 15.0) -> int:
    """Connect to an already prepared profile; never deploy or activate it."""
    _load_cli_env()
    from virtuoso_bridge.transport.tunnel import SSHClient
    client = SSHClient.from_env(keep_remote_files=True, profile=_get_cli_profile(), create_auth_token=False)
    try:
        print(json.dumps(client.connect(timeout=_positive_finite_timeout(timeout))))
        return 0
    finally:
        client.close()


def _stop_one() -> int:
    """Stop tunnel for the current profile."""
    profile = _get_cli_profile()
    from virtuoso_bridge.transport.tunnel import SSHClient, resolve_auth_token

    label = f" [{profile}]" if profile else ""
    from virtuoso_bridge.daemon_auth import project_profile
    if not project_profile(profile) and not SSHClient.is_running(profile):
        retained = SSHClient.inspect_states(profile)
        errors = [item for item in retained if item.get("error")]
        if errors:
            print("Cannot establish tunnel state; inspect these retained files:")
            for item in errors:
                print(f"  {item['path']!r}: {item['error']}")
            print("Use status --inspect-state and the connection guide's legacy tunnel recovery procedure.")
            return 1
        targets = SSHClient.running_targets()
        if targets:
            print("No managed tunnel matches this selection. Other tunnels are retained:")
            for other_profile, target in targets:
                print(f"  profile={other_profile!r} target={target!r}")
            print("Use the original --env/profile with stop --port PORT to target a retained tunnel.")
            return 1
        print(f"No tunnel running{label}.")
        return 0

    ssh = SSHClient.from_env(keep_remote_files=True, profile=profile)
    try:
        ssh.stop()
        print(f"Tunnel stopped{label}.")
        return 0
    except RuntimeError as exc:
        print(f"Tunnel stop refused{label}: {exc}", file=sys.stderr)
        return 1
    finally:
        ssh.close()


def cli_stop(selected_port: int | None = None) -> int:
    _load_cli_env()
    if _get_cli_profile() is None:
        from virtuoso_bridge.daemon_auth import PROJECT_PORTS
        if any((p or "").lower() in PROJECT_PORTS for p in _discover_profiles()):
            print("Specify one profile with -p before stopping a project forward.", file=sys.stderr)
            return 1
    if selected_port is not None:
        from virtuoso_bridge.transport.tunnel import SSHClient
        profile = _get_cli_profile()
        if profile is None and len(_discover_profiles()) > 1:
            print("Select a profile with -p when using --port with multiple profiles.")
            return 1
        ssh = SSHClient.from_env(keep_remote_files=True, profile=profile,
                                 selected_port=selected_port, read_selection=False)
        try:
            state = SSHClient.read_state(profile, target=ssh.target)
            if not SSHClient._state_is_live(state):
                print(f"No live managed tunnel for exact target {ssh.target!r}.")
                print("Use status --inspect-state with the original --env/profile to inspect retained or unsafe legacy files.")
                return 1
            ssh.stop()  # exact saved endpoint, no discovery or SKILL
            print(f"Tunnel stopped for {ssh.target!r}.")
            return 0
        finally:
            ssh.close()
    return _for_each_profile(_stop_one)


# -- restart ----------------------------------------------------------------

_RESTART_ACTIVE_STATES = frozenset(
    {"queued", "running", "timed_out_pending", "late_waiting_operator"}
)
_RESTART_TERMINAL_STATES = frozenset(
    {
        "expired_before_dispatch",
        "succeeded",
        "failed",
        "succeeded_after_timeout",
        "failed_after_timeout",
        "response_too_large",
        "failed_internal",
        "orphaned_unknown_after_daemon_restart",
        "orphaned_unknown_response_drain_timeout",
        "orphaned_unknown_response_stream_closed",
    }
)


def _restart_busy_reason(ledger: dict[str, object]) -> str | None:
    exclusive_raw = ledger.get("exclusive_request_id")
    exclusive_generation = ledger.get("exclusive_request_generation")
    if exclusive_raw is not None and not isinstance(exclusive_raw, str):
        return "malformed exclusive request id"
    exclusive_request_id = str(exclusive_raw or "").strip()
    if exclusive_generation is not None and not isinstance(exclusive_generation, str):
        return "malformed exclusive request generation"
    if exclusive_request_id:
        return f"exclusive request {exclusive_request_id}"
    if exclusive_generation:
        return "orphaned exclusive request generation"
    active_raw = ledger.get("active_request_id")
    if active_raw is not None and not isinstance(active_raw, str):
        return "malformed active request id"
    active_request_id = str(active_raw or "").strip()
    if active_request_id:
        return f"active request {active_request_id}"
    queue_depth_raw = ledger.get("queue_depth", 0)
    if isinstance(queue_depth_raw, bool):
        return "malformed queue depth"
    try:
        queue_depth = int(queue_depth_raw or 0)
    except (TypeError, ValueError):
        return "malformed queue depth"
    if queue_depth < 0:
        return "malformed queue depth"
    if queue_depth > 0:
        return f"queue depth is {queue_depth}"
    requests = ledger.get("requests", [])
    if not isinstance(requests, list):
        return "malformed request ledger"
    for request in requests:
        if not isinstance(request, dict):
            return "malformed request ledger"
        request_id = request.get("request_id")
        state = request.get("state")
        if not isinstance(request_id, str) or not request_id.strip():
            return "malformed request ledger"
        if not isinstance(state, str) or not state:
            return f"request {request_id} has malformed state"
        if state in _RESTART_ACTIVE_STATES:
            return f"request {request_id} is {state}"
        if state not in _RESTART_TERMINAL_STATES:
            return f"request {request_id} has unknown state {state}"
    return None


def _restart_has_exclusive_admission(ledger: dict[str, object]) -> bool:
    capabilities = ledger.get("capabilities")
    return bool(
        isinstance(capabilities, list)
        and all(isinstance(item, str) for item in capabilities)
        and "exclusive-admission-v1" in capabilities
    )


def _restart_dispatch_attributed(
    ledger: dict[str, object],
    request_id: str,
    request_digest_sha256: str,
    admitted_daemon_epoch: str,
) -> bool:
    requests = ledger.get("requests")
    if not isinstance(requests, list):
        return False
    return any(
        isinstance(entry, dict)
        and entry.get("request_id") == request_id
        and entry.get("request_digest_sha256") == request_digest_sha256
        and entry.get("operation_class") == "mutating"
        and entry.get("admitted_daemon_epoch") == admitted_daemon_epoch
        and entry.get("exclusive") is True
        for entry in requests
    )


def _restart_remaining(deadline: float, phase: str) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError(f"Restart timeout exhausted during {phase}")
    return remaining


def _positive_finite_timeout(timeout: float) -> float:
    value = float(timeout)
    if not math.isfinite(value) or value <= 0.0:
        raise ValueError("timeout must be a finite positive number")
    return value


def _restart_timeout(timeout: float) -> float:
    try:
        return _positive_finite_timeout(timeout)
    except (TypeError, ValueError) as exc:
        raise ValueError("Restart timeout must be a finite positive number") from exc


def _restart_staged_state_reason(
    state: dict[str, object],
    profile: str | None,
) -> str | None:
    try:
        schema_version = int(state.get("state_schema_version"))
    except (TypeError, ValueError):
        return "staged state schema is missing or invalid"
    if schema_version < 2:
        return "staged state schema is too old for guarded restart"
    if state.get("mode") not in {"local", "remote"}:
        return "staged mode is invalid"
    if state.get("profile") != profile:
        return "staged profile identity does not match"

    hash_fields = (
        "deployed_daemon_sha256",
        "deployed_il_sha256",
        "deployed_setup_sha256",
        "deployment_id",
    )
    hashes: dict[str, str] = {}
    for field in hash_fields:
        value = str(state.get(field) or "").lower()
        if not re.fullmatch(r"[0-9a-f]{64}", value):
            return f"{field} is not a full SHA-256 digest"
        hashes[field] = value
    computed_deployment = hashlib.sha256(
        (
            hashes["deployed_daemon_sha256"]
            + "\x00"
            + hashes["deployed_il_sha256"]
        ).encode("ascii")
    ).hexdigest()
    if hashes["deployment_id"] != computed_deployment:
        return "deployment id does not match daemon/IL digests"

    setup_path = str(state.get("setup_path") or "")
    daemon_path = str(state.get("deployed_daemon_path") or "")
    il_path = str(state.get("deployed_il_path") or "")
    daemon_filename = str(state.get("daemon_filename") or "")
    if not all((setup_path, daemon_path, il_path, daemon_filename)):
        return "staged file paths are incomplete"
    normalized = [value.replace("\\", "/") for value in (setup_path, daemon_path, il_path)]
    directories = [value.rsplit("/", 1)[0] for value in normalized]
    if not directories[0] or len(set(directories)) != 1:
        return "staged files do not share one deployment directory"
    daemon_stem, daemon_suffix = os.path.splitext(daemon_filename)
    expected_names = (
        f"virtuoso_setup.{hashes['deployment_id']}.il",
        f"{daemon_stem}.{hashes['deployed_daemon_sha256']}{daemon_suffix}",
        f"ramic_bridge.{hashes['deployed_il_sha256']}.il",
    )
    actual_names = tuple(value.rsplit("/", 1)[-1] for value in normalized)
    if actual_names != expected_names:
        return "staged file names do not match their recorded digests"
    return None


def _restart_daemon_one(
    profile: str | None,
    *,
    timeout: float = 30.0,
    _deadline: float | None = None,
    _state_snapshot: dict | None = None,
    _recovery_id: str | None = None,
    _recovery_policy: dict | None = None,
    _recovery_expires: float | None = None,
) -> bool:
    """Guard, restart once, then prove the new daemon identity.

    The restart request is never replayed.  A timeout or incomplete
    post-restart proof returns failure even if the daemon may have restarted.
    """
    from virtuoso_bridge.daemon_guard import check_daemon_user
    from virtuoso_bridge.models import ExecutionStatus, OperationClass
    from virtuoso_bridge.transport.tunnel import SSHClient, heartbeat_is_fresh, resolve_auth_token
    from virtuoso_bridge.virtuoso.basic.bridge import VirtuosoClient
    from virtuoso_bridge.virtuoso.ops import escape_skill_string

    if _recovery_id:
        from virtuoso_bridge.recovery_backend import RecoverySSHClient as SSHClient

    try:
        deadline = (
            _deadline
            if _deadline is not None
            else time.monotonic() + _restart_timeout(timeout)
        )
        if not math.isfinite(deadline):
            raise ValueError("Restart deadline must be finite")
        _restart_remaining(deadline, "initialization")
    except (TypeError, ValueError, TimeoutError) as exc:
        print(f"[warning] Refusing daemon restart: {exc}.")
        return False
    state = _state_snapshot if _state_snapshot is not None else SSHClient.read_state(profile)
    if not isinstance(state, dict) or not state.get("port"):
        print("[warning] Refusing daemon restart: staged bridge state is unavailable.")
        return False

    state_reason = _restart_staged_state_reason(state, profile)
    if state_reason:
        print(f"[warning] Refusing daemon restart: {state_reason}.")
        return False
    try:
        staged_ok, staged_details = SSHClient.verify_staged_files(
            profile,
            state,
            timeout=_restart_remaining(deadline, "staged file verification"),
        )
    except Exception as exc:
        staged_ok, staged_details = False, str(exc)
    if not staged_ok:
        print(
            "[warning] Refusing daemon restart: staged file verification failed: "
            f"{staged_details}."
        )
        return False

    label = f" [{profile}]" if profile else ""
    setup_path = str(
        state.get("setup_path")
        or state.get("compat_setup_path")
        or state.get("bootstrap_path")
        or ""
    )
    expected_build = str(state.get("deployed_daemon_sha256") or "")
    if not setup_path or not expected_build:
        print(
            f"[warning] Refusing to restart daemon{label}: "
            "staged setup/build identity is incomplete."
        )
        return False

    # Require two consecutive idle snapshots before dispatch.  This does not
    # replace daemon serialization, but it avoids acting on a single stale or
    # partially updated ledger observation.
    preflight: dict[str, object] | None = None
    preflight_identity: tuple[str, str] | None = None
    for observation in range(2):
        try:
            preflight = SSHClient.read_request_status(
                profile,
                timeout=min(5.0, _restart_remaining(deadline, "ledger preflight")),
            )
        except Exception as exc:
            print(f"[warning] Refusing to restart daemon{label}: ledger read failed: {exc}")
            return False
        if not isinstance(preflight, dict):
            print(
                f"[warning] Refusing to restart daemon{label}: "
                "the request ledger is unavailable."
            )
            return False
        busy_reason = _restart_busy_reason(preflight)
        if busy_reason:
            print(f"[warning] Refusing to restart daemon{label}: {busy_reason}.")
            return False
        if not _restart_has_exclusive_admission(preflight):
            print(
                f"[warning] Refusing to restart daemon{label}: "
                "the running daemon does not prove exclusive-admission-v1 support. "
                "A one-time operator-controlled migration is required."
            )
            return False
        identity = (
            str(preflight.get("daemon_epoch") or ""),
            str(preflight.get("daemon_build_sha256") or ""),
        )
        if not all(identity) or not heartbeat_is_fresh(preflight):
            print(
                f"[warning] Refusing to restart daemon{label}: "
                "the running daemon identity or heartbeat is stale."
            )
            return False
        if preflight_identity is not None and identity != preflight_identity:
            print(
                f"[warning] Refusing to restart daemon{label}: "
                "the daemon identity changed during preflight."
            )
            return False
        preflight_identity = identity
        if observation == 0:
            time.sleep(min(0.05, _restart_remaining(deadline, "stable idle check")))

    old_epoch = str(preflight.get("daemon_epoch") or "")
    running_build = str(preflight.get("daemon_build_sha256") or "")
    if not old_epoch or not running_build:
        print(
            f"[warning] Refusing to restart daemon{label}: "
            "the running daemon identity is incomplete."
        )
        return False

    if setup_path:
        skill = f'RBStop()\nload("{escape_skill_string(setup_path)}")'
        if _recovery_id:
            if not re.fullmatch(r"[0-9a-f]{32}", _recovery_id) or not _recovery_policy or not _recovery_expires:
                raise ValueError("Invalid lifecycle recovery id")
            values = [_recovery_policy["policy_id"], _recovery_policy["identity"]["epoch"], state["deployment_id"]]
            guard = " ".join('"' + escape_skill_string(value) + '"' for value in values)
            skill = (f'if(RBRecoveryRestartAllowed({guard} {int(_recovery_expires)}) then\n'
                     f'RBLastRecoveryId = "{_recovery_id}"\n' + skill +
                     '\nelse error("Recovery authorization inactive")\n)')

    print(f"Restarting daemon{label}...")
    request_timeout = min(5.0, _restart_remaining(deadline, "restart dispatch"))
    client = VirtuosoClient(
        host="127.0.0.1",
        port=int(state["port"]),
        timeout=request_timeout,
        log_to_ciw=False,
        auth_token=resolve_auth_token(profile, create=False),
        profile=profile,
    )
    client.daemon_token = _state_or_local_daemon_token(state, profile)
    try:
        user_check = check_daemon_user(
            client,
            profile=profile,
            timeout=min(5.0, _restart_remaining(deadline, "daemon identity check")),
        )
    except Exception as exc:
        print(f"[warning] Could not check daemon before restart{label}: {exc}")
        return False
    if not user_check.ok:
        print(f"[warning] Refusing to restart daemon{label}: {user_check.error}")
        return False

    # Narrow the gap between the last idle observation and RBStop/load.  The
    # profile wrapper lock serializes managed callers; this final read also
    # fails closed if an out-of-band request appeared during the user check.
    try:
        final_preflight = SSHClient.read_request_status(
            profile,
            timeout=min(2.0, _restart_remaining(deadline, "final ledger guard")),
        )
    except Exception as exc:
        print(f"[warning] Refusing to restart daemon{label}: final ledger read failed: {exc}")
        return False
    if not isinstance(final_preflight, dict):
        print(f"[warning] Refusing to restart daemon{label}: final ledger is unavailable.")
        return False
    final_identity = (
        str(final_preflight.get("daemon_epoch") or ""),
        str(final_preflight.get("daemon_build_sha256") or ""),
    )
    final_busy = _restart_busy_reason(final_preflight)
    if (
        final_identity != (old_epoch, running_build)
        or not _restart_has_exclusive_admission(final_preflight)
        or not heartbeat_is_fresh(final_preflight)
        or final_busy is not None
    ):
        reason = final_busy or "daemon identity/heartbeat changed during the final guard"
        print(f"[warning] Refusing to restart daemon{label}: {reason}.")
        return False

    dispatch_started = time.monotonic()
    try:
        result = client.execute_skill(
            skill,
            timeout=min(5.0, _restart_remaining(deadline, "restart dispatch")),
            operation_class=OperationClass.MUTATING,
            exclusive=True,
            **({"request_id": _recovery_id} if _recovery_id else {}),
        )
    except Exception as exc:
        print(
            f"[warning] Restart dispatch outcome is unverified{label}: {exc}. "
            "The restart request was not replayed."
        )
        return False
    accepted = result.status == ExecutionStatus.SUCCESS
    details = "; ".join(result.errors) or result.output or "unknown error"
    if not accepted:
        expected_disconnect = (
            "Empty response from daemon",
            "Connection reset",
            "Broken pipe",
        )
        accepted = any(fragment in details for fragment in expected_disconnect)
    if not accepted:
        print(f"[warning] Could not restart daemon{label}: {details}")
        return False

    dispatch_request_id = str(result.request_id or "")
    dispatch_digest = str(
        (result.metadata or {}).get("request_digest_sha256") or ""
    ).lower()
    if not dispatch_request_id or not re.fullmatch(r"[0-9a-f]{64}", dispatch_digest):
        print(
            f"[warning] Restart outcome is unverified{label}: "
            "dispatch identity is incomplete. The restart request was not replayed."
        )
        return False

    print(f"Restart request dispatched{label}; verifying the new daemon...")
    last_reason = "no new ledger observed"
    while True:
        try:
            remaining = _restart_remaining(deadline, "post-restart verification")
        except TimeoutError:
            break
        try:
            current = SSHClient.read_request_status(
                profile,
                timeout=min(2.0, remaining),
            )
        except Exception as exc:
            current = None
            last_reason = f"ledger read failed: {exc}"
        if isinstance(current, dict):
            epoch = str(current.get("daemon_epoch") or "")
            build = str(current.get("daemon_build_sha256") or "")
            # A heartbeat from the replacement must also fit the dispatch window.
            heartbeat_fresh = heartbeat_is_fresh(current) and (
                current["heartbeat_age_seconds"] <= time.monotonic() - dispatch_started + 1.0
            )
            dispatch_attributed = _restart_dispatch_attributed(
                current,
                dispatch_request_id,
                dispatch_digest,
                old_epoch,
            )
            if (
                epoch
                and epoch != old_epoch
                and build == expected_build
                and _restart_has_exclusive_admission(current)
                and heartbeat_fresh
                and _restart_busy_reason(current) is None
                and dispatch_attributed
            ):
                print(
                    f"Daemon restart verified{label}: epoch changed and "
                    "staged build is active."
                )
                if not _recovery_id:
                    from virtuoso_bridge.runtime_paths import state_dir
                    from virtuoso_bridge.transport.tunnel import _atomic_write_json
                    receipt = {"profile": profile, "request_id": dispatch_request_id, "request_digest_sha256": dispatch_digest,
                               "old_epoch": old_epoch, "new_epoch": epoch, "daemon_build_sha256": build,
                               "deployment_id": state["deployment_id"], "verified_at": time.time()}
                    try:
                        _atomic_write_json(state_dir() / "verified-restarts" / str(profile or "default") /
                                           (dispatch_request_id + ".json"), receipt)
                    except OSError as exc:
                        print(f"[warning] Could not preserve the verified restart receipt: {exc}")
                return True
            if not epoch or epoch == old_epoch:
                last_reason = "daemon epoch has not changed"
            elif build != expected_build:
                last_reason = "running build does not match the staged build"
            elif not heartbeat_fresh:
                last_reason = "new daemon heartbeat is not fresh"
            elif not dispatch_attributed:
                last_reason = "new daemon epoch is not attributable to this restart request"
            else:
                last_reason = _restart_busy_reason(current) or "daemon is not idle"
        try:
            time.sleep(min(0.25, _restart_remaining(deadline, "verification poll")))
        except TimeoutError:
            break

    print(
        f"[warning] Restart outcome is unverified{label}: {last_reason}. "
        "The restart request was not replayed."
    )
    return False


def _restart_one(*, timeout: float = 30.0) -> int:
    """Stage/reuse the tunnel, then perform one guarded daemon restart."""
    profile = _get_cli_profile()
    try:
        deadline = time.monotonic() + _restart_timeout(timeout)
    except (TypeError, ValueError) as exc:
        print(f"[warning] Refusing daemon restart: {exc}.")
        return 1

    if _project_hint(profile):
        return 1
    suffix = f"_{profile}" if profile else ""
    if os.getenv(f"VB_AUTO_SESSIONS{suffix}") == "1":
        return 0 if _restart_selected_instance(profile) else 1
    rc = _start_one_profile(profile, _deadline=deadline)
    if rc != 0:
        return rc
    return 0 if _restart_daemon_one(profile, _deadline=deadline) else 1


def cli_restart(*, timeout: float = 30.0) -> int:
    _load_cli_env()
    return _for_each_profile(lambda: _restart_one(timeout=timeout))


# -- .cdsinit autoload -----------------------------------------------------

def _autoload_expected_setup(profile: str | None) -> str | None:
    from virtuoso_bridge.transport.tunnel import SSHClient

    state = SSHClient.read_state(profile)
    if not state:
        return None
    return str(
        state.get("compat_setup_path")
        or state.get("bootstrap_path")
        or state.get("setup_path")
        or ""
    ) or None


def _restart_selected_instance(profile: str | None) -> bool:
    """Restart the saved authenticated CIW, then verify its replacement child."""
    from virtuoso_bridge.transport.tunnel import SSHClient
    label = f" [{profile}]" if profile else ""
    print(f"Restarting daemon{label}...")
    ssh = SSHClient.from_env(keep_remote_files=True, profile=profile)
    try:
        ssh.restart_instance()
        print(f"Daemon restarted{label}; replacement instance authenticated at port {ssh.remote_port}.")
        print("Restart did not deploy files or reload the setup. It reused the current loader, settings "
              "and worker path; the new worker reads files at that path. To apply a prepared setup, "
              "use the explicit stop/wait/load sequence in the connection guide's Status and restart section.")
        return True
    except Exception as exc:
        print(f"[restart] {exc}")
        return False
    finally:
        ssh.close()


def _autoload_client(profile: str | None, *, create_auth_token: bool) -> object:
    from virtuoso_bridge.transport.tunnel import SSHClient

    return SSHClient.from_env(
        keep_remote_files=True,
        profile=profile,
        create_auth_token=create_auth_token,
        allow_remote_bind=_CLI_ALLOW_REMOTE_BIND[0],
    )


def _autoload_one(profile: str | None, action: str, timeout: float = 10.0) -> int:
    from virtuoso_bridge.transport.tunnel import SSHClient

    label = f" [{profile}]" if profile else ""
    if _project_hint(profile):
        return 1
    expected = _autoload_expected_setup(profile)
    if action == "install":
        # ``warm`` can stage immutable files and ensure/reuse the tunnel.  It
        # never calls RBStop/load, so installing autoload cannot restart CIW.
        try:
            ssh = _autoload_client(profile, create_auth_token=True)
        except Exception as exc:
            print(f"autoload install failed{label}: {exc}")
            return 1
        try:
            ssh.warm(timeout=max(15, int(timeout)))
            expected = ssh.compat_setup_path or expected
            result = ssh.autoload_install(
                expected_setup_path=expected,
                timeout=timeout,
            )
            result.pop("token", None)
            print(json.dumps(result, ensure_ascii=False, sort_keys=True))
            return 0
        except Exception as exc:
            print(f"autoload install failed{label}: {exc}")
            return 1
        finally:
            ssh.close()

    # Read-only status and uninstall intentionally avoid token creation.  No
    # warm/restart/CIW call is made for either operation.
    try:
        ssh = _autoload_client(profile, create_auth_token=False)
    except Exception as exc:
        print(f"autoload {action} failed{label}: {exc}")
        return 1
    try:
        if action == "status":
            result = ssh.autoload_status(
                expected_setup_path=expected,
                timeout=timeout,
            )
        else:
            result = ssh.autoload_uninstall(timeout=timeout)
        result.pop("token", None)
        print(json.dumps(result, ensure_ascii=False, sort_keys=True))
        return 0
    except Exception as exc:
        print(f"autoload {action} failed{label}: {exc}")
        return 1
    finally:
        ssh.close()


def cli_autoload(action: str, *, timeout: float = 10.0) -> int:
    timeout = _positive_finite_timeout(timeout)
    _load_cli_env()
    return _for_each_profile(
        lambda: _autoload_one(_get_cli_profile(), action, timeout=timeout)
    )


# -- status -----------------------------------------------------------------

def _close_quietly(resource: object) -> None:
    """Close a client, tunnel, or SSH runner if it exposes ``close()``."""
    close = getattr(resource, "close", None)
    if callable(close):
        close()


def _state_or_local_daemon_token(
    state: dict | None, profile: str | None, *, ssh_client=None, timeout: float = 5.0,
) -> str | None:
    """Token for a bare diagnostics client: SSH fetch or local read.

    The token never lives in state.json (normally readable); it is fetched
    over SSH for remote daemons or read from the local token file.  Both
    fallbacks are read-only — the daemon (or `local()`) provisions the file;
    diagnostics never create one. Explicit profile signing fails closed.
    """
    from virtuoso_bridge import daemon_auth
    from virtuoso_bridge.transport.tunnel import (
        _is_localhost,
        _profile_signing_enabled,
        _read_profile_signing_token,
    )

    remote = bool((state or {}).get("remote_host")) and not _is_localhost(
        (state or {}).get("remote_host")
    )
    if ssh_client is not None:
        remote = ssh_client.ssh_runner is not None
    if _profile_signing_enabled(profile):
        if not remote or not state or state.get("profile") != profile:
            raise daemon_auth.DaemonTokenError("Remote signing state mismatch")
        from virtuoso_bridge.transport.tunnel import SSHClient

        if daemon_auth.project_profile(profile):
            SSHClient.require_project_state(profile, state)
        ssh = ssh_client if ssh_client is not None else SSHClient.from_env(
            keep_remote_files=True, profile=profile, create_auth_token=False,
        )
        try:
            return _read_profile_signing_token(ssh, profile, timeout=timeout)
        finally:
            if ssh_client is None:
                ssh.close()
    if remote:
        try:
            from virtuoso_bridge.transport.tunnel import SSHClient

            ssh = ssh_client if ssh_client is not None else SSHClient.from_env(
                keep_remote_files=True, profile=profile, create_auth_token=False)
            try:
                result = ssh.ssh_runner.run_command(
                    "cat ~/.virtuoso-bridge/bridge_token 2>/dev/null", timeout=timeout,
                )
                token = (result.stdout or "").strip()
                return token.lower() if result.returncode == 0 and daemon_auth.is_valid_token(token) else None
            finally:
                if ssh_client is None:
                    ssh.close()
        except Exception as exc:
            print(f"[warning] daemon token unavailable: {exc}")
            return None
    return daemon_auth.read_local_token()


def _project_hint(profile: str | None) -> bool:
    from virtuoso_bridge.daemon_auth import project_profile

    if not project_profile(profile):
        return False
    print(f"Check {profile} identity and pending requests first. For a lost tunnel only, "
          "use connect. For an idle project with missing files, stage with start. "
          "Launch the project from its work directory with ./start.sh.")
    return True


def _describe_lane(caps: dict | None) -> str:
    """The daemon's IPC lane state from its handshake, unless it is idle."""
    lane = (caps or {}).get("lane")
    if not isinstance(lane, dict) or lane.get("state") in (None, "idle"):
        return ""
    text = str(lane.get("state"))
    since_ms, now_ms = lane.get("since_ms"), (caps or {}).get("server_time_ms")
    if isinstance(since_ms, int) and isinstance(now_ms, int) and now_ms >= since_ms:
        text += f" for {(now_ms - since_ms) // 1000} s"
    if lane.get("detail"):
        text += f" ({lane['detail']})"
    return text


def _print_load_hint(setup_path: str) -> None:
    """Print CIW load command and .cdsinit auto-load suggestion."""
    print("\n  Load in Virtuoso CIW:")
    print(f"    load(\"{setup_path}\")")
    if setup_path.startswith("/tmp/"):
        print("\n  If CIW reports `load: can't access file`, its /tmp is isolated from SSH.")
        print("  Set VB_REMOTE_SCRATCH_ROOT to a shared home/scratch directory, prepare the setup, "
              "then stop/wait/load it explicitly in the intended idle CIW.")
    print("\n  To auto-load on every Virtuoso startup, add to your .cdsinit:")
    print(f"    load(\"{setup_path}\")")


def _print_stale_daemon_hint() -> None:
    """Print recovery guidance for a CIW daemon left from another setup."""
    print("\n  If CIW says \"already running\", load() did not replace the existing daemon.")
    print("  To switch profile/port, run in CIW:")
    print("    RBStop()")
    print("    load(\".../virtuoso_setup.il\")")
    print("  If that does not clear it, use RBStopAll() before loading again.")


def _print_cross_user_daemon_failure(error: str) -> None:
    from virtuoso_bridge.daemon_guard import OVERRIDE_ENV

    print("\n[daemon identity] FAILED")
    print(f"  {error}")
    print(f"  Set {OVERRIDE_ENV}=1 only if this cross-user connection is intentional.")


def _print_fixed_status() -> int:
    _load_cli_env()
    profile = _get_cli_profile()
    from virtuoso_bridge.transport.tunnel import (
        SSHClient,
        _is_localhost,
        _profiled_bridge_leaf,
        resolve_auth_token,
    )
    from virtuoso_bridge.virtuoso.basic.bridge import VirtuosoClient

    state = SSHClient.read_state(profile)
    running = SSHClient.is_running(profile)

    from virtuoso_bridge.daemon_auth import project_profile
    if project_profile(profile):
        valid, reason = SSHClient.verify_staged_files(profile, state or {})
        print(f"[{profile}] tunnel={running} deployment={reason}")
        if running and valid:
            try:
                key = _state_or_local_daemon_token(state, profile)
                client = VirtuosoClient(host="127.0.0.1", port=state["port"], profile=profile, daemon_token=key)
                caps = client._ensure_daemon_capabilities(time.monotonic() + 5)
                print(f"Signed daemon hello, CIW PID {caps['virtuoso_pid']}. No SKILL probe sent.")
                return 0
            except Exception:
                print("No verified project daemon response.")
        _project_hint(profile)
        return 1

    from virtuoso_bridge import __version__
    label = f" [{profile}]" if profile else ""
    print(f"  Virtuoso Bridge v{__version__}{label}")

    suffix = f"_{profile}" if profile else ""
    roles = remote_host_roles_from_os(profile, load=False)
    configured_host = roles.daemon_host or ""
    configured_user = roles.remote_user or ""
    jump_host = roles.jump_host or ""
    ssh_backend = (
        os.getenv(f"VB_SSH_BACKEND{suffix}", "").strip()
        or os.getenv("VB_SSH_BACKEND", "").strip()
        or "openssh"
    )
    ssh_max_sessions = (
        os.getenv(f"VB_SSH_MAX_SESSIONS{suffix}", "").strip()
        or os.getenv("VB_SSH_MAX_SESSIONS", "").strip()
        or "10"
    )

    is_local = _is_localhost(configured_host) if configured_host else False

    # Infer setup_path from user config when state is unavailable
    def _infer_setup_path() -> str | None:
        from virtuoso_bridge.transport.remote_paths import (
            default_virtuoso_bridge_dir,
            resolve_client_id,
        )

        user = configured_user
        if not user:
            import getpass
            try:
                user = getpass.getuser()
            except Exception:
                return None
        work_dir = default_virtuoso_bridge_dir(
            user,
            _profiled_bridge_leaf(profile),
            resolve_client_id(profile),
        )
        return f"{work_dir}/virtuoso_setup.il"

    if is_local:
        print("\n[mode] local (no SSH tunnel)")
        if state:
            print(f"  port : {state.get('port')}")
            print(f"  bind : {state.get('bind_policy', 'legacy/unknown')}")
            print(f"  auth : {'enabled' if state.get('auth_enabled') else 'legacy/disabled'}")
            setup_path = state.get("setup_path")
        else:
            setup_path = None
    else:
        # Remote tunnel mode
        print(f"\n[tunnel] {'running' if running else 'NOT running'}")
        print(f"  daemon host : {configured_host or '(not set)'}")
        print(f"  deploy host : {roles.deploy_host or '(not set)'}")
        print(f"  GUI host    : {roles.gui_host or '(not set)'}")
        print(f"  Spectre host: {roles.spectre_host or '(not set)'}")
        print(f"  remote user : {configured_user or '(not set)'}")
        if jump_host:
            print(f"  jump host   : {jump_host}")
        if ssh_backend.lower() == "paramiko":
            print(f"  command SSH : paramiko ({ssh_max_sessions} max sessions)")
        else:
            print("  command SSH : openssh")
        if state:
            print(f"  local port  : {state.get('port')}")
            print(f"  bind policy : {state.get('bind_policy', 'legacy/unknown')}")
            print(f"  auth        : {'enabled' if state.get('auth_enabled') else 'legacy/disabled'}")
            setup_path = state.get("setup_path")
        else:
            setup_path = None

    if not setup_path:
        setup_path = _infer_setup_path()

    daemon_identity: dict[str, str] = {}
    daemon_endpoint_hostname = str((state or {}).get("daemon_endpoint_hostname") or "")
    identity_client = None
    if state:
        try:
            identity_client = SSHClient.from_env(keep_remote_files=True, profile=profile)
            daemon_identity = identity_client.read_daemon_identity()
            if not daemon_endpoint_hostname:
                daemon_endpoint_hostname = identity_client.probe_daemon_endpoint_hostname()
        except Exception:
            pass
        finally:
            if identity_client is not None:
                identity_client.close()

    # Daemon (Virtuoso CIW)
    # For local mode, check daemon if we have state (don't require 'running')
    daemon_user_ok = True
    can_check_daemon = (is_local and state) or (running and state)
    if can_check_daemon:
        if state is None:
            print("\n[daemon] cannot check (state missing)")
            return 1
        port = state["port"]
        try:
            vc = VirtuosoClient(
                host="127.0.0.1",
                port=port,
                timeout=5,
                auth_token=resolve_auth_token(profile, create=False),
                profile=profile,
            )
            vc.daemon_token = _state_or_local_daemon_token(state, profile)
            ok = vc.test_connection(timeout=5)
            print(f"\n[daemon] {'OK - connected to Virtuoso CIW' if ok else 'NO RESPONSE'}")
            if ok:
                from virtuoso_bridge.daemon_guard import check_daemon_user

                try:
                    user_check = check_daemon_user(vc, profile=profile, timeout=5)
                    if user_check.daemon_user:
                        print(f"  daemon user: {user_check.daemon_user}")
                    if user_check.expected_user:
                        print(f"  tunnel user: {user_check.expected_user}")
                    if not user_check.ok:
                        daemon_user_ok = False
                        _print_cross_user_daemon_failure(user_check.error)
                except Exception as exc:
                    print(f"  daemon user: unavailable ({exc})")

                try:
                    r = vc.execute_skill(
                        "if(boundp('RBLastHost) RBLastHost \"\")",
                        timeout=5,
                    )
                    reported = (r.output or "").strip().strip('"')
                    if reported:
                        daemon_identity["host"] = reported
                except Exception:
                    pass

                # Query Virtuoso environment info
                for skill_expr, label in [
                    ('getHostName()', 'CIW host'),
                    ('getCurrentTime()', 'time'),
                    ('getVersion()', 'version'),
                    ('getWorkingDir()', 'workdir'),
                ]:
                    try:
                        r = vc.execute_skill(skill_expr, timeout=5)
                        val = (r.output or "").strip().strip('"')
                        if val:
                            print(f"  {label:<10s}: {val}")
                    except Exception:
                        pass

                # Say hello in Virtuoso CIW with timestamp
                vc.execute_skill(
                    r'printf("\n  [virtuoso-bridge] Status check at %s - connection OK.\n\n" getCurrentTime())',
                    timeout=5,
                )
            if not ok and setup_path:
                _print_load_hint(setup_path)
                _print_stale_daemon_hint()
        except Exception as e:
            print(f"\n[daemon] error: {e}")
    elif not is_local and not running:
        print("\n[daemon] cannot check (tunnel not running)")
        if setup_path:
            _print_load_hint(setup_path)

    reported_daemon_host = daemon_identity.get("host", "")
    if reported_daemon_host:
        from virtuoso_bridge.daemon_guard import check_daemon_host

        host_check = check_daemon_host(
            daemon_hostname=reported_daemon_host,
            endpoint_hostname=daemon_endpoint_hostname,
            configured_host=configured_host,
        )
        print("\n[daemon host]")
        print(f"  banner host   : {reported_daemon_host}")
        if daemon_identity.get("ip"):
            print(f"  banner IP     : {daemon_identity['ip']}")
        print(f"  tunnel target : {configured_host or '(not set)'}")
        if daemon_endpoint_hostname:
            print(f"  SSH hostname  : {daemon_endpoint_hostname}")
        if not host_check.ok:
            print(f"  WARNING: {host_check.error}")
            print(
                f"  Set VB_DAEMON_HOST{suffix}={reported_daemon_host} and route it "
                "through VB_JUMP_HOST if required."
            )

    # Spectre
    if is_local or running:
        _print_spectre_status(profile, suffix)

    print("\n========================================================================")
    if is_local:
        return 0 if daemon_user_ok else 1
    return 0 if running and daemon_user_ok else 1


def _print_status(selected_port: int | None = None) -> int:
    from virtuoso_bridge.daemon_auth import project_profile
    from virtuoso_bridge import __version__
    _load_cli_env()
    profile = _get_cli_profile()
    suffix = f"_{profile}" if profile else ""
    if project_profile(profile) or (selected_port is None and os.getenv(f"VB_AUTO_SESSIONS{suffix}") != "1"):
        return _print_fixed_status()
    return _print_discovery_status(selected_port)


def _print_discovery_status(selected_port: int | None = None) -> int:
    from virtuoso_bridge import __version__
    from virtuoso_bridge.instance_discovery import INSTANCE_COLUMNS, format_instances
    from virtuoso_bridge.transport.tunnel import SSHClient
    from virtuoso_bridge.virtuoso.basic.bridge import VirtuosoClient

    _load_cli_env()
    profile = _get_cli_profile()
    label = f" [{profile}]" if profile else ""
    print(f"  Virtuoso Bridge v{__version__}{label}")
    ssh = None
    state = None
    try:
        ssh = SSHClient.from_env(keep_remote_files=True, profile=profile, selected_port=selected_port)
        state = SSHClient.read_state(profile)
        print(f"  daemon host : {ssh.daemon_host!r}; user: {ssh.remote_user!r}")
        print(f"  deploy      : {ssh.deploy_host!r}; GUI: {ssh.gui_host!r}; Spectre: {ssh.spectre_host!r}")
        print(f"  SSH backend : {ssh.ssh_backend}; jump host: {ssh.jump_host!r}")
        targets = SSHClient.running_targets()
        if targets:
            print("  managed tunnels: " + ", ".join(repr(target) for _, target in targets))
        rows = ssh.list_instances() if ssh._discover_instances else []
        saved = ssh.instance_record
        # A saved choice is valid only while its complete identity is still live
        # and still satisfies the configured directory and port selectors.
        record = ssh.select_record(rows)
        if record is None:
            if not ssh._discover_instances or ssh.use_legacy_endpoint(rows):
                state = SSHClient.read_state(profile, target=ssh.target)
                if not SSHClient._state_is_live(state):
                    print("[daemon] No saved connection to the configured legacy endpoint. Run virtuoso-bridge start.")
                    if (state or {}).get("setup_path"):
                        _print_load_hint(state["setup_path"])
                    return 1
                token = ssh.read_daemon_token()
                client = VirtuosoClient(host="127.0.0.1", port=state["port"], timeout=5,
                                        tunnel=ssh, daemon_token=token)
                client.use_current_selection()
                caps = client._ensure_daemon_capabilities(time.monotonic() + 5)
                print(f"[daemon] OK - configured legacy endpoint {ssh.daemon_host}:{ssh.remote_port}")
                print(f"  authentication: {caps.get('auth')}; Virtuoso PID: {caps.get('virtuoso_pid')}")
                identity = ssh.read_daemon_identity()
                if identity:
                    print(f"  banner host: {identity.get('host')!r}; bind: {identity.get('bind')!r}")
                _print_start_load_line(state)
                return 0
            print("\n[daemon] No matching live instance. Run virtuoso-bridge start for the load instruction.")
            if (state or {}).get("setup_path"):
                _print_load_hint(state["setup_path"])
            return 1

        print("\n[instance] " + INSTANCE_COLUMNS)
        print(format_instances([record]))
        state = SSHClient.read_state(profile)
        if (saved != record or not state or state.get("remote_port") != record["port"]
                or not SSHClient.is_running(profile)):
            print("[daemon] AVAILABLE; no current connection to this instance.")
            print(f"  Run virtuoso-bridge start --port {record['port']}")
            return 1

        ssh.instance_record = record
        print(f"  endpoint    : localhost:{state['port']} -> {ssh.daemon_host}:{record['port']}")
        token = ssh.read_daemon_token()
        if not token:
            raise RuntimeError("No readable private daemon credential; status did not provision one")
        client = VirtuosoClient(host="127.0.0.1", port=state["port"], timeout=5,
                                tunnel=ssh, daemon_token=token)
        client.use_current_selection()
        caps = client._ensure_daemon_capabilities(time.monotonic() + 5)
        print("[daemon] OK - authenticated connection")
        from virtuoso_bridge.instance_discovery import compatibility_message
        print("  " + compatibility_message(caps))
        lane = _describe_lane(caps)
        if lane:
            print(f"  lane: {lane}")
        return 0
    except Exception as exc:
        print(f"\n[status] {exc}")
        from virtuoso_bridge.instance_discovery import InstanceSelectionError
        if not isinstance(exc, InstanceSelectionError) and (state or {}).get("setup_path"):
            _print_load_hint(state["setup_path"])
            _print_stale_daemon_hint()
        return 1
    finally:
        if ssh is not None:
            ssh.close()
        try:
            _print_spectre_status(profile, f"_{profile}" if profile else "")
        except Exception as exc:
            print(f"[spectre] Cannot inspect environment: {exc}")


def cli_sessions(json_output: bool = False) -> int:
    """List sessions without selecting, provisioning or deploying."""
    import json
    from virtuoso_bridge.instance_discovery import INSTANCE_COLUMNS, format_instances
    from virtuoso_bridge.transport.tunnel import SSHClient
    _load_cli_env()
    ssh = SSHClient.from_env(keep_remote_files=True, profile=_get_cli_profile(), read_selection=False)
    try:
        rows = ssh.list_instances()
        print(json.dumps(rows) if json_output else INSTANCE_COLUMNS + "\n" + format_instances(rows))
        return 0
    finally:
        ssh.close()


def _print_spectre_status(profile: str | None, suffix: str) -> None:
    """Check and print Spectre availability.

    Probes exactly what a simulation runs: VB_SPECTRE_BIN (which may be a
    site wrapper with arguments) or spectre on PATH, inside the configured
    environment selector when there is one. Locally without a selector the
    probe runs without a shell; otherwise over SSH.
    """
    import subprocess

    from virtuoso_bridge.spectre.runner import (
        parse_spectre_probe,
        probe_spectre_locally,
        spectre_probe_script,
    )
    from virtuoso_bridge.transport.tunnel import SSHClient, _is_localhost

    configured_host = remote_host_roles_from_os(profile, load=False).spectre_host or ""
    is_local = _is_localhost(configured_host) if configured_host else False
    try:
        environment = CadenceEnvironment.from_env(profile)
    except ValueError as exc:
        print(f"\n[spectre] configuration error: {exc}")
        return
    spectre_bin = (
        os.getenv(f"VB_SPECTRE_BIN{suffix}", "").strip()
        or os.getenv("VB_SPECTRE_BIN", "").strip()
    )
    probe = spectre_probe_script(spectre_bin)

    def report(spectre_path: str | None, version: str | None) -> None:
        if spectre_path:
            print("[spectre] OK")
            print(f"  path    : {spectre_path}")
            if version:
                print(f"  version : {version}")
            else:
                print("  version : not reported by -V")
        elif spectre_bin:
            print(f"[spectre] NOT FOUND: VB_SPECTRE_BIN={spectre_bin} does not name an executable")
        else:
            print("[spectre] NOT FOUND")
            print("  Set VB_SPECTRE_BIN to the spectre command (a site wrapper with arguments")
            print("  works), or VB_CADENCE_CSHRC to a script that sets up the Cadence environment.")

    print("\n[spectre] probing...", flush=True)
    if is_local:
        try:
            if environment.script:
                result = subprocess.run(
                    ["sh", "-c", environment.wrap(probe)],
                    capture_output=True, text=True, timeout=30,
                )
                if result.returncode != 0 and result.stderr.strip():
                    print(f"[spectre] environment/probe error: {result.stderr.strip()}")
                    return
                report(*parse_spectre_probe(result.stdout))
            else:
                report(*probe_spectre_locally(spectre_bin))
        except Exception as e:
            print(f"[spectre] error: {e}")
        return

    # Remote mode — one SSH command; the selector is sourced before the probe.
    ssh = None
    try:
        ssh = SSHClient.from_env(keep_remote_files=True, profile=profile)
        runner = ssh.spectre_runner
        if runner is None:
            print("[spectre] local mode (no SSH runner)")
            return
        runner._verbose = False
        result = runner.run_command(environment.wrap(probe), timeout=60)
        if result.returncode != 0 and result.stderr.strip():
            print(f"[spectre] environment/probe error: {result.stderr.strip()}")
            return
        report(*parse_spectre_probe(result.stdout))
    except Exception as e:
        print(f"[spectre] error: {e}")
    finally:
        if ssh is not None:
            ssh.close()


def _discover_profiles() -> list[str | None]:
    """Scan environment for configured legacy or role-specific hosts.

    Returns a list where None represents the default (unsuffixed) profile
    and strings represent named profiles.
    """
    profiles: list[str | None] = []
    seen: set[str | None] = set()
    pattern = re.compile(r"^VB_(?:REMOTE|GUI|DEPLOY|DAEMON|SPECTRE)_HOST(?:_(.+))?$")
    for key in sorted(os.environ):
        m = pattern.match(key)
        if m and os.environ[key].strip():
            value = m.group(1)  # None for default, name for suffixed
            if value not in seen:
                seen.add(value)
                profiles.append(value)
    return profiles


def _for_each_profile(fn: Callable[[], int]) -> int:
    """Run *fn* for each profile. If -p was given, run only that one.

    Returns 0 if any profile succeeded (returned 0), 1 otherwise.
    """
    profile = _get_cli_profile()
    if profile is not None:
        return fn()
    profiles = _discover_profiles()
    if not profiles:
        print("No profiles found. Set VB_REMOTE_HOST or explicit VB_*_HOST roles in .env first.")
        return 1
    any_ok = False
    for i, p in enumerate(profiles):
        _CLI_PROFILE[0] = p
        ret = fn()
        if ret == 0:
            any_ok = True
        if i < len(profiles) - 1:
            print()
    return 0 if any_ok else 1


def cli_status(selected_port: int | None = None, *, inspect_state: bool = False) -> int:
    _load_cli_env()
    if _CLI_JSON_ENVELOPE[0] and not inspect_state:
        from virtuoso_bridge.transport.tunnel import SSHClient
        profile = _get_cli_profile()
        from virtuoso_bridge.daemon_auth import project_profile
        report = {"tunnel_running": SSHClient.is_running(profile),
                  "deployment": SSHClient.deployment_status(profile)}
        if project_profile(profile):
            valid, reason = SSHClient.verify_staged_files(profile, SSHClient.read_state(profile) or {})
            report.update(staged_files_verified=valid, staged_files_reason=reason)
        print(json.dumps(report))
        return 0
    if inspect_state:
        from virtuoso_bridge.transport.tunnel import SSHClient
        print(json.dumps(SSHClient.inspect_states(_get_cli_profile()), indent=2))
        return 0
    return _for_each_profile(lambda: _print_status(selected_port))


# -- doctor -----------------------------------------------------------------

def cli_doctor(*, json_output: bool = False) -> int:
    """Run the read-only setup checks; exit 1 when any check FAILs."""
    import json

    from virtuoso_bridge import doctor

    env_path, env_error = None, ""
    try:
        env_path = load_vb_env()
    except FileNotFoundError as exc:
        env_error = str(exc)
    profile = _get_cli_profile()
    ctx = doctor.DoctorContext(profile, env_path=env_path, env_error=env_error)
    if not json_output:
        label = f" [{profile}]" if profile else ""
        print(f"virtuoso-bridge doctor{label}: read-only, changes nothing", flush=True)
    try:
        results = doctor.run_checks(
            ctx,
            on_result=None if json_output else (
                lambda result: print(doctor.format_result(result), flush=True)),
        )
    finally:
        ctx.close()
    if json_output:
        print(json.dumps([result.to_dict() for result in results], indent=2, ensure_ascii=False))
    else:
        print(doctor.format_summary(results))
    return doctor.exit_code(results)


def cli_request_status(
    *, request_id: str | None = None, timeout: float = 10.0
) -> int:
    """Read the daemon request ledger without using the CIW request channel."""
    timeout = _positive_finite_timeout(timeout)
    _load_cli_env()
    from virtuoso_bridge.transport.tunnel import SSHClient

    payload = SSHClient.read_request_status(
        _get_cli_profile(), request_id=request_id, timeout=timeout
    )
    if payload is None:
        print(json.dumps({"status": "unavailable", "request_id": request_id}))
        return 1
    print(json.dumps(payload, ensure_ascii=False, sort_keys=True))
    if request_id and payload.get("request") is None:
        return 1
    return 0


def cli_deployment_status(*, timeout: float = 10.0) -> int:
    """Compare packaged, staged, and running daemon identities."""
    timeout = _positive_finite_timeout(timeout)
    _load_cli_env()
    from virtuoso_bridge.transport.tunnel import SSHClient

    payload = SSHClient.deployment_status(
        _get_cli_profile(), timeout=timeout
    )
    print(json.dumps(payload, ensure_ascii=False, sort_keys=True))
    return 0 if (
        payload.get("local_matches_deployed")
        and payload.get("deployed_matches_running")
        and payload.get("running_heartbeat_fresh")
    ) else 2


def cli_session_status(*, expected_epoch: str, timeout: float = 15.0) -> int:
    """Inspect a pinned, idle session without making CIW calls or staging files."""
    _load_cli_env()
    from virtuoso_bridge.transport.tunnel import SSHClient, heartbeat_is_fresh
    profile = _get_cli_profile()
    deadline = time.monotonic() + _positive_finite_timeout(timeout)
    ledger = SSHClient.read_request_status(profile, timeout=_restart_remaining(deadline, "session ledger"))
    if not ledger or any(k not in ledger for k in ("requests", "queue_depth", "active_request_id")):
        raise RuntimeError("Session ledger is unavailable or incomplete")
    reason = _restart_busy_reason(ledger)
    if (reason or type(ledger.get("queue_depth")) is not int or ledger["queue_depth"] != 0
            or type(ledger.get("daemon_pid")) is not int or ledger["daemon_pid"] <= 0
            or not heartbeat_is_fresh(ledger)):
        raise RuntimeError(reason or "Session heartbeat is stale")
    deployment = SSHClient.deployment_status(profile, timeout=_restart_remaining(deadline, "loaded identity"))
    if (not expected_epoch or ledger.get("daemon_epoch") != expected_epoch
            or deployment.get("running_daemon_epoch") != expected_epoch
            or not deployment.get("running_identity_verified")
            or not deployment.get("running_heartbeat_fresh")
            or ledger.get("daemon_build_sha256") != deployment.get("running_daemon_sha256")):
        raise RuntimeError("Pinned session identity is not verified")
    print(json.dumps({"idle": True, "identity_verified": True, "daemon_epoch": expected_epoch,
                      "daemon_build_sha256": ledger.get("daemon_build_sha256"),
                      "daemon_pid": ledger.get("daemon_pid"), "profile": profile}))
    return 0


_REQUEST_PENDING_STATES = frozenset({
    "queued",
    "running",
    "timed_out_pending",
    "late_waiting_operator",
})
_REQUEST_KNOWN_TERMINAL_STATES = frozenset({
    "expired_before_dispatch",
    "succeeded",
    "failed",
    "succeeded_after_timeout",
    "failed_after_timeout",
})


def _is_sha256(value: object) -> bool:
    return bool(re.fullmatch(r"[0-9a-f]{64}", str(value or "")))


def _terminal_proof_errors(
    request: dict[str, object],
    request_id: str,
    expected: dict[str, object],
) -> list[str]:
    """Return fail-closed identity/integrity errors for one terminal proof."""
    errors: list[str] = []
    required_expected = {
        "request_digest_sha256",
        "operation_class",
        "daemon_epoch",
        "daemon_build_sha256",
        "request_generation",
        "protocol_version",
    }
    for key in sorted(required_expected):
        if expected.get(key) in (None, ""):
            errors.append(f"missing-expected-{key.replace('_', '-')}")
    if errors:
        return errors

    if request.get("state") == "expired_before_dispatch":
        proof = request.get("pre_dispatch_proof")
        if not isinstance(proof, dict):
            return ["pre-dispatch-proof-missing"]
        exact = dict(expected, request_id=request_id, state="expired_before_dispatch",
                     schema_version=1, execution_dispatched=False)
        for key, value in exact.items():
            if proof.get(key) != value or (key == "execution_dispatched" and proof.get(key) is not False):
                errors.append(f"pre-dispatch-proof-{key}-mismatch")
        for key in ("request_id", "request_digest_sha256", "operation_class", "request_generation", "protocol_version"):
            if request.get(key) != exact[key]:
                errors.append(f"pre-dispatch-request-{key}-mismatch")
        for key in ("daemon_epoch", "daemon_build_sha256"):
            if request.get("admitted_" + key) != expected[key]:
                errors.append(f"pre-dispatch-admitted-{key}-mismatch")
        if request.get("execution_dispatched") is not False:
            errors.append("pre-dispatch-request-not-proven")
        try:
            finished = float(proof.get("finished_at_epoch"))
            if not math.isfinite(finished) or finished <= 0:
                raise ValueError
        except (ValueError, TypeError):
            errors.append("pre-dispatch-proof-finish-invalid")
        return errors

    proof = request.get("terminal_proof")
    if not isinstance(proof, dict):
        return ["terminal-proof-missing"]
    if proof.get("schema_version") != 1:
        errors.append("terminal-proof-schema-unsupported")
    if proof.get("complete_frame") is not True:
        errors.append("terminal-proof-frame-incomplete")

    state = str(request.get("state") or "")
    expected_marker = (
        "STX" if state in {"succeeded", "succeeded_after_timeout"} else "NAK"
    )
    exact_fields = {
        "request_id": request_id,
        "request_digest_sha256": expected["request_digest_sha256"],
        "operation_class": expected["operation_class"],
        "daemon_epoch": expected["daemon_epoch"],
        "daemon_build_sha256": expected["daemon_build_sha256"],
        "request_generation": expected["request_generation"],
        "protocol_version": expected["protocol_version"],
        "state": state,
        "response_marker": expected_marker,
    }
    for key, value in exact_fields.items():
        if proof.get(key) != value:
            errors.append(f"terminal-proof-{key.replace('_', '-')}-mismatch")

    request_fields = {
        "request_id": request_id,
        "request_digest_sha256": expected["request_digest_sha256"],
        "operation_class": expected["operation_class"],
        "admitted_daemon_epoch": expected["daemon_epoch"],
        "admitted_daemon_build_sha256": expected["daemon_build_sha256"],
        "request_generation": expected["request_generation"],
        "protocol_version": expected["protocol_version"],
    }
    for key, value in request_fields.items():
        if request.get(key) != value:
            errors.append(f"request-{key.replace('_', '-')}-mismatch")

    for key in (
        "response_marker",
        "response_digest_sha256",
        "payload_digest_sha256",
        "response_size_bytes",
        "finished_at_epoch",
    ):
        if request.get(key) != proof.get(key):
            errors.append(f"request-terminal-proof-{key.replace('_', '-')}-mismatch")

    for key in (
        "request_digest_sha256",
        "daemon_build_sha256",
        "response_digest_sha256",
        "payload_digest_sha256",
    ):
        if not _is_sha256(proof.get(key)):
            errors.append(f"terminal-proof-{key.replace('_', '-')}-invalid")
    response_size = proof.get("response_size_bytes")
    if (
        isinstance(response_size, bool)
        or not isinstance(response_size, int)
        or response_size < 0
    ):
        errors.append("terminal-proof-response-size-invalid")
    try:
        finished_at = float(proof.get("finished_at_epoch"))
        if not math.isfinite(finished_at) or finished_at <= 0:
            raise ValueError
    except (TypeError, ValueError):
        errors.append("terminal-proof-finished-at-invalid")
    return sorted(set(errors))


def _classify_request_reconciliation(
    payload: dict[str, object] | None,
    request_id: str,
    *,
    expected_terminal_proof: dict[str, object] | None = None,
    require_terminal_proof: bool = False,
) -> dict[str, object]:
    request = payload.get("request") if payload else None
    if not isinstance(request, dict):
        return {
            "request_id": request_id,
            "state": None,
            "terminal": False,
            "outcome": "not_found",
            "safe_to_clear_quarantine": False,
        }

    state = str(request.get("state") or "")
    proof_errors: list[str] = []
    if state in _REQUEST_PENDING_STATES:
        outcome = "in_progress"
        terminal = False
        safe_to_clear = False
    else:
        terminal = True
        known_terminal = state in _REQUEST_KNOWN_TERMINAL_STATES
        if known_terminal and require_terminal_proof:
            proof_errors = _terminal_proof_errors(
                request,
                request_id,
                expected_terminal_proof or {},
            )
            expected = expected_terminal_proof or {}
            if payload.get("daemon_epoch") != expected.get("daemon_epoch"):
                proof_errors.append("ledger-daemon-epoch-mismatch")
            if (
                payload.get("daemon_build_sha256")
                != expected.get("daemon_build_sha256")
            ):
                proof_errors.append("ledger-daemon-build-sha256-mismatch")
            safe_to_clear = not proof_errors
            outcome = "known_terminal" if safe_to_clear else "terminal_proof_invalid"
        else:
            safe_to_clear = known_terminal and not require_terminal_proof
            outcome = "known_terminal" if known_terminal else "indeterminate_terminal"
    result = {
        "request_id": request_id,
        "state": state or None,
        "terminal": terminal,
        "outcome": outcome,
        "safe_to_clear_quarantine": safe_to_clear,
        "response_marker": request.get("response_marker"),
        "operation_class": request.get("operation_class"),
        "request_digest_sha256": request.get("request_digest_sha256"),
        "daemon_epoch": payload.get("daemon_epoch") if payload else None,
        "heartbeat_at_epoch": payload.get("heartbeat_at_epoch") if payload else None,
        "heartbeat_age_seconds": payload.get("heartbeat_age_seconds") if payload else None,
    }
    if state not in _REQUEST_PENDING_STATES:
        result["terminal_proof"] = request.get("terminal_proof")
        if state == "expired_before_dispatch":
            result["pre_dispatch_proof"] = request.get("pre_dispatch_proof")
        result["proof_errors"] = proof_errors
    return result


def cli_request_await(
    *,
    request_id: str,
    timeout: float = 60.0,
    poll_interval: float = 1.0,
    require_terminal_proof: bool = False,
    expected_request_digest_sha256: str | None = None,
    expected_operation_class: str | None = None,
    expected_daemon_epoch: str | None = None,
    expected_daemon_build_sha256: str | None = None,
    expected_request_generation: str | None = None,
    expected_protocol_version: int | None = None,
) -> int:
    """Wait for a ledger terminal state without replaying the request."""
    timeout = _positive_finite_timeout(timeout)
    poll_interval = _positive_finite_timeout(poll_interval)

    _load_cli_env()
    from virtuoso_bridge.transport.tunnel import SSHClient

    deadline = time.monotonic() + timeout
    first_epoch: str | None = None
    latest: dict[str, object] | None = None
    stable_terminal_signature: str | None = None
    expected_terminal_proof: dict[str, object] = {
        "request_digest_sha256": expected_request_digest_sha256,
        "operation_class": expected_operation_class,
        "daemon_epoch": expected_daemon_epoch,
        "daemon_build_sha256": expected_daemon_build_sha256,
        "request_generation": expected_request_generation,
        "protocol_version": expected_protocol_version,
    }
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            payload = None
        else:
            payload = SSHClient.read_request_status(
                _get_cli_profile(),
                request_id=request_id,
                timeout=min(10.0, remaining),
            )
        if payload is not None:
            latest = dict(payload)
            epoch_value = payload.get("daemon_epoch")
            epoch = str(epoch_value) if epoch_value else None
            if first_epoch is None:
                first_epoch = epoch
            latest["observed_daemon_epoch"] = first_epoch
            latest["daemon_epoch_changed"] = bool(
                first_epoch and epoch and first_epoch != epoch
            )
            reconciliation = _classify_request_reconciliation(
                latest,
                request_id,
                expected_terminal_proof=expected_terminal_proof,
                require_terminal_proof=require_terminal_proof,
            )
            if latest["daemon_epoch_changed"] and reconciliation["outcome"] == "not_found":
                reconciliation = dict(reconciliation)
                reconciliation.update({
                    "terminal": True,
                    "outcome": "indeterminate_terminal",
                    "state": "orphaned_unknown_after_daemon_restart",
                })
            if (
                require_terminal_proof
                and reconciliation["terminal"]
                and reconciliation["safe_to_clear_quarantine"]
            ):
                signature = json.dumps(
                    {
                        "request": latest.get("request"),
                        "daemon_epoch": latest.get("daemon_epoch"),
                        "daemon_build_sha256": latest.get("daemon_build_sha256"),
                        "expected": expected_terminal_proof,
                    },
                    ensure_ascii=False,
                    sort_keys=True,
                    separators=(",", ":"),
                )
                if signature != stable_terminal_signature:
                    stable_terminal_signature = signature
                    reconciliation = dict(reconciliation)
                    reconciliation.update({
                        "terminal": False,
                        "safe_to_clear_quarantine": False,
                        "outcome": "terminal_proof_pending_stability",
                        "stable_reads": 1,
                    })
                else:
                    reconciliation = dict(reconciliation)
                    reconciliation["stable_reads"] = 2
            elif require_terminal_proof:
                stable_terminal_signature = None
            latest["reconciliation"] = reconciliation
            if reconciliation["terminal"]:
                print(json.dumps(latest, ensure_ascii=False, sort_keys=True))
                return 0
        elif require_terminal_proof:
            stable_terminal_signature = None

        remaining = deadline - time.monotonic()
        if remaining <= 0:
            result = dict(latest or {
                "schema_version": 1,
                "daemon_epoch": None,
                "request": None,
            })
            result["reconciliation"] = {
                "request_id": request_id,
                "state": (
                    result.get("request", {}).get("state")
                    if isinstance(result.get("request"), dict)
                    else None
                ),
                "terminal": False,
                "outcome": "wait_timeout",
                "safe_to_clear_quarantine": False,
            }
            print(json.dumps(result, ensure_ascii=False, sort_keys=True))
            return 2
        time.sleep(min(poll_interval, remaining))


# -- license ----------------------------------------------------------------

def cli_license() -> int:
    _load_cli_env()
    profile = _get_cli_profile()
    from virtuoso_bridge.transport.tunnel import SSHClient
    if not SSHClient.is_running(profile):
        hint = f"Run `virtuoso-bridge start -p {profile}` first." if profile else "Run `virtuoso-bridge start` first."
        print(f"No tunnel running. {hint}")
        return 1

    from virtuoso_bridge.transport.tunnel import _is_localhost
    from virtuoso_bridge.spectre.runner import SpectreSimulator

    suffix = f"_{profile}" if profile else ""
    configured_host = remote_host_roles_from_os(profile, load=False).spectre_host or ""

    ssh = None
    try:
        if _is_localhost(configured_host):
            sim = SpectreSimulator.from_env(profile=profile)
        else:
            # Create SSHRunner with verbose=False to suppress [cmd] output
            ssh = SSHClient.from_env(keep_remote_files=True, profile=profile)
            runner = ssh.spectre_runner
            if runner is None:
                print("No SSH runner available for remote license check.")
                return 1
            runner._verbose = False
            sim = SpectreSimulator.from_env(profile=profile, ssh_runner=runner)

        info = sim.check_license()

        print(f"[spectre] {info.get('spectre_path') or 'NOT FOUND'}")
        if info.get("version"):
            print(f"  version: {info['version']}")
        licenses = info.get("licenses", [])
        if licenses:
            print(f"\n[licenses in use] ({len(licenses)} features)")
            for line in licenses:
                print(f"  {line}")

        return 0 if info.get("ok") else 1
    finally:
        if ssh is not None:
            ssh.close()


# -- main -------------------------------------------------------------------

def _make_ssh_runner() -> tuple["SSHRunner | None", str]:
    """Create an SSHRunner from .env config (for X11 commands).

    In local mode (the resolved GUI host is this machine) return ``(None, user)`` so
    the X11 helper runs locally via subprocess instead of trying to SSH to
    localhost (which fails without passwordless key auth). Mirrors the local
    detection used by the daemon/tunnel path.
    """
    from virtuoso_bridge.transport.ssh import SSHRunner
    from virtuoso_bridge.transport.tunnel import _is_localhost

    profile = _get_cli_profile()
    roles = remote_host_roles_from_os(profile, load=False)
    remote_host = roles.gui_host or ""
    remote_user = roles.remote_user or ""
    jump_host = roles.jump_for(remote_host)
    jump_user = roles.jump_user or remote_user or None
    if not remote_host:
        raise SystemExit("Error: VB_GUI_HOST or VB_REMOTE_HOST not set")
    if _is_localhost(remote_host):
        return None, remote_user
    backend_env = ssh_backend_env_from_os(profile)
    proxy_url = ssh_proxy_url_from_os(profile)
    return SSHRunner(
        host=remote_host,
        user=remote_user,
        jump_host=jump_host,
        jump_user=jump_user,
        backend=backend_env.backend,
        max_sessions=backend_env.max_sessions,
        proxy_url=proxy_url,
    ), remote_user


def cli_load(*, file: str, timeout: float = 60, quiet: bool = False,
             expected_sha256: str | None = None, expected_context: str | None = None,
             expected_environment: str | None = None, request_id: str | None = None,
             expected_bundle: str | None = None,
             prepared_receipt: str | None = None,
             lib: str | None = None, cell: str | None = None, view: str = "layout",
             save: bool = False, require_window: bool = False) -> int:
    """Execute a SKILL .il file in the running Virtuoso session.

    SKILL loads an immutable copy with the original filename and unchanged
    line numbers. ``metadata.script_load.source_map`` maps that artifact
    back to the development file. Nested loads keep normal CIW resolution;
    their observed dependency hashes are not execution attestations.

    Output: the full ``VirtuosoResult`` serialised as JSON on stdout
    (status, output, errors, warnings, execution_time, metadata).
    Designed for VS Code tasks / code-runner / wrapper scripts to
    consume without re-parsing terminal text.  ``--quiet`` suppresses
    the JSON; only the exit code remains.

    Returns: 0 on SUCCESS, 1 on SKILL-side error, 2 on missing local
    file.
    """
    import json
    import sys
    from pathlib import Path

    import virtuoso_bridge as _vb_pkg
    from virtuoso_bridge.models import ExecutionStatus

    # Missing file is a common user typo (often from VS Code tasks
    # passing an unsaved/renamed buffer).  Fail fast before loading env
    # so the error message isn't preceded by a "using .env: ..." line.
    p = Path(file)
    if not p.is_file():
        print(f"ERROR: file not found: {p}", file=sys.stderr)
        return 2

    _load_cli_env()
    options = {}
    if expected_sha256 is not None:
        options["expected_sha256"] = expected_sha256
    if expected_context is not None:
        options["expected_context"] = json.loads(Path(expected_context).read_text(encoding="utf-8-sig"))
    if expected_environment is not None:
        options["expected_environment"] = json.loads(Path(expected_environment).read_text(encoding="utf-8-sig"))
    if request_id is not None:
        options["request_id"] = request_id
    if prepared_receipt is not None:
        options["prepared_receipt_path"] = prepared_receipt
    if expected_bundle is not None:
        manifest = json.loads(Path(expected_bundle).read_text(encoding="utf-8-sig"))
        options["expected_files"] = {str(Path(r["snapshot_path"]).resolve()): r["sha256"] for r in manifest["files"]}
    if lib is not None or cell is not None:
        if not lib or not cell:
            raise ValueError("Both --lib and --cell are required")
        options.update(target={"lib": lib, "cell": cell, "view": view}, save=save, require_window=require_window)
    elif save or require_window:
        raise ValueError("--save and --require-window require --lib and --cell")
    client = _vb_pkg.VirtuosoClient.from_env(profile=_get_cli_profile(), timeout=timeout)
    try:
        result = client.load_il(p, timeout=timeout, **options)
    finally:
        _close_quietly(client)

    if not quiet:
        # Stable contract: dump the VirtuosoResult exactly as the model
        # defines it.  Consumers (VS Code task output, scripts) should
        # rely on these field names rather than scraping prose.
        print(json.dumps(
            result.model_dump(mode="json"),
            indent=2, ensure_ascii=False, default=str,
        ))

    return 0 if result.status == ExecutionStatus.SUCCESS else 1


def _probe_ciw_once(profile, timeout):
    """Check ownership without the normal client's separate SKILL user query."""
    from virtuoso_bridge.transport.tunnel import SSHClient
    from virtuoso_bridge.virtuoso.basic.bridge import VirtuosoClient

    deadline = time.monotonic() + timeout
    state = SSHClient.read_state(profile)
    if not state or not SSHClient.is_running(profile) or not SSHClient.staged_profile_config_matches_current(profile):
        raise RuntimeError("No matching prepared endpoint for the CIW probe")
    from virtuoso_bridge.daemon_auth import project_profile
    if project_profile(profile):
        SSHClient.require_project_state(profile, state)
    ssh = SSHClient.from_env(profile=profile, keep_remote_files=True, create_auth_token=False)
    try:
        key = _state_or_local_daemon_token(state, profile, ssh_client=ssh, timeout=timeout)
        if not key:
            raise RuntimeError("Cannot verify CIW probe owner without signed hello")
        client = VirtuosoClient(host="127.0.0.1", port=state["port"], profile=profile,
                                daemon_token=key, log_to_ciw=False)
        caps = client._ensure_daemon_capabilities(deadline)
        pid = caps.get("virtuoso_pid")
        if caps.get("auth") != "on" or type(pid) is not int or pid <= 0:
            raise RuntimeError("Unverified CIW probe identity")
        if ssh.ssh_runner is not None:
            owner = ssh.ssh_runner.run_command(
                f'test "$(stat -c %u /proc/{pid})" = "$(id -u)"',
                timeout=client._remaining_timeout(deadline), retry_transport_errors=False,
            )
            if owner.returncode:
                raise RuntimeError("CIW probe owner mismatch")
        client._expected_ciw_pid = pid
        return client.execute_skill("1+1", timeout=client._remaining_timeout(deadline),
                                    operation_class=OperationClass.READ_ONLY, retry_connect=False)
    finally:
        ssh.close()


def cli_eval(*, skill: str | None, stdin: bool, timeout: float = 60,
             ciw_probe: bool = False,
             quiet: bool = False,
             operation_class: OperationClass = OperationClass.UNKNOWN,
             expected_context: str | None = None, expected_environment: str | None = None) -> int:
    """Execute a SKILL expression in the running Virtuoso session.

    Companion to :func:`cli_load` for one-liners and round-trip checks
    where wrapping the snippet in a temp ``.il`` file would be friction.
    Source the SKILL from argv (``virtuoso-bridge eval 'getCurrentTime()'``)
    or from stdin (``echo 'expr' | virtuoso-bridge eval --stdin``); the
    latter sidesteps shell-quoting pain for snippets full of ``"``,
    parens, and quoted symbols.

    Output: same JSON shape as :func:`cli_load` so consumers don't need
    to branch on which command produced the result.

    Returns: 0 on SUCCESS, 1 on SKILL-side error, 2 on input misuse
    (no SKILL provided, or both argv and ``--stdin`` given).
    """
    import json
    import sys

    import virtuoso_bridge as _vb_pkg
    from virtuoso_bridge.models import ExecutionStatus

    if stdin and skill is not None:
        print("ERROR: pass SKILL via argv OR --stdin, not both",
              file=sys.stderr)
        return 2
    if stdin:
        skill = sys.stdin.read()
    if skill is None or not skill.strip():
        print("ERROR: empty SKILL expression", file=sys.stderr)
        return 2

    # Wrap in progn(...) on its own lines so that:
    #   * multi-statement inputs (`printf(...) "ret"`) work without the
    #     user adding progn themselves, also against daemons started by
    #     older releases, whose single-line path takes only one form;
    #   * trailing `; comment` doesn't swallow the closing paren --
    #     the wrapping newline before `)` terminates the line comment;
    #   * embedded newlines (heredoc / multi-line input) flow through
    #     unchanged.
    # The newlines also force the daemon onto its multi-line code path
    # (temp-file + load), which handles `progn` reliably.
    wrapped = f"progn(\n{skill}\n)"
    if expected_environment is not None:
        from pathlib import Path
        from virtuoso_bridge.virtuoso.environment import guard_environment
        wrapped = guard_environment(wrapped, json.loads(Path(expected_environment).read_text(encoding="utf-8-sig")))
    if expected_context is not None:
        from pathlib import Path
        from virtuoso_bridge.virtuoso.development import guard_context
        wrapped = guard_context(wrapped, json.loads(Path(expected_context).read_text(encoding="utf-8-sig")))

    _load_cli_env()
    if ciw_probe:
        if (skill != "1+1" or operation_class != OperationClass.READ_ONLY
                or expected_context is not None or expected_environment is not None):
            raise ValueError("CIW probe only supports the fixed read-only expression")
        result = _probe_ciw_once(_get_cli_profile(), timeout)
    else:
        client = _vb_pkg.VirtuosoClient.from_env(profile=_get_cli_profile(), timeout=timeout)
        try:
            result = client.execute_skill(
            wrapped,
            timeout=timeout,
            operation_class=operation_class,
        )
        finally:
            _close_quietly(client)

    if not quiet:
        print(json.dumps(
            result.model_dump(mode="json"),
            indent=2, ensure_ascii=False, default=str,
        ))

    return 0 if result.status == ExecutionStatus.SUCCESS else 1


def cli_tools(name=None, input_file=None, *, timeout=30, request_id=None):
    from pathlib import Path
    from virtuoso_bridge.semantic_tools import catalogue, invoke_tool
    if name is None:
        print(json.dumps(catalogue(), ensure_ascii=False, indent=2))
        return 0
    values = json.loads(Path(input_file).read_text(encoding="utf-8-sig")) if input_file else {}
    _load_cli_env()
    from virtuoso_bridge import VirtuosoClient
    client = VirtuosoClient.from_env(profile=_get_cli_profile()) if name != "report.export" else None
    result = invoke_tool(client, name, values, timeout=timeout, request_id=request_id)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    failed = result.get("status") in {"error", "failed"} or result.get("verification", {}).get("status") == "failed"
    failed = failed or bool(result.get("application", {}).get("failed"))
    return 1 if failed else 0


def cli_development(action, *, timeout=15, limit=50, output=None):
    _load_cli_env()
    from virtuoso_bridge import VirtuosoClient
    client = VirtuosoClient.from_env(profile=_get_cli_profile())
    if action == "environment":
        from virtuoso_bridge.virtuoso.environment import environment_context
        result = environment_context(client, timeout=timeout)
    else:
        result = client.editor_context(limit=limit, timeout=timeout) if action == "context" else client.loaded_scripts(timeout=timeout)
    if output:
        from pathlib import Path
        destination = Path(output)
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


def cli_dismiss_dialog(*, legacy_bulk: bool = False) -> int:
    """Find and dismiss blocking Virtuoso GUI dialogs via X11."""
    if not legacy_bulk:
        print("Bulk dismissal is disabled. Use inspect-dialogs --pid PID, then an explicitly authorized dismiss-window action. --legacy-bulk enables unsafe legacy behavior.")
        return 1
    _load_cli_env()
    from virtuoso_bridge.virtuoso import x11
    runner, user = _make_ssh_runner()
    try:
        dialogs = x11.dismiss_dialogs(runner, user, profile=_get_cli_profile(), allow_legacy_bulk=True)
    finally:
        _close_quietly(runner)
    if _CLI_JSON_ENVELOPE[0]:
        print(json.dumps(dialogs, ensure_ascii=False))
        return 1 if any("error" in d or d.get("still_mapped") for d in dialogs) else 0
    if not dialogs:
        print("No dialog windows found.")
        return 0

    for d in dialogs:
        if "error" in d:
            print(f"  Error: {d['error']}")
        elif "dismissed" in d:
            print(f"  Dismissed: {d['dismissed']}")
        elif "title" in d:
            print(f'  Found: "{d["title"]}" at ({d.get("x",0)},{d.get("y",0)})')
    return 1 if any("error" in d or d.get("still_mapped") for d in dialogs) else 0


def _connected_virtuoso_pid(timeout: float) -> int:
    """PID of the CIW behind the running tunnel, from its signed handshake.

    Sends no SKILL, provisions no daemon tokens, and starts nothing: without
    a running tunnel it refuses.
    """
    import virtuoso_bridge as _vb_pkg
    from virtuoso_bridge import daemon_auth
    from virtuoso_bridge.transport.tunnel import SSHClient

    profile = _get_cli_profile()
    if not SSHClient.is_running(profile):
        raise RuntimeError("no running bridge tunnel identifies the CIW; pass --pid PID")
    state = SSHClient.read_state(profile)
    if not state or "port" not in state:
        raise RuntimeError("Tunnel state file is missing or invalid.")
    port = int(state["port"])
    deadline = time.monotonic() + timeout
    ssh = SSHClient.from_env(keep_remote_files=True, profile=profile)
    client = None
    try:
        token: str | None = None
        from_cache = False
        if not getattr(ssh, "_discover_instances", False) and getattr(ssh, "ssh_runner", None) is not None:
            cache = ssh.remote_cache_path()
            cached = daemon_auth.read_remote_cache(cache).get("token") if cache else None
            if isinstance(cached, str) and daemon_auth.is_valid_token(cached):
                token = cached.lower()
                from_cache = True
        if token is None:
            token = ssh.read_daemon_token()
        if not token:
            raise RuntimeError("no readable bridge daemon token; pass --pid PID or run start")
        client = _vb_pkg.VirtuosoClient(
            host="127.0.0.1",
            port=port,
            timeout=max(1, int(timeout)),
            tunnel=ssh,
            log_to_ciw=False,
            daemon_token=token,
        )
        use_current = getattr(client, "use_current_selection", None)
        if callable(use_current):
            use_current()
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("bridge handshake timed out")
        try:
            return client.dialogs.connected_pid(timeout=remaining)
        except daemon_auth.DaemonAuthError:
            if not from_cache:
                raise
            fresh = ssh.read_daemon_token()
            if not fresh or fresh == token:
                raise
            client.daemon_token = fresh
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("bridge handshake timed out")
            return client.dialogs.connected_pid(timeout=remaining)
    finally:
        if client is not None and callable(getattr(client, "close", None)):
            client.close()
        else:
            _close_quietly(ssh)


def cli_inspect_dialogs(
    *, pid: int | None = None, display: str | None = None, ciw_window: str | None = None,
    timeout: float = 15, json_output: bool = False,
) -> int:
    """Read one GUI process; never send SKILL.

    Without *pid*, the CIW is the one the running tunnel's daemon proves in
    its authenticated handshake (still no SKILL).
    """
    import json
    from virtuoso_bridge.virtuoso import x11
    from virtuoso_bridge.virtuoso.dialogs import DialogInspection, DialogTarget, parse_inspection

    if pid is None:
        started = time.monotonic()
        try:
            load_vb_env()
            pid = _connected_virtuoso_pid(timeout)
        except (Exception, SystemExit) as exc:
            message = f"Cannot identify the CIW from the bridge handshake: {exc}"
            if json_output:
                print(json.dumps({"status": "indeterminate", "target": None, "dialogs": [],
                                  "diagnostics": [message]}, indent=2, ensure_ascii=False))
            else:
                print(message, file=sys.stderr)
            return 1
        timeout = max(1.0, timeout - (time.monotonic() - started))
    try:
        target = DialogTarget(pid=pid, display=display, ciw_window=ciw_window)
    except ValueError as exc:
        print(f"Invalid inspection target: {exc}", file=sys.stderr)
        return 1
    runner = None
    try:
        load_vb_env()
        runner, user = _make_ssh_runner()
        payload = x11.inspect_dialogs(
            runner, user, pid=pid, display=display, ciw_window=ciw_window,
            profile=_get_cli_profile(), timeout=timeout,
        )
        report = parse_inspection(payload, target)
    except (Exception, SystemExit) as exc:
        report = DialogInspection(status="indeterminate", target=target, diagnostics=[str(exc)])
    finally:
        _close_quietly(runner)
    if json_output:
        print(json.dumps(report.model_dump(), indent=2, ensure_ascii=False))
    else:
        print(f"CIW {report.target.pid}: {report.status}")
        for item in report.dialogs:
            print(f"  {item.get('window_id', '?')}: {item.get('title') or '(untitled)'}")
        for message in report.diagnostics:
            print(f"  {message}")
    return {"clear": 0, "blocked": 2, "indeterminate": 1}[report.status]


def cli_list_windows(*, json_output: bool = False, top_level: bool = False) -> int:
    """List Virtuoso-related X11 windows without dismissing anything."""
    import json

    if json_output:
        load_vb_env()
    else:
        _load_cli_env()
    from virtuoso_bridge.virtuoso import x11
    runner, user = _make_ssh_runner()
    try:
        windows = x11.list_windows(
            runner,
            user,
            profile=_get_cli_profile(),
            top_level=top_level,
        )
    finally:
        _close_quietly(runner)
    if json_output:
        print(json.dumps(windows, indent=2, ensure_ascii=False, default=str))
        return 0
    if not windows:
        print("No Virtuoso X11 windows found.")
        return 0
    for w in windows:
        geo = w.get("geometry") or {}
        title = w.get("title") or "(untitled)"
        print(
            f"{w.get('dismiss_id') or w.get('window_id')} "
            f"[{w.get('kind', 'window')}] {title} "
            f"{geo.get('w', 0)}x{geo.get('h', 0)}+{geo.get('x', 0)}+{geo.get('y', 0)} "
            f"action={w.get('suggested_action') or '-'}"
        )
    return 0


def cli_gui(*, action: str, window: str | None = None, at: str | None = None,
            text: str | None = None, keys: list[str] | None = None,
            geometry: str | None = None, count: int = 1, output: str | None = None,
            region: str | None = None, scale: float | None = None,
            shot: str | None = None, display: str | None = None) -> int:
    """Last-resort X11 form driving; see skills/virtuoso/references/gui-fallback.md."""
    import json
    _load_cli_env()
    from virtuoso_bridge.virtuoso.x11_gui import GuiActionError, X11Gui, check_gui_profile, window_dict

    def ints(value: str, n: int, name: str) -> list[int]:
        parts = [int(v) for v in value.replace("x", ",").replace("+", ",").split(",") if v != ""]
        if len(parts) != n:
            raise GuiActionError(f"{name} needs {n} integers, got {value!r}")
        return parts

    runner = None
    try:
        profile = check_gui_profile(_get_cli_profile())
        runner, user = _make_ssh_runner()
        gui = X11Gui(runner, user, display=display, profile=profile)
        if action == "windows":
            missing = gui.missing_tools()
            if missing:
                print(f"Missing on GUI host: {', '.join(missing)}", file=sys.stderr)
            print(json.dumps([window_dict(w) for w in gui.windows(window)],
                             indent=2, ensure_ascii=False))
            return 0
        if action == "shot":
            path = gui.screenshot(output or ".", title=window,
                                  region=tuple(ints(region, 4, "--region")) if region else None,
                                  scale=scale)
            print(path)
            return 0
        if not window:
            raise GuiActionError(f"{action} needs --window TITLE_REGEX")
        if action == "pin":
            record = window_dict(gui.pin(window, *ints(geometry or "", 4, "--geometry")))
        elif action == "click":
            x, y = ints(at or "", 2, "--at")
            record = gui.click(window, x, y, count=count)
        elif action == "type":
            x, y = ints(at or "", 2, "--at")
            if text is None:
                raise GuiActionError("type needs --text")
            record = gui.set_text(window, x, y, text)
        elif action == "key":
            record = gui.key(window, *(keys or []))
        else:
            raise GuiActionError(f"unknown gui action {action!r}")
        if shot:
            record["screenshot"] = str(gui.screenshot(shot, title=window))
        print(json.dumps(record, ensure_ascii=False))
        return 0
    except GuiActionError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    finally:
        _close_quietly(runner)


def cli_dismiss_window(
    *, window_id: str, action: str = "enter", display: str | None = None,
    pid: int | None = None,
) -> int:
    """Dismiss one explicit X11 window id via XTest."""
    if pid is not None and pid <= 0:
        print("Error: --pid requires a positive integer")
        return 2
    _load_cli_env()
    from virtuoso_bridge.virtuoso import x11
    runner, user = _make_ssh_runner()
    try:
        results = x11.dismiss_window(
            runner,
            user,
            window_id,
            action=action,
            display=display,
            profile=_get_cli_profile(),
            pid=pid,
        )
    finally:
        _close_quietly(runner)
    if _CLI_JSON_ENVELOPE[0]:
        print(json.dumps(results, ensure_ascii=False))
        return 0 if results and not any("error" in r or r.get("still_mapped") for r in results) else 1
    if not results:
        print("No result returned.")
        return 1
    ok = True
    for result in results:
        if "error" in result:
            ok = False
            print(f"  Error: {result['error']}")
        elif (result.get("status") == "closed" and result.get("closure_confirmed") is True
              and result.get("still_mapped") is False):
            print(
                f"  Dismissed: {result.get('dismissed', window_id)} "
                f"action={result.get('action', action)}"
            )
        else:
            ok = False
            print(f"  Requested: {result.get('window_id', window_id)} "
                  f"action={result.get('action', action)}; closure unverified")
            if result.get("still_mapped") is True:
                print("  Target remains mapped. Do not repeat input automatically; reconcile the original request.")
            if result.get("verification_error"):
                print(f"  Verification: {result['verification_error']}")
    return 0 if ok else 1


def _decode_keyboard_text(value: str) -> str:
    import base64
    import binascii
    try:
        return base64.b64decode(value, validate=True).decode("utf-8")
    except (ValueError, UnicodeError, binascii.Error) as exc:
        raise argparse.ArgumentTypeError("invalid base64 UTF-8 text") from exc


def cli_input_targets(pid):
    _load_cli_env()
    from virtuoso_bridge.virtuoso import x11
    runner, user = _make_ssh_runner()
    try:
        print(json.dumps(x11.input_targets(runner, user, pid=pid, profile=_get_cli_profile()), ensure_ascii=False))
        return 0
    except Exception as exc:
        print(json.dumps({"error": str(exc)}, ensure_ascii=False))
        return 1


def cli_window_input(*, window_id: str, expect_title: str, action: str,
                     x: int, y: int, button: int, to_x: int | None,
                     to_y: int | None, allow_live: bool, dry_run: bool,
                     settle_ms: int, hold_ms: int, drag_duration_ms: int,
                     drag_steps: int, postcondition: str,
                     post_expect_title: str | None, text: str | None = None,
                     key: str | None = None, **input_options) -> int:
    """Perform one explicitly confirmed, bounds-checked X11 pointer action."""
    _load_cli_env()
    from virtuoso_bridge.virtuoso import x11
    runner, user = _make_ssh_runner()
    results = x11.window_input(
        runner,
        user,
        window_id,
        expect_title=expect_title,
        action=action,
        text=text,
        key=key,
        x=x,
        y=y,
        button=button,
        to_x=to_x,
        to_y=to_y,
        allow_live=allow_live,
        dry_run=dry_run,
        settle_ms=settle_ms,
        hold_ms=hold_ms,
        drag_duration_ms=drag_duration_ms,
        drag_steps=drag_steps,
        postcondition=postcondition,
        post_expect_title=post_expect_title,
        profile=_get_cli_profile(),
        **input_options,
    )
    print(json.dumps(results, ensure_ascii=False, default=str))
    return 0 if results and not any("error" in item for item in results) else 1


def cli_bootstrap(*, window_id: str, timeout: int = 12) -> int:
    """Load the generated setup file through one explicit X11 CIW window."""
    _load_cli_env()
    from virtuoso_bridge.daemon_guard import check_daemon_host
    from virtuoso_bridge.transport.tunnel import SSHClient
    from virtuoso_bridge.virtuoso import x11
    from virtuoso_bridge.virtuoso.basic.bridge import VirtuosoClient

    profile = _get_cli_profile()
    state = SSHClient.read_state(profile)
    setup_path = str((state or {}).get("bootstrap_path") or (state or {}).get("compat_setup_path")
                     or (state or {}).get("setup_path") or "")
    if not setup_path:
        resolver = SSHClient.from_env(keep_remote_files=True, profile=profile)
        try:
            setup_path = resolver.existing_setup_path() or ""
        finally:
            resolver.close()
        if not setup_path:
            print("No existing bootstrap found. Set VB_DAEMON_SETUP to the installed shared setup, "
                  "or prepare a private setup with start when no instance is registered; "
                  "then load it in the intended CIW.")
            return 1

    runner, user = _make_ssh_runner()
    try:
        results = x11.bootstrap_ciw(
            runner,
            user,
            window_id,
            setup_path,
            profile=profile,
        )
    finally:
        _close_quietly(runner)
    if not results:
        print("No bootstrap result returned.")
        return 1
    result = results[0]
    if "error" in result:
        print(f"Bootstrap refused: {result['error']}")
        if result.get("title"):
            print(f"  selected title: {result['title']}")
        return 1
    print(f"Injected generated setup into CIW {window_id}:")
    injected_command = str(result.get("command") or f'load("{setup_path}")')
    print(f"  {injected_command}")

    bridge = SSHClient.from_env(keep_remote_files=True, profile=profile)
    try:
        if getattr(bridge, "_discover_instances", False):
            deadline = time.monotonic() + max(timeout, 0)
            while True:
                rows = bridge.list_instances()
                # X11 selected and verified this exact CIW; never authenticate a
                # different unique session as proof that injection succeeded.
                pid = result.get("pid") or result.get("virtuoso_pid")
                if pid is None:
                    print("Bootstrap input sent; CIW PID was not returned, so completion is unverified. "
                          "Use sessions and select the intended instance. Do not repeat input automatically.")
                    return 1
                rows = [row for row in rows if row["pid"] == pid]
                selected = bridge.select_record(rows)
                if selected:
                    bridge.connect_instance(selected, max(1, int(deadline - time.monotonic())), setup_path=setup_path)
                    print("[daemon] OK - bootstrap completed; exact instance authenticated.")
                    return 0
                if time.monotonic() >= deadline:
                    print("Bootstrap input sent; no matching record yet. Completion is unverified.")
                    return 1
                time.sleep(0.25)
        port = int((state or {}).get("port") or bridge.port)
        daemon_token = bridge.ensure_daemon_token()
        deadline = time.monotonic() + max(timeout, 0)
        probe_timeout = max(1, min(5, timeout or 1))
        identity: dict[str, str] = {}
        while True:
            client = None
            try:
                client = VirtuosoClient(host="127.0.0.1", port=port, timeout=probe_timeout, auth_token=bridge.auth_token, daemon_token=daemon_token, profile=profile)
                if client.test_connection(timeout=probe_timeout):
                    print("[daemon] OK - bootstrap completed and the CIW is reachable.")
                    return 0
            except Exception:
                pass
            finally:
                _close_quietly(client)
            try:
                identity = bridge.read_daemon_identity()
            except Exception:
                identity = {}
            reported = identity.get("host", "")
            if reported:
                endpoint_hostname = str(
                    (state or {}).get("daemon_endpoint_hostname")
                    or bridge.probe_daemon_endpoint_hostname()
                )
                host_check = check_daemon_host(
                    daemon_hostname=reported,
                    endpoint_hostname=endpoint_hostname,
                    configured_host=bridge.daemon_host,
                )
                print(f"[daemon] banner host: {reported}")
                if not host_check.ok:
                    suffix = f"_{profile}" if profile else ""
                    print(f"[daemon host] WARNING: {host_check.error}")
                    print(
                        f"Set VB_DAEMON_HOST{suffix}={reported}, keep the GUI host in "
                        f"VB_GUI_HOST{suffix}, then restart the tunnel."
                    )
                    return 1
            if time.monotonic() >= deadline:
                break
            time.sleep(0.25)
    finally:
        bridge.close()

    print("[daemon] NO RESPONSE after bootstrap.")
    if setup_path.startswith("/tmp/") and not identity:
        print("CIW may not see the SSH host's /tmp. Set VB_REMOTE_SCRATCH_ROOT to a shared path.")
    print("Inspect the selected CIW for the exact load error or RAMIC ready banner.")
    return 1



_SCREENSHOT_TARGET: list[str] = ["ciw"]

# Mutable bag for cli_snapshot — set from argparse, read inside the handler.
# `output_root=None` is a sentinel for "user didn't pass -o" — that's what
# selects brief stdout mode.
_SNAPSHOT_OPTS: dict = {
    "output_root": None,
    "json":        False,
    "history":     None,
}

_EXPORT_VISIO_OPTS: dict = {
    "lib":               None,
    "cell":              None,
    "output":            None,
    "stencil":           None,
    "scale":             1.0,
    "exclude_nets":      [],
    "exclude_pins":      ["B"],
    "include_body_pins": False,
    "hidden":            False,
}


def _docs_client():
    """Client for documentation commands, which only use SSH to the docs host.

    ``VirtuosoClient.from_env()`` also asks a running daemon to prove its
    owner through the CIW, so documentation lookups failed whenever the CIW
    was busy or blocked by a dialog. A running daemon is consulted only as a
    fallback, when SSH discovery finds no documentation at all.
    """
    from virtuoso_bridge import VirtuosoClient
    from virtuoso_bridge.profile import resolve_profile
    from virtuoso_bridge.transport.tunnel import SSHClient

    profile = resolve_profile(_get_cli_profile())
    ssh = SSHClient.from_env(keep_remote_files=True, profile=profile)
    client = VirtuosoClient(host="127.0.0.1", port=ssh.port, tunnel=ssh)
    # Consulted only when SSH discovery finds no documentation.
    client._install_root_probe = lambda: _running_daemon_install_root(profile)
    return client


def _running_daemon_install_root(profile: str | None) -> str | None:
    """Install root reported by an already running bridge daemon, or None.

    Documentation fallback for sites whose non-interactive shells cannot find
    Virtuoso (tools only behind site wrapper commands). Only an existing
    tunnel is reused, through the normal authenticated and identity-checked
    client; nothing is started, restarted or deployed. Any failure (no
    tunnel, busy or blocked CIW, failed checks) means "no fallback".
    """
    from virtuoso_bridge import VirtuosoClient
    from virtuoso_bridge.transport.tunnel import SSHClient
    from virtuoso_bridge.virtuoso.basic.bridge import _INSTALL_ROOT_QUERY_TIMEOUT

    client = None
    try:
        if not SSHClient.is_running(profile):
            return None
        client = VirtuosoClient.from_env(
            profile=profile,
            timeout=int(_INSTALL_ROOT_QUERY_TIMEOUT),
            log_to_ciw=False,
        )
        return client._query_install_root()
    except Exception:  # noqa: BLE001 - a fallback must not fail the lookup
        return None
    finally:
        if client is not None:
            client.close()


def _docs_host_label(client) -> str:
    """Name of the host whose Cadence documentation a docs client reads."""
    try:
        host = client._skill_finder_cache_host()
    except Exception:  # noqa: BLE001 - only used in a message
        return "the documentation host"
    return "this machine" if host == "local" else str(host)


def _print_docs_not_found(message: str, *, doc_root_option: bool = False) -> None:
    """Explain that no Cadence documentation was located, and how to fix it."""
    try:
        from virtuoso_bridge.profile import resolve_profile

        profile = resolve_profile(_get_cli_profile())
    except Exception:  # noqa: BLE001
        profile = None
    suffix = f"_{profile}" if profile else ""
    searched = (
        "`virtuoso` on PATH and CADENCE_DOC_ROOT/CDS_INST_DIR/CDSHOME"
        if doc_root_option
        else "`virtuoso` on PATH"
    )
    lines = [
        f"Error: {message}",
        f"  Looked for {searched} in a non-interactive shell on the documentation "
        "host, then asked an already running bridge daemon (if any) for "
        "cdsGetInstPath().",
        f"  Fix: set VB_CADENCE_CSHRC{suffix} to a script that exports the Cadence "
        f"environment (with VB_CADENCE_ENV_SHELL{suffix}=sh for a POSIX sh script), "
        "or start the bridge and load it in Virtuoso.",
    ]
    if doc_root_option:
        lines.append(
            "  --doc-root takes directories on this machine (a local install or "
            "synced copy), not paths on the remote host."
        )
    print("\n".join(lines), file=sys.stderr)


def cli_find(*, query: str | None, mode: str, limit: int, include_desc: bool, json_output: bool) -> int:
    """Search SKILL API documentation from Cadence .fnd files.

    On first run for a given server, downloads the SKILL Finder database
    (~tens of MB) to a local cache.  Subsequent runs use the cache.
    """
    import json as _json
    import sys

    _load_cli_env()
    from virtuoso_bridge.virtuoso.skill_finder import SKILLFinder, SKILLFinderNotFoundError

    if not query:
        print("Error: query argument required for 'skill-find'", file=sys.stderr)
        return 1

    client = _docs_client()
    try:
        try:
            results = client.find_skill(
                query, mode=mode, limit=limit, include_desc=include_desc, missing_ok=False,
            )
        except SKILLFinderNotFoundError as exc:
            _print_docs_not_found(f"{exc}; cannot search for {query!r}.")
            return 1
    finally:
        _close_quietly(client)

    if json_output:
        print(_json.dumps(results, indent=2, ensure_ascii=False))
    else:
        finder = SKILLFinder()
        from virtuoso_bridge.virtuoso.skill_finder.parser import SkillEntry
        entries = [SkillEntry(**r) for r in results]
        print(finder.format_results(entries, query or ""))

    return 0


def cli_skill_info(*, func_name: str, json_output: bool) -> int:
    """Get More Info documentation for a specific SKILL function."""
    import json as _json

    from virtuoso_bridge.virtuoso.skill_finder import SKILLFinderNotFoundError

    _load_cli_env()
    client = _docs_client()
    try:
        try:
            result = client.get_skill_more_info(func_name, missing_ok=False)
        except SKILLFinderNotFoundError as exc:
            _print_docs_not_found(f"{exc}; cannot look up {func_name!r}.")
            return 1
    finally:
        _close_quietly(client)

    if json_output:
        print(_json.dumps(result, indent=2, ensure_ascii=False))
    else:
        if result is None:
            print(f"No More Info found for: {func_name}")
            return 1
        print(f"More Info — {result['func_name']}")
        print(f"  Source  : {result['file_path']}")
        print(f"  Topic   : {result['topic'] or '(whole file)'}")
        print()
        print(result["plain_text"])
    return 0


_DOC_ROOT_HELP = (
    "Cadence doc directory on this machine (a local install or synced copy); "
    "may be repeated. Remote paths are not accepted: omit it to discover the "
    "docs on the remote host"
)
_MISSING_LOCAL_DOC_ROOTS = (
    "Error: no --doc-root directory exists on this machine. --doc-root takes "
    "local directories (a local install or synced copy); omit it to discover "
    "the docs on the remote host through the active profile."
)


def cli_doc_search(
    *,
    query: str | None,
    doc_roots: list[Path],
    limit: int,
    list_roots: bool,
    json_output: bool,
    rebuild_index: bool,
    cache_dir: str | None = None,
) -> int:
    """Search installed Cadence documentation locally or through the bridge."""
    import json as _json
    import sys

    from virtuoso_bridge.runtime_paths import cache_dir as runtime_cache_dir
    from virtuoso_bridge.virtuoso.docs_search import resolve_doc_roots, search_docs

    client = None
    try:
        if doc_roots:
            roots = resolve_doc_roots(doc_roots)
            payload: dict[str, object]
            if list_roots:
                payload = {"ok": True, "doc_roots": [str(root) for root in roots], "results": []}
            else:
                if not query:
                    print("Error: query argument required for 'doc-search'", file=sys.stderr)
                    return 1
                if not roots:
                    print(_MISSING_LOCAL_DOC_ROOTS, file=sys.stderr)
                    return 1
                local_cache_root = (
                    Path(cache_dir).expanduser() if cache_dir else runtime_cache_dir("docs_search") / "local"
                )
                payload = {
                    "ok": True,
                    "query": query,
                    "doc_roots": [str(root) for root in roots],
                    "results": search_docs(
                        query,
                        roots,
                        cache_root=local_cache_root,
                        limit=max(limit, 0),
                        rebuild=rebuild_index,
                        progress=_progress_to_stderr,
                    ),
                }
        else:
            _load_cli_env()
            client = _docs_client()
            if list_roots:
                client_payload = client.search_docs("", limit=0, rebuild_index=rebuild_index)
                payload = {
                    "ok": True,
                    "doc_roots": client_payload.get("doc_roots", []),
                    "results": [],
                }
            else:
                if not query:
                    print("Error: query argument required for 'doc-search'", file=sys.stderr)
                    return 1
                client_payload = client.search_docs(
                    query,
                    limit=max(limit, 0),
                    rebuild_index=rebuild_index,
                    cache_dir=cache_dir,
                    progress=_progress_to_stderr,
                )
                payload = {
                    "ok": True,
                    "query": query,
                    "doc_roots": client_payload.get("doc_roots", []),
                    "results": client_payload.get("results", []),
                }

        if not payload.get("doc_roots") and not list_roots:
            if doc_roots:
                print(_MISSING_LOCAL_DOC_ROOTS, file=sys.stderr)
            else:
                _print_docs_not_found(
                    f"no Cadence documentation found on {_docs_host_label(client)}.",
                    doc_root_option=True,
                )
            return 1
    finally:
        _close_quietly(client)

    if json_output:
        print(_json.dumps(payload, indent=2, ensure_ascii=False))
        return 0

    if list_roots:
        for root in payload["doc_roots"]:
            print(root)
        return 0

    for result in payload.get("results", []):
        if not isinstance(result, dict):
            continue
        location = result.get("target_relative_path") or result.get("relative_path")
        title = result.get("title") or location
        line = result.get("line")
        suffix = f":{line}" if line else ""
        print(f"{location}{suffix} {title}")
        snippet = result.get("snippet")
        if snippet:
            print(f"  {snippet}")
    return 0


def cli_doc_info(
    *,
    doc_roots: list[Path],
    json_output: bool,
) -> int:
    """Report Virtuoso version + documentation structure for doc roots."""
    import json as _json
    import sys

    if doc_roots:
        from virtuoso_bridge.virtuoso.docs_search import doc_root_info_local, resolve_doc_roots

        roots = resolve_doc_roots(doc_roots)
        payload: dict[str, object] = {
            "ok": True,
            "doc_roots": doc_root_info_local(roots),
        }
        if not payload["doc_roots"]:
            print(_MISSING_LOCAL_DOC_ROOTS, file=sys.stderr)
            return 1
    else:
        _load_cli_env()
        client = _docs_client()
        try:
            payload = client.doc_info()
            if not payload.get("doc_roots"):
                _print_docs_not_found(
                    f"no Cadence documentation found on {_docs_host_label(client)}.",
                    doc_root_option=True,
                )
                return 1
        finally:
            _close_quietly(client)

    if json_output:
        print(_json.dumps(payload, indent=2, ensure_ascii=False))
        return 0

    for info in payload["doc_roots"]:
        if not isinstance(info, dict):
            continue
        version = info.get("virtuoso_version") or "unknown"
        source = info.get("version_source") or "none"
        if source == "none":
            version_text = "unknown (no version evidence)"
        else:
            version_text = f"{version} (source: {source})"
        finder = info.get("skill_finder") or {}
        tgf = info.get("api_more_info") or {}
        skdfref = info.get("skdfref") or {}
        print(f"doc root      : {info.get('doc_root')}")
        print(f"install root  : {info.get('install_root')}")
        print(f"virtuoso      : {version_text}")
        sample = ", ".join(info.get("doc_sets_sample", [])[:8])
        more = "" if len(info.get("doc_sets_sample", [])) <= 8 else ", ..."
        print(f"doc sets      : {info.get('doc_set_count')} ({sample}{more})")
        finder_state = (
            f"found, {finder.get('fnd_count')} .fnd files"
            if finder.get("found")
            else "NOT FOUND"
        )
        print(f"skill finder  : {finder.get('path')} ({finder_state})")
        tgf_state = (
            f"found, {tgf.get('tgf_bytes')} bytes"
            if tgf.get("found")
            else "NOT FOUND"
        )
        print(f"more-info tgf : {tgf.get('tgf')} ({tgf_state})")
        style = (
            f"{skdfref.get('style')} ({skdfref.get('html_count')} html pages)"
            if skdfref.get("found")
            else "not present"
        )
        print(f"skdfref       : {style}")
        print()
    return 0


def cli_windows() -> int:
    """List all open Virtuoso windows.

    Annotates the focused line with its bound maestro session (when
    the focused window is an ADE Assembler) and lists all open
    sessions in a footer.  All info comes from a single SKILL round-
    trip — no scp.
    """
    _load_cli_env()
    import sys
    from virtuoso_bridge import VirtuosoClient
    from virtuoso_bridge.virtuoso.maestro.reader._parse_skill import (
        _parse_skill_str_list,
    )

    with VirtuosoClient.from_env(profile=_get_cli_profile()) as client:
        windows = client.list_windows()
        if _CLI_JSON_ENVELOPE[0]:
            print(json.dumps(windows, ensure_ascii=False, default=str))
            return 0
        if not windows:
            print("No windows found.")
            return 1

        # One SKILL call → focused window number + focused window's bound
        # maestro session id (via davSession attribute) + all open sessions.
        focused_num = ""
        focused_session = ""
        sessions: list[str] = []
        try:
            from virtuoso_bridge.models import ExecutionStatus

            r = client.execute_skill(
                "let((w) w = hiGetCurrentWindow() list("
                'if(w && numberp(w~>windowNum) sprintf(nil "%d" w~>windowNum) "")'
                ' if(w && stringp(w->davSession) w->davSession "")'
                " if(isCallable('maeGetSessions) maeGetSessions() nil)))"
            )
            if getattr(r, "status", ExecutionStatus.SUCCESS) == ExecutionStatus.SUCCESS:
                out = (r.output or "").strip()
                if out.startswith("(") and out.endswith(")"):
                    inner = out[1:-1].strip()
                    # First token is a quoted window number; second is a quoted
                    # session string (or nil on older replies); the rest is the
                    # ``maeGetSessions()`` list literal.
                    m = re.match(r'\s*"([^"]*)"\s*(?:"([^"]*)"|nil)\s*(.*)', inner, re.DOTALL)
                    if m:
                        focused_num = m.group(1).strip()
                        focused_session = (m.group(2) or "").strip()
                        sessions = _parse_skill_str_list(m.group(3).strip())
        except Exception:
            pass

    use_color = sys.stdout.isatty()
    BOLD = "\033[1m" if use_color else ""
    RESET = "\033[0m" if use_color else ""

    focused_name = next(
        (w["name"] for w in windows if w["num"] == focused_num), "")
    if focused_num:
        label = f"{focused_num}  {focused_name}" if focused_name else focused_num
        suffix = f"  [{focused_session}]" if focused_session else ""
        print(f"Focused: {BOLD}{label}{RESET}{suffix}\n")

    for w in windows:
        is_focused = w["num"] == focused_num
        marker = "*" if is_focused else " "
        name = f"{BOLD}{w['name']}{RESET}" if is_focused else w["name"]
        print(f"{marker} {w['num']:>4}  {name}")

    if sessions:
        print()
        print(f"Maestro sessions ({len(sessions)}): {', '.join(sessions)}")
    return 0


def cli_snapshot() -> int:
    """Snapshot the currently-focused Virtuoso window.

    Three modes:
      default     : brief one-screen summary to stdout (fast —
                     brief_bundle only, ~150ms).
      ``-o ROOT`` : full ``snapshot(output_root=ROOT)`` — pure SKILL +
                     5 scp's; writes maestro.sdb + active.state (raw) +
                     state_from_sdb.xml + state_from_active_state.xml
                     (filtered) + state_from_skill.json + histories.json
                     + latest_history.json + <history>/ run artifacts.
      ``--json``  : full in-memory snapshot dict as JSON to stdout.
    """
    _load_cli_env()
    import json
    import re
    import sys
    from virtuoso_bridge import VirtuosoClient
    from virtuoso_bridge.virtuoso import snapshot as poly_snapshot
    from virtuoso_bridge.virtuoso.snapshot import _focused_window_title, classify_window

    opts = _SNAPSHOT_OPTS
    with VirtuosoClient.from_env(profile=_get_cli_profile()) as client:
        title = _focused_window_title(client)
        kind = classify_window(title)

        # Mode 1: -o ROOT — full disk snapshot (maestro only for now).
        if opts["output_root"] is not None:
            if kind != "maestro":
                print(f"[{kind}] {title}", file=sys.stderr)
                print("-o ROOT only supports maestro for now.", file=sys.stderr)
                return 1
            result = client.maestro.snapshot(
                output_root=opts["output_root"],
                history=opts.get("history"),
            )
            hist = result.get("latest_history") or ""
            if hist:
                print(f"[snapshot] history: {hist}")
            print(result.get("output_dir", ""))
            return 0

        # Mode 2: --json — full in-memory dict to stdout.
        if opts["json"]:
            result = poly_snapshot(client) if kind != "maestro" else poly_snapshot(client)
            json.dump(result, sys.stdout, indent=2, ensure_ascii=False, default=str)
            sys.stdout.write("\n")
            return 0

        # Mode 3 (default): brief stdout summary.
        if kind == "unknown":
            print(f"no Virtuoso window in focus  ({title or '(no title)'})", file=sys.stderr)
            return 1
        if kind != "maestro":
            # Other kinds: just identify, no commentary.
            print(f"[{kind}] {title}")
            return 0

        # Maestro brief: just call snapshot() (no output_root) and render
        # its sparse dict.  2 SKILL round-trips total, no scp.  ~150ms.
        snap = client.maestro.snapshot()
        _print_maestro_brief(snap)
        return 0


_BRIEF_INCLUDE_PREFIXES = (
    "ddGetObj(",                              # lib readPath
    "maeGetSetup(",                           # test name(s)
    "maeGetEnabledAnalysis(",                 # analysis names
    "maeGetAnalysis(",                        # per-analysis settings
)


def _print_maestro_brief(d: dict) -> None:
    """Dump high-signal SKILL sections to stdout, ``state_from_skill.txt``
    format (``[label]`` + verbatim value).  Whitelist of probe prefixes
    above — new probes default to disk-dump-only.  ``snapshot -o ROOT``
    keeps the full set.  No alist→dict parsing; no path lines (paths
    can't be verified without scp)."""
    from virtuoso_bridge.virtuoso.maestro.reader.snapshot import format_skill_sections
    sections = [(label, raw) for label, raw in (d.get("raw_sections") or [])
                if any(label.startswith(p) for p in _BRIEF_INCLUDE_PREFIXES)]
    text = format_skill_sections(sections)
    if text:
        print(text, end="")


def cli_export_visio() -> int:
    """Export a schematic to Microsoft Visio."""
    _load_cli_env()
    from virtuoso_bridge import VirtuosoClient
    from virtuoso_bridge.virtuoso.visio import export_schematic_to_visio

    opts = _EXPORT_VISIO_OPTS
    client = VirtuosoClient.from_env(profile=_get_cli_profile())
    try:
        lib = opts["lib"]
        cell = opts["cell"]
        if not lib or not cell:
            lib, cell, _ = client.get_current_design()
            if not lib or not cell:
                print("Usage: virtuoso-bridge export-visio LIB CELL [-o output.vsdx]")
                print("       or open a schematic in Virtuoso first.")
                return 1

        exclude_pins = [] if opts["include_body_pins"] else opts["exclude_pins"]
        output = opts["output"] or f"{lib}_{cell}.vsdx"
        try:
            model = export_schematic_to_visio(
                client,
                lib,
                cell,
                output_path=output,
                stencil_path=opts["stencil"],
                visible=not opts["hidden"],
                scale=opts["scale"],
                exclude_nets=opts["exclude_nets"],
                exclude_pins=exclude_pins,
            )
        except RuntimeError as exc:
            print(f"Error: {exc}")
            return 1
    finally:
        _close_quietly(client)

    print(
        f"Exported {lib}/{cell}/schematic: "
        f"{len(model.instances)} instances, {len(model.nets)} routed nets"
    )
    print(str(output))
    return 0


def cli_record(args) -> int:
    """Record desktop without acquiring a SKILL session or input lease."""
    _load_cli_env()
    from virtuoso_bridge.virtuoso.recording import record
    from uuid import uuid4
    if args.command == 'record-start' and not args.recording_id:
        args.recording_id = uuid4().hex
    runner, user = _make_ssh_runner()
    try:
        result = record(runner, user, args.command.removeprefix('record-'),
                        profile=_get_cli_profile(), recording_id=args.recording_id,
                        display=args.display, expected_pid=args.expected_pid,
                        duration=args.duration, fps=args.fps, max_mib=args.max_mib,
                        output=args.output)
        print(json.dumps(result))
        return 1 if result['status'] in ('failed', 'lost', 'error') else 0
    except (OSError, RuntimeError, ValueError) as exc:
        print(json.dumps({'status':'error', 'recording_id':args.recording_id, 'error':str(exc), 'skill_executed':False}))
        return 1


def cli_screen(output=None, display=None, window_id=None, expected_pid=None) -> int:
    """Capture desktop independently of the daemon and SKILL channel."""
    _load_cli_env()
    from virtuoso_bridge.virtuoso.x11 import capture_screen
    from virtuoso_bridge.runtime_paths import artifact_dir
    from uuid import uuid4
    runner, user = _make_ssh_runner()
    output = output or artifact_dir("screenshots") / ("desktop-" + uuid4().hex + ".png")
    try:
        result = capture_screen(runner, user, output, profile=_get_cli_profile(), display=display, window_id=window_id, expected_pid=expected_pid)
        print(json.dumps(result))
        return 0
    except (OSError, RuntimeError, ValueError) as exc:
        print(json.dumps({"status": "error", "error": str(exc), "skill_executed": False}))
        return 1


def cli_screenshot(*, expected_pid=None) -> int:
    """Take a screenshot of a Virtuoso window."""
    _load_cli_env()
    from virtuoso_bridge import VirtuosoClient

    options = {"expected_pid": expected_pid} if expected_pid is not None else {}
    raw_target = _SCREENSHOT_TARGET[0]

    # Resolve target
    target: str | int
    if raw_target.isdigit():
        target = int(raw_target)
    else:
        target = raw_target

    output = _SCREENSHOT_OUTPUT[0]

    with VirtuosoClient.from_env(profile=_get_cli_profile(), **options) as client:
        result = client.screenshot(output=output, target=target)
    if result.status.value != "success":
        print(f"Error: {result.errors[0] if result.errors else 'screenshot failed'}")
        return 1
    print(result.output)
    return 0


def cli_recovery(args) -> int:
    _load_cli_env()
    from virtuoso_bridge.recovery_cli import command
    if (args.recovery_action in ("run", "watch", "worker") and args.action != "connect"
            and _project_hint(_get_cli_profile())):
        return 1
    return command(args, _get_cli_profile())
def cli_sos(*, action: str, lib: str, cell: str, view: str,
            message: str | None = None, dry_run: bool = False,
            timeout: float = 60, soscmd: str | None = None,
            receipt: str | None = None, json_output: bool = False,
            yes: bool = False, force_cadence_disconnect: bool = False) -> int:
    """Run one explicit SOS cellview operation."""
    import json
    import sys
    from contextlib import redirect_stdout

    from virtuoso_bridge import VirtuosoClient

    options = {"timeout": timeout}
    if soscmd is not None:
        options["soscmd"] = soscmd
    previous = None
    reconciliation = None
    if action == "reconcile":
        if receipt is None:
            raise ValueError("SOS reconcile requires --receipt")
        previous = json.loads(Path(receipt).read_text(encoding="utf-8-sig"))
        from virtuoso_bridge.virtuoso.sos.diagnostics import validate_receipt

        reconciliation = validate_receipt(lib, cell, view, previous, timeout)

    with redirect_stdout(sys.stderr):
        try:
            client = VirtuosoClient.from_env(profile=_get_cli_profile())
        except Exception as exc:
            if action != "reconcile" or not isinstance(previous, dict):
                raise
            operation, target, _before = reconciliation
            payload = {
                "ok": False,
                "action": "reconcile",
                "outcome": "unknown",
                "operation": operation,
                "assessment": "unavailable",
                "operation_confirmed": False,
                "target": target,
                "diagnostics": [
                    f"Bridge connection unavailable: {exc}",
                    "No operation was retried; the original result remains unknown.",
                ],
            }
        else:
            try:
                if action == "status":
                    payload = client.sos.status_cellview(lib, cell, view, **options).to_dict()
                elif action == "co":
                    payload = client.sos.checkout_cellview(
                        lib, cell, view, dry_run=dry_run, **options,
                    ).to_dict()
                elif action == "cancel-co":
                    payload = client.sos.cancel_checkout_cellview(
                        lib, cell, view, dry_run=dry_run, **options,
                    ).to_dict()
                elif action in {"ci", "register"}:
                    operation = (
                        client.sos.register_cellview if action == "register"
                        else client.sos.checkin_cellview
                    )
                    payload = operation(
                        lib, cell, view, message=message or "", dry_run=dry_run, **options,
                    ).to_dict()
                elif action == "doctor":
                    payload = client.sos.diagnose_cellview(lib, cell, view, **options)
                elif action == "session-doctor":
                    payload = client.sos.diagnose_session_cellview(lib, cell, view, **options)
                elif action == "lock-info":
                    try:
                        payload = client.sos.lock_info_cellview(
                            lib, cell, view, **options,
                        ).to_dict()
                    except Exception as exc:
                        payload = {
                            "ok": False,
                            "action": "lock_info",
                            "outcome": "blocked",
                            "target": {"lib": lib, "cell": cell, "view": view},
                            "before": None,
                            "lock": None,
                            "diagnostics": [str(exc)],
                        }
                elif action == "session-restart":
                    if not dry_run and not yes:
                        raise ValueError("SOS session-restart requires --dry-run or --yes")
                    payload = client.sos.restart_session_cellview(
                        lib, cell, view, dry_run=dry_run,
                        force_cadence_disconnect=force_cadence_disconnect, **options,
                    )
                else:
                    payload = client.sos.reconcile_cellview(
                        lib, cell, view, receipt=previous, **options,
                    )
            finally:
                _close_quietly(client)

    if json_output:
        print(json.dumps(payload, indent=2, ensure_ascii=False, default=str))
    else:
        _print_sos_result(payload, fallback=(lib, cell, view))
    outcome = payload.get("outcome")
    if outcome in {"success", "noop", "dry_run"}:
        return 0
    if outcome == "unknown":
        return 3
    return 1


# What each SOS outcome means for the user; the JSON values stay unchanged.
_SOS_OUTCOME_MEANING = {
    "success": "done",
    "noop": "already in the requested state; nothing was changed",
    "dry_run": "checks passed; nothing was changed",
    "blocked": "refused before any change; see the reason below",
    "failed": "the SOS command failed; it was not retried",
    "unknown": "the result is not known; check status before retrying",
}


def _progress_to_stderr(message: str) -> None:
    """Progress lines go to stderr so --json stdout stays parseable."""
    import sys

    print(message, file=sys.stderr, flush=True)


def _print_sos_result(payload: dict, *, fallback: tuple[str, str, str] = ("", "", "")) -> None:
    target = payload.get("target") or {}
    lib, cell, view = fallback
    action = payload.get("action", "sos")
    outcome = payload.get("outcome", "unknown")
    meaning = _SOS_OUTCOME_MEANING.get(outcome)
    if action == "status" and outcome == "blocked":
        # A read-only query refuses nothing: say that no status was read.
        meaning = "no SOS status was read for this target; see the reason below"
    print(f"{action}: {outcome}" + (f" ({meaning})" if meaning else ""))
    print(f"target: {target.get('lib', lib)}/{target.get('cell', cell)}/{target.get('view', view)}")
    if target.get("workarea"):
        print(f"workarea: {target['workarea']}")
    before = payload.get("before") or {}
    if before:
        state_label = "checked out" if before.get("state") == "O" else before.get("state")
        print(
            "state: "
            f"{state_label} revision={before.get('revision')} "
            f"change={before.get('change')} lock={before.get('lock')}"
        )
    session = payload.get("session") or payload.get("session_after") or {}
    if session:
        print(
            "session: "
            f"running={session.get('running')} offline={session.get('offline_code')} "
            f"mode={session.get('nowin_code')} project={session.get('project', '')}"
        )
    lock = payload.get("lock") or {}
    if lock:
        print(
            "lock: "
            f"scope={lock.get('scope')} owner={lock.get('owner', '')} "
            f"workarea={lock.get('workarea', '')} path={lock.get('checkout_path', '')}"
        )
    for check in payload.get("checks") or []:
        print(f"check: {check.get('name')}: {'ok' if check.get('ok') else 'blocked'}: {check.get('detail')}")
    label = "reason" if outcome == "blocked" else "diagnostic"
    for diagnostic in payload.get("diagnostics") or []:
        print(f"{label}: {diagnostic}")


_print_result = _print_sos_result


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="virtuoso-bridge")
    parser.add_argument(
        "--json-envelope",
        action="store_true",
        help="Emit one stable machine-readable command envelope",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    sp_sos = subparsers.add_parser("sos", help="Operate on one SOS-managed cellview")
    sos_actions = sp_sos.add_subparsers(dest="sos_action", required=True)
    for action in (
        "status", "co", "cancel-co", "ci", "register", "doctor", "reconcile",
        "session-doctor", "session-restart", "lock-info",
    ):
        sub = sos_actions.add_parser(action)
        sub.add_argument("lib")
        sub.add_argument("cell")
        sub.add_argument("view")
        sub.add_argument("-p", "--profile", default=None, help="Connection profile")
        sub.add_argument("--env", default=None, help="Explicit .env file path")
        sub.add_argument("--json", action="store_true", help="Output structured JSON")
        sub.add_argument("--timeout", type=float, default=60)
        sub.add_argument("--soscmd", default=None,
                         help="SOS executable or site wrapper on the GUI host")
        if action in {"co", "cancel-co", "ci", "register", "session-restart"}:
            sub.add_argument("--dry-run", action="store_true")
        if action == "session-restart":
            sub.add_argument("--yes", action="store_true",
                             help="Confirm one controlled SOS session restart")
            sub.add_argument(
                "--force-cadence-disconnect", action="store_true",
                help="Allow exitsos -F after a confirmed normal-exit refusal",
            )
        if action in {"ci", "register"}:
            sub.add_argument("-m", "--message", required=True)
        if action == "reconcile":
            sub.add_argument("--receipt", required=True,
                             help="Prior unknown SOS JSON result")

    recovery = subparsers.add_parser("recovery", help="Inspect and execute authorized bounded recovery")
    recovery.add_argument("recovery_action", choices=["policy", "inspect", "run", "watch", "stop", "worker", "resolve"])
    recovery.add_argument("policy_action", nargs="?", choices=["status", "grant", "revoke"])
    recovery.add_argument("--workspace", required=True)
    recovery.add_argument("-p", "--profile", required=True)
    recovery.add_argument("--env")
    recovery.add_argument("--actions", default="")
    recovery.add_argument("--reason", default="")
    recovery.add_argument("--hours", type=float, default=8)
    recovery.add_argument("--timeout", type=_positive_finite_timeout, default=60)
    recovery.add_argument("--interval", type=_positive_finite_timeout, default=10)
    recovery.add_argument("--action", choices=["auto", "connect", "daemon_restart", "daemon_relaunch"], default="auto")
    recovery.add_argument("--automatic", action="store_true")
    recovery.add_argument("--watch-token", default="")
    recovery.add_argument("--recovery-id", default="")
    recovery.add_argument("--expected-epoch", default="")
    recovery.add_argument("--acknowledge-unknown", action="store_true")
    sp_install = subparsers.add_parser(
        "install-daemon", help="Install a shared daemon bundle on this Linux Cadence host",
        description="Run on the Linux Cadence host with the bridge installed. Creates a new "
                    "protected bundle and prints its CIW load line; never overwrites or starts a daemon.",
    )
    sp_install.add_argument("destination", type=Path,
                            help="New protected directory, e.g. /opt/virtuoso-bridge/v2")
    sp_install.add_argument("--python", default="python3",
                            help="Daemon Python executable on the Cadence host (default: python3)")
    sp_install.add_argument("--scratch-root",
                            help="Registry root shared with clients; default: daemon environment, then /tmp/virtuoso_bridge_<user>")

    sp_init = subparsers.add_parser("init", help="Create a starter .env")
    sp_init.add_argument(
        "remote", nargs="?", default=None,
        help="Remote target as [user@]host (e.g. designer1@thu-wei). "
             "Port hash uses the remote username when given.",
    )
    sp_init.add_argument(
        "-J", "--jump", default=None,
        help="Jump host as [user@]host (e.g. designer1@bastion.example.com)",
    )
    sp_init.add_argument(
        "--force", action="store_true",
        help="Overwrite an existing .env",
    )
    for name, hlp in [
        ("start", "Start SSH tunnel + deploy daemon"),
        ("connect", "Restore transport without deploying or activating resources"),
        ("session-status", "Inspect an explicitly pinned idle session"),
        ("stop", "Stop the SSH tunnel"),
        ("restart", "Guarded restart. Automatic sessions restart without deploying files or reloading setup"),
        ("status", "Check tunnel + daemon status"),
        ("sessions", "List discovered Virtuoso sessions without connecting"),
        ("license", "Check Spectre license availability"),
    ]:
        sp = subparsers.add_parser(name, help=hlp, description=hlp)
        sp.add_argument("-p", "--profile", default=None,
                        help="Connection profile (reads VB_*_<profile> env vars)")
        sp.add_argument("--env", default=None,
                        help="Explicit .env file path (highest priority)")
        if name in ("start", "status", "stop"):
            sp.add_argument("--port", type=int, metavar="PORT",
                            help="Select exactly this remote daemon port (stop targets its managed tunnel)")
        if name == "sessions":
            sp.add_argument("--json", action="store_true", help="Emit discovered records as JSON")
        if name == "status":
            sp.add_argument("--inspect-state", action="store_true",
                            help="Inspect retained local state paths/endpoints without contacting a daemon")
        if name == "start":
            sp.add_argument("--replace-setup", action="store_true",
                            help="Explicitly replace differing generated account bootstrap files (never a running CIW)")
            sp.add_argument("--bind-venv", action="store_true",
                            help="Bind the active virtualenv to this -p profile before starting")
        if name == "connect":
            sp.add_argument("--timeout", type=_positive_finite_timeout, default=15.0)
        if name == "session-status":
            sp.add_argument("--timeout", type=_positive_finite_timeout, default=15.0)
            sp.add_argument("--expected-epoch", required=True)
        if name in {"start", "restart"}:
            sp.add_argument(
                "--allow-remote-bind",
                action="store_true",
                default=None,
                help="Explicitly expose the daemon beyond loopback (unsafe unless firewalled)",
            )
        if name == "restart":
            sp.add_argument(
                "--timeout",
                type=_restart_timeout,
                default=30.0,
                help="Absolute guard, dispatch, and convergence budget in seconds",
            )

    sp_autoload = subparsers.add_parser(
        "autoload",
        help="Install, inspect, or remove the profile-specific .cdsinit autoload block",
    )
    sp_autoload.add_argument(
        "action", choices=("install", "status", "uninstall"),
        help="Autoload operation; status/uninstall never create an auth token",
    )
    sp_autoload.add_argument("-p", "--profile", default=None,
                             help="Connection profile")
    sp_autoload.add_argument("--env", default=None,
                             help="Explicit .env file path (highest priority)")
    sp_autoload.add_argument("--timeout", type=_positive_finite_timeout, default=10.0,
                             help="Remote file operation timeout in seconds")

    sp_request_status = subparsers.add_parser(
        "request-status",
        help="Read the daemon request ledger without using the CIW channel",
    )
    sp_request_status.add_argument("request_id", nargs="?", default=None)
    sp_request_status.add_argument("-p", "--profile", default=None,
                                   help="Connection profile")
    sp_request_status.add_argument("--env", default=None,
                                   help="Explicit .env file path (highest priority)")
    sp_request_status.add_argument("--timeout", type=_positive_finite_timeout, default=10.0,
                                   help="Ledger read timeout in seconds")

    sp_deployment_status = subparsers.add_parser(
        "deployment-status",
        help="Compare packaged, staged, and running daemon identities",
    )
    sp_deployment_status.add_argument("-p", "--profile", default=None,
                                      help="Connection profile")
    sp_deployment_status.add_argument("--env", default=None,
                                      help="Explicit .env file path (highest priority)")
    sp_deployment_status.add_argument("--timeout", type=_positive_finite_timeout, default=10.0,
                                      help="Status read timeout in seconds")

    for name, help_text in [
        ("request-await", "Wait for a terminal daemon-ledger request state"),
        ("request-reconcile", "Classify a terminal request state without replaying it"),
    ]:
        sp_wait = subparsers.add_parser(name, help=help_text)
        sp_wait.add_argument("request_id")
        sp_wait.add_argument("-p", "--profile", default=None,
                             help="Connection profile")
        sp_wait.add_argument("--env", default=None,
                             help="Explicit .env file path (highest priority)")
        sp_wait.add_argument("--timeout", type=_positive_finite_timeout, default=60.0,
                             help="Absolute ledger wait budget in seconds")
        sp_wait.add_argument("--poll-interval", type=_positive_finite_timeout, default=1.0,
                             help="Ledger poll interval in seconds")

        if name == "request-reconcile":
            sp_wait.add_argument("--expected-request-digest-sha256")
            sp_wait.add_argument(
                "--expected-operation-class",
                choices=("unknown", "read_only", "mutating"),
            )
            sp_wait.add_argument("--expected-daemon-epoch")
            sp_wait.add_argument("--expected-daemon-build-sha256")
            sp_wait.add_argument("--expected-request-generation")
            sp_wait.add_argument(
                "--expected-protocol-version",
                type=int,
            )
    sp_doctor = subparsers.add_parser(
        "doctor",
        help="Read-only check of configuration, tunnel/daemon, dialogs, Spectre and docs",
        description=(
            "Checks what most often breaks a setup and prints OK, WARN, FAIL or SKIP per "
            "check, with a fix for each WARN/FAIL: configuration, tunnel and daemon "
            "identity, daemon listen address, remote scratch directory permissions, open "
            "dialogs and PDK popups, the license checkout policy, Spectre and Cadence "
            "documentation. Read-only: it never starts, stops or restarts the tunnel or "
            "daemon, deploys nothing, writes nothing on the remote host, changes no "
            "Virtuoso setting and dismisses no dialog. Checks that need the daemon are "
            "skipped when no tunnel or daemon answers. Exit status 1 when a check FAILs."
        ),
    )
    sp_doctor.add_argument("-p", "--profile", default=None,
                           help="Connection profile (reads VB_*_<profile> env vars)")
    sp_doctor.add_argument("--env", default=None,
                           help="Explicit .env file path (highest priority)")
    sp_doctor.add_argument("--json", action="store_true",
                           help="Output a JSON list of {name, status, detail, fix}")

    sp_profile = subparsers.add_parser("profile", help="Show or edit profile bindings")
    profile_sub = sp_profile.add_subparsers(dest="profile_action", required=True)
    sp_profile_list = profile_sub.add_parser("list", help="List resolved configuration and sources (no connections)")
    sp_profile_list.add_argument("--json", action="store_true", help="Machine-readable inventory")
    sp_profile_list.add_argument("--env", default=None, help="Explicit .env file path (highest priority)")
    sp_profile_show = profile_sub.add_parser("show", help="Show resolved profile")
    sp_profile_show.add_argument("--env", default=None,
                                 help="Explicit .env file path (highest priority)")
    sp_profile_bind = profile_sub.add_parser("bind", help="Bind current virtualenv to a profile")
    sp_profile_bind.add_argument("profile", help="Profile name to bind")
    sp_profile_bind.add_argument("--venv", action="store_true",
                                 help="Bind the current virtualenv (the only supported scope)")
    sp_profile_bind.add_argument("--env", default=None,
                                 help="Explicit .env file path (highest priority)")
    sp_profile_clear = profile_sub.add_parser("clear", help="Clear current virtualenv profile binding")
    sp_profile_clear.add_argument("--venv", action="store_true",
                                  help="Clear the current virtualenv binding (the only supported scope)")
    sp_profile_clear.add_argument("--env", default=None,
                                  help="Explicit .env file path (highest priority)")

    sp_load = subparsers.add_parser(
        "load",
        help="Execute a SKILL .il file in the running Virtuoso session",
        description=(
            "Loads a fixed content snapshot with unchanged source line numbers.\n"
            "metadata.script_load contains its SHA256, source mapping and receipt.\n"
            "Nested loads and external redefinitions are not attested.\n\n"
            "Output: full VirtuosoResult as JSON on stdout (status,\n"
            "output, errors, warnings, execution_time, metadata).\n\n"
            "VSCode .vscode/tasks.json snippet:\n"
            '  { "label": "Load SKILL", "type": "shell",\n'
            '    "command": "virtuoso-bridge load \\"${file}\\"" }'
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sp_load.add_argument("file", help="Path to the .il file to execute")
    sp_load.add_argument("--expected-sha256", default=None, help="Refuse if the captured source differs from this SHA256")
    sp_load.add_argument("--expected-context", default=None, help="JSON context file checked in the load request")
    sp_load.add_argument("--expected-environment", default=None, help="Observed runtime identity checked in the load request")
    sp_load.add_argument("--request-id", default=None, help="Preallocated request identity for durable workflows")
    sp_load.add_argument("--expected-bundle", default=None, help="Snapshot manifest binding all declared dependencies")
    sp_load.add_argument("--prepared-receipt", default=None, help="Persist the exact request binding before dispatch")
    sp_load.add_argument("--lib", default=None, help="Explicit database target library")
    sp_load.add_argument("--cell", default=None, help="Explicit database target cell")
    sp_load.add_argument("--view", default="layout")
    sp_load.add_argument("--save", action="store_true", help="Save only the verified bound target")
    sp_load.add_argument("--require-window", action="store_true", help="Require the edit window to match the target")
    sp_load.add_argument("-p", "--profile", default=None,
                         help="Connection profile (reads VB_*_<profile> env vars)")
    sp_load.add_argument("--env", default=None,
                         help="Explicit .env file path (highest priority)")
    sp_load.add_argument("--timeout", type=float, default=60,
                         help="SKILL execution timeout in seconds (default: 60)")
    sp_load.add_argument("--quiet", action="store_true",
                         help="Suppress JSON output; only the exit code is reported")

    sp_eval = subparsers.add_parser(
        "eval",
        help="Execute a SKILL expression (one-liner) in the running Virtuoso session",
        description=(
            "Run an inline SKILL expression — companion to `load` for\n"
            "one-liners and round-trip checks.\n\n"
            "Two input modes:\n"
            "  virtuoso-bridge eval 'getCurrentTime()'\n"
            "  echo 'printf(\"hi\\n\")' | virtuoso-bridge eval --stdin\n\n"
            "--stdin sidesteps shell quoting for snippets with embedded\n"
            "quotes, parens, or quoted symbols, and is the natural way\n"
            "to feed multi-line SKILL via heredoc.\n\n"
            "Multi-statement input is supported transparently — the\n"
            "expression is wrapped in `progn(...)` before sending, and\n"
            "the value of the last form is returned.\n\n"
            "Output: full VirtuosoResult as JSON on stdout (same shape\n"
            "as `load`)."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sp_eval.add_argument("--ciw-probe", action="store_true", help=argparse.SUPPRESS)
    sp_eval.add_argument("skill", nargs="?", default=None,
                         help="SKILL expression to evaluate (omit when using --stdin)")
    sp_eval.add_argument("--stdin", action="store_true",
                         help="Read the SKILL expression from stdin instead of argv")
    sp_eval.add_argument("-p", "--profile", default=None,
                         help="Connection profile (reads VB_*_<profile> env vars)")
    sp_eval.add_argument("--env", default=None,
                         help="Explicit .env file path (highest priority)")
    sp_eval.add_argument("--timeout", type=float, default=60,
                         help="SKILL execution timeout in seconds (default: 60)")
    sp_eval.add_argument(
        "--operation-class",
        type=OperationClass,
        choices=list(OperationClass),
        default=OperationClass.UNKNOWN,
        help="Safety classification for timeout handling (default: unknown)",
    )
    sp_eval.add_argument("--quiet", action="store_true",
                         help="Suppress JSON output; only the exit code is reported")
    sp_eval.add_argument("--expected-context", default=None, help="JSON context file checked before execution")
    sp_eval.add_argument("--expected-environment", default=None, help="Observed runtime identity checked in the eval request")

    subparsers.add_parser("tool-catalog", help="List executable semantic tools and input schemas")
    sp_tools = subparsers.add_parser("tool-call", help="Invoke one semantic tool using JSON inputs")
    sp_tools.add_argument("tool")
    sp_tools.add_argument("--input", default=None)
    sp_tools.add_argument("--request-id", default=None)
    sp_tools.add_argument("--timeout", type=_positive_finite_timeout, default=30)
    sp_tools.add_argument("-p", "--profile", default=None)
    sp_tools.add_argument("--env", default=None)

    for name in ("context", "loaded-scripts", "environment"):
        sp = subparsers.add_parser(name, help="Read editor context or managed script load receipts as JSON")
        sp.add_argument("-p", "--profile", default=None)
        sp.add_argument("--env", default=None)
        sp.add_argument("--timeout", type=_positive_finite_timeout, default=15)
        sp.add_argument("--output", default=None, help="Also write UTF-8 JSON to this file")
        if name == "context":
            sp.add_argument("--limit", type=int, default=50, help="Maximum selection summaries (0-500)")

    sp_dismiss = subparsers.add_parser(
        "dismiss-dialog", help="Find and dismiss blocking Virtuoso GUI dialogs")
    sp_dismiss.add_argument("-p", "--profile", default=None,
                            help="Connection profile")
    sp_dismiss.add_argument("--env", default=None,
                            help="Explicit .env file path (highest priority)")
    sp_dismiss.add_argument("--legacy-bulk", action="store_true",
                            help="Explicitly enable unsafe legacy bulk dismissal")

    sp_inspect = subparsers.add_parser("inspect-dialogs", help="Read-only dialog inspection of one CIW process")
    sp_inspect.add_argument("--pid", type=int, default=None,
                            help="Virtuoso process PID on the GUI host (default: the PID the running "
                                 "tunnel's daemon proves in its handshake)")
    sp_inspect.add_argument("--display", default=None, help="Optional expected DISPLAY; otherwise read from that PID")
    sp_inspect.add_argument("--ciw-window", default=None, help="Optional expected CIW X11 window id")
    sp_inspect.add_argument("--timeout", type=float, default=15, help="Inspection time budget in seconds")
    sp_inspect.add_argument("--json", action="store_true", help="Output structured inspection")
    sp_inspect.add_argument("-p", "--profile", default=None, help="Connection profile")
    sp_inspect.add_argument("--env", default=None, help="Explicit .env file path")

    for action in ('start', 'status', 'stop', 'fetch'):
        sp_record = subparsers.add_parser('record-' + action, help='Desktop recording: ' + action)
        sp_record.add_argument('--recording-id', default=None)
        sp_record.add_argument('--display', default=None)
        sp_record.add_argument('--expected-pid', type=int, default=None)
        sp_record.add_argument('--duration', type=int, default=300)
        sp_record.add_argument('--fps', type=int, default=10)
        sp_record.add_argument('--max-mib', type=int, default=128)
        sp_record.add_argument('-o', '--output', default=None)
        sp_record.add_argument('-p', '--profile', default=None)
        sp_record.add_argument('--env', default=None)

    sp_screen = subparsers.add_parser("screen", help="Capture X11 desktop without SKILL")
    sp_screen.add_argument("-o", "--output", default=None)
    sp_screen.add_argument("--display", default=None)
    sp_screen.add_argument("--window-id", default=None)
    sp_screen.add_argument("--expected-pid", type=int, default=None)
    sp_screen.add_argument("-p", "--profile", default=None)
    sp_screen.add_argument("--env", default=None)

    sp_list_windows = subparsers.add_parser(
        "list-windows", help="List Virtuoso-related X11 windows")
    sp_list_windows.add_argument("--json", action="store_true",
                                 help="Output a JSON array")
    sp_list_windows.add_argument(
        "--top-level",
        action="store_true",
        help="Return one deduplicated entry per top-level Virtuoso frame",
    )
    sp_list_windows.add_argument("-p", "--profile", default=None,
                                 help="Connection profile")
    sp_list_windows.add_argument("--env", default=None,
                                 help="Explicit .env file path (highest priority)")

    sp_gui = subparsers.add_parser(
        "gui",
        help="Last resort: click/type in a Virtuoso form over X11 (xdotool)",
        description=(
            "Drive a form only when no SKILL/mae API makes the setting reach the "
            "netlist. Coordinates are relative to the window named by --window "
            "and match the pixels of 'gui shot --window'. Screenshot after every "
            "action and verify the netlist, not the form."))
    sp_gui.add_argument("action", choices=["windows", "shot", "pin", "click", "type", "key"])
    sp_gui.add_argument("--window", default=None, help="Regex matching exactly one window title")
    sp_gui.add_argument("--at", default=None, help="X,Y relative to the window")
    sp_gui.add_argument("--text", default=None, help="Text for 'type' (replaces the field)")
    sp_gui.add_argument("--keys", nargs="+", default=None, help="xdotool key names for 'key'")
    sp_gui.add_argument("--geometry", default=None, help="X,Y,W,H for 'pin'")
    sp_gui.add_argument("--count", type=int, default=1, help="Clicks (2 = double-click)")
    sp_gui.add_argument("-o", "--output", default=None, help="PNG file or directory for 'shot'")
    sp_gui.add_argument("--region", default=None, help="X,Y,W,H crop for 'shot', window-relative")
    sp_gui.add_argument("--scale", type=float, default=None, help="Resize factor for 'shot'")
    sp_gui.add_argument("--shot", default=None, help="After the action, screenshot the window here")
    sp_gui.add_argument("--display", default=None, help="X display (default VB_DISPLAY or Virtuoso's)")
    sp_gui.add_argument("-p", "--profile", default=None, help="Connection profile")
    sp_gui.add_argument("--env", default=None, help="Explicit .env file path (highest priority)")

    sp_dismiss_window = subparsers.add_parser(
        "dismiss-window", help="Dismiss one explicit X11 window id")
    sp_dismiss_window.add_argument("window_id", help="X11 window id, e.g. 0x4203583")
    sp_dismiss_window.add_argument(
        "--display", default=None,
        help="Exact X display from inspection; required for inspection-based recovery",
    )
    sp_dismiss_window.add_argument(
        "--pid", type=int, default=None,
        help="Virtuoso process PID from inspection; uses that process's DISPLAY and Xauthority",
    )
    sp_dismiss_window.add_argument(
        "--action",
        default="enter",
        choices=["enter", "escape", "alt-o", "alt-y", "alt-n"],
        help="Key action to send (default: enter)",
    )
    sp_dismiss_window.add_argument("-p", "--profile", default=None,
                                   help="Connection profile")
    sp_dismiss_window.add_argument("--env", default=None,
                                   help="Explicit .env file path (highest priority)")

    sp_input_targets = subparsers.add_parser("input-targets", help="List mapped windows owned by one Virtuoso PID")
    sp_input_targets.add_argument("--pid", type=int, required=True)
    sp_input_targets.add_argument("-p", "--profile", default=None)
    sp_input_targets.add_argument("--env", default=None)
    sp_window_input = subparsers.add_parser(
        "window-input",
        help="Send explicitly confirmed input to one Virtuoso window",
    )
    sp_window_input.add_argument("window_id", help="Window id from input-targets (preferred) or list-windows")
    sp_window_input.add_argument("--audit-context-base64", help=argparse.SUPPRESS)
    sp_window_input.add_argument("--expect-title", required=True,
                                 help="Required substring of the currently discovered child title")
    sp_window_input.add_argument("--action", required=True, choices=["move", "click", "double-click", "scroll", "drag", "text", "key"],
                                 help="Pointer action to perform")
    for flag, typ, default in (("backend", str, "xtest"), ("expected-pid", int, None),
                               ("expected-parent", str, None), ("modifiers", str, ""),
                               ("scroll-steps", int, 1), ("click-interval-ms", int, 100),
                               ("post-timeout-ms", int, 0)):
        sp_window_input.add_argument("--" + flag, type=typ, default=default)
    keyboard_payload = sp_window_input.add_mutually_exclusive_group()
    keyboard_payload.add_argument("--text", help="1-256 printable ASCII characters")
    keyboard_payload.add_argument("--text-base64", dest="text", type=_decode_keyboard_text,
                                  help="Base64 UTF-8 transport for shell wrappers")
    sp_window_input.add_argument("--key", help="Named key or chord, e.g. Tab or Ctrl+A")
    sp_window_input.add_argument("--observe-window-id", help="Owned transient popup to observe after Escape to its focused parent")
    sp_window_input.add_argument("--observe-title", help="Exact title of the observed popup")
    sp_window_input.add_argument("--x", type=int,
                                 help="Relative X coordinate inside the target window")
    sp_window_input.add_argument("--y", type=int,
                                 help="Relative Y coordinate inside the target window")
    sp_window_input.add_argument("--to-x", type=int,
                                 help="Drag endpoint relative X coordinate (drag only)")
    sp_window_input.add_argument("--to-y", type=int,
                                 help="Drag endpoint relative Y coordinate (drag only)")
    sp_window_input.add_argument("--button", type=int, default=1, choices=[1, 2, 3],
                                 help="Pointer button for click/drag (default: 1)")
    sp_window_input.add_argument("--allow-live", action="store_true",
                                 help="Required acknowledgement for live X11 input")
    sp_window_input.add_argument("--dry-run", action="store_true",
                                 help="Validate target and coordinates without sending XTest events")
    sp_window_input.add_argument("--settle-ms", type=int, default=50,
                                 help="Delay before input after target preparation (default: 50)")
    sp_window_input.add_argument("--hold-ms", type=int, default=0,
                                 help="Button hold time for click/drag (default: 0)")
    sp_window_input.add_argument("--drag-duration-ms", type=int, default=0,
                                 help="Total drag interpolation time (default: 0)")
    sp_window_input.add_argument("--drag-steps", type=int, default=1,
                                 help="Number of interpolated drag steps (default: 1)")
    sp_window_input.add_argument(
        "--postcondition",
        choices=["none", "still-mapped", "unmapped", "same-fingerprint", "title-contains"],
        default="none",
        help="Verified state required after the input action",
    )
    sp_window_input.add_argument(
        "--post-expect-title",
        default=None,
        help="Required title substring for the title-contains postcondition",
    )
    sp_window_input.add_argument("-p", "--profile", default=None, help="Connection profile")
    sp_window_input.add_argument("--env", default=None,
                                 help="Explicit .env file path (highest priority)")
    sp_bootstrap = subparsers.add_parser(
        "bootstrap",
        help="Opt-in first load of the generated setup into one explicit CIW",
    )
    sp_bootstrap.add_argument(
        "--window",
        required=True,
        help="Explicit CIW window id from `list-windows --top-level`",
    )
    sp_bootstrap.add_argument(
        "--timeout",
        type=int,
        default=12,
        help="Seconds to wait for daemon identity/connectivity (default: 12)",
    )
    sp_bootstrap.add_argument("-p", "--profile", default=None,
                              help="Connection profile")
    sp_bootstrap.add_argument("--env", default=None,
                              help="Explicit .env file path (highest priority)")

    sp_screenshot = subparsers.add_parser(
        "screenshot", help="Take a screenshot of a Virtuoso window")
    sp_screenshot.add_argument(
        "target", nargs="?", default="ciw",
        help="ciw (default), current, a view name (schematic/layout/maestro), or window number")
    sp_screenshot.add_argument("--expected-pid", type=int, default=None)
    sp_screenshot.add_argument("-o", "--output", default=None,
                               help="Output file or directory (default: user artifact screenshots dir)")
    sp_screenshot.add_argument("-p", "--profile", default=None,
                               help="Connection profile")
    sp_screenshot.add_argument("--env", default=None,
                               help="Explicit .env file path (highest priority)")

    sp_skill_find = subparsers.add_parser(
        "skill-find",
        help="Search SKILL API documentation from Cadence .fnd files",
        description=(
            "Queries the Cadence SKILL Finder database (``doc/finder/SKILL/*.fnd``)"
            " on the remote server.  On first run the database is downloaded to the\n"
            "user cache directory under ``skill_finder/<host>``;\n"
            "subsequent runs use the cache without additional network traffic.\n\n"
            "Search modes:\n"
            "  fuzzy   case-insensitive substring match (default)\n"
            "  prefix  name starts with query\n"
            "  suffix  name ends with query\n"
            "  exact   exact name match\n"
            "  regex   Python regular expression match\n\n"
            "Examples:\n"
            "  virtuoso-bridge skill-find dbOpen\n"
            '  virtuoso-bridge skill-find dbOpen --mode prefix\n'
            '  virtuoso-bridge skill-find "^db.*" --mode regex\n'
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sp_skill_find.add_argument("query", nargs="?", default=None,
                          help="Search string or pattern (required unless --json is set)")
    sp_skill_find.add_argument("-m", "--mode", default="fuzzy",
                          choices=["fuzzy", "prefix", "suffix", "exact", "regex"],
                          help="Search mode (default: fuzzy)")
    sp_skill_find.add_argument("-n", "--limit", type=int, default=50,
                          help="Maximum results to return (default: 50)")
    sp_skill_find.add_argument("--include-desc", action="store_true",
                          help="Also search in the description field")
    sp_skill_find.add_argument("--json", action="store_true",
                          help="Output results as JSON")
    sp_skill_find.add_argument("-p", "--profile", default=None,
                          help="Connection profile")
    sp_skill_find.add_argument("--env", default=None,
                          help="Explicit .env file path (highest priority)")

    sp_skill_info = subparsers.add_parser(
        "skill-info",
        help="Get More Info documentation for a SKILL function",
        description=(
            "Retrieves the More Info documentation for a specific SKILL function.\n"
            "The More Info system provides detailed HTML documentation for Cadence\n"
            "SKILL functions, indexed in ``doc/api_more_info/api_more_info.tgf``."
        ),
    )
    sp_skill_info.add_argument("func_name", help="SKILL function name to look up")
    sp_skill_info.add_argument(
        "--json", action="store_true", help="Output results as JSON"
    )
    sp_skill_info.add_argument("-p", "--profile", default=None, help="Connection profile")
    sp_skill_info.add_argument("--env", default=None, help="Explicit .env file path (highest priority)")

    sp_doc_search = subparsers.add_parser(
        "doc-search",
        help="Search installed Cadence documentation",
        description=(
            "Searches Cadence documentation roots, including HTML/text content "
            "and .tgf topic maps. Pass --doc-root for explicit local/offline "
            "search, or omit it to discover docs through the active "
            "Virtuoso Bridge profile."
        ),
    )
    sp_doc_search.add_argument("query", nargs="?", default=None, help="Search query")
    sp_doc_search.add_argument(
        "--doc-root",
        type=Path,
        action="append",
        default=[],
        help=_DOC_ROOT_HELP,
    )
    sp_doc_search.add_argument("--list-roots", action="store_true", help="Print resolved doc roots and exit")
    sp_doc_search.add_argument("-n", "--limit", type=int, default=10, help="Maximum results to return")
    sp_doc_search.add_argument("--json", action="store_true", help="Output results as JSON")
    sp_doc_search.add_argument("--rebuild-index", action="store_true", help="Force rebuilding the local documentation search index")
    sp_doc_search.add_argument("--cache-dir", default=None, help="Override the local docs-search cache directory (default: user cache)")
    sp_doc_search.add_argument("-p", "--profile", default=None, help="Connection profile")
    sp_doc_search.add_argument("--env", default=None, help="Explicit .env file path (highest priority)")

    sp_doc_info = subparsers.add_parser(
        "doc-info",
        help="Report Virtuoso version + documentation structure for doc roots",
        description=(
            "Reports, for each resolved Cadence documentation root: the active "
            "Virtuoso version (parsed from install-root .sdp names or the install "
            "directory name), documentation-set count, SKILL Finder database, "
            "More Info .tgf, and skdfref page style (chapter vs per-function). "
            "Docs differ between Virtuoso versions — run this first so lookups "
            "target the correct tree. Omit --doc-root to discover docs through "
            "the active Virtuoso Bridge profile."
        ),
    )
    sp_doc_info.add_argument(
        "--doc-root",
        type=Path,
        action="append",
        default=[],
        help=_DOC_ROOT_HELP,
    )
    sp_doc_info.add_argument("--json", action="store_true", help="Output results as JSON")
    sp_doc_info.add_argument("-p", "--profile", default=None, help="Connection profile")
    sp_doc_info.add_argument("--env", default=None, help="Explicit .env file path (highest priority)")

    sp_windows = subparsers.add_parser("windows", help="List all open Virtuoso windows")
    sp_windows.add_argument("-p", "--profile", default=None,
                            help="Connection profile")
    sp_windows.add_argument("--env", default=None,
                            help="Explicit .env file path (highest priority)")

    sp_snap = subparsers.add_parser(
        "snapshot",
        help="Brief summary of the focused Virtuoso window "
             "(maestro/schematic/...).  -o ROOT for full disk dump; "
             "--json for full in-memory JSON.")
    sp_snap.add_argument("-o", "--output-root", default=None,
                         help="Full snapshot to disk under this dir "
                              "(slow: includes latest history log + spectre.out tail). "
                              "Without -o, prints a brief summary to stdout.")
    sp_snap.add_argument("--json", action="store_true",
                         help="Print full snapshot dict as JSON to stdout (overrides default brief)")
    sp_snap.add_argument("--history", default=None,
                         help="Pin to a specific maestro history (e.g. Interactive.160). "
                              "Skips the mtime/current-history auto-pick. "
                              "Only meaningful with -o.")
    sp_snap.add_argument("-p", "--profile", default=None,
                         help="Connection profile")
    sp_snap.add_argument("--env", default=None,
                         help="Explicit .env file path (highest priority)")

    sp_visio = subparsers.add_parser(
        "export-visio",
        help="Export a schematic to Microsoft Visio (Windows + pywin32)")
    sp_visio.add_argument("lib", nargs="?", default=None,
                          help="Virtuoso library name")
    sp_visio.add_argument("cell", nargs="?", default=None,
                          help="Virtuoso cell name")
    sp_visio.add_argument("-o", "--output", default=None,
                          help="Output .vsdx/.vsd file path")
    sp_visio.add_argument("--stencil", default=None,
                          help="Visio stencil (.vss/.vssx); defaults to circuit.vss")
    sp_visio.add_argument("--scale", type=float, default=1.0,
                          help="Scale factor applied to Virtuoso coordinates")
    sp_visio.add_argument("--exclude-net", dest="exclude_nets",
                          action="append", default=[],
                          help="Net name to skip while routing (repeatable)")
    sp_visio.add_argument("--exclude-pin", dest="exclude_pins",
                          action="append", default=["B"],
                          help="Pin name to skip while routing (default: B; repeatable)")
    sp_visio.add_argument("--include-body-pins", action="store_true",
                          help="Do not skip MOS body pins")
    sp_visio.add_argument("--hidden", action="store_true",
                          help="Run Visio hidden while exporting")
    sp_visio.add_argument("-p", "--profile", default=None,
                          help="Connection profile")
    sp_visio.add_argument("--env", default=None,
                          help="Explicit .env file path (highest priority)")

    # Every command accepts --verbose after its name too; SUPPRESS keeps a
    # subcommand's default from overwriting a top-level --verbose.
    verbose_help = "Print each SSH/scp command on stderr (also VB_VERBOSE=1)"
    parser.add_argument("-v", "--verbose", action="store_true", help=verbose_help)
    pending = list(subparsers.choices.values())
    seen: set[int] = set()
    while pending:
        sub = pending.pop()
        if id(sub) in seen:
            continue
        seen.add(id(sub))
        sub.add_argument("-v", "--verbose", action="store_true", default=argparse.SUPPRESS, help=verbose_help)
        sub.add_argument("--json-envelope", action="store_true", default=argparse.SUPPRESS,
                         help="Emit one stable machine-readable command envelope")
        for action in sub._actions:
            if isinstance(action, argparse._SubParsersAction):
                pending.extend(action.choices.values())
    return parser


def _make_stdio_safe() -> None:
    # Window/cell names may contain non-ASCII chars (e.g. '®' in Cadence
    # titles). On hosts whose locale is GBK / cp1252 / etc., the default
    # stdout encoding cannot represent them and print() raises
    # UnicodeEncodeError. Force UTF-8 (every modern terminal renders it
    # regardless of LANG) and keep errors='replace' as a last-resort
    # safety net.
    import sys
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


def main(argv: list[str] | None = None) -> int:
    _make_stdio_safe()
    parser = build_parser()
    args = parser.parse_args(argv)
    _CLI_JSON_ENVELOPE[0] = bool(getattr(args, "json_envelope", False))
    if _CLI_JSON_ENVELOPE[0] and hasattr(args, "json"):
        args.json = True
    if _CLI_JSON_ENVELOPE[0] and hasattr(args, "quiet"):
        args.quiet = False
    try:
        return _run_command(parser, args)
    except KeyboardInterrupt:
        print("ERROR: interrupted", file=sys.stderr)
        return 130
    except Exception as exc:  # noqa: BLE001 - one line for the user, traceback in the log
        return _report_command_error(exc)


def _report_command_error(exc: Exception) -> int:
    """Print a failed command's error as one line; log its traceback."""
    import logging
    import traceback

    from virtuoso_bridge.runtime_paths import command_log_file
    from virtuoso_bridge.transport.ssh import _setup_command_log

    message = str(exc).strip() or type(exc).__name__
    where = ""
    _setup_command_log()
    if any(getattr(h, "_vb_cmd_log", False) for h in logging.getLogger("virtuoso_bridge").handlers):
        logging.getLogger(__name__).debug("command failed\n%s", traceback.format_exc())
        where = f" (traceback in {command_log_file()})"
    print(f"ERROR: {message}{where}", file=sys.stderr)
    return 1


def _run_command(parser: argparse.ArgumentParser, args: argparse.Namespace) -> int:
    _CLI_PROFILE[0] = None
    selected_port = getattr(args, "port", None) if args.command in ("start", "status", "stop") else None
    if selected_port is not None and not 1 <= selected_port <= 65535:
        parser.error("--port must be between 1 and 65535")
    if getattr(args, "verbose", False):
        os.environ["VB_VERBOSE"] = "1"
    from virtuoso_bridge.daemon_setup import cli_install_daemon
    if args.command == "install-daemon" and not args.json_envelope:
        return cli_install_daemon(args.destination, args.python, args.scratch_root)
    if args.command == "sos" and getattr(args, "json", False):
        from contextlib import redirect_stdout

        with redirect_stdout(sys.stderr):
            set_runtime_env_file(getattr(args, "env", None))
    else:
        set_runtime_env_file(getattr(args, "env", None))
    if getattr(args, "bind_venv", False):
        profile_arg = getattr(args, "profile", None)
        if not profile_arg:
            parser.error("--bind-venv requires -p/--profile")
        from virtuoso_bridge.profile import bind_venv_profile
        try:
            bind_venv_profile(profile_arg)
        except Exception as exc:
            parser.error(str(exc))
    from virtuoso_bridge.profile import resolve_profile
    profile = resolve_profile(getattr(args, "profile", None))
    if profile is not None:
        _CLI_PROFILE[0] = profile
    _CLI_ALLOW_REMOTE_BIND[0] = getattr(args, "allow_remote_bind", None)
    dispatch = {
        "install-daemon": lambda: cli_install_daemon(args.destination, args.python, args.scratch_root),
        "init": lambda: cli_init(
            remote=getattr(args, "remote", None),
            jump=getattr(args, "jump", None),
            force=getattr(args, "force", False),
        ),
        "profile": lambda: cli_profile(
            action=getattr(args, "profile_action"),
            profile=getattr(args, "profile", None),
            json_output=getattr(args, "json", False),
        ),
        "start": lambda: (
            cli_start(selected_port, replace_setup=True)
            if getattr(args, "replace_setup", False) else cli_start(selected_port)
        ),
        "stop": lambda: cli_stop(selected_port),
        "status": lambda: (
            cli_status(selected_port, inspect_state=True)
            if getattr(args, "inspect_state", False) else (cli_status(selected_port) if selected_port is not None else cli_status())
        ),
        "sessions": lambda: cli_sessions(getattr(args, "json", False)),
        "doctor": lambda: cli_doctor(json_output=getattr(args, "json", False)),
        "sos": lambda: cli_sos(
            action=getattr(args, "sos_action"),
            lib=getattr(args, "lib"),
            cell=getattr(args, "cell"),
            view=getattr(args, "view"),
            message=getattr(args, "message", None),
            dry_run=getattr(args, "dry_run", False),
            timeout=getattr(args, "timeout", 60),
            soscmd=getattr(args, "soscmd", None),
            receipt=getattr(args, "receipt", None),
            json_output=getattr(args, "json", False),
            yes=getattr(args, "yes", False),
            force_cadence_disconnect=getattr(args, "force_cadence_disconnect", False),
        ),
        "recovery": lambda: cli_recovery(args),
        "connect": lambda: cli_connect(timeout=getattr(args, "timeout", 15.0)),
        "session-status": lambda: cli_session_status(expected_epoch=args.expected_epoch, timeout=args.timeout),
        "restart": lambda: cli_restart(timeout=getattr(args, "timeout", 30.0)),
        "autoload": lambda: cli_autoload(
            action=getattr(args, "action"),
            timeout=getattr(args, "timeout", 10.0),
        ),
        "request-status": lambda: cli_request_status(
            request_id=getattr(args, "request_id", None),
            timeout=getattr(args, "timeout", 10.0),
        ),
        "deployment-status": lambda: cli_deployment_status(
            timeout=getattr(args, "timeout", 10.0),
        ),
        "request-await": lambda: cli_request_await(
            request_id=getattr(args, "request_id"),
            timeout=getattr(args, "timeout", 60.0),
            poll_interval=getattr(args, "poll_interval", 1.0),
        ),
        "request-reconcile": lambda: cli_request_await(
            request_id=getattr(args, "request_id"),
            timeout=getattr(args, "timeout", 60.0),
            poll_interval=getattr(args, "poll_interval", 1.0),
            require_terminal_proof=True,
            expected_request_digest_sha256=getattr(args, "expected_request_digest_sha256"),
            expected_operation_class=getattr(args, "expected_operation_class"),
            expected_daemon_epoch=getattr(args, "expected_daemon_epoch"),
            expected_daemon_build_sha256=getattr(args, "expected_daemon_build_sha256"),
            expected_request_generation=getattr(args, "expected_request_generation"),
            expected_protocol_version=getattr(args, "expected_protocol_version"),
        ),
        "license": cli_license,

        "load": lambda: cli_load(
            file=getattr(args, "file"),
            timeout=getattr(args, "timeout", 60),
            quiet=getattr(args, "quiet", False),
            expected_sha256=getattr(args, "expected_sha256", None),
            expected_environment=getattr(args, "expected_environment", None),
            expected_bundle=getattr(args, "expected_bundle", None),
            prepared_receipt=getattr(args, "prepared_receipt", None),
            request_id=getattr(args, "request_id", None),
            expected_context=getattr(args, "expected_context", None),
            lib=getattr(args, "lib", None), cell=getattr(args, "cell", None), view=getattr(args, "view", "layout"),
            save=getattr(args, "save", False), require_window=getattr(args, "require_window", False),
        ),
        "eval": lambda: cli_eval(
            ciw_probe=args.ciw_probe,
            skill=getattr(args, "skill", None),
            stdin=getattr(args, "stdin", False),
            timeout=getattr(args, "timeout", 60),
            quiet=getattr(args, "quiet", False),
            operation_class=getattr(args, "operation_class", OperationClass.UNKNOWN),
            expected_context=getattr(args, "expected_context", None),
            expected_environment=getattr(args, "expected_environment", None),
        ),
        "context": lambda: cli_development("context", timeout=args.timeout, limit=args.limit, output=args.output),
        "environment": lambda: cli_development("environment", timeout=args.timeout, output=args.output),
        "tool-catalog": cli_tools,
        "tool-call": lambda: cli_tools(args.tool, args.input, timeout=args.timeout, request_id=args.request_id),
        "loaded-scripts": lambda: cli_development("loaded-scripts", timeout=args.timeout, output=args.output),
        "record-start": lambda: cli_record(args),
        "record-status": lambda: cli_record(args),
        "record-stop": lambda: cli_record(args),
        "record-fetch": lambda: cli_record(args),
        "screen": lambda: cli_screen(getattr(args, "output", None), getattr(args, "display", None), getattr(args, "window_id", None), getattr(args, "expected_pid", None)),
        "dismiss-dialog": lambda: cli_dismiss_dialog(legacy_bulk=getattr(args, "legacy_bulk", False)),
        "inspect-dialogs": lambda: cli_inspect_dialogs(
            pid=args.pid, display=args.display, ciw_window=args.ciw_window,
            timeout=args.timeout, json_output=getattr(args, "json", False),
        ),
        "gui": lambda: cli_gui(
            action=args.action, window=args.window, at=args.at, text=args.text,
            keys=args.keys, geometry=args.geometry, count=args.count,
            output=args.output, region=args.region, scale=args.scale,
            shot=args.shot, display=args.display,
        ),
        "list-windows": lambda: cli_list_windows(
            json_output=getattr(args, "json", False),
            top_level=getattr(args, "top_level", False),
        ),
        "dismiss-window": lambda: cli_dismiss_window(
            window_id=getattr(args, "window_id"),
            action=getattr(args, "action", "enter"),
            display=getattr(args, "display", None),
            pid=getattr(args, "pid", None),
        ),
        "input-targets": lambda: cli_input_targets(args.pid),
        "window-input": lambda: cli_window_input(
            **({'audit_context':json.loads(__import__('base64').b64decode(args.audit_context_base64))}
               if args.audit_context_base64 else {}),
            **{name: getattr(args, name) for name, default in
               (("backend", "xtest"), ("expected_pid", None), ("expected_parent", None),
                ("modifiers", ""), ("scroll_steps", 1), ("click_interval_ms", 100),
                ("post_timeout_ms", 0), ("observe_window_id", None), ("observe_title", None)) if getattr(args, name, default) != default},
            window_id=getattr(args, "window_id"),
            expect_title=getattr(args, "expect_title"),
            action=getattr(args, "action"),
            text=getattr(args, "text", None),
            key=getattr(args, "key", None),
            x=getattr(args, "x"),
            y=getattr(args, "y"),
            button=getattr(args, "button", 1),
            to_x=getattr(args, "to_x", None),
            to_y=getattr(args, "to_y", None),
            allow_live=getattr(args, "allow_live", False),
            dry_run=getattr(args, "dry_run", False),
            settle_ms=getattr(args, "settle_ms", 50),
            hold_ms=getattr(args, "hold_ms", 0),
            drag_duration_ms=getattr(args, "drag_duration_ms", 0),
            drag_steps=getattr(args, "drag_steps", 1),
            postcondition=getattr(args, "postcondition", "none"),
            post_expect_title=getattr(args, "post_expect_title", None),
        ),
        "bootstrap": lambda: cli_bootstrap(
            window_id=getattr(args, "window"),
            timeout=getattr(args, "timeout", 12),
        ),
        "screenshot": lambda: cli_screenshot(expected_pid=args.expected_pid),
        "windows": cli_windows,
        "snapshot": cli_snapshot,
        "export-visio": cli_export_visio,
        "skill-find": lambda: cli_find(
            query=getattr(args, "query", None),
            mode=getattr(args, "mode", "fuzzy"),
            limit=getattr(args, "limit", 50),
            include_desc=getattr(args, "include_desc", False),
            json_output=getattr(args, "json", False),
        ),
        "skill-info": lambda: cli_skill_info(
            func_name=getattr(args, "func_name", None) or "",
            json_output=getattr(args, "json", False),
        ),
        "doc-search": lambda: cli_doc_search(
            query=getattr(args, "query", None),
            doc_roots=getattr(args, "doc_root", []),
            limit=getattr(args, "limit", 10),
            list_roots=getattr(args, "list_roots", False),
            json_output=getattr(args, "json", False),
            rebuild_index=getattr(args, "rebuild_index", False),
            cache_dir=getattr(args, "cache_dir", None),
        ),
        "doc-info": lambda: cli_doc_info(
            doc_roots=getattr(args, "doc_root", []),
            json_output=getattr(args, "json", False),
        ),
    }
    screenshot_target = getattr(args, "target", None)
    if screenshot_target is not None:
        _SCREENSHOT_TARGET[0] = screenshot_target
    screenshot_output = getattr(args, "output", None)
    if screenshot_output is not None:
        _SCREENSHOT_OUTPUT[0] = screenshot_output
    if args.command == "snapshot":
        for k in _SNAPSHOT_OPTS:
            v = getattr(args, k, None)
            if v is not None:
                _SNAPSHOT_OPTS[k] = v
    if args.command == "export-visio":
        for k in _EXPORT_VISIO_OPTS:
            v = getattr(args, k, None)
            if v is not None:
                _EXPORT_VISIO_OPTS[k] = v
    handler = dispatch[args.command]
    if not getattr(args, "json_envelope", False):
        return handler()

    started = datetime.now(timezone.utc)
    stdout = io.StringIO()
    stderr = io.StringIO()
    caught: Exception | None = None
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        try:
            exit_code = int(handler() or 0)
        except Exception as exc:
            caught = exc
            exit_code = 1
    ended = datetime.now(timezone.utc)
    stdout_text = stdout.getvalue().strip()
    stderr_text = stderr.getvalue().strip()
    parsed: object | None = None
    if stdout_text:
        try:
            parsed = json.loads(stdout_text)
        except json.JSONDecodeError:
            parsed = None
    error_items: list[str] = []
    if caught is not None:
        error_items.append(str(caught))
    structured_commands = {
        "record-start", "record-status", "record-stop", "record-fetch",
        "connect", "status", "deployment-status", "session-status", "list-windows", "windows",
        "input-targets", "window-input", "dismiss-dialog", "dismiss-window", "request-status", "request-await",
        "request-reconcile", "eval", "load", "autoload", "recovery",
    }
    if parsed is None and not exit_code and args.command in structured_commands:
        exit_code = 1
        error_items.append("Command did not produce the required structured result")
    data: object = parsed if parsed is not None else {"action": args.command, "completed": exit_code == 0}
    if parsed is None and stdout_text:
        print(stdout_text, file=sys.stderr)
    if stderr_text:
        print(stderr_text, file=sys.stderr)
    request_id = None
    if isinstance(parsed, dict):
        request_id = parsed.get("request_id")
        if request_id is None and isinstance(parsed.get("request"), dict):
            request_id = parsed["request"].get("request_id")
    status = "success" if exit_code == 0 else "error"
    if isinstance(parsed, dict):
        if parsed.get("recovery_state") == "unknown":
            status = "unknown"
        if parsed.get("completion") == "timed_out_unknown":
            status = "unknown"
        elif (args.command == "deployment-status" and parsed.get("staged_update_pending")
              and parsed.get("running_available") and parsed.get("running_heartbeat_fresh")
              and not parsed.get("actual_digest_error")):
            status, exit_code = "pending", 0
        if exit_code and not error_items:
            error_items.extend(str(item) for item in parsed.get("errors", []))
    if exit_code and not error_items:
        error_items.append(stderr_text or stdout_text or f"{args.command} failed")
    envelope = {
        "schema_version": 1,
        "command": args.command,
        "profile": _get_cli_profile(),
        "ok": exit_code == 0,
        "status": status,
        "exit_code": exit_code,
        "request_id": request_id,
        "started_utc": started.isoformat(),
        "ended_utc": ended.isoformat(),
        "data": data,
        "errors": error_items,
        "warnings": parsed.get("warnings", []) if isinstance(parsed, dict) else [],
        "evidence": [],
    }
    print(json.dumps(envelope, ensure_ascii=False, default=str))
    _CLI_JSON_ENVELOPE[0] = False
    return exit_code


# Global profile for CLI commands (avoids changing all function signatures)
_CLI_PROFILE: list[str | None] = [None]
_CLI_JSON_ENVELOPE = [False]
_CLI_ALLOW_REMOTE_BIND: list[bool | None] = [None]
_SCREENSHOT_OUTPUT: list[str | None] = [None]


def _get_cli_profile() -> str | None:
    return _CLI_PROFILE[0]
