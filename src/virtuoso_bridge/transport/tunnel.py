"""SSHClient — SSH tunnel + remote RAMIC daemon deployment.

Manages the SSH port-forward tunnel and remote file deployment independently
from the SKILL execution client (VirtuosoClient). VirtuosoClient only needs a
localhost:port TCP endpoint; SSHClient makes that endpoint available.
"""

from __future__ import annotations

import hashlib
import importlib.resources
import base64
from contextlib import contextmanager
import json
import logging
import math
import os
import posixpath
import re
import secrets
import shlex
import shutil
import socket
import stat
import sys
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any

from virtuoso_bridge import daemon_auth
from virtuoso_bridge.env import load_vb_env, resolve_env_path
from virtuoso_bridge.profile import resolve_profile
from virtuoso_bridge.runtime_paths import config_dir, legacy_cache_state_file, state_dir
from virtuoso_bridge.transport.remote_paths import (
    REMOTE_SCRATCH_ROOT_ENV,
    default_virtuoso_bridge_dir,
    instance_scratch_root,
    private_dir_shell_prelude,
    private_dirs_below,
    remote_scratch_root,
    resolve_client_id,
    resolve_remote_scratch_root,
    resolve_remote_username,
)
from virtuoso_bridge.transport.remote_roles import remote_host_roles_from_os
from virtuoso_bridge.transport.ssh import (
    CommandResult,
    SSHRunner,
    _TimeoutBudget,
    _process_is_alive,
    _pid_is_alive,
    _process_identity,
    _saved_tunnel_pid_matches,
    _owns_loopback_listener,
    ssh_backend_env_from_os,
    ssh_proxy_url_from_os,
    verbose_from_env,
)

logger = logging.getLogger(__name__)


def _strict_json_loads(raw: str) -> Any:
    def reject_constant(value: str) -> None:
        raise ValueError(f"non-finite JSON constant: {value}")

    payload = json.loads(raw, parse_constant=reject_constant)

    def validate(value: Any) -> None:
        if isinstance(value, float) and not math.isfinite(value):
            raise ValueError("non-finite JSON number")
        if isinstance(value, dict):
            for key, item in value.items():
                if not isinstance(key, str):
                    raise ValueError("non-string JSON key")
                validate(item)
        elif isinstance(value, list):
            for item in value:
                validate(item)

    validate(payload)
    return payload

def heartbeat_is_fresh(ledger: dict[str, Any] | None, *, elapsed: float = 0.0) -> bool:
    """Use the age observed by the ledger reader, in the daemon's clock domain."""
    age = (ledger or {}).get("heartbeat_age_seconds")
    return type(age) in (int, float) and elapsed >= 0.0 and -1.0 <= age <= 5.0 - elapsed

class RetainedTunnelStateError(RuntimeError):
    """A saved tunnel state file cannot be reconciled; nothing was started."""

_TUNNEL_STARTUP_SETTLE_SECONDS = 1.0

# ``.cdsinit`` is user-authored configuration.  Keep the bridge's managed
# fragment deliberately small and identify it by both profile and a stable
# digest so two profiles cannot accidentally remove one another's block.
_AUTOLOAD_START_PREFIX = "; >>> virtuoso-bridge autoload profile "
_AUTOLOAD_END_PREFIX = "; <<< virtuoso-bridge autoload profile "
_AUTOLOAD_LEGACY_PREFIX = "; Auto-load virtuoso-bridge-lite profile "


def _autoload_profile_label(profile: str | None) -> str:
    return profile or "default"


def _autoload_profile_key(profile: str | None) -> str:
    label = _autoload_profile_label(profile)
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", label).strip("._-") or "default"
    digest = hashlib.sha256(label.encode("utf-8")).hexdigest()[:12]
    return f"{safe[:48]}-{digest}"


def _autoload_markers(profile: str | None) -> tuple[str, str]:
    key = _autoload_profile_key(profile)
    return (
        f"{_AUTOLOAD_START_PREFIX}{key} >>>",
        f"{_AUTOLOAD_END_PREFIX}{key} <<<",
    )


def _skill_path(path: str | os.PathLike[str]) -> str:
    """Render a filesystem path as a SKILL string literal payload."""
    return str(path).replace("\\", "/").replace('"', '\\"')


def _autoload_when_line(setup_path: str | os.PathLike[str]) -> str:
    rendered = _skill_path(setup_path)
    return f'when(isFile("{rendered}") load("{rendered}"))'


def _autoload_legacy_marker(profile: str | None) -> str:
    return f"{_AUTOLOAD_LEGACY_PREFIX}{_autoload_profile_label(profile)}"


def _line_without_ending(line: str) -> str:
    return line.rstrip("\r\n")


def _line_ending_for(text: str) -> str:
    return "\r\n" if "\r\n" in text else "\n"


def _find_autoload_ranges(
    text: str,
    profile: str | None,
    *,
    expected_setup_path: str | os.PathLike[str] | None = None,
    include_legacy: bool = False,
) -> dict[str, Any]:
    """Inspect/remove-ready ranges without normalizing unrelated text.

    The returned line ranges are half-open indexes into ``splitlines``.  A
    malformed/incomplete managed marker is intentionally left untouched; a
    user may have written it while editing the file and deleting arbitrary
    text after it would be unsafe.
    """
    lines = text.splitlines(keepends=True)
    start, end = _autoload_markers(profile)
    managed: list[tuple[int, int]] = []
    managed_exact = 0
    for index, line in enumerate(lines):
        if _line_without_ending(line) != start:
            continue
        close = None
        for candidate in range(index + 1, len(lines)):
            candidate_line = _line_without_ending(lines[candidate])
            if candidate_line == start:
                # Do not let an incomplete marker consume user text or a
                # later complete managed block.
                break
            if candidate_line == end:
                close = candidate
                break
        if close is None:
            continue
        managed.append((index, close + 1))
        if expected_setup_path is not None:
            expected = (
                start,
                _autoload_when_line(expected_setup_path),
                end,
            )
            actual = tuple(_line_without_ending(item) for item in lines[index : close + 1])
            if actual == expected:
                managed_exact += 1

    legacy: list[tuple[int, int]] = []
    legacy_exact = 0
    if include_legacy and expected_setup_path is not None:
        legacy_marker = _autoload_legacy_marker(profile)
        legacy_when = _autoload_when_line(expected_setup_path)
        expected_path = _skill_path(expected_setup_path)
        legacy_when_open = f'when(isFile("{expected_path}")'
        legacy_load = re.compile(rf'^\s*load\("{re.escape(expected_path)}"\)\s*$')
        for index, line in enumerate(lines[:-1]):
            if _line_without_ending(line) != legacy_marker:
                continue
            if _line_without_ending(lines[index + 1]) == legacy_when:
                legacy.append((index, index + 2))
                legacy_exact += 1
                continue
            if index + 3 < len(lines):
                if (
                    _line_without_ending(lines[index + 1]) == legacy_when_open
                    and legacy_load.match(_line_without_ending(lines[index + 2]))
                    and _line_without_ending(lines[index + 3]) == ")"
                ):
                    legacy.append((index, index + 4))
                    legacy_exact += 1

    return {
        "lines": lines,
        "managed_ranges": managed,
        "managed_count": len(managed),
        "managed_exact_count": managed_exact,
        "legacy_ranges": legacy,
        "legacy_count": len(legacy),
        "legacy_exact_count": legacy_exact,
    }


def _remove_autoload_ranges(
    text: str,
    profile: str | None,
    *,
    expected_setup_path: str | os.PathLike[str] | None = None,
    include_legacy: bool = False,
) -> tuple[str, dict[str, Any]]:
    inspection = _find_autoload_ranges(
        text,
        profile,
        expected_setup_path=expected_setup_path,
        include_legacy=include_legacy,
    )
    ranges = list(inspection["managed_ranges"])
    if include_legacy:
        ranges.extend(inspection["legacy_ranges"])
    if ranges:
        remove_indexes = {
            index
            for first, last in ranges
            for index in range(first, last)
        }
        lines = inspection["lines"]
        text = "".join(line for index, line in enumerate(lines) if index not in remove_indexes)
    return text, inspection


def _autoload_block(
    profile: str | None,
    setup_path: str | os.PathLike[str],
    *,
    line_ending: str = "\n",
) -> str:
    start, end = _autoload_markers(profile)
    return line_ending.join((start, _autoload_when_line(setup_path), end)) + line_ending


def _autoload_render_install(
    text: str,
    profile: str | None,
    setup_path: str | os.PathLike[str],
) -> tuple[str, dict[str, Any]]:
    line_ending = _line_ending_for(text)
    cleaned, inspection = _remove_autoload_ranges(
        text,
        profile,
        expected_setup_path=setup_path,
        include_legacy=True,
    )
    if cleaned and not cleaned.endswith(("\n", "\r")):
        cleaned += line_ending
    rendered = cleaned + _autoload_block(profile, setup_path, line_ending=line_ending)
    return rendered, inspection


def _autoload_render_uninstall(
    text: str,
    profile: str | None,
) -> tuple[str, dict[str, Any]]:
    return _remove_autoload_ranges(text, profile)


def _owner_identity_is_safe(path: Path) -> bool:
    if path.is_symlink():
        return False
    try:
        stat_result = path.stat()
    except OSError:
        return False
    if hasattr(os, "getuid"):
        try:
            return stat_result.st_uid == os.getuid()
        except (AttributeError, OSError):
            return False
    return True


def _local_cdsinit_path(profile: str | None = None) -> Path:
    suffix = f"_{profile}" if profile else ""
    configured = os.getenv(f"VB_CDSINIT_PATH{suffix}", "").strip()
    if not configured:
        configured = os.getenv("VB_CDSINIT_PATH", "").strip()
    if configured:
        return Path(os.path.expandvars(os.path.expanduser(configured)))
    return Path.home() / ".cdsinit"


def _next_backup_path(path: Path, profile: str | None = None) -> Path:
    stamp = time.time_ns()
    stem = f"{path.name}.virtuoso-bridge.{_autoload_profile_key(profile)}.{stamp}"
    candidate = path.with_name(stem + ".bak")
    suffix = 0
    while candidate.exists() or candidate.is_symlink():
        suffix += 1
        candidate = path.with_name(f"{stem}.{suffix}.bak")
    return candidate


def _copy_private_backup(source: Path, backup: Path) -> None:
    """Copy *source* to a new private, non-following backup path."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(backup, flags, 0o600)
    try:
        with source.open("rb") as source_handle, os.fdopen(fd, "wb") as backup_handle:
            fd = -1
            shutil.copyfileobj(source_handle, backup_handle)
            backup_handle.flush()
            os.fsync(backup_handle.fileno())
        try:
            backup.chmod(0o600)
        except OSError:
            pass
    except Exception:
        if fd >= 0:
            os.close(fd)
        try:
            backup.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _atomic_write_bytes(
    path: Path,
    payload: bytes,
    *,
    expected_current: bytes | None = None,
    expected_exists: bool | None = None,
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, raw_tmp = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    tmp = Path(raw_tmp)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            tmp.chmod(0o600)
        except OSError:
            pass
        if expected_exists is True:
            if path.is_symlink() or not path.is_file():
                raise RuntimeError(f"Refusing changed .cdsinit target: {path}")
            try:
                current = path.read_bytes()
            except OSError as exc:
                raise RuntimeError(
                    f"Unable to re-read .cdsinit before replacement: {path}"
                ) from exc
            if expected_current is None or current != expected_current:
                raise RuntimeError(
                    f"Refusing concurrent .cdsinit change before replacement: {path}"
                )
        elif expected_exists is False and (path.exists() or path.is_symlink()):
            raise RuntimeError(
                f"Refusing newly created .cdsinit target before replacement: {path}"
            )
        os.replace(tmp, path)
        try:
            path.chmod(0o600)
        except OSError:
            pass
    finally:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass


@contextmanager
def _local_autoload_lock(path: Path):
    """Serialize direct-CLI .cdsinit writers without trusting wrapper locks."""
    lock_path = path.with_name(f"{path.name}.virtuoso-bridge.lock")
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_RDWR | os.O_CREAT
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(lock_path, flags, 0o600)
    except OSError as exc:
        raise RuntimeError(f"Unable to open .cdsinit mutation lock: {lock_path}") from exc
    locked = False
    try:
        metadata = os.fstat(fd)
        if not stat.S_ISREG(metadata.st_mode):
            raise RuntimeError(f"Unsafe .cdsinit mutation lock: {lock_path}")
        if hasattr(os, "getuid") and metadata.st_uid != os.getuid():
            raise RuntimeError(f"Non-owned .cdsinit mutation lock: {lock_path}")
        try:
            os.chmod(lock_path, 0o600)
        except OSError:
            pass
        if os.name == "nt":
            import msvcrt

            if metadata.st_size == 0:
                os.write(fd, b"0")
            os.lseek(fd, 0, os.SEEK_SET)
            try:
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            except OSError as exc:
                raise RuntimeError(
                    f"Another .cdsinit mutation is already running: {path}"
                ) from exc
        else:
            import fcntl

            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as exc:
                raise RuntimeError(
                    f"Another .cdsinit mutation is already running: {path}"
                ) from exc
        locked = True
        yield
    finally:
        if locked:
            try:
                if os.name == "nt":
                    import msvcrt

                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                else:
                    import fcntl

                    fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
        os.close(fd)


def _local_autoload_snapshot(
    profile: str | None,
    expected_setup_path: str | os.PathLike[str] | None,
) -> dict[str, Any]:
    path = _local_cdsinit_path(profile)
    exists = path.exists() or path.is_symlink()
    symlink = path.is_symlink()
    owned = False
    mode: int | None = None
    text = ""
    error: str | None = None
    if exists:
        try:
            stat_result = path.lstat()
            mode = stat_result.st_mode & 0o777
            owned = not symlink and _owner_identity_is_safe(path)
            if not symlink and path.is_file():
                text = path.read_bytes().decode("utf-8")
            elif not symlink:
                error = "target is not a regular file"
        except (OSError, UnicodeError) as exc:
            error = str(exc)
    expected = str(expected_setup_path) if expected_setup_path else None
    expected_exists = bool(expected and Path(expected).is_file()) if expected else None
    inspection = _find_autoload_ranges(
        text,
        profile,
        expected_setup_path=expected_setup_path,
        include_legacy=True,
    )
    exact = (
        inspection["managed_count"] == 1
        and inspection["managed_exact_count"] == 1
        and inspection["legacy_count"] == 0
    )
    return {
        "path": str(path),
        "target_exists": exists,
        "target_is_symlink": symlink,
        "target_owned": owned if exists else True,
        "mode": mode,
        "mode_octal": f"{mode:04o}" if mode is not None else None,
        # Windows ACLs do not map reliably to POSIX mode bits; ownership and
        # symlink safety remain meaningful, while the result is explicitly
        # marked best-effort through ``permission_safety`` below.
        "permission_safe": (not exists) or (
            owned and (mode == 0o600 or os.name == "nt")
        ),
        "permission_safety": (
            "best-effort-windows" if os.name == "nt" else "0600-required"
        ),
        "installed": exact,
        "exact_match": exact,
        "duplicate_block_count": inspection["managed_count"],
        "legacy_exact_match": bool(inspection["legacy_exact_count"]),
        "legacy_block_count": inspection["legacy_count"],
        "expected_setup_path": expected,
        "expected_setup_exists": expected_exists,
        "error": error,
        "_text": text,
    }


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical_resource_text(path: Path) -> str:
    text = path.read_text(encoding="utf-8")
    return text if text.endswith("\n") else text + "\n"


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    try:
        with tmp_path.open("w", encoding="utf-8", newline="\n") as handle:
            json.dump(payload, handle, indent=2, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        try:
            tmp_path.chmod(0o600)
        except OSError:
            pass
        os.replace(tmp_path, path)
    finally:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
def _ramic_script(filename: str) -> str:
    """Run shipped helpers over SSH without importing code from remote cwd."""
    paths = _find_ramic_helper("ramic_paths.py").read_text(encoding="ascii")
    source = _find_ramic_helper(filename).read_text(encoding="ascii")
    return ("import sys, types\n"
            "module = types.ModuleType('ramic_paths')\n"
            "sys.modules['ramic_paths'] = module\n"
            "exec(compile(%r, 'ramic_paths.py', 'exec'), module.__dict__)\n"
            "exec(compile(%r, %r, 'exec'))\n" % (paths, source, filename))


def _is_localhost(host: str | None) -> bool:
    """Return True if *host* refers to the local machine."""
    if not host:
        return False
    return host.strip().lower() in ("localhost", "127.0.0.1", "::1")


def _tunnel_target(user: str | None, host: str | None, remote_port: Any) -> str | None:
    """``user@host:port`` naming the daemon a tunnel leads to, or None."""
    host = (host or "").strip().rstrip(".").lower()
    if not host:
        return None
    user = (user or "").strip()
    try:
        port = f":{int(remote_port)}" if remote_port not in (None, "") else ""
    except (TypeError, ValueError):
        port = ""
    return f"{user + '@' if user else ''}{host}{port}"


def _configured_target(profile: str | None = None) -> str | None:
    """The tunnel target of the configuration already loaded into os.environ.

    Resolved like :meth:`SSHClient.from_env`, so two ``.env`` files for
    different hosts, users or daemon ports name different tunnels.
    """
    roles = remote_host_roles_from_os(profile, load=False)
    host = roles.daemon_host or roles.legacy_host
    if not host:
        return None
    from virtuoso_bridge.virtuoso.basic.bridge import _default_remote_port

    suffix = f"_{profile}" if profile else ""
    try:
        port = int(os.getenv(f"VB_REMOTE_PORT{suffix}", "").strip() or _default_remote_port(roles.remote_user))
    except (TypeError, ValueError):
        port = _default_remote_port(roles.remote_user)
    return _tunnel_target(roles.remote_user, host, port)


def _state_target_matches(state: dict[str, Any], target: str) -> bool:
    """Whether a saved state describes *target*.

    Remote states must record a host and port, even when their filename or
    target field already matches. Older local-only states remain readable.
    """
    if state.get("target") and state["target"] != target:
        return False
    if state.get("mode") == "remote":
        if type(state.get("remote_port")) is not int or not 1 <= state["remote_port"] <= 65535:
            return False
        if not (state.get("daemon_host") or state.get("remote_host")):
            return False
    saved = _tunnel_target(
        state.get("remote_user"),
        str(state.get("daemon_host") or state.get("remote_host") or ""),
        state.get("remote_port"),
    )
    if saved is None:
        return True
    if "@" not in saved and "@" in target:
        target = target.split("@", 1)[1]
    if ":" not in saved and ":" in target:
        target = target.rsplit(":", 1)[0]
    return saved == target


def _state_file(profile: str | None = None, target: str | None = None) -> Path:
    """State of the tunnel for *profile* and *target*.

    Each target keeps its own file, so ``.env`` files for different hosts
    can run tunnels side by side without a profile. The file without a
    target is the format earlier versions wrote.
    """
    name = f"state_{profile}" if profile else "state"
    if target:
        name += "-" + re.sub(r"[^A-Za-z0-9@._-]", "_", target)
    return state_dir() / f"{name}.json"


def _legacy_state_files(profile: str | None = None) -> list[Path]:
    primary = _state_file(profile)
    legacy = legacy_cache_state_file(profile)
    return [primary] if primary == legacy else [primary, legacy]


def _auth_token_file(profile: str | None = None) -> Path:
    name = f"auth_{profile}.token" if profile else "auth.token"
    return config_dir() / "auth" / name


def _read_auth_token_file(path: Path) -> str:
    if path.is_symlink():
        raise RuntimeError(f"Refusing symlink Bridge auth token file: {path}")
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise RuntimeError(f"Unable to read Bridge auth token file: {path}") from exc
    try:
        metadata = os.fstat(fd)
        if not stat.S_ISREG(metadata.st_mode):
            raise RuntimeError(f"Bridge auth token path is not a regular file: {path}")
        if hasattr(os, "getuid") and metadata.st_uid != os.getuid():
            raise RuntimeError(f"Bridge auth token file is not owned by this user: {path}")
        with os.fdopen(fd, "r", encoding="utf-8") as handle:
            fd = -1
            value = handle.read().strip()
    finally:
        if fd >= 0:
            os.close(fd)
    if not value:
        raise RuntimeError(f"Bridge auth token file is empty: {path}")
    try:
        path.chmod(0o600)
    except OSError:
        pass
    return value


def resolve_auth_token(profile: str | None = None, *, create: bool = False) -> str:
    """Resolve the per-profile daemon token without exposing it in evidence."""
    load_vb_env()
    suffix = f"_{profile}" if profile else ""
    if daemon_auth.project_profile(profile):
        if os.getenv(f"VB_AUTH_TOKEN{suffix}") or os.getenv("VB_AUTH_TOKEN"):
            raise daemon_auth.DaemonTokenError("Project forbids credential overrides")
    else:
        for key in (f"VB_AUTH_TOKEN{suffix}", "VB_AUTH_TOKEN"):
            value = os.getenv(key, "").strip()
            if value:
                return value
    path = _auth_token_file(profile)
    if path.exists() or path.is_symlink():
        return _read_auth_token_file(path)
    if not create:
        return ""
    path.parent.mkdir(parents=True, exist_ok=True)
    value = secrets.token_urlsafe(32)
    try:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(path, flags, 0o600)
    except FileExistsError:
        return _read_auth_token_file(path)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(value + "\n")
        handle.flush()
        os.fsync(handle.fileno())
    path.chmod(0o600)
    return value


def remote_bind_allowed(profile: str | None = None) -> bool:
    suffix = f"_{profile}" if profile else ""
    for key in (f"VB_ALLOW_REMOTE_BIND{suffix}", "VB_ALLOW_REMOTE_BIND"):
        if os.getenv(key, "").strip().lower() in {"1", "true", "yes", "on"}:
            return True
    return False
_CONFIGURED: Any = object()


def _selection_file(profile: str | None = None) -> Path:
    roles = remote_host_roles_from_os(profile, load=False)
    suffix = f"_{profile}" if profile else ""
    key = json.dumps([roles.daemon_host, roles.gui_host, roles.remote_user, profile,
                      str(resolve_env_path() or ""), os.getenv(f"VB_REMOTE_WORK_DIR{suffix}", ""),
                      os.getenv(f"VB_REMOTE_PORT{suffix}", ""), remote_scratch_root()])
    return state_dir() / ("instance-" + hashlib.sha256(key.encode()).hexdigest()[:24] + ".json")


def _read_selection(profile: str | None = None) -> dict:
    from virtuoso_bridge.instance_discovery import InstanceSelectionError, validate_record
    try:
        value = _read_private_json(_selection_file(profile))
        if not isinstance(value, dict):
            raise ValueError("selection must be an object")
        record = validate_record(value.get("record"))
        if type(value.get("port")) is not int or value["port"] != record["port"]:
            raise ValueError("selection port differs from its record")
        roles = remote_host_roles_from_os(profile, load=False)
        if value.get("target") != _tunnel_target(roles.remote_user, roles.daemon_host, record["port"]):
            raise ValueError("selection target differs from configuration")
        return value
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as exc:
        raise InstanceSelectionError("Invalid saved instance selection at %s: %s. "
                                     "Inspect this file before selecting again." % (_selection_file(profile), exc)) from exc


def _read_private_json(path: Path, *, legacy_metadata: bool = False) -> Any:
    """Read only a private regular state file, checking the opened inode.

    Windows relies on the user's protected state directory/ACLs. POSIX mode
    checks are deliberately not presented as Windows ACL validation.
    """
    # Absence is not unsafe input, even when an old installation left the
    # directory permissive. Validate its permissions before reading any file.
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or path.is_symlink():
        raise ValueError("State must be a regular file, not a symlink")
    parent = path.parent.lstat()
    if not stat.S_ISDIR(parent.st_mode) or path.parent.is_symlink():
        raise ValueError("State parent must be a real directory")
    mask = 0o022 if legacy_metadata else 0o077
    if legacy_metadata and os.name == "posix":
        for ancestor in path.absolute().parents:
            metadata = ancestor.lstat()
            trusted_sticky = metadata.st_uid == 0 and bool(metadata.st_mode & stat.S_ISVTX)
            if (not stat.S_ISDIR(metadata.st_mode) or ancestor.is_symlink()
                    or metadata.st_uid not in (0, os.geteuid())
                    or (metadata.st_mode & 0o022 and not trusted_sticky)):
                raise ValueError("Unsafe connection-state ancestor: " + str(ancestor))
    if os.name == "posix" and (parent.st_uid != os.geteuid() or parent.st_mode & mask):
        raise ValueError("State directory must belong to this user with private permissions")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or (info.st_dev, info.st_ino) != (before.st_dev, before.st_ino):
            raise ValueError("State file changed while opening")
        if os.name == "posix" and (info.st_uid != os.geteuid() or info.st_mode & mask):
            raise ValueError("State file must belong to this user with private permissions")
        if info.st_size > 1024 * 1024:
            raise ValueError("State file is too large")
        with os.fdopen(fd, "r", encoding="utf-8") as stream:
            fd = -1
            value = json.load(stream)
        if legacy_metadata and os.name == "posix" and (parent.st_mode | info.st_mode) & 0o077:
            # Only the non-secret schema written before instance discovery may
            # use historical umask-022 permissions. Never apply this exception
            # to signed selections, credentials or new process identity state.
            fields = {"mode", "port", "remote_port", "tunnel_pid", "target", "remote_user",
                      "remote_host", "daemon_host", "deploy_host", "gui_host", "spectre_host",
                      "daemon_endpoint_hostname", "setup_path", "identity_path", "profile", "started_at"}
            if not isinstance(value, dict) or not set(value).issubset(fields):
                raise ValueError("Permissive permissions are allowed only for historical connection metadata")
            _validate_state(value)
        return value
    finally:
        if fd >= 0:
            os.close(fd)


def _validate_state(state: Any) -> dict[str, Any]:
    if not isinstance(state, dict) or state.get("mode") not in ("local", "remote"):
        raise ValueError("Invalid state object/mode")
    if type(state.get("port")) is not int or not 1 <= state["port"] <= 65535:
        raise ValueError("Invalid local port")
    if state["mode"] == "remote":
        if (type(state.get("remote_port")) is not int or not 1 <= state["remote_port"] <= 65535
                or type(state.get("tunnel_pid")) is not int or state["tunnel_pid"] <= 0
                or not isinstance(state.get("daemon_host") or state.get("remote_host"), str)
                or not (state.get("daemon_host") or state.get("remote_host"))
                or (state.get("remote_user") is not None and not isinstance(state["remote_user"], str))):
            raise ValueError("Invalid saved tunnel endpoint/PID")
    if state.get("tunnel_identity") is not None and not isinstance(state["tunnel_identity"], dict):
        raise ValueError("Invalid saved tunnel process identity")
    if state.get("instance_record") is not None:
        from virtuoso_bridge.instance_discovery import validate_record
        record = validate_record(state["instance_record"])
        if record["port"] != state.get("remote_port", state["port"]):
            raise ValueError("State port differs from its record")
    target = state.get("target")
    if target is not None and (not isinstance(target, str) or not _state_target_matches(state, target)):
        raise ValueError("State target differs from its endpoint")
    return state


def _write_private_json(path: Path, value: dict) -> None:
    """Publish one complete private state without discarding its predecessor."""
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if os.name == "posix":
        if path.parent.is_symlink() or path.parent.stat().st_uid != os.geteuid():
            raise ValueError("State directory must belong to this user and not be a symlink")
        path.parent.chmod(0o700)
    fd, temporary = tempfile.mkstemp(prefix=".state-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(value, stream, indent=2)
            stream.flush()
            os.fsync(stream.fileno())
        # Windows readers and concurrent replacers can briefly hold a handle
        # without FILE_SHARE_DELETE. Keep the old complete file until publish.
        for attempt in range(8):
            try:
                os.replace(temporary, path)
                break
            except PermissionError:
                if os.name != "nt" or attempt == 7:
                    raise
                time.sleep(0.01 * (attempt + 1))
    finally:
        Path(temporary).unlink(missing_ok=True)

# ---------------------------------------------------------------------------
# Resource helpers (moved from bridge.py)
# ---------------------------------------------------------------------------

def _find_ramic_bridge_il() -> Path:
    try:
        resources = importlib.resources.files("virtuoso_bridge.virtuoso.basic.resources")
        il_ref = resources / "ramic_bridge.il"
        with importlib.resources.as_file(il_ref) as il_path:
            if il_path.is_file():
                return il_path
    except (ModuleNotFoundError, FileNotFoundError, TypeError):
        pass
    raise FileNotFoundError(
        "Cannot locate ramic_bridge.il in virtuoso_bridge.virtuoso.basic.resources."
    )


def _find_ramic_bridge_daemon(python_major: int) -> Path:
    filename = "ramic_bridge_daemon_3.py" if python_major >= 3 else "ramic_bridge_daemon_27.py"
    try:
        resources = importlib.resources.files("virtuoso_bridge.virtuoso.basic.resources")
        daemon_ref = resources / filename
        with importlib.resources.as_file(daemon_ref) as daemon_path:
            if daemon_path.is_file():
                return daemon_path
    except (ModuleNotFoundError, FileNotFoundError, TypeError):
        pass
    raise FileNotFoundError(f"Cannot locate {filename} in virtuoso_bridge.virtuoso.basic.resources.")


def _find_ramic_helper(filename: str) -> Path:
    try:
        resources = importlib.resources.files("virtuoso_bridge.virtuoso.basic.resources")
        helper_ref = resources / filename
        with importlib.resources.as_file(helper_ref) as helper_path:
            if helper_path.is_file():
                return helper_path
    except (ModuleNotFoundError, FileNotFoundError, TypeError):
        pass
    raise FileNotFoundError(
        f"Cannot locate {filename} in virtuoso_bridge.virtuoso.basic.resources."
    )



def _parse_daemon_identity(text: str) -> dict[str, str]:
    identity: dict[str, str] = {}
    allowed = {"host", "ip", "pid", "bind", "epoch", "profile",
               "deployment_id", "il_sha256", "identity_complete"}
    for line in text.splitlines():
        key, separator, value = line.partition("=")
        if separator and key in allowed:
            if key in identity:
                return {}
            identity[key] = value.strip()
    # Keep legacy host diagnostics, but incomplete files cannot prove a load.
    if not text.endswith("identity_complete=1\n"):
        identity.pop("identity_complete", None)
    return identity


def _generate_virtuoso_setup_il(
    daemon_path: str,
    il_path: str,
    python_cmd: str = "python",
    port: int = 65432,
    identity_path: str | None = None,
    *,
    auth_token_path: str = "",
    request_state_path: str = "",
    allow_remote_bind: bool = False,
    profile: str | None = None,
    deployment_id: str = "",
    il_sha256: str = "",
    listen_all: bool = False,
    scratch_root: str | None = None,
) -> str:
    from virtuoso_bridge.virtuoso.ops import escape_skill_string
    allow_remote_bind = allow_remote_bind or listen_all
    port_line = f'setShellEnvVar("RB_PORT" "{port}")\n'
    if port == 0:
        # Registered bootstraps accept a per-CIW request before consulting saved
        # directory/account requests. Keep legacy fixed-port generation unchanged.
        port_line = 'unless(getShellEnvVar("RB_PORT")\n' + port_line + ')\n'
    scratch_line = (f'setShellEnvVar("RB_SCRATCH_ROOT" "{escape_skill_string(scratch_root)}")\n'
                    if scratch_root else "")
    identity_line = (
        f'setShellEnvVar("RB_IDENTITY_PATH" "{identity_path}")\n'
        if identity_path
        else 'setShellEnvVar("RB_IDENTITY_PATH" "")\n'
    )
    return (
        "; Virtuoso CIW Setup Script - RAMIC Bridge\n"
        "; Auto-generated by virtuoso-bridge\n"
        f'; Execute in CIW: load("{il_path.replace(chr(0x5c), "/")}")\n'
        "\n"
        "; Set environment variables\n"
        f'setShellEnvVar("RB_DAEMON_PATH" "{daemon_path}")\n'
        f'setShellEnvVar("RB_PYTHON_PATH" "{python_cmd}")\n'
        f"{port_line}"
        f'setShellEnvVar("RB_AUTO_PORT" "{1 if port == 0 else 0}")\n'
        f"{scratch_line}"
        f'setShellEnvVar("RB_LISTEN_ALL" "{1 if listen_all else 0}")\n'
        f'setShellEnvVar("RB_AUTH_TOKEN_FILE" "{auth_token_path}")\n'
        f'setShellEnvVar("RB_REQUEST_STATE_FILE" "{request_state_path}")\n'
        f'setShellEnvVar("RB_PROFILE" "{profile or ""}")\n'
        f'setShellEnvVar("RB_DEPLOYMENT_ID" "{deployment_id}")\n'
        f'setShellEnvVar("RB_IL_SHA256" "{il_sha256}")\n'
        f'setShellEnvVar("RB_LOCAL_ONLY" "{"nil" if allow_remote_bind else "t"}")\n'
        f'setShellEnvVar("RB_BIND_HOST" "{"0.0.0.0" if allow_remote_bind else "127.0.0.1"}")\n'
        f"{identity_line}"
        "\n"
        "; Load RAMIC Bridge IL script\n"
        f'load("{il_path}")\n'
        "\n"
        "; Setup complete!\n"
    )


_SETUP_PORT_RE = re.compile(r'^setShellEnvVar\("RB_PORT" "(\d+)"\)$', re.MULTILINE)


def _setup_port(text: str) -> int | None:
    """Daemon port that a generated virtuoso_setup.il starts, if any."""
    match = _SETUP_PORT_RE.search(text or "")
    return int(match.group(1)) if match else None


def _update_env_file(key: str, value: str) -> bool:
    try:
        env_path = resolve_env_path()
    except FileNotFoundError:
        return False
    if env_path is not None and env_path.is_file():
        text = env_path.read_text(encoding="utf-8")
        new_text = re.sub(
            rf"^{re.escape(key)}\s*=.*$",
            f"{key}={value}",
            text,
            flags=re.MULTILINE,
        )
        if new_text != text:
            env_path.write_text(new_text, encoding="utf-8")
            logger.info("Updated %s=%s in %s", key, value, env_path)
            return True
        return False
    return False


def _profile_signing_enabled(profile: str | None) -> bool:
    """Opt in only named remote profiles, never a process-wide fallback."""
    if not profile:
        return False
    if daemon_auth.project_profile(profile):
        return True
    setting = os.getenv(f"VB_PROFILE_SIGNING_{profile}")
    if setting is None:
        return False
    if setting != "1" or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", profile):
        raise daemon_auth.DaemonTokenError("Invalid remote profile signing configuration")
    return True


def _read_profile_signing_token(
    client: SSHClient, profile: str | None, *, timeout: float,
) -> str:
    """Read a pre-provisioned key. Never create one or select another protocol."""
    if (
        not _profile_signing_enabled(profile)
        or client._profile != profile
        or client.ssh_runner is None
    ):
        raise daemon_auth.DaemonTokenError("Remote signing profile mismatch")
    # The directory name is a validated path component. Neither the client
    # environment nor the state file may supply arbitrary remote filenames.
    command = (
        f'(d="$HOME/.virtuoso-bridge/{profile}"; f="$d/bridge_token"; '
        'u=$(id -u) && '
        'for p in "$HOME/.virtuoso-bridge" "$d"; do '
        '[ -d "$p" ] && [ ! -L "$p" ] && '
        '[ "$(stat -c %u:%a "$p")" = "$u:700" ] || exit 1; done && '
        '[ -f "$f" ] && [ ! -L "$f" ] && '
        '[ "$(stat -c %u:%a:%h "$f")" = "$u:600:1" ] && '
        'cat "$f")'
    )
    try:
        result = client.ssh_runner.run_command(
            command, timeout=timeout, retry_transport_errors=False,
        )
        token = (result.stdout or "").rstrip("\r\n")
        if (result.returncode == 0 and daemon_auth.is_valid_token(token)
                and (not daemon_auth.project_profile(profile) or len(token) == 64)):
            return token.lower()
    except Exception:
        # Transport exception details may include output from the remote read.
        pass
    raise daemon_auth.DaemonTokenError("Private remote profile signing key unavailable")


def _profiled_bridge_leaf(profile: str | None) -> str:
    """Remote bridge directory leaf for a connection profile."""
    if not profile:
        return "virtuoso_bridge"
    safe = re.sub(r"[^a-zA-Z0-9._-]", "_", profile.strip())[:64]
    return f"virtuoso_bridge_{safe or 'profile'}"


def _profiled_env_key(base: str, profile: str | None) -> str:
    return f"{base}_{profile}" if profile else base


def _profile_identity_matches(
    saved: dict[str, Any],
    *,
    remote_host: str,
    remote_user: str | None,
    remote_port: int,
    jump_host: str | None,
    jump_user: str | None,
    allow_remote_bind: bool,
    host_roles: dict[str, str] | None = None,
) -> bool:
    expected = {
        "remote_host": remote_host,
        "remote_user": remote_user,
        "remote_port": remote_port,
        "jump_host": jump_host,
        "jump_user": jump_user,
        "allow_remote_bind": allow_remote_bind,
    }
    if not all(key in saved and saved.get(key) == value for key, value in expected.items()):
        return False
    # Missing roles in legacy state retain the original one-host meaning.
    return all(saved.get(key, saved.get("remote_host")) == value
               for key, value in (host_roles or {}).items())


# ---------------------------------------------------------------------------
# SSHClient
# ---------------------------------------------------------------------------

class SSHClient:
    """Manages SSH tunnel and remote RAMIC daemon deployment.

    Provides a localhost:port TCP endpoint that tunnels to the remote daemon.
    Completely independent of SKILL execution logic.
    """

    def __init__(
        self,
        remote_host: str,
        remote_user: str | None = None,
        port: int = 65432,
        local_port: int | None = None,
        jump_host: str | None = None,
        jump_user: str | None = None,
        timeout: int = 30,
        keep_remote_files: bool = False,
        profile: str | None = None,
        auth_token: str | None = None,
        allow_remote_bind: bool = False,
        ssh_backend: str | None = None,
        ssh_max_sessions: int | None = None,
        ssh_proxy_url: str | None = None,
        daemon_host: str | None = None,
        deploy_host: str | None = None,
        gui_host: str | None = None,
        spectre_host: str | None = None,
        listen_all: bool = False,
        discover_instances: bool = False,
        expected_work_dir: str = "",
        selected_port: int | None = None,
        shared_setup: str = "",
        replace_setup: bool = False,
    ) -> None:
        self._daemon_host = daemon_host or remote_host
        if daemon_auth.project_profile(profile) and (listen_all or discover_instances or selected_port is not None):
            raise daemon_auth.DaemonTokenError("Project requires its fixed SSH endpoint and DISPLAY")
        self._listen_all = listen_all
        self._discover_instances = discover_instances
        self._legacy_fallback = False
        self._legacy_port: int | None = None
        self._expected_work_dir = expected_work_dir
        self._selected_port = selected_port
        self._shared_setup = shared_setup
        self._replace_setup = replace_setup
        self.instance_record: dict | None = None
        self._gui_host = gui_host or remote_host
        self._deploy_host = deploy_host or self._gui_host
        self._spectre_host = spectre_host or remote_host
        # Compatibility: remote_host has historically meant the tunnel target.
        self._remote_host = self._daemon_host
        self._remote_user = remote_user
        self._port = port  # remote daemon port
        self._local_port = local_port if local_port is not None else port
        self._jump_host = jump_host
        self._jump_user = jump_user
        self._timeout = timeout
        self._keep_remote_files = keep_remote_files
        self._profile = profile
        self._auth_token = (
            auth_token if auth_token is not None else secrets.token_urlsafe(32)
        )
        self._allow_remote_bind = bool(allow_remote_bind)
        self._request_state_path: str | None = None
        self._deployed_daemon_sha256: str | None = None
        self._deployed_il_sha256: str | None = None
        self._deployed_setup_sha256: str | None = None
        self._deployed_daemon_path: str | None = None
        self._deployed_il_path: str | None = None
        self._compat_setup_path: str | None = None
        self._deployment_id: str | None = None
        self._daemon_filename: str | None = None

        self._runner_kwargs = {
            "jump_user": jump_user,
            "backend": ssh_backend,
            "max_sessions": ssh_max_sessions,
            "proxy_url": ssh_proxy_url,
            "verbose": verbose_from_env(),
        }
        self._role_runners: dict[str, SSHRunner] = {}

        if _is_localhost(self._daemon_host):
            self._ssh_runner = None
        else:
            self._ssh_runner = self._new_role_runner(
                self._daemon_host,
                role="daemon",
                user=remote_user,
            )

        if _is_localhost(self._deploy_host):
            self._deployment_runner = None
        elif self._deploy_host == self._daemon_host:
            self._deployment_runner = self._ssh_runner
        else:
            self._deployment_runner = self._new_role_runner(
                self._deploy_host,
                role="deploy",
                user=remote_user,
            )

        self._remote_setup_done = False
        self._remote_work_dir: str | None = None
        self._remote_virtuoso_setup_path: str | None = None
        self._replaced_setup_port: int | None = None
        self._remote_identity_path: str | None = None
        self._daemon_endpoint_hostname: str | None = None
        self._daemon_token: str | None = None
        self._daemon_token_from_cache = False
        self._tunnel_endpoint: tuple[int, int, int | None] | None = None

    def _new_role_runner(
        self,
        host: str,
        *,
        role: str,
        user: str | None = None,
    ) -> SSHRunner:
        jump_host = self._jump_host
        if jump_host and host.strip().rstrip(".").lower() == jump_host.strip().rstrip(".").lower():
            jump_host = None
        runner = SSHRunner(
            host=host,
            user=user if user is not None else self._remote_user,
            jump_host=jump_host,
            persistent_shell=True,
            **self._runner_kwargs,
        )
        self._role_runners[role] = runner
        return runner

    def _runner_for_role(self, role: str, host: str | None) -> SSHRunner | None:
        if not host or _is_localhost(host):
            return None
        if host == self._daemon_host:
            return self._ssh_runner
        if host == self._deploy_host and self._deploy_host != self._daemon_host:
            return self._deployment_runner
        existing = self._role_runners.get(role)
        if existing is not None:
            return existing
        for runner in self._role_runners.values():
            if runner.host.strip().rstrip(".").lower() == host.strip().rstrip(".").lower():
                self._role_runners[role] = runner
                return runner
        return self._new_role_runner(host, role=role)

    # -- factory methods ----------------------------------------------------

    @classmethod
    def from_env(
        cls,
        *,
        keep_remote_files: bool = False,
        profile: str | None = None,
        allow_remote_bind: bool | None = None,
        selected_port: int | None = None,
        read_selection: bool = True,
        replace_setup: bool = False,
        create_auth_token: bool = True,
    ) -> "SSHClient":
        """Create from VB_* environment variables.

        If *profile* is given (e.g. ``"gpu1"``), reads ``VB_REMOTE_HOST_gpu1``
        etc.  Otherwise resolves a profile binding before falling back to the
        default unsuffixed variables.
        """
        load_vb_env()
        profile = resolve_profile(profile)

        suffix = f"_{profile}" if profile else ""

        auto_sessions = os.getenv(f"VB_AUTO_SESSIONS{suffix}", "0").strip()
        if auto_sessions not in ("", "0", "1"):
            raise ValueError(f"VB_AUTO_SESSIONS{suffix} must be 0 or 1")
        discover_instances = auto_sessions == "1"

        roles = remote_host_roles_from_os(profile, load=False, resolve=False)
        remote_host = roles.legacy_host or roles.daemon_host
        if not remote_host or not roles.daemon_host or not roles.deploy_host:
            raise RuntimeError(
                f"No remote host is configured for profile {profile or '(default)'!r}; "
                f"set VB_REMOTE_HOST{suffix}, or set explicit VB_GUI_HOST{suffix} "
                f"and VB_DAEMON_HOST{suffix} roles"
            )

        remote_user = roles.remote_user
        jump_host = roles.jump_host
        jump_user = roles.jump_user
        backend_env = ssh_backend_env_from_os(profile, load=False, resolve=False)
        ssh_proxy_url = ssh_proxy_url_from_os(profile, load=False, resolve=False)

        # Port
        from virtuoso_bridge.virtuoso.basic.bridge import _default_remote_port
        configured_port = os.getenv(f"VB_REMOTE_PORT{suffix}", "").strip()
        legacy_port = int(configured_port) if configured_port else None
        if legacy_port is not None and not 1 <= legacy_port <= 65535:
            raise ValueError(f"VB_REMOTE_PORT{suffix} must be between 1 and 65535")
        if selected_port is not None and not 1 <= selected_port <= 65535:
            raise ValueError(f"VB_REMOTE_PORT{suffix} must be between 1 and 65535")
        port = selected_port or legacy_port or _default_remote_port(remote_user)
        from virtuoso_bridge.instance_discovery import validate_selector
        expected_work_dir = os.getenv(f"VB_REMOTE_WORK_DIR{suffix}", "").strip()
        if discover_instances:
            validate_selector(expected_work_dir, selected_port)

        # Local port (defaults to remote port if not set)
        local_port_str = os.getenv(f"VB_LOCAL_PORT{suffix}", "").strip()
        local_port: int | None = None
        if local_port_str:
            try:
                local_port = int(local_port_str)
            except (ValueError, TypeError):
                pass

        effective_allow_remote_bind = (
            remote_bind_allowed(profile)
            if allow_remote_bind is None
            else bool(allow_remote_bind)
        )
        if daemon_auth.project_profile(profile):
            host = os.getenv(f"VB_REMOTE_HOST{suffix}")
            if (not host or _is_localhost(host) or remote_user != "userone"
                    or any(role != host for role in (roles.gui_host, roles.daemon_host, roles.deploy_host))
                    or effective_allow_remote_bind or remote_bind_allowed(profile)
                    or port != daemon_auth.PROJECT_PORTS[profile] or local_port != port + 2
                    or os.getenv(f"VB_DISPLAY{suffix}") not in (":1", ":1.0")):
                raise daemon_auth.DaemonTokenError("Project requires its fixed SSH endpoint and DISPLAY")
        if local_port is None and not discover_instances:
            # Preserve a previously auto-switched local port only when the
            # saved tunnel identity still matches every connection endpoint.
            # This avoids both needless second tunnels and host A -> host B
            # state corruption after profile edits.
            previous_state = cls.read_state(profile) or {}
            saved_config = previous_state.get("profile_config")
            if isinstance(saved_config, dict) and _profile_identity_matches(
                saved_config,
                remote_host=roles.daemon_host,
                remote_user=remote_user,
                remote_port=port,
                jump_host=jump_host,
                jump_user=jump_user,
                allow_remote_bind=effective_allow_remote_bind,
                host_roles={"gui_host": roles.gui_host, "deploy_host": roles.deploy_host,
                            "spectre_host": roles.spectre_host},
            ):
                try:
                    candidate = int(
                        saved_config.get("local_port")
                        or previous_state.get("port")
                    )
                except (TypeError, ValueError):
                    candidate = 0
                if 1 <= candidate <= 65535:
                    local_port = candidate

        selection = _read_selection(profile) if read_selection and discover_instances else {}
        if selected_port is None or selection.get("port") == selected_port:
            port = selection.get("port", port)
        client = cls(
            remote_host=remote_host,
            remote_user=remote_user,
            port=port,
            local_port=local_port,
            jump_host=jump_host,
            jump_user=jump_user,
            keep_remote_files=keep_remote_files,
            profile=profile,
            auth_token=resolve_auth_token(profile, create=create_auth_token),
            allow_remote_bind=effective_allow_remote_bind,
            ssh_backend=backend_env.backend,
            ssh_max_sessions=backend_env.max_sessions,
            ssh_proxy_url=ssh_proxy_url,
            daemon_host=roles.daemon_host,
            deploy_host=roles.deploy_host,
            gui_host=roles.gui_host,
            spectre_host=roles.spectre_host,
            listen_all=os.getenv(f"VB_DAEMON_LISTEN_ALL{suffix}", "").strip() == "1",
            discover_instances=discover_instances,
            selected_port=selected_port,
            expected_work_dir=expected_work_dir if discover_instances else "",
            shared_setup=os.getenv(f"VB_DAEMON_SETUP{suffix}", "").strip() if discover_instances else "",
            replace_setup=replace_setup,
        )
        client.instance_record = selection.get("record")
        client._legacy_port = legacy_port
        return client

    # -- properties ---------------------------------------------------------

    @property
    def port(self) -> int:
        """Port that VirtuosoClient should connect to.

        In local mode there is no SSH tunnel, so the client connects
        directly to the daemon port.  In remote mode the client connects
        to the local end of the SSH tunnel.
        """
        if _is_localhost(self._remote_host):
            return self._port
        return self._local_port


    @property
    def remote_port(self) -> int:
        """Port used by the bridge daemon on the remote endpoint."""
        return self._port


    @property
    def expected_work_dir(self) -> str:
        return self._expected_work_dir

    @property
    def selected_port(self) -> int | None:
        return self._selected_port

    @property
    def remote_user(self) -> str | None:
        return self._remote_user

    @property
    def jump_host(self) -> str | None:
        return self._jump_host

    @property
    def ssh_backend(self) -> str:
        return self._ssh_runner.backend if self._ssh_runner is not None else "local"

    @property
    def remote_host(self) -> str:
        return self._remote_host

    @property
    def daemon_host(self) -> str:
        return self._daemon_host

    @property
    def deploy_host(self) -> str:
        return self._deploy_host

    @property
    def gui_host(self) -> str:
        return self._gui_host

    @property
    def spectre_host(self) -> str:
        return self._spectre_host

    @property
    def ssh_runner(self) -> SSHRunner | None:
        """Runner for the daemon/tunnel endpoint (legacy property)."""
        return self._ssh_runner

    @property
    def deployment_runner(self) -> SSHRunner | None:
        """Runner used for bridge files and Virtuoso-generated artifacts."""
        if self._deploy_host == self._daemon_host:
            return self._ssh_runner
        return self._deployment_runner

    @property
    def gui_runner(self) -> SSHRunner | None:
        """Runner for X11/CIW operations."""
        return self._runner_for_role("gui", self._gui_host)

    @property
    def spectre_runner(self) -> SSHRunner | None:
        """Runner for standalone Spectre jobs."""
        return self._runner_for_role("spectre", self._spectre_host)

    def _require_runner(self) -> SSHRunner:
        runner = self._ssh_runner
        if runner is None:
            raise RuntimeError("SSH runner is unavailable in local mode")
        return runner

    def _require_deployment_runner(self) -> SSHRunner:
        runner = self.deployment_runner
        if runner is None:
            raise RuntimeError("Deployment SSH runner is unavailable in local mode")
        return runner

    def _require_gui_runner(self) -> SSHRunner:
        runner = self.gui_runner
        if runner is None:
            raise RuntimeError("GUI SSH runner is unavailable in local mode")
        return runner

    @property
    def remote_work_dir(self) -> str | None:
        return self._remote_work_dir

    @property
    def setup_path(self) -> str | None:
        return self._remote_virtuoso_setup_path

    @property
    def compat_setup_path(self) -> str | None:
        """Stable setup path intended for CIW/.cdsinit bootstrap loading."""
        return self._compat_setup_path

    @property
    def replaced_setup_port(self) -> int | None:
        """Port of the setup file this deployment replaced, when it differed."""
        return self._replaced_setup_port

    @property
    def identity_path(self) -> str | None:
        return self._remote_identity_path

    @property
    def auth_token(self) -> str:
        return self._auth_token

    @property
    def request_state_path(self) -> str | None:
        return self._request_state_path

    def remote_cache_path(self) -> Path | None:
        """Local cache of this daemon's token and verified identity (remote only)."""
        if self._ssh_runner is None or _profile_signing_enabled(self._profile):
            return None
        return daemon_auth.remote_cache_path(self._daemon_host, self._remote_user)

    @property
    def daemon_token_from_cache(self) -> bool:
        """Whether the current token came from the local cache, not over SSH."""
        return self._daemon_token_from_cache

    def refresh_daemon_token(self) -> str | None:
        """Drop the cached token and identity, then fetch the token over SSH."""
        cache = self.remote_cache_path()
        if cache is not None:
            daemon_auth.update_remote_cache(cache, token=None, verified=None)
        self._daemon_token = None
        self._daemon_token_from_cache = False
        return self.ensure_daemon_token()

    def _adopt_fetched_token(self, token: str) -> str:
        self._daemon_token = token
        self._daemon_token_from_cache = False
        cache = self.remote_cache_path()
        if cache is not None:
            daemon_auth.update_remote_cache(cache, token=token)
        return token

    def read_daemon_token(self) -> str | None:
        """Read the existing credential without provisioning or cache writes."""
        if _profile_signing_enabled(self._profile):
            return _read_profile_signing_token(self, self._profile, timeout=self._timeout)
        if self._ssh_runner is None:
            return daemon_auth.read_local_token()
        result = self._ssh_runner.run_command("cat ~/.virtuoso-bridge/bridge_token 2>/dev/null")
        token = result.stdout.strip() if result.returncode == 0 else None
        return token.lower() if daemon_auth.is_valid_token(token) else None


    @property
    def is_tunnel_alive(self) -> bool:
        if self._ssh_runner is None:
            return False
        return self._active_tunnel_matches()

    # -- remote deployment --------------------------------------------------

    def _detect_remote_python(
        self, runner: SSHRunner | None = None, *, timeout: float | None = None, _budget: _TimeoutBudget | None = None
    ) -> tuple[str, int, int]:
        # Try Cadence-bundled Python 3.9+ first (IC23.1+), then system python3,
        # then generic python, then python2.7.
        detect_cmd = (
            '(test -x "$CDSHOME/tools.lnx86/python/64bit/bin/python3" && '
            '$CDSHOME/tools.lnx86/python/64bit/bin/python3 --version 2>&1 && '
            'echo "CMD:$CDSHOME/tools.lnx86/python/64bit/bin/python3") || '
            '(python3 --version 2>&1 && echo "CMD:python3") || '
            '(python --version 2>&1 && echo "CMD:python") || '
            '(python2.7 --version 2>&1 && echo "CMD:python2.7") || '
            'echo "CMD:NONE"'
        )
        runner = runner or self._require_runner()
        budget = _budget or _TimeoutBudget.start(timeout, self._timeout)
        result = runner.run_command(
            detect_cmd,
            timeout=budget.remaining("detect-remote-python"),
        )
        output = result.stdout.strip()
        stderr = result.stderr.strip()
        logger.info("Remote Python detection output: %s", output)

        python_cmd = None
        python_major = None
        python_minor = 0
        for line in output.splitlines():
            line = line.strip()
            if line.startswith("CMD:"):
                cmd = line[4:]
                if cmd != "NONE":
                    python_cmd = cmd
            elif line.startswith("Python "):
                try:
                    parts = line.split()[1].split(".")
                    python_major = int(parts[0])
                    python_minor = int(parts[1]) if len(parts) > 1 else 0
                except (IndexError, ValueError):
                    pass

        if python_cmd is None or python_major is None:
            details = f"Detection output: {output!r}"
            if stderr:
                details += f". SSH stderr: {stderr!r}"
            if result.returncode != 0:
                details += f". SSH return code: {result.returncode}"
            raise RuntimeError(
                f"No Python interpreter found on {getattr(runner, 'host', self._daemon_host)}. "
                f"{details}"
            )
        logger.info("Detected remote Python: %s (version %d.%d)", python_cmd, python_major, python_minor)
        return python_cmd, python_major, python_minor

    def ensure_remote_setup(
        self,
        timeout: float | None = None,
        *,
        _budget: _TimeoutBudget | None = None,
    ) -> None:
        """Upload daemon files and generate virtuoso_setup.il on the remote host."""
        project = daemon_auth.project_profile(self._profile)
        if self._remote_setup_done:
            if not project:
                return
            valid, reason = self.verify_staged_files(self._profile, self.read_state(self._profile) or {})
            if valid:
                return
            if not reason.startswith("missing "):
                raise RuntimeError(f"Project deployment check failed: {reason}")

        runner = self._require_deployment_runner()
        daemon_runner = self._require_runner()
        if self._discover_instances:
            python_cmd, python_major, _ = self._detect_remote_python()
            self._publish_generated_setup(runner, python_cmd, python_major)
            return
        budget = _budget or _TimeoutBudget.start(timeout, self._timeout)
        if project:
            self.ensure_daemon_token(timeout=budget.remaining("private signing"))
            result = daemon_runner.run_command(
                f"s=$(/usr/sbin/ss -ltn) || exit 1; "
                f"""echo "$s" | awk '$4 ~ /:{self._port}$/ {{exit 1}}' && echo FREE""",
                timeout=budget.remaining("project port check"),
                retry_transport_errors=False,
            )
            if result.returncode or result.stdout.strip().splitlines()[-1:] != ["FREE"]:
                raise RuntimeError("Check project identity and pending requests before staging on an idle port")
        else:
            self._deconflict_remote_port(daemon_runner, _budget=budget)
        try:
            python_cmd, python_major, python_minor = self._detect_remote_python(
                _budget=budget
            )
        except TypeError as exc:
            # Preserve compatibility with lightweight test/client overrides
            # that implement the older zero-argument hook.
            if "_budget" not in str(exc):
                raise
            python_cmd, python_major, python_minor = self._detect_remote_python()
        daemon_local = _find_ramic_bridge_daemon(
            3 if python_major >= 3 else 2
        )
        recovery_local = _find_ramic_helper("ramic_request_recovery.py")
        owner_local = _find_ramic_helper("ramic_owner.py")
        registry_local = _find_ramic_helper("ramic_registry.py")
        il_local = _find_ramic_bridge_il()
        daemon_filename = daemon_local.name
        daemon_text = _canonical_resource_text(daemon_local)
        il_text = _canonical_resource_text(il_local)
        daemon_sha256 = _sha256_bytes(daemon_text.encode("utf-8"))
        il_sha256 = _sha256_bytes(il_text.encode("utf-8"))
        deployment_id = _sha256_bytes(
            (daemon_sha256 + "\x00" + il_sha256).encode("ascii")
        )

        remote_username = resolve_remote_username(
            configured_user=self._remote_user,
            runner=runner,
        )
        if project:
            if python_major != 3 or remote_username != "userone" or self._allow_remote_bind:
                raise RuntimeError("Project requires Python 3 and loopback-only private deployment")
            self._remote_work_dir = daemon_auth.project_directory(self._profile)
        else:
            scratch_root = resolve_remote_scratch_root(runner)
            self._remote_work_dir = default_virtuoso_bridge_dir(
                remote_username,
                _profiled_bridge_leaf(self._profile),
                resolve_client_id(self._profile), root=scratch_root,
            )

        daemon_stem, daemon_suffix = os.path.splitext(daemon_filename)
        remote_daemon = (
            f"{self._remote_work_dir}/{daemon_stem}.{daemon_sha256}{daemon_suffix}"
        )
        remote_il = f"{self._remote_work_dir}/ramic_bridge.{il_sha256}.il"
        remote_setup = f"{self._remote_work_dir}/virtuoso_setup.{deployment_id}.il"
        remote_compat_setup = f"{self._remote_work_dir}/virtuoso_setup.il"
        remote_token = f"{self._remote_work_dir}/auth.token"
        remote_request_state = f"{self._remote_work_dir}/request-status.json"
        remote_identity = f"{self._remote_work_dir}/daemon_identity.txt"

        remote_recovery = f"{self._remote_work_dir}/{recovery_local.name}"
        remote_owner = f"{self._remote_work_dir}/{owner_local.name}"
        if project:
            paths = (remote_daemon, remote_il, remote_setup, remote_compat_setup,
                     remote_token, remote_recovery, remote_owner,
                     f"{self._remote_work_dir}/ramic_registry.py", f"{self._remote_work_dir}/ramic_paths.py")
            root = shlex.quote(self._remote_work_dir)
            logs = "/home/userone/ic_work/" + self._profile.split("_")[-1] + "_work/work/logs"
            check = runner.run_command(
                f'l={shlex.quote(logs)}; [ -d "$l" ] && [ ! -L "$l" ] && flock -n "$l" true || exit 46; d={root}; '
                'if [ -e "$d" ] || [ -L "$d" ]; then '
                '[ "$(readlink -e "$d")" = "$d" ] && [ -d "$d" ] && '
                '[ "$(stat -c %u:%a "$d")" = "$(id -u):700" ] || exit 44; fi; '
                f'for f in {" ".join(map(shlex.quote, paths))}; do '
                'if [ -e "$f" ] || [ -L "$f" ]; then '
                '[ -f "$f" ] && [ ! -L "$f" ] && '
                '[ "$(stat -c %u:%a:%h "$f")" = "$(id -u):600:1" ] || exit 45; fi; done',
                timeout=budget.remaining("project file preflight"), retry_transport_errors=False,
            )
            if check.returncode:
                raise RuntimeError("Project is in use or has unsafe files. Refusing to overwrite.")

        logger.info("Creating remote directory: %s", self._remote_work_dir)
        quoted_work_dir = shlex.quote(self._remote_work_dir)
        mkdir_result = runner.run_command(
            (f"if [ -L {quoted_work_dir} ]; then exit 41; fi; "
            f"if [ -e {quoted_work_dir} ] && [ ! -d {quoted_work_dir} ]; then exit 42; fi; "
            f"mkdir -p {quoted_work_dir} || exit 42; "
            f"owner=$(stat -c %u -- {quoted_work_dir}) || exit 43; "
            f"[ \"$owner\" = \"$(id -u)\" ] || exit 44; "
            f"chmod 700 {quoted_work_dir}" if project else
             private_dir_shell_prelude("bridge")
            + "".join(
                f"vb_ensure_dir {shlex.quote(directory)} || exit $?\n"
                for directory in private_dirs_below(scratch_root, self._remote_work_dir)
            )
            + f"rm -f {shlex.quote(remote_identity)}\n"
            ),
            timeout=budget.remaining("create-remote-bridge-directory"),
            retry_transport_errors=False,
        )
        if mkdir_result.returncode != 0:
            raise RuntimeError(
                f"Refusing to deploy the bridge into {self._remote_work_dir}: "
                f"{mkdir_result.stderr.strip() or f'exit status {mkdir_result.returncode}'}. "
                f"Set {REMOTE_SCRATCH_ROOT_ENV} to a directory only you can write."
            )

        logger.info("Uploading daemon script (%s) to %s", daemon_filename, remote_daemon)
        up = runner.upload_text(
            daemon_text,
            remote_daemon,
            timeout=budget.remaining("upload-daemon"),
            retry_transport_errors=False,
        )
        if up.returncode != 0:
            raise RuntimeError(f"Failed to upload daemon: {up.stderr.strip()}")

        helpers = (recovery_local, owner_local, registry_local, _find_ramic_helper("ramic_paths.py"))
        helper_paths = []
        for helper in helpers:
            remote_path = f"{self._remote_work_dir}/{helper.name}"
            helper_paths.append(remote_path)
            up = runner.upload_text(
                helper.read_text(encoding="ascii"), remote_path,
                timeout=budget.remaining("upload-daemon-helper"), retry_transport_errors=False,
            )
            if up.returncode != 0:
                raise RuntimeError(f"Failed to upload {helper.name}: {up.stderr.strip()}")

        logger.info("Uploading IL script to %s", remote_il)
        up = runner.upload_text(
            il_text,
            remote_il,
            timeout=budget.remaining("upload-bridge-il"),
            retry_transport_errors=False,
        )
        if up.returncode != 0:
            raise RuntimeError(f"Failed to upload IL script: {up.stderr.strip()}")

        up = runner.upload_text(
            self._auth_token + "\n",
            remote_token,
            timeout=budget.remaining("upload-auth-token"),
            retry_transport_errors=False,
        )
        if up.returncode != 0:
            raise RuntimeError(f"Failed to upload daemon auth token: {up.stderr.strip()}")
        chmod_result = runner.run_command(
            f"chmod 600 {shlex.quote(remote_token)}",
            timeout=budget.remaining("protect-auth-token"),
            retry_transport_errors=False,
        )
        if chmod_result.returncode != 0:
            raise RuntimeError(
                f"Failed to protect daemon auth token: {chmod_result.stderr.strip()}"
            )

        setup_content = _generate_virtuoso_setup_il(
            remote_daemon,
            remote_il,
            python_cmd,
            port=self._port,
            identity_path=remote_identity,
            deployment_id=deployment_id,
            il_sha256=il_sha256,
            auth_token_path=remote_token,
            request_state_path=remote_request_state,
            allow_remote_bind=self._allow_remote_bind,
            profile=self._profile, listen_all=self._listen_all,
        )
        if not setup_content.endswith("\n"):
            setup_content += "\n"
        setup_sha256 = _sha256_bytes(setup_content.encode("utf-8"))
        if not project:
            previous = runner.run_command(f"cat {shlex.quote(remote_compat_setup)} 2>/dev/null || true")
            self._note_replaced_setup(remote_compat_setup, previous.stdout if previous.returncode == 0 else "")
        logger.info("Uploading setup script to %s", remote_setup)
        up = runner.upload_text(
            setup_content,
            remote_setup,
            timeout=budget.remaining("upload-bridge-setup"),
            retry_transport_errors=False,
        )
        if up.returncode != 0:
            raise RuntimeError(f"Failed to upload setup script: {up.stderr.strip()}")
        compat_up = runner.upload_text(
            setup_content,
            remote_compat_setup,
            timeout=budget.remaining("upload-compatible-bridge-setup"),
            retry_transport_errors=False,
        )
        if compat_up.returncode != 0:
            raise RuntimeError(
                f"Failed to upload compatible setup script: {compat_up.stderr.strip()}"
            )
        permissions_result = runner.run_command(
            "chmod 700 {work_dir} && chmod 600 {daemon} {il} {setup} {compat_setup} {token} {helpers}".format(
                helpers=" ".join(map(shlex.quote, helper_paths)),
                work_dir=shlex.quote(self._remote_work_dir),
                daemon=shlex.quote(remote_daemon),
                il=shlex.quote(remote_il),
                setup=shlex.quote(remote_setup),
                compat_setup=shlex.quote(remote_compat_setup),
                token=shlex.quote(remote_token),
            ),
            timeout=budget.remaining("finalize-bridge-permissions"),
            retry_transport_errors=False,
        )
        if permissions_result.returncode != 0:
            raise RuntimeError(
                "Failed to finalize daemon file permissions: "
                f"{permissions_result.stderr.strip()}"
            )

        for label, remote_path, expected_sha256 in (
            *((h.name, path, _sha256_bytes(h.read_text(encoding="ascii").encode("ascii")))
              for h, path in zip(helpers, helper_paths)),
            ("daemon", remote_daemon, daemon_sha256),
            ("SKILL bridge", remote_il, il_sha256),
            ("setup", remote_setup, setup_sha256),
            ("compatible setup", remote_compat_setup, setup_sha256),
        ):
            quoted = shlex.quote(remote_path)
            digest_result = runner.run_command(
                "if command -v sha256sum >/dev/null 2>&1; then "
                f"sha256sum -- {quoted}; "
                "elif command -v shasum >/dev/null 2>&1; then "
                f"shasum -a 256 {quoted}; "
                "elif command -v openssl >/dev/null 2>&1; then "
                f"openssl dgst -sha256 {quoted}; "
                "else exit 127; fi",
                timeout=budget.remaining(f"verify-{label}-digest"),
                retry_transport_errors=True,
            )
            match = re.search(r"(?i)(?<![0-9a-f])([0-9a-f]{64})(?![0-9a-f])", digest_result.stdout)
            if digest_result.returncode != 0 or not match:
                raise RuntimeError(
                    f"Unable to verify deployed {label} digest: "
                    f"{digest_result.stderr.strip() or digest_result.stdout.strip()}"
                )
            if match.group(1).lower() != expected_sha256:
                raise RuntimeError(f"Deployed {label} digest mismatch")

        # A split deployment only works when the generated paths are visible
        # from both the CIW and the host where ipcBeginProcess launches Python.
        visibility_checks = [
            ("daemon", daemon_runner, remote_daemon),
            ("daemon recovery helper", daemon_runner, remote_recovery),
            ("daemon owner helper", daemon_runner, remote_owner),
            ("GUI", self.gui_runner, remote_setup),
            ("daemon", daemon_runner, remote_token),
            ("GUI", self.gui_runner, remote_il),
        ]
        for label, check_runner, path in visibility_checks:
            if check_runner is None or check_runner is runner:
                continue
            visible = check_runner.run_command(
                f"test -r {shlex.quote(path)}",
                timeout=budget.remaining("verify-shared-deployment-path"),
            )
            if visible.returncode != 0:
                raise RuntimeError(
                    f"Bridge deployment path {path!r} is not readable on the {label} host. "
                    "Set VB_REMOTE_SCRATCH_ROOT to a shared home or scratch directory "
                    "visible to the deployment, GUI, and daemon hosts."
                )

        self._remote_setup_done = True
        self._remote_virtuoso_setup_path = remote_setup
        self._request_state_path = remote_request_state
        self._deployed_daemon_sha256 = daemon_sha256
        self._deployed_il_sha256 = il_sha256
        self._deployed_setup_sha256 = setup_sha256
        self._deployed_daemon_path = remote_daemon
        self._deployed_il_path = remote_il
        self._compat_setup_path = remote_compat_setup
        self._deployment_id = deployment_id
        self._daemon_filename = daemon_filename
        self._remote_identity_path = remote_identity
        logger.info("Remote setup complete; setup script at %s (using %s)", remote_setup, python_cmd)

    def _note_replaced_setup(self, path: str, previous: str) -> None:
        # Two configurations sharing a profile deploy to the same directory;
        # a .cdsinit that loads this file follows whichever started last.
        old_port = _setup_port(previous)
        self._replaced_setup_port = old_port if old_port not in (None, self._port) else None
        if self._replaced_setup_port is not None:
            logger.warning(
                "Replacing %s, which started the daemon on port %d, with port %d",
                path, old_port, self._port,
            )

    def ensure_local_setup(self) -> None:
        """Generate virtuoso_setup.il locally (no SSH needed)."""
        if daemon_auth.project_profile(self._profile):
            raise RuntimeError("Project requires SSH staging and its own ./start.sh")
        if self._remote_setup_done:
            return

        if self._discover_instances:
            self._publish_generated_setup(None, sys.executable, sys.version_info[0])
            return

        python_cmd = sys.executable
        python_major = sys.version_info[0]

        daemon_local = _find_ramic_bridge_daemon(python_major)
        recovery_local = _find_ramic_helper("ramic_request_recovery.py")
        owner_local = _find_ramic_helper("ramic_owner.py")
        registry_local = _find_ramic_helper("ramic_registry.py")
        il_local = _find_ramic_bridge_il()
        daemon_text = _canonical_resource_text(daemon_local)
        il_text = _canonical_resource_text(il_local)
        daemon_sha256 = _sha256_bytes(daemon_text.encode("utf-8"))
        il_sha256 = _sha256_bytes(il_text.encode("utf-8"))
        deployment_id = _sha256_bytes(
            (daemon_sha256 + "\x00" + il_sha256).encode("ascii")
        )

        # Determine local work directory
        if self._profile and not self._discover_instances:
            work_dir = state_dir() / f"local_{self._profile}"
        else:
            work_dir = state_dir() / "local"
        work_dir.mkdir(mode=0o700, parents=True, exist_ok=True)

        # Copy daemon and IL files into the work directory
        local_daemon = work_dir / (
            f"{daemon_local.stem}.{daemon_sha256}{daemon_local.suffix}"
        )
        local_il = work_dir / f"ramic_bridge.{il_sha256}.il"
        local_setup = work_dir / f"virtuoso_setup.{deployment_id}.il"
        local_compat_setup = work_dir / "virtuoso_setup.il"
        local_token = _auth_token_file(self._profile)
        local_request_state = work_dir / "request-status.json"
        local_identity = work_dir / "daemon_identity.txt"

        local_daemon.write_bytes(daemon_text.encode("utf-8"))
        local_recovery = work_dir / recovery_local.name
        local_owner = work_dir / owner_local.name
        shutil.copy2(recovery_local, local_recovery)
        shutil.copy2(owner_local, local_owner)
        shutil.copy2(registry_local, work_dir / registry_local.name)
        shutil.copy2(_find_ramic_helper("ramic_paths.py"), work_dir / "ramic_paths.py")

        local_il.write_bytes(il_text.encode("utf-8"))

        _atomic_write_bytes(
            local_token,
            (self._auth_token + "\n").encode("utf-8"),
        )

        setup_content = _generate_virtuoso_setup_il(
            str(local_daemon),
            str(local_il),
            python_cmd,
            port=self._port,
            identity_path=str(local_identity),
            deployment_id=deployment_id,
            il_sha256=il_sha256,
            auth_token_path=str(local_token),
            request_state_path=str(local_request_state),
            allow_remote_bind=self._allow_remote_bind,
            profile=self._profile,
            listen_all=self._listen_all,
        )
        self._note_replaced_setup(
            str(local_compat_setup),
            local_compat_setup.read_text(encoding="utf-8") if local_compat_setup.is_file() else "",
        )
        if not setup_content.endswith("\n"):
            setup_content += "\n"
        setup_sha256 = _sha256_bytes(setup_content.encode("utf-8"))
        local_setup.write_bytes(setup_content.encode("utf-8"))
        local_compat_setup.write_bytes(setup_content.encode("utf-8"))

        self._remote_setup_done = True
        self._remote_virtuoso_setup_path = str(local_setup)
        self._remote_identity_path = str(local_identity)
        self._remote_work_dir = str(work_dir)
        self._request_state_path = str(local_request_state)
        self._deployed_daemon_sha256 = daemon_sha256
        self._deployed_il_sha256 = il_sha256
        self._deployed_setup_sha256 = setup_sha256
        self._deployed_daemon_path = str(local_daemon)
        self._deployed_il_path = str(local_il)
        self._compat_setup_path = str(local_compat_setup)
        self._deployment_id = deployment_id
        self._daemon_filename = daemon_local.name
        logger.info(
            "Local setup complete; setup script at %s (using %s)",
            local_setup, python_cmd,
        )

    # -- .cdsinit autoload -------------------------------------------------

    def _remote_cdsinit_snapshot(
        self,
        expected_setup_path: str | os.PathLike[str] | None = None,
        *,
        timeout: float | None = None,
        retry_transport_errors: bool = True,
    ) -> dict[str, Any]:
        """Read remote ``~/.cdsinit`` and safety metadata.

        The first two records are a private framing protocol; the UTF-8 payload
        is base64 so marker-like user text is not mistaken for bridge metadata.
        This operation is
        intentionally a read-only shell command.  Mutating callers pass
        ``retry_transport_errors=False`` for the same fail-closed semantics as
        file uploads and atomic replacement.
        """
        runner = self._require_gui_runner()
        setup_literal = shlex.quote(str(expected_setup_path or ""))
        command = (
            'p="$HOME/.cdsinit"; '
            'printf "__VB_PATH__ %s\\n" "$p"; '
            'printf "__VB_UID__ %s\\n" "$(id -u)"; '
            'if [ -L "$p" ]; then printf "__VB_SYMLINK__\\n"; exit 0; fi; '
            'if [ -e "$p" ] && [ ! -f "$p" ]; then printf "__VB_UNSAFE__\\n"; exit 0; fi; '
            'if [ -e "$p" ] && [ ! -r "$p" ]; then printf "__VB_UNREADABLE__\\n"; exit 0; fi; '
            'if [ ! -e "$p" ]; then printf "__VB_MISSING__\\n"; '
            'else '
            'owner=$(stat -c %u -- "$p" 2>/dev/null || stat -f %u -- "$p" 2>/dev/null || printf "?"); '
            'mode=$(stat -c %a -- "$p" 2>/dev/null || stat -f %Lp -- "$p" 2>/dev/null || printf "?"); '
            'printf "__VB_EXISTS__ %s %s\\n" "$owner" "$mode"; '
            'if ! command -v base64 >/dev/null 2>&1; then exit 49; fi; '
            'printf "__VB_BASE64__\\n"; base64 < "$p" | tr -d "\\n"; printf "\\n"; '
            'fi; '
            f'e={setup_literal}; '
            'if [ -n "$e" ] && [ -f "$e" ]; then printf "__VB_SETUP_EXISTS__ 1\\n"; '
            'else printf "__VB_SETUP_EXISTS__ 0\\n"; fi'
        )
        result = runner.run_command(
            command,
            timeout=timeout or self._timeout,
            retry_transport_errors=retry_transport_errors,
        )
        if result.returncode != 0:
            raise RuntimeError(result.stderr.strip() or "Unable to inspect remote .cdsinit")
        output = result.stdout or ""
        first, separator, rest = output.partition("\n")
        if not separator or not first.startswith("__VB_PATH__ "):
            raise RuntimeError("Malformed remote .cdsinit inspection result")
        target_path = first[len("__VB_PATH__ ") :].strip()
        if not target_path.startswith("/"):
            raise RuntimeError("Malformed remote .cdsinit target path")
        uid_line, separator, rest = rest.partition("\n")
        if not separator or not uid_line.startswith("__VB_UID__ "):
            raise RuntimeError("Malformed remote .cdsinit uid result")
        remote_uid = uid_line[len("__VB_UID__ ") :].strip()
        if not remote_uid.isdigit():
            raise RuntimeError("Malformed remote .cdsinit uid value")
        second, separator, rest = rest.partition("\n")
        if not separator:
            raise RuntimeError("Malformed remote .cdsinit safety framing")
        status = second.strip()
        payload = ""
        owner: str | None = None
        mode: int | None = None
        setup_line = ""
        if status.startswith("__VB_EXISTS__ "):
            fields = status.split()
            if len(fields) != 3 or not fields[1].isdigit():
                raise RuntimeError("Malformed remote .cdsinit owner/mode result")
            owner = fields[1]
            try:
                mode = int(fields[2], 8)
            except ValueError as exc:
                raise RuntimeError("Malformed remote .cdsinit mode result") from exc
            framing, separator, body = rest.partition("\n")
            if not separator:
                raise RuntimeError("Malformed remote .cdsinit payload framing")
            body_without_setup, setup_separator, setup_tail = body.rpartition(
                "\n__VB_SETUP_EXISTS__ "
            )
            setup_values = setup_tail.splitlines()
            if (
                not setup_separator
                or len(setup_values) != 1
                or setup_values[0] not in {"0", "1"}
            ):
                raise RuntimeError("Malformed remote setup-exists trailer")
            setup_line = "__VB_SETUP_EXISTS__ " + setup_values[0]
            body = body_without_setup
            if framing.strip() == "__VB_BASE64__":
                try:
                    text = base64.b64decode(body.strip() or "", validate=True).decode(
                        "utf-8"
                    )
                except (ValueError, UnicodeError) as exc:
                    raise RuntimeError(f"Unable to decode remote .cdsinit: {exc}") from exc
            else:
                raise RuntimeError("Malformed remote .cdsinit payload framing")
            exists = True
        elif status == "__VB_MISSING__":
            text = ""
            exists = False
            setup_lines = rest.splitlines()
            if setup_lines not in (
                ["__VB_SETUP_EXISTS__ 0"],
                ["__VB_SETUP_EXISTS__ 1"],
            ):
                raise RuntimeError("Malformed remote setup-exists trailer")
            setup_line = setup_lines[0]
        elif status in {"__VB_SYMLINK__", "__VB_UNSAFE__", "__VB_UNREADABLE__"}:
            text = ""
            exists = True
        else:
            raise RuntimeError("Malformed remote .cdsinit safety result")
        setup_exists = setup_line.strip() == "__VB_SETUP_EXISTS__ 1"
        expected = str(expected_setup_path) if expected_setup_path else None
        inspection = _find_autoload_ranges(
            text,
            self._profile,
            expected_setup_path=expected_setup_path,
            include_legacy=True,
        )
        exact = (
            inspection["managed_count"] == 1
            and inspection["managed_exact_count"] == 1
            and inspection["legacy_count"] == 0
        )
        owner_safe = status == "__VB_MISSING__"
        permission_safe = status == "__VB_MISSING__"
        if status.startswith("__VB_EXISTS__ "):
            owner_safe = bool(
                owner
                and remote_uid
                and owner.strip() == remote_uid.strip()
                and remote_uid.strip() not in {"", "?"}
            )
            if mode is not None:
                permission_safe = mode == 0o600
            else:
                permission_safe = False
        return {
            "path": target_path,
            "target_exists": exists,
            "target_is_symlink": status == "__VB_SYMLINK__",
            "target_owned": owner_safe,
            "mode": mode,
            "mode_octal": f"{mode:04o}" if mode is not None else None,
            "permission_safe": permission_safe,
            "permission_safety": "0600-required",
            "installed": exact,
            "exact_match": exact,
            "duplicate_block_count": inspection["managed_count"],
            "legacy_exact_match": bool(inspection["legacy_exact_count"]),
            "legacy_block_count": inspection["legacy_count"],
            "expected_setup_path": expected,
            "expected_setup_exists": setup_exists if expected else None,
            "_text": text,
        }

    def _remote_autoload_mutate(
        self,
        *,
        action: str,
        expected_setup_path: str | os.PathLike[str] | None = None,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        if action not in {"install", "uninstall"}:
            raise ValueError("action must be install or uninstall")
        expected = expected_setup_path or self._compat_setup_path
        if action == "install" and not expected:
            raise RuntimeError("No compatible bridge setup path is staged")
        snapshot = self._remote_cdsinit_snapshot(
            expected,
            timeout=timeout,
            retry_transport_errors=False,
        )
        if snapshot["target_is_symlink"] or (
            snapshot["target_exists"] and not snapshot["target_owned"]
        ):
            raise RuntimeError(
                "Refusing unsafe remote .cdsinit target "
                f"({snapshot['path'] or '$HOME/.cdsinit'}): symlink, non-owned, "
                "non-regular, or unreadable target"
            )
        text = str(snapshot.get("_text") or "")
        if action == "install":
            rendered, _ = _autoload_render_install(text, self._profile, str(expected))
        else:
            rendered, _ = _autoload_render_uninstall(text, self._profile)
        runner = self._require_gui_runner()
        profile_key = _autoload_profile_key(self._profile)
        nonce = f"{os.getpid()}.{time.time_ns()}"
        target_path = str(snapshot.get("path") or "")
        if not target_path.startswith("/"):
            raise RuntimeError("Remote .cdsinit inspection did not return an absolute target path")
        target_dir = posixpath.dirname(target_path) or "/"
        target_name = posixpath.basename(target_path) or ".cdsinit"
        hidden_target_name = (
            target_name if target_name.startswith(".") else f".{target_name}"
        )
        tmp_path = posixpath.join(
            target_dir,
            f"{hidden_target_name}.virtuoso-bridge.{profile_key}.{nonce}.tmp",
        )
        backup_path = posixpath.join(
            target_dir,
            f"{target_name}.virtuoso-bridge.{profile_key}.{nonce}.bak",
        )
        lock_path = target_path + ".virtuoso-bridge.lock"
        quoted_lock = shlex.quote(lock_path)
        lock_prefix = (
            'command -v flock >/dev/null 2>&1 || exit 53; '
            f'lock={quoted_lock}; umask 077; '
            'exec 9>> "$lock" || exit 53; flock -n 9 || exit 54; '
        )
        if rendered == text and (
            not snapshot["target_exists"] or snapshot.get("mode") == 0o600
        ):
            if snapshot["target_exists"]:
                expected_digest = _sha256_bytes(text.encode("utf-8"))
                noop_guard = (
                    '[ -f "$p" ] && [ ! -L "$p" ] || exit 42; '
                    'owner=$(stat -c %u -- "$p" 2>/dev/null || stat -f %u -- "$p" 2>/dev/null || printf "?"); '
                    'uid=$(id -u); [ "$owner" = "$uid" ] || exit 44; '
                    'if command -v sha256sum >/dev/null 2>&1; then '
                    'current=$(sha256sum -- "$p") || exit 47; current=${current%% *}; '
                    'elif command -v shasum >/dev/null 2>&1; then '
                    'current=$(shasum -a 256 "$p") || exit 47; current=${current%% *}; '
                    'elif command -v openssl >/dev/null 2>&1; then '
                    'current=$(openssl dgst -sha256 "$p") || exit 47; current=${current##* }; '
                    'else exit 47; fi; '
                    'current=$(printf "%s" "$current" | tr "A-F" "a-f"); '
                    f'[ "$current" = {shlex.quote(expected_digest)} ] || exit 48; '
                    'mode=$(stat -c %a -- "$p" 2>/dev/null || stat -f %Lp -- "$p" 2>/dev/null || printf "?"); '
                    '[ "$mode" = "600" ] || exit 52; '
                )
            else:
                noop_guard = '[ ! -e "$p" ] && [ ! -L "$p" ] || exit 43; '
            result = runner.run_command(
                f'p={shlex.quote(target_path)}; {lock_prefix}{noop_guard}',
                timeout=timeout or self._timeout,
                retry_transport_errors=False,
            )
            if result.returncode != 0:
                raise RuntimeError(
                    result.stderr.strip()
                    or "Remote .cdsinit changed during no-op verification"
                )
            final = self._remote_cdsinit_snapshot(
                expected,
                timeout=timeout,
                retry_transport_errors=False,
            )
            final.pop("_text", None)
            goal_met = (
                bool(final.get("exact_match"))
                if action == "install"
                else not final.get("installed")
                and int(final.get("duplicate_block_count") or 0) == 0
                and int(final.get("legacy_block_count") or 0) == 0
            )
            if not goal_met or not final.get("permission_safe"):
                raise RuntimeError(
                    "Remote .cdsinit changed after no-op verification"
                )
            final["backup_path"] = None
            return final
        upload = runner.upload_text(
            rendered,
            tmp_path,
            timeout=timeout or self._timeout,
            retry_transport_errors=False,
            create_parent=False,
            exclusive_create=True,
        )
        if upload.returncode != 0:
            raise RuntimeError(upload.stderr.strip() or "Unable to stage remote .cdsinit")
        quoted_tmp = shlex.quote(tmp_path)
        quoted_backup = shlex.quote(backup_path)
        if snapshot["target_exists"]:
            expected_digest = _sha256_bytes(text.encode("utf-8"))
            existing_guard = (
                '[ -e "$p" ] || exit 43; '
                'owner=$(stat -c %u -- "$p" 2>/dev/null || stat -f %u -- "$p" 2>/dev/null || printf "?"); '
                'uid=$(id -u); [ "$owner" = "$uid" ] || exit 44; '
                f'[ ! -e {quoted_backup} ] && [ ! -L {quoted_backup} ] || exit 45; '
                'umask 077; set -C; '
                f'exec 3> {quoted_backup} || exit 45; set +C; '
                f'cat -- "$p" >&3 || {{ exec 3>&-; rm -f -- {quoted_backup}; exit 46; }}; '
                f'exec 3>&-; chmod 600 -- {quoted_backup} || '
                f'{{ rm -f -- {quoted_backup}; exit 46; }}; '
                'if command -v sha256sum >/dev/null 2>&1; then '
                f'current=$(sha256sum -- {quoted_backup}) || {{ rm -f -- {quoted_backup}; exit 47; }}; '
                'current=${current%% *}; '
                'elif command -v shasum >/dev/null 2>&1; then '
                f'current=$(shasum -a 256 {quoted_backup}) || {{ rm -f -- {quoted_backup}; exit 47; }}; '
                'current=${current%% *}; '
                'elif command -v openssl >/dev/null 2>&1; then '
                f'current=$(openssl dgst -sha256 {quoted_backup}) || {{ rm -f -- {quoted_backup}; exit 47; }}; '
                'current=${current##* }; '
                f'else rm -f -- {quoted_backup}; exit 47; fi; '
                'current=$(printf "%s" "$current" | tr "A-F" "a-f"); '
                f'[ "$current" = {shlex.quote(expected_digest)} ] || '
                f'{{ rm -f -- {quoted_backup}; exit 48; }}; '
                f'cmp -s -- "$p" {quoted_backup} || '
                f'{{ rm -f -- {quoted_backup}; exit 49; }}; '
            )
        else:
            existing_guard = '[ ! -e "$p" ] || exit 43; '
        command = (
            f'p={shlex.quote(target_path)}; '
            f'{lock_prefix}'
            'if [ -L "$p" ]; then exit 41; fi; '
            'if [ -e "$p" ] && [ ! -f "$p" ]; then exit 42; fi; '
            f'{existing_guard}'
            f'[ -f {quoted_tmp} ] && [ ! -L {quoted_tmp} ] || exit 50; '
            f'chmod 600 -- {quoted_tmp} || exit 50; '
            f'mv -f -- {quoted_tmp} "$p" || exit 51; '
            'chmod 600 -- "$p" || exit 52'
        )
        try:
            result = runner.run_command(
                command,
                timeout=timeout or self._timeout,
                retry_transport_errors=False,
            )
        except Exception:
            try:
                runner.run_command(
                    f"rm -f -- {quoted_tmp}",
                    timeout=timeout or self._timeout,
                    retry_transport_errors=False,
                )
            except Exception:
                pass
            raise
        if result.returncode != 0:
            try:
                runner.run_command(
                    f"rm -f -- {quoted_tmp}",
                    timeout=timeout or self._timeout,
                    retry_transport_errors=False,
                )
            except Exception:
                pass
            raise RuntimeError(result.stderr.strip() or "Unable to atomically update remote .cdsinit")
        final = self._remote_cdsinit_snapshot(
            expected,
            timeout=timeout,
            retry_transport_errors=False,
        )
        final.pop("_text", None)
        final["backup_path"] = backup_path if snapshot["target_exists"] else None
        return final

    def autoload_status(
        self,
        *,
        expected_setup_path: str | os.PathLike[str] | None = None,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        """Return .cdsinit autoload state without staging or token creation."""
        expected = expected_setup_path or self._compat_setup_path
        if _is_localhost(self._gui_host):
            snapshot = _local_autoload_snapshot(self._profile, expected)
        else:
            snapshot = self._remote_cdsinit_snapshot(expected, timeout=timeout)
        snapshot.pop("_text", None)
        snapshot["profile"] = self._profile
        return snapshot

    def autoload_install(
        self,
        *,
        expected_setup_path: str | os.PathLike[str] | None = None,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        """Install/update only this profile's managed .cdsinit block."""
        if daemon_auth.project_profile(self._profile):
            raise RuntimeError("Project requires SSH staging and its own ./start.sh")
        expected = expected_setup_path or self._compat_setup_path
        if not expected:
            raise RuntimeError("No compatible bridge setup path is staged")
        if _is_localhost(self._gui_host):
            path = _local_cdsinit_path(self._profile)
            with _local_autoload_lock(path):
                snapshot = _local_autoload_snapshot(self._profile, expected)
                if snapshot.get("error") or snapshot["target_is_symlink"] or (
                    snapshot["target_exists"] and not snapshot["target_owned"]
                ):
                    raise RuntimeError(
                        f"Refusing unsafe .cdsinit target {snapshot['path']}: "
                        "symlink, non-owned, non-regular, or unreadable target"
                    )
                text = str(snapshot.get("_text") or "")
                rendered, _ = _autoload_render_install(
                    text, self._profile, str(expected)
                )
                backup_path = None
                mode_ok = snapshot.get("mode") == 0o600 or os.name == "nt"
                if rendered != text or not mode_ok or not path.exists():
                    if path.exists():
                        backup = _next_backup_path(path, self._profile)
                        _copy_private_backup(path, backup)
                        backup_path = str(backup)
                    _atomic_write_bytes(
                        path,
                        rendered.encode("utf-8"),
                        expected_current=text.encode("utf-8"),
                        expected_exists=bool(snapshot["target_exists"]),
                    )
                final = _local_autoload_snapshot(self._profile, expected)
            final.pop("_text", None)
            if backup_path:
                final["backup_path"] = backup_path
            final["profile"] = self._profile
            return final
        result = self._remote_autoload_mutate(
            action="install",
            expected_setup_path=expected,
            timeout=timeout,
        )
        result["profile"] = self._profile
        return result

    def autoload_uninstall(
        self,
        *,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        """Remove only this profile's managed block, never touching CIW."""
        if daemon_auth.project_profile(self._profile):
            raise RuntimeError("Project requires SSH staging and its own ./start.sh")
        expected = self._compat_setup_path
        if _is_localhost(self._gui_host):
            path = _local_cdsinit_path(self._profile)
            with _local_autoload_lock(path):
                snapshot = _local_autoload_snapshot(self._profile, expected)
                if snapshot.get("error") or snapshot["target_is_symlink"] or (
                    snapshot["target_exists"] and not snapshot["target_owned"]
                ):
                    raise RuntimeError(
                        f"Refusing unsafe .cdsinit target {snapshot['path']}: "
                        "symlink, non-owned, non-regular, or unreadable target"
                    )
                text = str(snapshot.get("_text") or "")
                rendered, _ = _autoload_render_uninstall(text, self._profile)
                backup_path = None
                mode_ok = snapshot.get("mode") == 0o600 or os.name == "nt"
                if path.exists() and (rendered != text or not mode_ok):
                    backup = _next_backup_path(path, self._profile)
                    _copy_private_backup(path, backup)
                    backup_path = str(backup)
                    _atomic_write_bytes(
                        path,
                        rendered.encode("utf-8"),
                        expected_current=text.encode("utf-8"),
                        expected_exists=True,
                    )
                final = _local_autoload_snapshot(self._profile, expected)
            final.pop("_text", None)
            if backup_path:
                final["backup_path"] = backup_path
            final["profile"] = self._profile
            return final
        result = self._remote_autoload_mutate(
            action="uninstall",
            expected_setup_path=expected,
            timeout=timeout,
        )
        result["profile"] = self._profile
        return result

    # -- SSH tunnel (delegated to SSHRunner) ----------------------------------

    def _saved_tunnel_identity_matches(self, state: dict[str, Any] | None) -> bool:
        if not isinstance(state, dict) or state.get("mode") != "remote":
            return False
        if state.get("profile") != self._profile:
            return False
        try:
            if int(state.get("port")) != self._local_port:
                return False
        except (TypeError, ValueError):
            return False
        saved = state.get("profile_config")
        if not isinstance(saved, dict) or not _profile_identity_matches(
            saved,
            remote_host=self._remote_host,
            remote_user=self._remote_user,
            remote_port=self._port,
            jump_host=self._jump_host,
            jump_user=self._jump_user,
            allow_remote_bind=self._allow_remote_bind,
            host_roles={"gui_host": self._gui_host, "deploy_host": self._deploy_host,
                        "spectre_host": self._spectre_host},
        ):
            return False
        try:
            return int(saved.get("local_port")) == self._local_port
        except (TypeError, ValueError):
            return False

    def allow_setup_replacement(self) -> None:
        """Authorize this operation to replace the generated account bundle."""
        if self._shared_setup:
            raise ValueError("--replace-setup cannot replace VB_DAEMON_SETUP; install a new versioned bundle")
        self._replace_setup = True

    def _publish_generated_setup(self, runner: SSHRunner | None, python: str, major: int) -> None:
        if self._shared_setup:
            raise ValueError("Shared installation is never overwritten by the client")
        root = instance_scratch_root(runner) if runner is not None else str(state_dir())
        destination = root + ("/daemon" if runner is not None else "/local")
        daemon = "ramic_bridge_daemon_3.py" if major >= 3 else "ramic_bridge_daemon_27.py"
        names = ("ramic_bridge.il", "ramic_bridge_daemon_3.py", "ramic_bridge_daemon_27.py",
                 "ramic_owner.py", "ramic_request_recovery.py", "ramic_registry.py", "ramic_paths.py")
        files = {name: _find_ramic_helper(name).read_text(encoding="utf-8") for name in names}
        files["virtuoso_setup.il"] = _generate_virtuoso_setup_il(
            destination + "/" + daemon, destination + "/ramic_bridge.il", python,
            port=0, scratch_root=self._instance_root(),
            listen_all=self._listen_all)
        if self._listen_all:
            print("[warning] Generated account bootstrap will listen on all interfaces for future CIWs; "
                  "authentication remains mandatory. Existing differing files require --replace-setup.", flush=True)
        if self._replace_setup:
            print(f"[setup] Explicit replacement authorized for {destination!r}; old bundle will be retained.", flush=True)
        if runner is None:
            from virtuoso_bridge.virtuoso.basic.resources.ramic_deploy import publish
            result = publish(destination, files, self._replace_setup)
        else:
            publisher_python = (python if runner is self._ssh_runner
                                else self._detect_remote_python(runner)[0])
            payload = json.dumps(dict(destination=destination, files=files, replace=self._replace_setup))
            source = _ramic_script("ramic_deploy.py")
            # Pipe trusted content directly to the publisher. No upload or
            # cleanup traverses an unverified remote pathname.
            marker = "VB_BUNDLE_" + uuid.uuid4().hex
            published = runner.run_command(
                shlex.quote(publisher_python) + " -c " + shlex.quote(source)
                + " <<'" + marker + "'\n" + payload + "\n" + marker + "\n", timeout=30)
            if published.returncode:
                raise RuntimeError(published.stderr.strip() or "Account bundle publication failed")
            result = json.loads(published.stdout)
            for role_runner in (self._require_runner(), self.gui_runner):
                if role_runner is not runner:
                    setup = destination + "/virtuoso_setup.il"
                    visible = (os.access(setup, os.R_OK) if role_runner is None else
                               role_runner.run_command("test -r " + shlex.quote(setup), timeout=10).returncode == 0)
                    if not visible:
                        raise RuntimeError("Generated setup is not visible on all configured hosts: " + destination)
        if result.get("backup"):
            from virtuoso_bridge.instance_discovery import display_text
            print("[setup] Previous bundle retained at " + display_text(result["backup"]), flush=True)
        for warning in result.get("warnings", []):
            from virtuoso_bridge.instance_discovery import display_text
            print("[setup] " + display_text(warning), flush=True)
        self._remote_work_dir = destination
        self._remote_virtuoso_setup_path = destination + "/virtuoso_setup.il"
        self._remote_identity_path = None
        self._remote_setup_done = True

    # -- SSH tunnel (delegated to SSHRunner) ----------------------------------

    def _adopt_saved_tunnel(self, local_port: int) -> bool:
        """Adopt only a live tunnel whose saved endpoints exactly match."""
        state = self.read_state(self._profile, target=self.target) or {}
        if state and not self._saved_tunnel_identity_matches(state):
            if daemon_auth.project_profile(self._profile) or "profile" in state or "profile_config" in state:
                raise RuntimeError(
                    f"Refusing to reuse reachable localhost:{local_port}: "
                    "the saved tunnel identity does not match this profile."
                )
            # Anonymous legacy listeners cannot be adopted as a managed profile.
            return False
        saved_host = str(state.get("daemon_host") or state.get("remote_host") or "")
        expected_host = self._daemon_host.strip().rstrip(".").lower()
        saved_remote_port = state.get("remote_port")
        try:
            endpoints_match = (
                state.get("mode") == "remote"
                and int(state.get("port")) == local_port
                and int(saved_remote_port) == self._port
                and saved_host.strip().rstrip(".").lower() == expected_host
            )
        except (TypeError, ValueError):
            endpoints_match = False
        pid = state.get("tunnel_pid")
        if not endpoints_match or not _pid_is_alive(pid):
            return False
        saved_identity = state.get("tunnel_identity")
        if (not _saved_tunnel_pid_matches(pid, saved_identity, local_port=local_port, remote_port=self._port)
                or not _owns_loopback_listener(pid, local_port)):
            return False
        if not SSHRunner.can_reach_port(local_port):
            return False
        runner = self._require_runner()
        runner.tunnel_pid = int(pid)
        if hasattr(runner, "tunnel_identity"):
            runner.tunnel_identity = saved_identity
        if hasattr(runner, "_tunnel_ports"):
            runner._tunnel_ports = (local_port, self._port)
        self._tunnel_endpoint = (local_port, self._port, int(pid))
        return True

    def _active_tunnel_matches(self) -> bool:
        runner = self._require_runner()
        return runner.is_tunnel_alive and self._tunnel_endpoint == (
            self._local_port, self._port, runner.tunnel_pid)

    def _select_local_port(self, local_port: int) -> None:
        if local_port == self._local_port:
            return
        logger.info("Local port %d was busy, using port %d", self._local_port, local_port)
        print(f"[port] {self._local_port} busy, auto-switched to {local_port}", flush=True)
        self._local_port = local_port
        _update_env_file(_profiled_env_key("VB_LOCAL_PORT", self._profile), str(local_port))

    def ensure_tunnel(self, timeout: float | None = None, *, _budget: _TimeoutBudget | None = None) -> bool:
        """Ensure SSH tunnel is running, auto-retry on port conflict.

        Returns True when this call spawned a new port-forwarding process,
        or False when local mode / an already-running / adopted forward is used.
        """
        if _is_localhost(self._remote_host):
            return False
        relevant_paths = {_state_file(self._profile, self.target), _selection_file(self._profile),
                          *_legacy_state_files(self._profile)}
        unsafe = [item for item in self.inspect_states(self._profile)
                  if item.get("error") and Path(item["path"]) in relevant_paths]
        if unsafe:
            raise RetainedTunnelStateError(
                "Cannot reconcile retained tunnel state at %r; use status --inspect-state "
                "before starting another forward" % unsafe[0]["path"])
        runner = self._require_runner()
        budget = _budget or _TimeoutBudget.start(timeout, self._timeout)
        if runner.is_tunnel_alive:
            if self._active_tunnel_matches():
                return False
            # Leave the old forward alive for its users, but do not reuse or
            # stop it after this client selects another daemon.
            runner.detach_port_forward()
            self._tunnel_endpoint = None

        max_attempts = 1 if daemon_auth.project_profile(self._profile) else 10
        local_port = self._local_port
        for attempt in range(max_attempts):
            budget.remaining("start-ssh-tunnel")
            if SSHRunner.can_reach_port(local_port):
                if self._adopt_saved_tunnel(local_port):
                    self._select_local_port(local_port)
                    return False
                logger.info("Local port %d is held by an unknown listener", local_port)
                local_port += 1
                continue
            settle = _TUNNEL_STARTUP_SETTLE_SECONDS
            if self._jump_host:
                settle = max(settle, 3.0)
            settle = min(settle, budget.remaining("start-ssh-tunnel"))
            proc = runner.start_port_forward(local_port, settle=settle, remote_port=self._port)
            if proc is None:
                if self._adopt_saved_tunnel(local_port):
                    self._select_local_port(local_port)
                    return False
                logger.info("Local port %d became occupied by an unknown listener", local_port)
                local_port += 1
                continue
            if proc.poll() is None:
                # Tunnel running
                self._select_local_port(local_port)
                self._tunnel_endpoint = (local_port, self._port, runner.tunnel_pid)
                logger.info(
                    "SSH tunnel established (PID %d): localhost:%d -> %s:localhost:%d",
                    proc.pid, local_port, self._remote_host, self._port,
                )
                return True
            # Failed
            stderr = getattr(proc, "stderr", None)
            err_msg = ""
            if stderr is not None:
                try:
                    raw = stderr.read()
                    err_msg = raw.decode("utf-8", errors="ignore") if isinstance(raw, bytes) else str(raw)
                except (OSError, ValueError):
                    err_msg = ""
            if not err_msg:
                err_msg = getattr(runner, "_last_tunnel_stderr", "") or ""
            if "address already in use" in err_msg.lower() or "cannot listen" in err_msg.lower():
                logger.info("Local port %d in use, trying %d", local_port, local_port + 1)
                local_port += 1
                continue
            raise RuntimeError(f"SSH tunnel failed: {err_msg.strip()}")

        raise RuntimeError(f"No free local port found after {max_attempts} attempts ({self._local_port}-{local_port - 1})")

    # -- high-level lifecycle -----------------------------------------------

    def connect(self, timeout: float = 15.0) -> dict[str, Any]:
        """Restore transport from saved deployment state without staging files."""
        state = self.read_state(self._profile)
        if daemon_auth.project_profile(self._profile):
            self.require_project_state(self._profile, state or {})
            valid, reason = self.verify_staged_files(self._profile, state, timeout=timeout)
            if not valid:
                raise RuntimeError(f"Project deployment unavailable. Check identity and pending requests before staging. {reason}")
            self.ensure_daemon_token(timeout=timeout)
        if not state or not self.staged_profile_config_matches_current(self._profile):
            raise RuntimeError("No matching prepared Bridge state; run explicit start first")
        if not self._auth_token:
            raise RuntimeError("Prepared Bridge authentication is unavailable; run explicit start")
        if not _is_localhost(self._daemon_host):
            self.ensure_tunnel(_budget=_TimeoutBudget.start(timeout, self._timeout))
            # Preserve the staged resource identity when only transport changes.
            if self.read_state(self._profile) != state:
                raise RuntimeError("Bridge state changed during connect; state was not overwritten")
            state["port"] = self._local_port
            tunnel_pid = self._require_runner().tunnel_pid
            if daemon_auth.project_profile(self._profile) and state.get("tunnel_pid") != tunnel_pid:
                state["started_at"] = time.time()
            state["tunnel_pid"] = tunnel_pid
            state["profile_config"] = dict(state.get("profile_config") or {}, local_port=self._local_port)
            target = None if daemon_auth.project_profile(self._profile) else self.target
            _atomic_write_json(_state_file(self._profile, target), state)
        return {"connected": True, "port": state.get("port"), "deployment_changed": False}

    def _instance_root(self) -> str:
        from virtuoso_bridge.instance_discovery import DiscoveryError
        if self._ssh_runner is not None:
            return instance_scratch_root(self._ssh_runner)
        if not sys.platform.startswith("linux") or not Path("/proc/self/fd").is_dir():
            raise DiscoveryError("Local instance discovery requires Linux with /proc/self/fd; "
                                 "set VB_REMOTE_HOST to the Linux daemon host. Spectre is independent.")
        from virtuoso_bridge.virtuoso.basic.resources.ramic_registry import expand_root
        local_root = instance_scratch_root()
        if local_root == "~":
            local_root = "~/"
        return expand_root(local_root).rstrip("/") or "/"

    def list_instances(self, *, timeout: float | None = None) -> list[dict]:
        """Read live records without changing allocation, credentials or selection."""
        from virtuoso_bridge.instance_discovery import DiscoveryError, validate_record
        deadline = time.monotonic() + (timeout if timeout is not None else self._timeout)
        root = self._instance_root()
        if self._ssh_runner is None:
            from virtuoso_bridge.virtuoso.basic.resources.ramic_registry import discover
            try:
                rows = discover(root=root, read_only=True)
            except (OSError, ValueError, RuntimeError) as exc:
                raise DiscoveryError("Cannot read instance registry at %r: %s" % (root, exc)) from exc
        else:
            if deadline <= time.monotonic():
                raise TimeoutError("Instance discovery deadline expired")
            python, _, _ = self._detect_remote_python(self._ssh_runner, timeout=deadline - time.monotonic())
            source = _ramic_script("ramic_registry.py")
            args = ["--scratch-root", root, "--read-only"]
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("Instance discovery deadline expired")
            result = self._ssh_runner.run_command(
                shlex.quote(python) + " -c " + shlex.quote(source) + " " + shlex.join(args),
                timeout=remaining)
            if result.returncode:
                raise DiscoveryError("Cannot read instance registry over SSH at %r: %s" % (root, result.stderr.strip()))
            try:
                rows = json.loads(result.stdout)
                if not isinstance(rows, list):
                    raise ValueError("expected instance list")
            except ValueError as exc:
                raise DiscoveryError("Invalid instance registry response") from exc
        try:
            for row in rows:
                validate_record(row)
        except ValueError as exc:
            raise DiscoveryError("Invalid instance registry response: " + str(exc)) from exc
        return rows

    def discover_instance(self, *, provision: bool = True) -> None:
        from virtuoso_bridge.instance_discovery import InstanceSelectionError, validate_selector
        validate_selector(self._expected_work_dir, self._selected_port)
        rows = self.list_instances()
        record = self.select_record(rows)
        if record is None:
            if self.use_legacy_endpoint(rows):
                return
            if not provision:
                raise InstanceSelectionError("No valid Virtuoso instance found; run virtuoso-bridge start for setup instructions")
            if self._shared_setup:
                self._remote_virtuoso_setup_path = self._shared_setup
            elif self._ssh_runner is None:
                self.ensure_local_setup()
            else:
                self.ensure_remote_setup()
            raise InstanceSelectionError(
                'No valid Virtuoso instance found under %r. Check the daemon RB_SCRATCH_ROOT / '
                'VB_REMOTE_SCRATCH_ROOT and client root agree.\n'
                'In the intended idle CIW, if a tracked daemon child exists, call RBStop() once '
                'and wait for it to exit. Then load("%s"). '
                'Add that load line to .cdsinit for future sessions.\n'
                'Reconcile any uncertain outcome before another action. '
                'Then run virtuoso-bridge start again with the original --env and profile options.'
                % (self._instance_root(), self.setup_path))
        self.instance_record = record
        self._legacy_fallback = False
        self._port = record["port"]
        # A loaded instance needs no deployment, regeneration, or CIW reload.
        self._remote_setup_done = True
        self._remote_virtuoso_setup_path = self._shared_setup or None
        self._daemon_token = self.refresh_daemon_token()

    def use_legacy_endpoint(self, rows: list[dict]) -> bool:
        """Use an old configured endpoint only after empty, successful discovery.

        A saved automatic identity cannot silently downgrade to a blind endpoint.
        This does not provision files or change the loaded CIW's configuration.
        """
        if (self.instance_record or self._selected_port is not None or self._legacy_port is None
                or any(row["port"] == self._legacy_port for row in rows)):
            return False
        self._legacy_fallback = True
        self._port = self._legacy_port
        self._remote_setup_done = True
        state = self.read_state(self._profile, target=self.target) or {}
        self._remote_virtuoso_setup_path = state.get("setup_path")
        self._remote_identity_path = state.get("identity_path")
        self._daemon_token = None
        return True

    def warm(self, timeout: int = 15) -> None:
        """Full startup: discover, authenticate, and forward the selected instance."""
        budget = _TimeoutBudget.start(timeout, self._timeout)
        if self._discover_instances:
            self.discover_instance()
        if _is_localhost(self._remote_host):
            self.ensure_local_setup()
            self._daemon_endpoint_hostname = socket.gethostname()
            self._daemon_token = self.ensure_daemon_token()
            self._verify_discovered_instance(timeout)
            self.save_state()
            return
        spawned_tunnel = False
        try:
            self.ensure_remote_setup(_budget=budget)
            if not self._daemon_token:
                self._daemon_token = self.ensure_daemon_token(timeout=budget.remaining("daemon-token"))
            runners = {id(runner): runner for runner in self._role_runners.values()}
            for runner in runners.values():
                if runner.persistent_shell_enabled:
                    runner.ensure_persistent_shell(_budget=budget)
            self._daemon_endpoint_hostname = self.probe_daemon_endpoint_hostname(timeout=budget.remaining("probe-daemon-host"))
            spawned_tunnel = bool(self.ensure_tunnel(_budget=budget))
            self._verify_discovered_instance(timeout)
            self.save_state()
            spawned_tunnel = False
        except Exception:
            if spawned_tunnel and self._ssh_runner is not None:
                try:
                    self._ssh_runner.stop_port_forward()
                except Exception:
                    pass
                self._tunnel_endpoint = None
            try:
                self.close()
            except Exception:
                pass
            raise

    def reconcile_instance(self, timeout: int = 15) -> bool:
        """Reconcile a vanished saved daemon before application transmission.

        Only an explicit, bounded restart may adopt a replacement CIW daemon.
        A project directory does not identify a process within that directory.
        """
        from virtuoso_bridge.instance_discovery import InstanceSelectionError, select_instance, validate_record
        validate_record(self.instance_record)
        rows = self.list_instances()
        if self.instance_record in rows:
            select_instance([self.instance_record], self._expected_work_dir, self._selected_port)
            return False
        raise InstanceSelectionError("Saved instance is no longer live. Use virtuoso-bridge sessions "
                                     "and virtuoso-bridge start --port PORT to select explicitly.")

    def select_record(self, rows: list[dict]) -> dict | None:
        """Prefer a still-live saved choice while respecting exact selectors."""
        from virtuoso_bridge.instance_discovery import InstanceSelectionError, select_instance
        if self._selected_port is not None:
            return select_instance(rows, self._expected_work_dir, self._selected_port)
        saved = self.instance_record
        if saved in rows and (self._selected_port is None or saved["port"] == self._selected_port):
            match = select_instance([saved], self._expected_work_dir, self._legacy_port)
            if match:
                return match
        if saved is not None:
            raise InstanceSelectionError("Saved instance is no longer live or no longer matches. "
                                         "Use sessions and start --port PORT to select explicitly.")
        if self._selected_port is None and self._legacy_port is not None:
            preferred = [row for row in rows if row["port"] == self._legacy_port]
            if preferred:
                return select_instance(preferred, self._expected_work_dir, self._legacy_port)
            return None  # authenticate the configured endpoint; never migrate
        return select_instance(rows, self._expected_work_dir, self._selected_port)

    def connect_instance(self, record: dict, timeout: int = 15, *,
                         setup_path: str | None = None, publish: bool = True) -> None:
        """Authenticate an explicit record before publishing connection state."""
        from virtuoso_bridge.instance_discovery import validate_record, select_instance
        validate_record(record)
        select_instance([record], self._expected_work_dir,
                        self._selected_port if self._selected_port is not None else self._legacy_port)
        self.instance_record = record
        self._legacy_fallback = False
        self._port = record["port"]
        self._remote_setup_done = True
        if setup_path is not None:
            self._remote_virtuoso_setup_path = setup_path
        self._daemon_token = self.read_daemon_token()
        if not self._daemon_token:
            raise daemon_auth.DaemonTokenError("Cannot read the private daemon credential")
        spawned_tunnel = False
        try:
            if self._ssh_runner is not None:
                spawned_tunnel = bool(self.ensure_tunnel())
            self.verify_instance(timeout)
            if publish:
                self.save_state()
            spawned_tunnel = False
        except Exception:
            if spawned_tunnel and self._ssh_runner is not None:
                try:
                    self._ssh_runner.stop_port_forward()
                except Exception:
                    pass
                self._tunnel_endpoint = None
            raise

    def ciw_process_identity(self, record: dict, *, timeout: float = 10) -> str:
        """Read the selected CIW's Linux birth identity without sending SKILL."""
        from virtuoso_bridge.instance_discovery import validate_record
        validate_record(record)
        source = _find_ramic_helper("ramic_owner.py").read_text(encoding="ascii")
        source += ("\nimport json\npid = %d\n"
                   "identity = _identity(pid)\n"
                   "assert identity and os.stat('/proc/%%d' %% pid).st_uid == os.geteuid()\n"
                   "assert os.readlink('/proc/%%d/cwd' %% pid) == json.loads(%r)\n"
                   "print(json.dumps([_boot_id(), identity]))\n"
                   % (record["pid"], json.dumps(record["work_dir"], ensure_ascii=True)))
        # PID, birth time and numeric UID belong to the GUI host. The same
        # login may have a different UID (or a colliding PID) on the daemon host.
        runner = self.gui_runner
        if runner is not None:
            deadline = time.monotonic() + timeout
            python, _, _ = self._detect_remote_python(runner, timeout=timeout)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("CIW identity deadline expired")
            result = runner.run_command(shlex.quote(python) + " -c " + shlex.quote(source), timeout=remaining)
            if result.returncode:
                raise RuntimeError("Cannot verify the original CIW process birth identity; restart refused")
            value = json.loads(result.stdout)
        else:
            from virtuoso_bridge.virtuoso.basic.resources.ramic_owner import _boot_id, _identity
            proc = Path("/proc") / str(record["pid"])
            if proc.stat().st_uid != os.geteuid() or os.readlink(proc / "cwd") != record["work_dir"]:
                raise RuntimeError("CIW ownership/directory differs from the selected record")
            value = [_boot_id(), _identity(record["pid"])]
        if not isinstance(value, list) or len(value) != 2 or not all(isinstance(v, str) and v for v in value):
            raise RuntimeError("Cannot verify the original CIW process birth identity")
        return ":".join(value)

    def restart_instance(self, timeout: int = 30) -> None:
        """Restart the authenticated saved CIW once, then follow only its child."""
        from virtuoso_bridge.instance_discovery import InstanceSelectionError, validate_record
        from virtuoso_bridge.models import ExecutionStatus
        from virtuoso_bridge.virtuoso.basic.bridge import VirtuosoClient
        if not self._discover_instances:
            self._restart_legacy_instance(timeout)
            return
        if self.instance_record is None:
            self.discover_instance(provision=False)
            if self._legacy_fallback:
                self._restart_legacy_instance(timeout)
                return
        original = dict(validate_record(self.instance_record))
        if original not in self.list_instances():
            raise InstanceSelectionError("Saved instance is no longer live; select explicitly before restart")
        birth = self.ciw_process_identity(original)
        self.connect_instance(original, min(timeout, 10), publish=False)
        client = VirtuosoClient(host="127.0.0.1", port=self.port, tunnel=self,
                                daemon_token=self._daemon_token, timeout=5, log_to_ciw=False)
        client.use_current_selection()
        caps = client._ensure_daemon_capabilities(time.monotonic() + 5)
        if caps.get("lane", {}).get("state", "idle") != "idle":
            raise RuntimeError("Selected CIW bridge lane is busy; restart refused")
        if self.ciw_process_identity(original) != birth:
            raise RuntimeError("Original CIW identity changed; restart refused")
        deadline = time.monotonic() + timeout
        # The reply precedes the timer. A dropped reply never permits replay.
        result = client.execute_skill('hiRegTimer("RBSetPort(RBConfiguredPort)" 2)', timeout=5,
                                      retry_connect=False)
        details = "; ".join(result.errors) or result.output or "restart outcome unknown"
        delay = 0.2
        while time.monotonic() < deadline:
            if self.ciw_process_identity(original, timeout=deadline - time.monotonic()) != birth:
                raise RuntimeError("Original CIW exited or its PID was reused; retained restart evidence")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            rows = [row for row in self.list_instances(timeout=remaining)
                    if all(row[key] == original[key] for key in ("pid", "uid", "user", "work_dir"))
                    and row["instance"] != original["instance"]]
            if len(rows) > 1:
                raise RuntimeError("Multiple replacement children for the original CIW; restart unverified")
            if rows:
                fixed = self._selected_port if self._selected_port is not None else self._legacy_port
                if fixed is not None and rows[0]["port"] != fixed:
                    raise InstanceSelectionError("Restart changed the endpoint but the fixed-port "
                                                 "selector no longer matches; inspect sessions and select explicitly")
                runner = self._ssh_runner
                retired = runner is None
                if runner is not None and self._active_tunnel_matches():
                    runner.stop_port_forward()
                    retired = True
                self.connect_instance(rows[0], max(1, int(deadline - time.monotonic())))
                if retired and rows[0]["port"] != original["port"]:
                    old_target = _tunnel_target(self._remote_user, self._daemon_host, original["port"])
                    path = _state_file(self._profile, old_target)
                    try:
                        state = _validate_state(_read_private_json(path))
                        if state.get("instance_record") == original:
                            path.unlink()
                    except FileNotFoundError:
                        pass
                    except (OSError, ValueError):
                        logger.warning("Restart completed; inspect retained old state at %s", path)
                return
            time.sleep(min(delay, max(0, deadline - time.monotonic())))
            delay = min(1.5, delay * 1.5)
        raise RuntimeError("Restart was requested once but replacement was not authenticated before timeout; "
                           "retain the saved selection and inspect sessions before any retry. "
                           + (details if result.status != ExecutionStatus.SUCCESS else ""))

    def _legacy_ciw_birth(self, pid: int, timeout: float) -> list:
        """Bind an authenticated legacy PID to its actual owner and birth."""
        if type(pid) is not int or pid <= 0:
            raise RuntimeError("Legacy daemon did not report a usable authenticated CIW PID")
        source = _find_ramic_helper("ramic_owner.py").read_text(encoding="ascii")
        source += ("\nimport json\npid = %d\nidentity = _identity(pid)\n"
                   "assert identity and os.stat('/proc/%%d' %% pid).st_uid == os.geteuid()\n"
                   "print(json.dumps([_boot_id(), identity]))\n" % pid)
        runner = self.gui_runner
        if runner is None:
            from virtuoso_bridge.virtuoso.basic.resources.ramic_owner import _boot_id, _identity
            if Path("/proc", str(pid)).stat().st_uid != os.geteuid():
                raise RuntimeError("Legacy CIW belongs to another account")
            result = [_boot_id(), _identity(pid)]
        else:
            deadline = time.monotonic() + timeout
            python, _, _ = self._detect_remote_python(runner, timeout=timeout)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("Legacy CIW identity deadline expired")
            reply = runner.run_command(shlex.quote(python) + " -c " + shlex.quote(source), timeout=remaining)
            if reply.returncode:
                raise RuntimeError("Cannot establish legacy CIW process identity; restart refused")
            result = json.loads(reply.stdout)
        if not isinstance(result, list) or len(result) != 2 or not all(result):
            raise RuntimeError("Cannot establish legacy CIW process identity")
        return result

    def _restart_legacy_instance(self, timeout: float) -> None:
        """Restart using the current loader/settings; retain the endpoint's paths.

        Reloading a staged setup is a separate, explicit stop/wait/load action.
        A restart never deploys files or applies edits to the client environment.
        """
        from virtuoso_bridge.virtuoso.basic.bridge import VirtuosoClient
        deadline = time.monotonic() + timeout

        state = self.read_state(self._profile, target=self.target) or {}
        if self._remote_virtuoso_setup_path is None:
            self._remote_virtuoso_setup_path = state.get("setup_path")
        if self._remote_identity_path is None:
            self._remote_identity_path = state.get("identity_path")

        def remaining():
            budget = deadline - time.monotonic()
            if budget <= 0:
                raise TimeoutError("Legacy restart outcome unconfirmed; retain state and do not replay the request")
            return budget

        self.ensure_tunnel()
        client = VirtuosoClient(port=self.port, tunnel=self, daemon_token=self.read_daemon_token(), log_to_ciw=False)
        client.use_current_selection()
        caps = client._ensure_daemon_capabilities(deadline)
        if caps.get("auth") != "on" or not caps.get("daemon_instance"):
            raise RuntimeError("Legacy restart requires authenticated daemon identity")
        if caps.get("lane", {}).get("state", "idle") != "idle":
            raise RuntimeError("Selected CIW bridge lane is busy; restart refused")
        pid = caps.get("virtuoso_pid")
        birth = self._legacy_ciw_birth(pid, remaining())
        # Same primitives as RBApplyPort, but no new-loader symbol is assumed.
        # A unique function avoids replacing another pending timer's callback.
        callback = "VBCompatRestart" + uuid.uuid4().hex
        script = (
            'procedure(%s(n) if(boundp(\'RBIpc) && RBIpc && RBIpc != \'unbound && ipcIsAliveProcess(RBIpc) then '
            'when(n > 0 hiRegTimer(sprintf(nil "%s(%%d)" n-1) 1)) '
            'else RBIpc = \'unbound RBStart())) '
            'hiRegTimer("RBStop() %s(50)" 2)' % (callback, callback, callback)
        )
        client.execute_skill(script, timeout=min(5, remaining()), retry_connect=False)
        delay = 0.2
        while remaining() > 0:
            if self._legacy_ciw_birth(pid, remaining()) != birth:
                raise RuntimeError("Original legacy CIW exited or its PID was reused; retained restart evidence")
            try:
                replacement = client._ensure_daemon_capabilities(deadline, refresh=True)
            except (ConnectionError, TimeoutError):
                replacement = None
            if replacement and replacement.get("daemon_instance") != caps["daemon_instance"]:
                if replacement.get("auth") != "on" or replacement.get("virtuoso_pid") != pid:
                    raise RuntimeError("Replacement does not match the original legacy CIW")
                self.save_state()
                return
            time.sleep(min(delay, remaining()))
            delay = min(1.5, delay * 1.5)

    def existing_setup_path(self) -> str | None:
        """Resolve an explicitly configured or already-generated bootstrap."""
        if self._shared_setup:
            return self._shared_setup
        state = self.read_state(self._profile)
        if state and state.get("setup_path"):
            return str(state["setup_path"])
        if self._ssh_runner is None:
            candidate = state_dir() / "local" / "virtuoso_setup.il"
            return str(candidate) if candidate.is_file() else None
        runner = self._require_deployment_runner()
        candidate = instance_scratch_root(runner) + "/daemon/virtuoso_setup.il"
        result = runner.run_command("test -f " + shlex.quote(candidate), timeout=10)
        return candidate if result.returncode == 0 else None

    def _verify_discovered_instance(self, timeout: int) -> None:
        if not self.instance_record and not self._legacy_fallback:
            return
        from virtuoso_bridge.instance_discovery import InstanceConnectionError
        from virtuoso_bridge.virtuoso.basic.bridge import VirtuosoClient
        client = VirtuosoClient(host="127.0.0.1", port=self.port, tunnel=self,
                                daemon_token=self._daemon_token, timeout=timeout)
        client.use_current_selection()
        try:
            caps = client._ensure_daemon_capabilities(time.monotonic() + timeout)
            if self._legacy_fallback and caps.get("instance_record"):
                raise RuntimeError("Endpoint advertises a registered instance absent from discovery; inspect the registry root")
            from virtuoso_bridge.instance_discovery import compatibility_message
            self.daemon_compatibility = compatibility_message(caps, automatic=self._discover_instances)
        except Exception as exc:
            raise InstanceConnectionError(
                f"Daemon handshake failed at local port {self.port} "
                f"(remote port {self.remote_port}): {exc}"
            ) from exc

    def verify_instance(self, timeout: int = 15) -> None:
        """Verify the current record without discovery or state publication."""
        if self._discover_instances and not self._daemon_token:
            self._daemon_token = self.read_daemon_token()
            if not self._daemon_token:
                raise daemon_auth.DaemonTokenError("Cannot read the private daemon credential")
        self._verify_discovered_instance(timeout)

    def stop(self) -> None:
        """Kill the tunnel and clean up."""
        if daemon_auth.project_profile(self._profile):
            state = self.read_state(self._profile) or {}
            self.require_project_state(self._profile, state)
            path = _state_file(self._profile)
            # read_state may fall back to a legacy file. Never act on that fallback.
            def same_primary_state() -> bool:
                try:
                    return (path.is_file() and not path.is_symlink() and path.stat().st_nlink == 1
                            and _strict_json_loads(path.read_text(encoding="utf-8")) == state)
                except (OSError, ValueError):
                    return False

            if not self._saved_tunnel_identity_matches(state) or not same_primary_state():
                raise RuntimeError("Project tunnel state is stale or ambiguous")
            self._require_runner().stop_project_forward(
                state.get("tunnel_pid"), self._local_port, self._port, state.get("started_at"),
            )
            self.close()
            if not same_primary_state():
                raise RuntimeError("Project state changed during stop. State retained.")
            path.unlink()
            return
        if _is_localhost(self._remote_host):
            # Local mode: no tunnel or SSH to tear down — just clear state
            self._clear_state()
            return

        runner = self._require_runner()
        if runner.is_tunnel_alive and not self._active_tunnel_matches():
            runner.detach_port_forward()
            self._tunnel_endpoint = None
        # Try state file PID first (may be from a previous session)
        if not runner.is_tunnel_alive:
            state = self.read_state(self._profile, target=self.target)
            if state:
                pid = state.get("tunnel_pid")
                if pid:
                    saved_identity = state.get("tunnel_identity")
                    if _saved_tunnel_pid_matches(
                        pid,
                        saved_identity,
                        local_port=state.get("port"),
                        remote_port=state.get("remote_port"),
                    ):
                        runner.tunnel_pid = pid
                        if hasattr(runner, "tunnel_identity"):
                            runner.tunnel_identity = saved_identity
                        if hasattr(runner, "_tunnel_ports") and isinstance(state.get("port"), int) and isinstance(state.get("remote_port"), int):
                            runner._tunnel_ports = (state["port"], state["remote_port"])
                    else:
                        logger.warning(
                            "Refusing to terminate saved tunnel PID %s: process identity no longer matches",
                            pid,
                        )

        try:
            runner.stop_port_forward()

            if (not self._discover_instances and not self._keep_remote_files
                    and self._remote_setup_done and self._remote_work_dir):
                try:
                    deployment_runner = self._require_deployment_runner()
                    deployment_runner.run_command(f"rm -rf {shlex.quote(self._remote_work_dir)}")
                except Exception:
                    logger.warning("Failed to clean up remote files at %s", self._remote_work_dir)
        except Exception as exc:
            raise RuntimeError(
                f"{exc}. Retained state: {_state_file(self._profile, self.target)}. "
                "Run virtuoso-bridge status --inspect-state using the original --env/profile; "
                "see the connection guide's legacy tunnel recovery procedure."
            ) from exc
        finally:
            self.close()
        self._clear_state()

    def close(self) -> None:
        """Close SSH runner without killing the tunnel (it survives for other scripts)."""
        closed: set[int] = set()
        for runner in self._role_runners.values():
            if id(runner) in closed:
                continue
            closed.add(id(runner))
            try:
                runner.close()
            except Exception:
                pass

    def probe_daemon_endpoint_hostname(self, timeout: float | None = None) -> str:
        """Return the OS hostname reached through the configured daemon SSH endpoint."""
        if _is_localhost(self._daemon_host):
            return socket.gethostname()
        result = self._require_runner().run_command(
            "hostname -f 2>/dev/null || hostname 2>/dev/null || true",
            timeout=min(self._timeout, 10) if timeout is None else timeout,
        )
        return next((line.strip() for line in result.stdout.splitlines() if line.strip()), "")

    def read_daemon_identity(self, *, timeout: float | None = None) -> dict[str, str]:
        """Read the banner identity written by the CIW-side loader.

        This path remains usable when the TCP tunnel targets the wrong host,
        which is precisely when a protocol-level identity query cannot work.
        """
        identity_path = self._remote_identity_path
        if not identity_path:
            state = self.read_state(self._profile, target=self.target) or {}
            identity_path = str(state.get("identity_path") or "")
        if not identity_path:
            return {}
        if _is_localhost(self._deploy_host):
            try:
                text = Path(identity_path).read_text(encoding="utf-8")
            except OSError:
                return {}
        else:
            result = self._require_deployment_runner().run_command(
                f"test -r {shlex.quote(identity_path)} && cat {shlex.quote(identity_path)}",
                timeout=min(self._timeout, 10) if timeout is None else timeout,
            )
            if result.returncode != 0:
                return {}
            text = result.stdout
        return _parse_daemon_identity(text)

    # -- state file ---------------------------------------------------------

    @property
    def target(self) -> str | None:
        """``user@host:port`` of the daemon this client's tunnel leads to."""
        return _tunnel_target(self._remote_user, self._daemon_host, self._port)

    def _clear_state(self) -> None:
        """Remove this target's state, and an old-format file describing it."""
        for path in [_state_file(self._profile, self.target), _selection_file(self._profile),
                     *_legacy_state_files(self._profile)]:
            try:
                state = _read_private_json(path, legacy_metadata=path != _selection_file(self._profile))
                if path == _selection_file(self._profile):
                    if not isinstance(state, dict):
                        raise ValueError("Invalid saved selection")
                    from virtuoso_bridge.instance_discovery import validate_record
                    validate_record(state.get("record"))
                    if state.get("target") != self.target:
                        continue
                else:
                    _validate_state(state)
                    if not self.target or not _state_target_matches(state, self.target):
                        continue
                path.unlink(missing_ok=True)
            except FileNotFoundError:
                continue
            except (OSError, ValueError):
                logger.warning("Tunnel stopped; could not safely clear state at %s; inspect this file", path)
                continue

    def save_state(self) -> None:
        """Save tunnel state so other processes can find the port."""
        state_dir().mkdir(parents=True, exist_ok=True)
        previous_state = self.read_state(self._profile) or {}
        previous_setup_path = previous_state.get("previous_setup_path")
        previous_daemon_sha256 = previous_state.get("previous_deployed_daemon_sha256")
        existing_setup_path = previous_state.get("setup_path")
        if existing_setup_path and existing_setup_path != self._remote_virtuoso_setup_path:
            previous_setup_path = existing_setup_path
            previous_daemon_sha256 = previous_state.get("deployed_daemon_sha256")
        is_local = _is_localhost(self._daemon_host)
        tunnel_pid = None
        tunnel_identity = None
        if not is_local:
            runner = self._require_runner()
            tunnel_pid = runner.tunnel_pid
            tunnel_identity = getattr(runner, "tunnel_identity", None)
            if tunnel_identity is None and tunnel_pid:
                tunnel_identity = _process_identity(tunnel_pid)
        state = {
            "state_schema_version": 2,
            "remote_port": self._port,
            "mode": "local" if is_local else "remote",
            "port": self._port if is_local else self._local_port,
            "tunnel_pid": tunnel_pid,
            "target": self.target,
            "remote_user": self._remote_user,
            "remote_host": self._remote_host,
            "daemon_host": self._daemon_host,
            "deploy_host": self._deploy_host,
            "gui_host": self._gui_host,
            "spectre_host": self._spectre_host,
            "daemon_endpoint_hostname": self._daemon_endpoint_hostname,
            "setup_path": self._remote_virtuoso_setup_path,
            "previous_setup_path": previous_setup_path,
            "request_state_path": self._request_state_path,
            "deployed_daemon_sha256": self._deployed_daemon_sha256,
            "deployed_il_sha256": self._deployed_il_sha256,
            "deployed_setup_sha256": self._deployed_setup_sha256,
            "deployed_daemon_path": self._deployed_daemon_path,
            "deployed_il_path": self._deployed_il_path,
            "compat_setup_path": self._compat_setup_path,
            # Alias retained as an explicit bootstrap field for callers that
            # do not know the historical ``compat_setup_path`` name.
            "bootstrap_path": self._compat_setup_path,
            "deployment_id": self._deployment_id,
            "daemon_filename": self._daemon_filename,
            "previous_deployed_daemon_sha256": previous_daemon_sha256,
            "bind_policy": "remote-explicit" if self._allow_remote_bind else "loopback",
            "auth_enabled": bool(self._auth_token),
            "identity_path": self._remote_identity_path,
            "profile": self._profile,
            "profile_config": {
                "remote_host": self._remote_host,
                "remote_user": self._remote_user,
                "remote_port": self._port,
                "local_port": self._local_port,
                "jump_host": self._jump_host,
                "jump_user": self._jump_user,
                "allow_remote_bind": self._allow_remote_bind,
                "gui_host": self._gui_host,
                "deploy_host": self._deploy_host,
                "spectre_host": self._spectre_host,
            },
            "started_at": time.time(),
        }
        if tunnel_identity is not None:
            state["tunnel_identity"] = tunnel_identity
        # Credentials never enter connection metadata. Keep the old complete
        # state until atomic replacement succeeds.
        if self._discover_instances and self.instance_record:
            from virtuoso_bridge.instance_discovery import validate_record
            validate_record(self.instance_record)
            if self.instance_record["port"] != self._port:
                raise ValueError("Instance record and tunnel ports differ")
            state["instance_record"] = self.instance_record
        if daemon_auth.project_profile(self._profile):
            _atomic_write_json(_state_file(self._profile), state)
            return
        _write_private_json(_state_file(self._profile, self.target), state)
        for legacy in _legacy_state_files(self._profile):
            try:
                previous = _validate_state(_read_private_json(legacy, legacy_metadata=True))
            except (OSError, ValueError):
                continue
            if isinstance(previous, dict) and _state_target_matches(previous, self.target):
                legacy.unlink(missing_ok=True)
        if self._discover_instances and self.instance_record:
            selection = {"target": self.target, "port": self._port, "record": self.instance_record}
            _write_private_json(_selection_file(self._profile), selection)

    @classmethod
    def read_request_status(
        cls,
        profile: str | None = None,
        request_id: str | None = None,
        timeout: float = 10.0,
    ) -> dict[str, Any] | None:
        """Read the daemon ledger over SSH, independent of the SKILL channel."""
        profile = resolve_profile(profile)
        state = cls.read_state(profile)
        if not state:
            return None
        if daemon_auth.project_profile(profile):
            cls.require_project_state(profile, state)
        path = str(state.get("request_state_path") or "")
        if not path:
            return None
        transit_bound = 0.0
        if state.get("mode") == "local":
            try:
                payload = _strict_json_loads(Path(path).read_text(encoding="utf-8"))
                observed_at = time.time()
            except (OSError, ValueError, json.JSONDecodeError):
                return None
        else:
            client = cls.from_env(
                keep_remote_files=True,
                profile=profile,
                create_auth_token=False,
            )
            try:
                paths = [path]
                previous = str(state.get("previous_setup_path") or "")
                if previous and not daemon_auth.project_profile(profile):
                    previous_path = previous.rsplit("/", 1)[0] + "/request-status.json"
                    if previous_path != path:
                        paths.append(previous_path)
                runner = client._require_runner()
                budget = _TimeoutBudget.start(timeout, 10.0)
                for path in paths:
                    # Read the timestamp after cat, on the daemon host, in the same round trip.
                    command = (f"cat -- {shlex.quote(path)} && printf '\\n' && "
                               "{ LC_ALL=C date +%s.%N || LC_ALL=C date +%s || echo unavailable; }")
                    started = time.monotonic()
                    result = runner.run_command(command, timeout=budget.remaining("read ledger"))
                    if result.returncode == 0:
                        break
                else:
                    return None
                raw, _, stamp = result.stdout.rstrip("\r\n").rpartition("\n")
                payload = _strict_json_loads(raw)
                transit_bound = time.monotonic() - started
                # Older date implementations expose only whole seconds. Bound the
                # missing fraction without accepting a future or stale heartbeat.
                if stamp.endswith((".N", ".%N")):
                    stamp = stamp.split(".", 1)[0]
                if stamp.isdecimal():
                    transit_bound += 1.0
                try:
                    observed_at = float(stamp)
                except ValueError:
                    observed_at = None
            except (OSError, ValueError, json.JSONDecodeError):
                return None
            finally:
                client.close()
        if not isinstance(payload, dict):
            return None
        heartbeat = payload.get("heartbeat_at_epoch")
        # Always overwrite a stored age: only this read can certify freshness.
        age = None
        if (observed_at is not None and math.isfinite(observed_at) and observed_at > 0
                and type(heartbeat) in (int, float) and 0 < heartbeat <= observed_at + 1.0):
            age = observed_at - heartbeat + transit_bound
        payload["heartbeat_age_seconds"] = age
        payload["ledger_source_path"] = path
        requests = payload.get("requests", [])
        if not isinstance(requests, list) or any(
            not isinstance(entry, dict) for entry in requests
        ):
            return None
        if not request_id:
            return payload
        for entry in requests:
            if entry.get("request_id") == request_id:
                filtered = {
                    "schema_version": payload.get("schema_version"),
                    "ledger_source_path": path,
                    "daemon_epoch": payload.get("daemon_epoch"),
                    "request": entry,
                }
                for key in (
                    "protocol_version",
                    "protocol_versions",
                    "daemon_build_sha256",
                    "capabilities",
                    "daemon_started_at_epoch",
                    "heartbeat_at_epoch",
                    "heartbeat_age_seconds",
                    "active_request_id",
                    "exclusive_request_id",
                    "exclusive_request_generation",
                    "queue_depth",
                    "queue_capacity",
                ):
                    if key in payload:
                        filtered[key] = payload.get(key)
                return filtered
        filtered = {
            "schema_version": payload.get("schema_version"),
            "daemon_epoch": payload.get("daemon_epoch"),
            "request": None,
        }
        for key in (
            "protocol_version",
            "protocol_versions",
            "daemon_build_sha256",
            "capabilities",
            "daemon_started_at_epoch",
            "heartbeat_at_epoch",
            "heartbeat_age_seconds",
            "active_request_id",
            "exclusive_request_id",
            "exclusive_request_generation",
            "queue_depth",
            "queue_capacity",
        ):
            if key in payload:
                filtered[key] = payload.get(key)
        return filtered

    @classmethod
    def require_project_state(cls, profile: str, state: dict[str, Any]) -> None:
        root = daemon_auth.project_directory(profile)
        if (state.get("profile") != profile or state.get("mode") != "remote"
                or state.get("remote_host") != os.getenv(f"VB_REMOTE_HOST_{profile}")
                or state.get("remote_port") != daemon_auth.PROJECT_PORTS[profile]
                or state.get("port") != daemon_auth.PROJECT_PORTS[profile] + 2
                or state.get("auth_enabled") is not True or state.get("bind_policy") != "loopback"
                or state.get("compat_setup_path") != root + "/virtuoso_setup.il"
                or state.get("request_state_path") != root + "/request-status.json"
                or state.get("identity_path") != root + "/daemon_identity.txt"
                or not cls.staged_profile_config_matches_current(profile)):
            raise daemon_auth.DaemonTokenError("Project state or endpoint mismatch")

    @classmethod
    def verify_staged_files(
        cls,
        profile: str | None,
        state: dict[str, Any],
        *,
        timeout: float = 10.0,
    ) -> tuple[bool, str]:
        """Verify exact staged daemon, IL, and setup bytes before activation."""
        expected = {
            str(state.get("deployed_daemon_path") or ""): str(
                state.get("deployed_daemon_sha256") or ""
            ).lower(),
            str(state.get("deployed_il_path") or ""): str(
                state.get("deployed_il_sha256") or ""
            ).lower(),
            str(state.get("setup_path") or ""): str(
                state.get("deployed_setup_sha256") or ""
            ).lower(),
        }
        if daemon_auth.project_profile(profile):
            try:
                cls.require_project_state(profile, state)
            except daemon_auth.DaemonTokenError:
                return False, "project state mismatch"
            root = daemon_auth.project_directory(profile)
            setup = state.get("setup_path") or ""
            deployment = state.get("deployment_id")
            if (len(expected) != 3
                    or not re.fullmatch(re.escape(root) + r"/virtuoso_setup[.][a-f0-9]{64}[.]il", setup)
                    or (deployment is not None and setup != f"{root}/virtuoso_setup.{deployment}.il")
                    or state.get("deployed_daemon_path") !=
                    f"{root}/ramic_bridge_daemon_3.{state.get('deployed_daemon_sha256')}.py"
                    or state.get("deployed_il_path") !=
                    f"{root}/ramic_bridge.{state.get('deployed_il_sha256')}.il"):
                return False, "project resource path mismatch"
            expected[state["compat_setup_path"]] = state.get("deployed_setup_sha256", "")
        if any(
            not path or not re.fullmatch(r"[0-9a-f]{64}", digest)
            for path, digest in expected.items()
        ):
            return False, "staged file identity is incomplete"
        budget = _TimeoutBudget.start(timeout, timeout)
        if state.get("mode") == "local":
            for raw_path, expected_digest in expected.items():
                path = Path(raw_path)
                if path.is_symlink() or not path.is_file():
                    return False, f"staged file is missing or unsafe: {path}"
                try:
                    actual = _sha256_bytes(path.read_bytes())
                except OSError as exc:
                    return False, f"unable to read staged file {path}: {exc}"
                if actual != expected_digest:
                    return False, f"staged file digest mismatch: {path}"
            return True, "verified"

        client = cls.from_env(
            keep_remote_files=True,
            profile=profile,
            create_auth_token=False,
        )
        try:
            runner = client._require_runner()
            if daemon_auth.project_profile(profile):
                check = runner.run_command(
                    f'd={shlex.quote(root)}; f="$d/auth.token"; '
                    'if [ ! -e "$d" ] && [ ! -L "$d" ]; then exit 40; fi; '
                    '[ -d "$d" ] && [ "$(readlink -e "$d")" = "$d" ] || exit 44; '
                    'if [ ! -e "$f" ] && [ ! -L "$f" ]; then exit 40; fi; '
                    '[ -f "$f" ] && [ -s "$f" ] && [ ! -L "$f" ] && '
                    '[ "$(stat -c %u:%a "$d")" = "$(id -u):700" ] && '
                    '[ "$(stat -c %u:%a:%h "$f")" = "$(id -u):600:1" ]',
                    timeout=budget.remaining("verify private deployment"), retry_transport_errors=False,
                )
                if check.returncode:
                    return False, ("missing project deployment" if check.returncode == 40
                                   else "unsafe or unverifiable project deployment")
            for raw_path, expected_digest in expected.items():
                quoted = shlex.quote(raw_path)
                command = (
                    f"p={quoted}; [ -f \"$p\" ] && [ ! -L \"$p\" ] || exit 41; "
                    "if command -v sha256sum >/dev/null 2>&1; then "
                    'value=$(sha256sum -- "$p") || exit 42; value=${value%% *}; '
                    "elif command -v shasum >/dev/null 2>&1; then "
                    'value=$(shasum -a 256 "$p") || exit 42; value=${value%% *}; '
                    "elif command -v openssl >/dev/null 2>&1; then "
                    'value=$(openssl dgst -sha256 "$p") || exit 42; value=${value##* }; '
                    "else exit 43; fi; printf '%s\\n' \"$value\""
                )
                if daemon_auth.project_profile(profile):
                    command = (
                        f'f={quoted}; if [ ! -e "$f" ] && [ ! -L "$f" ]; then exit 40; fi; '
                        '[ -s "$f" ] && [ -f "$f" ] && [ ! -L "$f" ] && '
                        '[ "$(stat -c %u:%a:%h "$f")" = "$(id -u):600:1" ] || exit 44; '
                    ) + command
                result = runner.run_command(
                    command,
                    timeout=budget.remaining("verify staged Bridge files"),
                    retry_transport_errors=True,
                )
                actual = (result.stdout or "").strip().lower()
                if result.returncode != 0 or not re.fullmatch(r"[0-9a-f]{64}", actual):
                    if daemon_auth.project_profile(profile):
                        reason = "missing" if result.returncode == 40 else "unsafe or unverifiable"
                        return False, f"{reason} project resource: {raw_path}"
                    details = result.stderr.strip() or result.stdout.strip()
                    return False, details or f"unable to verify staged file: {raw_path}"
                if actual != expected_digest:
                    return False, f"staged file digest mismatch: {raw_path}"
        except Exception as exc:  # noqa: BLE001
            return False, f"staged file verification failed: {exc}"
        finally:
            client.close()
        return True, "verified"

    @classmethod
    def staged_profile_config_matches_current(
        cls,
        profile: str | None = None,
    ) -> bool:
        """Return whether saved tunnel endpoints match the current profile.

        Legacy remote state without a complete ``profile_config`` fails
        closed.  A saved auto-selected local port remains valid when no
        explicit ``VB_LOCAL_PORT`` override was added later.
        """
        profile = resolve_profile(profile)
        load_vb_env()
        state = cls.read_state(profile)
        if not isinstance(state, dict):
            return False
        saved = state.get("profile_config")
        if not isinstance(saved, dict):
            return False
        suffix = f"_{profile}" if profile else ""
        roles = remote_host_roles_from_os(profile, load=False)
        remote_host = roles.daemon_host or ""
        remote_user = os.getenv(f"VB_REMOTE_USER{suffix}", "").strip() or None
        jump_host = os.getenv(f"VB_JUMP_HOST{suffix}", "").strip() or None
        jump_user = os.getenv(f"VB_JUMP_USER{suffix}", "").strip() or None
        from virtuoso_bridge.virtuoso.basic.bridge import _default_remote_port
        try:
            remote_port = int(
                os.getenv(f"VB_REMOTE_PORT{suffix}", "").strip()
                or _default_remote_port(remote_user)
            )
        except (TypeError, ValueError):
            return False
        allow_remote = remote_bind_allowed(profile)
        if not _profile_identity_matches(
            saved,
            remote_host=remote_host,
            remote_user=remote_user,
            remote_port=remote_port,
            jump_host=jump_host,
            jump_user=jump_user,
            allow_remote_bind=allow_remote,
            host_roles={"gui_host": roles.gui_host, "deploy_host": roles.deploy_host,
                        "spectre_host": roles.spectre_host},
        ):
            return False
        local_port_raw = os.getenv(f"VB_LOCAL_PORT{suffix}", "").strip()
        try:
            local_port = (
                int(local_port_raw)
                if local_port_raw
                else int(saved.get("local_port"))
            )
            state_port = int(state.get("port"))
        except (TypeError, ValueError):
            return False
        expected_mode = "local" if _is_localhost(remote_host) else "remote"
        return (
            state.get("mode") == expected_mode
            and state.get("profile") == profile
            and local_port == state_port
        )

    @classmethod
    def staged_resources_match_current(
        cls,
        profile: str | None = None,
    ) -> bool:
        """Compare packaged resources/profile inputs with saved staged state.

        This check deliberately avoids opening CIW or restarting anything.  A
        missing legacy field is treated as unknown (and therefore compatible)
        so state files written by older bridge versions retain their fast-path
        behavior; newly written state files include ``profile_config`` for a
        stricter comparison.
        """
        profile = resolve_profile(profile)
        state = cls.read_state(profile)
        if not state:
            return False
        if not cls.staged_profile_config_matches_current(profile):
            return False
        daemon_name = str(state.get("daemon_filename") or "")
        if daemon_name:
            daemon_hash = None
            for major in (2, 3):
                try:
                    candidate = _find_ramic_bridge_daemon(major)
                except (FileNotFoundError, OSError):
                    continue
                if candidate.name == daemon_name:
                    daemon_hash = _sha256_bytes(
                        _canonical_resource_text(candidate).encode("utf-8")
                    )
                    break
            if daemon_hash is None:
                return False
            if state.get("deployed_daemon_sha256") not in {None, daemon_hash}:
                return False
        elif state.get("deployed_daemon_sha256"):
            # There is no safe way to identify which Python-major resource was
            # staged in a legacy state lacking ``daemon_filename``.
            return False
        try:
            il_hash = _sha256_bytes(
                _canonical_resource_text(_find_ramic_bridge_il()).encode("utf-8")
            )
        except (FileNotFoundError, OSError):
            return False
        if state.get("deployed_il_sha256") not in {None, il_hash}:
            return False

        return True

    @classmethod
    def deployment_status(
        cls,
        profile: str | None = None,
        *,
        timeout: float = 10.0,
    ) -> dict[str, Any]:
        """Compare local resources, staged files, and the running daemon."""
        profile = resolve_profile(profile)
        state = cls.read_state(profile) or {}
        source_variants: dict[str, str] = {}
        for major in (2, 3):
            daemon_path = _find_ramic_bridge_daemon(major)
            daemon_text = _canonical_resource_text(daemon_path)
            source_variants[daemon_path.name] = _sha256_bytes(daemon_text.encode("utf-8"))
        il_text = _canonical_resource_text(_find_ramic_bridge_il())
        il_sha256 = _sha256_bytes(il_text.encode("utf-8"))
        local_il_matches_deployed = state.get("deployed_il_sha256") == il_sha256
        selected_name = str(state.get("daemon_filename") or "")
        local_daemon_sha256 = source_variants.get(selected_name)
        running = cls.read_request_status(profile, timeout=timeout)
        received_at = time.monotonic()
        running_sha256 = (
            str(running.get("daemon_build_sha256") or "") if running else ""
        )
        deployed_sha256 = str(state.get("deployed_daemon_sha256") or "")
        deployed_path = str(state.get("deployed_daemon_path") or "")
        identity: dict[str, str] = {}
        identity_error: str | None = None
        identity_path = str(state.get("identity_path") or "")
        saved_roles = state.get("profile_config") or {}
        deploy_host = saved_roles.get("deploy_host") if isinstance(saved_roles, dict) else None
        identity_is_local = _is_localhost(deploy_host) if deploy_host else state.get("mode") == "local"
        try:
            if identity_path and identity_is_local:
                identity = _parse_daemon_identity(Path(identity_path).read_text(encoding="utf-8"))
            elif identity_path:
                identity_client = cls.from_env(
                    keep_remote_files=True, profile=profile, create_auth_token=False,
                )
                try:
                    identity = identity_client.read_daemon_identity(timeout=timeout)
                finally:
                    identity_client.close()
        except Exception as exc:  # noqa: BLE001
            identity_error = str(exc)
        running_identity_verified = bool(
            running
            and identity.get("identity_complete") == "1"
            and identity.get("epoch")
            and identity.get("epoch") == running.get("daemon_epoch")
            and identity.get("pid", "").isdigit()
            and identity.get("pid") == str(running.get("daemon_pid"))
            and identity.get("profile") == (profile or "")
            and re.fullmatch(r"[0-9a-f]{64}", identity.get("deployment_id", ""))
            and re.fullmatch(r"[0-9a-f]{64}", identity.get("il_sha256", ""))
        )
        daemon_matches_running = bool(deployed_sha256 and running_sha256 == deployed_sha256)
        deployed_matches_running = bool(
            daemon_matches_running and running_identity_verified
            and identity.get("deployment_id") == state.get("deployment_id")
            and identity.get("il_sha256") == state.get("deployed_il_sha256")
        )
        actual_deployed_sha256 = ""
        actual_digest_error: str | None = None
        if deployed_path:
            if state.get("mode") == "local":
                try:
                    actual_deployed_sha256 = _sha256_bytes(Path(deployed_path).read_bytes())
                except OSError as exc:
                    actual_digest_error = str(exc)
            else:
                client = cls.from_env(
                    keep_remote_files=True,
                    profile=profile,
                    create_auth_token=False,
                )
                try:
                    quoted = shlex.quote(deployed_path)
                    result = client._require_runner().run_command(
                        "if command -v sha256sum >/dev/null 2>&1; then "
                        f"sha256sum -- {quoted}; "
                        "elif command -v shasum >/dev/null 2>&1; then "
                        f"shasum -a 256 {quoted}; "
                        "elif command -v openssl >/dev/null 2>&1; then "
                        f"openssl dgst -sha256 {quoted}; "
                        "else exit 127; fi",
                        timeout=timeout,
                        retry_transport_errors=True,
                    )
                    match = re.search(
                        r"(?i)(?<![0-9a-f])([0-9a-f]{64})(?![0-9a-f])",
                        result.stdout,
                    )
                    if result.returncode == 0 and match:
                        actual_deployed_sha256 = match.group(1).lower()
                    else:
                        actual_digest_error = (
                            result.stderr.strip() or result.stdout.strip()
                            or "remote digest unavailable"
                        )
                except Exception as exc:  # noqa: BLE001
                    actual_digest_error = str(exc)
                finally:
                    client.close()
        since_read = time.monotonic() - received_at
        heartbeat_age_seconds = running.get("heartbeat_age_seconds") if running else None
        if heartbeat_age_seconds is not None:
            # Identity and digest probes may have taken time since the ledger read.
            heartbeat_age_seconds += since_read
        return {
            "schema_version": 1,
            "profile": profile,
            "deployment_id": state.get("deployment_id"),
            "setup_path": state.get("setup_path"),
            "compat_setup_path": state.get("compat_setup_path") or state.get("bootstrap_path"),
            "bootstrap_path": state.get("bootstrap_path") or state.get("compat_setup_path"),
            "previous_setup_path": state.get("previous_setup_path"),
            "daemon_filename": selected_name or None,
            "local_daemon_sha256": local_daemon_sha256,
            "local_daemon_variants": source_variants,
            "local_il_sha256": il_sha256,
            "local_il_matches_deployed": local_il_matches_deployed,
            "deployed_daemon_sha256": deployed_sha256 or None,
            "deployed_daemon_path": deployed_path or None,
            "actual_deployed_daemon_sha256": actual_deployed_sha256 or None,
            "actual_digest_error": actual_digest_error,
            "deployed_il_sha256": state.get("deployed_il_sha256"),
            "deployed_setup_sha256": state.get("deployed_setup_sha256"),
            "running_daemon_sha256": running_sha256 or None,
            "running_identity_verified": running_identity_verified,
            "running_identity_error": identity_error or (
                None if running_identity_verified else "loaded identity missing, incomplete, or mismatched"
            ),
            "running_deployment_id": identity.get("deployment_id") if running_identity_verified else None,
            "running_il_sha256": identity.get("il_sha256") if running_identity_verified else None,
            "deployed_daemon_matches_running": daemon_matches_running,
            "running_daemon_epoch": running.get("daemon_epoch") if running else None,
            "running_heartbeat_age_seconds": heartbeat_age_seconds,
            "running_protocol_versions": running.get("protocol_versions") if running else None,
            "running_capabilities": running.get("capabilities") if running else None,
            "local_matches_deployed": bool(
                local_daemon_sha256
                and deployed_sha256 == local_daemon_sha256
                and actual_deployed_sha256 == deployed_sha256
                and local_il_matches_deployed
            ),
            "deployed_matches_running": deployed_matches_running,
            "running_available": running is not None,
            "running_heartbeat_fresh": heartbeat_is_fresh(running, elapsed=since_read),
            "staged_update_pending": bool(
                state.get("deployed_daemon_sha256")
                and (not deployed_matches_running
                     or deployed_sha256 != local_daemon_sha256
                     or not local_il_matches_deployed)
            ),
        }

    @staticmethod
    def read_state(profile: str | None = None, *, target: Any = _CONFIGURED) -> dict[str, Any] | None:
        """Read the saved state of the tunnel to *target*.

        *target* defaults to the configuration loaded into the environment,
        so a tunnel another ``.env`` started for a different host is not
        mistaken for this one. ``None`` ignores the configured target;
        remote state must still record its destination port.
        """
        if daemon_auth.project_profile(profile):
            for sf in _legacy_state_files(profile):
                try:
                    payload = _strict_json_loads(sf.read_text(encoding="utf-8"))
                    return payload if isinstance(payload, dict) else None
                except (OSError, ValueError):
                    continue
            return None
        if target is _CONFIGURED:
            suffix = f"_{profile}" if profile else ""
            automatic = os.getenv(f"VB_AUTO_SESSIONS{suffix}", "0").strip() == "1"
            target = _read_selection(profile).get("target") if automatic else None
            if automatic and not target and os.getenv(f"VB_REMOTE_WORK_DIR{suffix}", "").strip():
                return None  # legacy state has no proof of the requested directory
            roles = remote_host_roles_from_os(profile, load=False)
            if (automatic and not target and roles.daemon_host and not _is_localhost(roles.daemon_host)
                    and not os.getenv(f"VB_REMOTE_PORT{suffix}", "").strip()):
                return None  # automatic mode needs a saved discovery selection
            target = target or _configured_target(profile)
        if target:
            candidates = [_state_file(profile, target)]
        else:
            # Without a configured target, a single saved tunnel is unambiguous.
            prefix = _state_file(profile).stem + "-"
            saved = [sf for sf in state_dir().glob(f"{prefix}*.json")]
            candidates = saved if len(saved) == 1 else []
        candidates += _legacy_state_files(profile)
        for sf in candidates:
            try:
                state = _validate_state(_read_private_json(sf, legacy_metadata=True))
            except (OSError, ValueError):
                continue
            if target and not _state_target_matches(state, target):
                continue
            if state.get("mode") == "remote" and not state.get("remote_port"):
                continue
            return state
        return None

    @classmethod
    def inspect_states(cls, profile: str | None = None) -> list[dict[str, Any]]:
        """Inspect retained local files without discovery, credentials or SSH."""
        paths = set(state_dir().glob("state*.json")) | set(_legacy_state_files(profile))
        paths.add(_selection_file(profile))
        results = []
        for path in sorted(paths):
            try:
                value = _read_private_json(path, legacy_metadata=not path.name.startswith("instance-"))
                if path.name.startswith("instance-"):
                    from virtuoso_bridge.instance_discovery import validate_record
                    record = validate_record(value.get("record"))
                    result = {"path": str(path), "selection_port": record["port"],
                              "target": value.get("target")}
                else:
                    value = _validate_state(value)
                    result = {"path": str(path), **{key: value.get(key) for key in (
                        "target", "profile", "port", "remote_port", "tunnel_pid")},
                        "birth_identity_saved": bool(value.get("tunnel_identity"))}
                results.append(result)
            except FileNotFoundError:
                continue
            except (OSError, ValueError, AttributeError) as exc:
                results.append({"path": str(path), "error": str(exc)})
        return results

    @classmethod
    def running_targets(cls) -> list[tuple[str | None, str]]:
        """(profile, target) of every live tunnel whose state names a target."""
        found = []
        for sf in sorted(state_dir().glob("state*.json")):
            try:
                state = _validate_state(_read_private_json(sf, legacy_metadata=True))
            except (OSError, ValueError):
                continue
            if isinstance(state, dict) and state.get("target") and cls._state_is_live(state):
                found.append((state.get("profile"), str(state["target"])))
        return found

    @classmethod
    def is_running(cls, profile: str | None = None) -> bool:
        """Check if a saved, managed tunnel is alive and reachable.

        For local mode, the state file existing is sufficient — the daemon
        may not be loaded in CIW yet, so we skip port checks.
        """
        return cls._state_is_live(cls.read_state(profile))

    @staticmethod
    def _state_is_live(state: dict[str, Any] | None) -> bool:
        if not state:
            return False
        if state.get("mode") == "local":
            return True
        if state.get("mode") != "remote":
            return False
        port = state.get("port")
        remote_port = state.get("remote_port")
        pid = state.get("tunnel_pid")
        if any(type(value) is not int for value in (port, remote_port, pid)) or pid <= 0:
            return False
        try:
            local_port = int(port)
        except (TypeError, ValueError):
            return False
        try:
            if not 1 <= int(remote_port) <= 65535:
                return False
        except (TypeError, ValueError):
            return False
        if state.get("target") and not _state_target_matches(state, state["target"]):
            return False
        if not 1 <= local_port <= 65535 or not _pid_is_alive(pid):
            return False
        saved_identity = state.get("tunnel_identity")
        if (not _saved_tunnel_pid_matches(pid, saved_identity, local_port=local_port, remote_port=remote_port)
                or not _owns_loopback_listener(pid, local_port)):
            return False
        return SSHRunner.can_reach_port(local_port)

    # -- file transfer (delegated to SSHRunner) -----------------------------

    def upload_file(
        self,
        local_path: Path,
        remote_path: str,
        timeout: int | None = None,
        *,
        retry_transport_errors: bool = False,
    ) -> CommandResult:
        runner = self._require_deployment_runner()
        return runner.upload(
            local_path,
            remote_path,
            timeout=timeout or self._timeout,
            retry_transport_errors=retry_transport_errors,
        )

    def download_file(self, remote_path: str, local_path: Path, timeout: int | None = None, recursive: bool = False) -> CommandResult:
        runner = self._require_deployment_runner()
        return runner.download(remote_path, local_path, recursive=recursive, timeout=timeout or self._timeout)

    def upload_text(
        self,
        text: str,
        remote_path: str,
        timeout: int | None = None,
        *,
        retry_transport_errors: bool = False,
        create_parent: bool = True,
        exclusive_create: bool = False,
    ) -> CommandResult:
        runner = self._require_deployment_runner()
        return runner.upload_text(
            text,
            remote_path,
            timeout=timeout or self._timeout,
            retry_transport_errors=retry_transport_errors,
            create_parent=create_parent,
            exclusive_create=exclusive_create,
        )

    def run_command(
        self,
        cmd: str,
        timeout: int | None = None,
        *,
        operation_class: str = "unknown",
        retry_transport_errors: bool | None = None,
    ) -> CommandResult:
        runner = self._require_deployment_runner()
        if operation_class not in {"unknown", "read_only", "mutating"}:
            raise ValueError("operation_class must be unknown, read_only, or mutating")
        if retry_transport_errors is None:
            retry_transport_errors = operation_class == "read_only"
        return runner.run_command(
            cmd,
            timeout=timeout or self._timeout,
            retry_transport_errors=retry_transport_errors,
        )


    @property
    def daemon_token(self) -> str | None:
        return self._daemon_token

    def _token_unavailable(self, message: str) -> None:
        """Fail loudly about an unusable bridge token unless the explicit
        insecure-legacy opt-in (``VB_ALLOW_UNAUTHENTICATED_DAEMON=1``) is set."""
        if daemon_auth.allow_unauthenticated():
            logger.warning(
                "%s Continuing without a token (explicit %s=1 opt-in).",
                message, daemon_auth.UNAUTH_OPTIN_ENV,
            )
            return
        raise daemon_auth.DaemonTokenError(
            f"{message} The bridge refuses to run without token "
            f"authentication by default; fix token provisioning, or set "
            f"{daemon_auth.UNAUTH_OPTIN_ENV}=1 to explicitly accept "
            f"unauthenticated legacy mode."
        )

    def ensure_daemon_token(self, timeout: float | None = None) -> str | None:
        """Fetch (or create over SSH) the bridge daemon auth token.

        The token lives in ``~/.virtuoso-bridge/bridge_token`` (atomic 0600
        file under a 0700 directory) on the daemon's machine and only ever
        travels over this authenticated SSH channel — it is the shared secret
        that lets clients and their own user's daemon recognize each other
        (see :mod:`virtuoso_bridge.daemon_auth`).  Provisioning failures are
        fatal by default (:class:`daemon_auth.DaemonTokenError`); they degrade
        to returning None only under the explicit
        ``VB_ALLOW_UNAUTHENTICATED_DAEMON=1`` opt-in.
        """
        if _profile_signing_enabled(self._profile):
            self._daemon_token = _read_profile_signing_token(
                self, self._profile, timeout=self._timeout if timeout is None else timeout,
            )
            return self._daemon_token
        if self._daemon_token and daemon_auth.is_valid_token(self._daemon_token):
            return self._daemon_token
        if self._ssh_runner is None:
            self._daemon_token = daemon_auth.local_token_or_raise()
            return self._daemon_token
        # A cached copy saves the SSH round trip; a client whose handshake
        # rejects it calls refresh_daemon_token().
        cache = self.remote_cache_path()
        cached = daemon_auth.read_remote_cache(cache).get("token") if cache else None
        if isinstance(cached, str) and daemon_auth.is_valid_token(cached):
            self._daemon_token = cached.lower()
            self._daemon_token_from_cache = True
            return self._daemon_token

        runner = self._ssh_runner
        budget = _TimeoutBudget.start(timeout, self._timeout)
        def run_command(command):
            return runner.run_command(command, timeout=budget.remaining("daemon-token"))
        def upload_text(text, path):
            return runner.upload_text(text, path, timeout=budget.remaining("daemon-token-upload"))
        try:
            result = run_command(
                "cat ~/.virtuoso-bridge/bridge_token 2>/dev/null"
            )
            existing = (result.stdout or "").strip()
            if result.returncode == 0 and daemon_auth.is_valid_token(existing):
                return self._adopt_fetched_token(existing.lower())
            # Provision a fresh token through the SSH channel.  Stage a
            # complete 0600 file, then hard-link it into place only if the
            # target is still absent.  Every concurrent starter reads back
            # and adopts the winner instead of overwriting it with mv -f.
            token = daemon_auth.generate_token()
            home = (
                run_command('printf %s "$HOME"').stdout or ""
            ).strip()
            if not home:
                self._token_unavailable("Cannot resolve remote $HOME for bridge token")
                return None
            token_dir = f"{home}/.virtuoso-bridge"
            token_path = f"{token_dir}/bridge_token"
            mkdir = run_command(
                f"mkdir -p {shlex.quote(token_dir)} && chmod 700 {shlex.quote(token_dir)}"
            )
            if mkdir.returncode != 0:
                self._token_unavailable(
                    f"Cannot create {token_dir} for bridge token: "
                    f"{mkdir.stderr.strip()}"
                )
                return None
            tmp_path = (
                f"{token_path}.tmp.{os.getpid()}."
                f"{daemon_auth.generate_token()[:16]}"
            )
            upload = upload_text(token + "\n", tmp_path)
            if upload.returncode != 0:
                self._token_unavailable(
                    f"Cannot upload bridge token: {upload.stderr.strip()}"
                )
                return None
            tmp_q = shlex.quote(tmp_path)
            token_q = shlex.quote(token_path)
            finalize = run_command(
                f"chmod 600 {tmp_q} && "
                f"(ln {tmp_q} {token_q} 2>/dev/null || test -r {token_q}) && "
                f"rm -f {tmp_q} && chmod 600 {token_q} && cat {token_q}"
            )
            disk_token = (finalize.stdout or "").strip()
            if finalize.returncode != 0 or not daemon_auth.is_valid_token(disk_token):
                run_command(f"rm -f {tmp_q}")
                detail = finalize.stderr.strip() or "installed token is unreadable or invalid"
                self._token_unavailable(
                    f"Cannot finalize bridge token at {token_path}: "
                    f"{detail}"
                )
                return None
            self._daemon_token = disk_token.lower()
            logger.info("Provisioned bridge daemon token at %s", token_path)
            return self._daemon_token
        except daemon_auth.DaemonTokenError:
            raise
        except Exception as exc:
            self._token_unavailable(f"Bridge token provisioning failed: {exc}")
            return None

    def _deconflict_remote_port(self, runner: SSHRunner, *, _budget: _TimeoutBudget | None = None) -> bool:
        """Shift ``self._port`` off any port held by another user's process.

        The daemon port is a host-global, first-come-first-served resource:
        whoever binds it first owns it, and the SSH tunnel lands on their
        Virtuoso no matter who we logged in as.  When the configured port is
        held by a foreign listener, walk upward for a port that is free or
        held by one of this user's own bridge daemons.  The chosen port is
        written back to the .env so the mapping is stable.

        Probe failures never block startup (the identity guard in
        daemon_guard is the hard stop); returns True when the port changed.
        """
        port = self._port
        for _ in range(40):
            try:
                result = runner.run_command(_remote_port_occupancy_cmd(port), timeout=_budget.remaining("remote-port-probe") if _budget else self._timeout)
            except Exception as exc:
                logger.warning("Remote port occupancy probe failed; keeping port %d: %s", port, exc)
                return False
            stdout = (result.stdout or "").strip()
            verdict = stdout.splitlines()[-1].strip() if stdout else ""
            if verdict not in ("FREE", "OWN", "FOREIGN"):
                logger.warning(
                    "Remote port occupancy probe returned %r; keeping port %d", verdict, port
                )
                return False
            if verdict != "FOREIGN":
                break
            logger.info("Remote port %d held by another user; probing %d", port, port + 1)
            port += 1
        else:
            logger.warning(
                "No foreign-free remote port found probing %d-%d; keeping %d",
                self._port, port, self._port,
            )
            return False
        if port == self._port:
            return False
        old_port = self._port
        self._port = port
        print(
            f"[port] remote port {old_port} in use by another user, "
            f"auto-switched to {port}",
            flush=True,
        )
        _update_env_file(_profiled_env_key("VB_REMOTE_PORT", self._profile), str(port))
        return True


def _remote_port_occupancy_cmd(port: int) -> str:
    """POSIX-sh one-liner classifying who holds *port* on the remote host.

    Returns FREE (nothing listening), OWN (a bridge daemon of the current
    SSH user, including versioned resources and trailing ledger arguments), or FOREIGN (something else,
    typically another user's Virtuoso bridge daemon).  ``ss`` is probed
    first, ``netstat`` is the fallback; when neither exists the command
    prints FREE and the caller keeps the default port.
    """
    return (
        f"if (ss -tln 2>/dev/null || netstat -tln 2>/dev/null) "
        f"| awk '{{print $4}}' | grep -E ':{port}$' >/dev/null 2>&1; then "
        f"if pgrep -u \"$(id -un 2>/dev/null)\" -f "
        f"'ramic_bridge_daemon_(3|27)(\\.[0-9a-f]{{64}})?\\.py[[:space:]]+[^[:space:]]+[[:space:]]+{port}([[:space:]]|$)' >/dev/null 2>&1; then "
        f"echo OWN; else echo FOREIGN; fi; else echo FREE; fi"
    )
