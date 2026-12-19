#!/usr/bin/env python2.7
"""RAMIC Bridge Daemon - Virtuoso Skill Bridge Service (Python 2.7 Version)"""

import sys
import socket
import os
import json
import threading
import time
import errno
import hashlib
import hmac as _hmac
import binascii
import tempfile
import traceback

import io
import stat
try:
    import Queue as _queue
except ImportError:
    import queue as _queue

try:
    _text_type = unicode
except NameError:
    _text_type = str


import uuid
import hmac
import struct

try:
    from ramic_owner import OwnerProcess, start_pipe_monitor
except ImportError:
    from virtuoso_bridge.virtuoso.basic.resources.ramic_owner import OwnerProcess, start_pipe_monitor

try:
    from ramic_request_recovery import (
        DeferredFiles,
        ExecutionUncertain,
        FrameTooLarge,
        REPLY_TAG_PREFIX,
        RecoverableRequestManager,
        RequestNotStarted,
        frame_tag,
        new_reply_tag,
        read_response_frame,
        resynchronize,
        strip_reply_tag,
        valid_request_id,
    )
except ImportError:
    from virtuoso_bridge.virtuoso.basic.resources.ramic_request_recovery import (
        DeferredFiles,
        ExecutionUncertain,
        FrameTooLarge,
        REPLY_TAG_PREFIX,
        RecoverableRequestManager,
        RequestNotStarted,
        frame_tag,
        new_reply_tag,
        read_response_frame,
        resynchronize,
        strip_reply_tag,
        valid_request_id,
    )

# ---------------------------------------------------------------------------
# Bridge token authentication (wire protocol v1, see ramic_bridge_daemon_3.py
# and virtuoso_bridge.daemon_auth).
#
# NOTE: this file is parsed by Python 2.7, whose default source encoding is
# ASCII -- keep every byte of this file ASCII-only (no em-dashes, no unicode
# punctuation) or the daemon dies with SyntaxError before it can serve.
#
# Requests need HMAC(token, canonical frame of the COMPLETE request: proto,
# nonce, timeout, skill); responses carry HMAC(token, frame(nonce, marker,
# body)); request nonces are single-use (server-side replay protection); the
# "op=hello" handshake returns signed capabilities without executing SKILL.
# An unusable token file is FATAL unless RB_ALLOW_UNAUTHENTICATED=1 is
# explicitly set.
# ---------------------------------------------------------------------------
TOKEN_PATH_ENV = "RB_TOKEN_PATH"
ALLOW_UNAUTH_ENV = "RB_ALLOW_UNAUTHENTICATED"
_PROTO = 1
_REQ_DOMAIN = "vb1-request"
_RESP_DOMAIN = "vb1-response"
_HELLO_DOMAIN = "vb1-hello"
_RECOVERABLE_DOMAIN = "vb1-recoverable"
_HEX_DIGITS = set("0123456789abcdefABCDEF")
_TRUTHY = ("1", "true", "yes", "on")
_CONNECTION_TIMEOUT = 5.0
_RESPONSE_WRITE_TIMEOUT = 5.0
_MAX_CONNECTIONS = 8
_LISTEN_BACKLOG = 64
_BUSY_REJECT_TIMEOUT = 0.5
_MAX_BUSY_REJECTORS = 32
_BUSY_LIMIT_REPLY = "\x15BusyError: daemon connection limit reached"
_TRANSIENT_ACCEPT_ERRNOS = frozenset(
    err for err in (
        getattr(errno, "EINTR", None),
        getattr(errno, "ECONNABORTED", None),
        getattr(errno, "ECONNRESET", None),
        getattr(errno, "EAGAIN", None),
        getattr(errno, "EWOULDBLOCK", None),
        getattr(errno, "EPROTO", None),
    ) if err is not None
)
_RESOURCE_ACCEPT_ERRNOS = frozenset(
    err for err in (
        getattr(errno, "EMFILE", None),
        getattr(errno, "ENFILE", None),
    ) if err is not None
)
_ACCEPT_STOP = object()


def _frame(parts):
    """Length-prefixed canonical byte frame (mirrors daemon_auth.py)."""
    out = []
    for part in parts:
        if isinstance(part, unicode):
            part = part.encode("utf-8")
        elif not isinstance(part, str):
            part = str(part)  # bytearray (e.g. response body) -> bytes
        out.append(str(len(part)) + ":")
        out.append(part)
    return "".join(out)


def _mac_hex(*parts):
    return _hmac.new(
        BRIDGE_TOKEN, _frame(parts), hashlib.sha256
    ).hexdigest()


try:
    _compare_digest = _hmac.compare_digest  # python2.7.7+
except AttributeError:  # python2.7.0 - 2.7.6: constant-time fallback
    def _compare_digest(a, b):
        if len(a) != len(b):
            return False
        diff = 0
        for x, y in zip(bytearray(a), bytearray(b)):
            diff |= x ^ y
        return diff == 0


def _is_hex_token(text, min_len, max_len):
    return (
        isinstance(text, basestring)
        and min_len <= len(text) <= max_len
        and all(c in _HEX_DIGITS for c in text)
    )


def _opted_out_of_auth():
    return os.environ.get(ALLOW_UNAUTH_ENV, "").strip().lower() in _TRUTHY


def _harden_perms(path, dir_mode=None, file_mode=None):
    try:
        if dir_mode is not None:
            os.chmod(path, dir_mode)
        elif file_mode is not None:
            os.chmod(path, file_mode)
    except (OSError, IOError):
        pass


def _token_file_path():
    override = os.environ.get(TOKEN_PATH_ENV, "").strip()
    if override:
        return override
    return os.path.join(os.path.expanduser("~"), ".virtuoso-bridge", "bridge_token")


def _load_or_create_token():
    """Read the token file, provisioning it atomically (0600, dir 0700).

    Unusable token files are FATAL unless RB_ALLOW_UNAUTHENTICATED=1 was
    explicitly set.
    """
    path = _token_file_path()
    try:
        with open(path, "r") as handle:
            token = handle.read().strip()
        if len(token) >= 32 and all(c in "0123456789abcdefABCDEF" for c in token):
            _harden_perms(os.path.dirname(path) or ".", dir_mode=0o700)
            _harden_perms(path, file_mode=0o600)
            return token.lower()
    except (OSError, IOError):
        pass
    token = binascii.hexlify(os.urandom(32))
    try:
        parent = os.path.dirname(path) or "."
        if not os.path.isdir(parent):
            try:
                os.makedirs(parent)
            except OSError as exc:
                if getattr(exc, "errno", None) != errno.EEXIST \
                        or not os.path.isdir(parent):
                    raise
        _harden_perms(parent, dir_mode=0o700)
        fd, tmp_path = tempfile.mkstemp(dir=parent, prefix=".bridge_token.", suffix=".tmp")
        try:
            os.fchmod(fd, 0o600)
        except (OSError, IOError, AttributeError):
            pass
        with os.fdopen(fd, "wb") as handle:
            handle.write(token + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        try:
            os.link(tmp_path, path)  # create-if-absent: under a first-time
            created = True           # creation race the winner's complete
        except OSError as exc:       # file is always the one on disk
            if getattr(exc, "errno", None) == errno.EEXIST:
                created = False
            else:
                raise
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        _harden_perms(path, file_mode=0o600)
        # Adopt the on-disk token so all racers converge on one secret.
        try:
            with open(path, "r") as handle:
                disk = handle.read().strip()
            if len(disk) >= 32 and all(c in "0123456789abcdefABCDEF" for c in disk):
                return disk.lower()
        except (OSError, IOError):
            pass
        if not created:
            raise OSError("lost token creation race and winner's file unreadable")
    except (OSError, IOError) as exc:
        if _opted_out_of_auth():
            sys.stderr.write(
                "[RB-auth] WARNING: cannot read or create token file {0} "
                "({1}); daemon runs UNAUTHENTICATED (explicit opt-in)\n".format(path, exc)
            )
            return None
        sys.stderr.write(
            "[RB-auth] FATAL: cannot read or create token file {0} ({1}).\n"
            "[RB-auth] Refusing to serve unauthenticated SKILL; set {2}=1 to "
            "explicitly opt into insecure legacy mode.\n".format(path, exc, ALLOW_UNAUTH_ENV)
        )
        sys.exit(1)
    return token


_PROJECT_PORTS = {
    "centos7_v231_tsmc28": 65310, "centos7_v231_smic12nm": 65320,
    "rhel9_v261_tsmc28": 65330, "rhel9_v261_tsmc65": 65340,
    "rhel9_v261_smic12nm": 65350, "rhel9_v261_umc180": 65360,
}


def _project_key():
    profile = os.environ.get("VIRTUOSO_BRIDGE_PROFILE", "")
    root = "/home/userone/.virtuoso-bridge"
    private = os.path.join(root, PROFILE)
    work = os.path.join(private, "deployment")
    key = os.path.join(private, "bridge_token")
    if (profile != PROFILE or _PROJECT_PORTS.get(PROFILE) != PORT or HOST != "127.0.0.1"
            or _opted_out_of_auth() or os.getenv("RB_PROFILE") != PROFILE
            or os.environ.get(TOKEN_PATH_ENV) != key
            or AUTH_TOKEN_FILE != os.path.join(work, "auth.token")
            or REQUEST_STATE_FILE != os.path.join(work, "request-status.json")):
        raise SystemExit("Invalid project signing configuration")
    for path in (root, private, work, key, AUTH_TOKEN_FILE):
        info = os.lstat(path)
        directory = path in (root, private, work)
        if (info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != (0o700 if directory else 0o600)
                or (not stat.S_ISDIR(info.st_mode) if directory else
                    not stat.S_ISREG(info.st_mode) or info.st_nlink != 1)):
            raise SystemExit("Unsafe private project file")
    with open(key, "r") as handle:
        token = handle.read().rstrip("\n")
    if not _is_hex_token(token, 64, 64):
        raise SystemExit("Invalid project signing key")
    return token.lower()



# Server-side replay protection: nonce -> expiry.  Requests are served
# serially (single accept loop), so a plain dict is safe.
_NONCE_MARK = {}
_NONCE_LOCK = threading.Lock()


def _nonce_cache_max():
    raw = os.environ.get("RB_NONCE_CACHE_MAX", "4096")
    try:
        limit = int(raw)
    except ValueError:
        limit = 0
    if limit <= 0:
        raise ValueError("RB_NONCE_CACHE_MAX must be a positive integer")
    return limit


_NONCE_MARK_MAX = _nonce_cache_max()


def _consume_nonce(nonce, ttl_seconds):
    """Mark *nonce* as used.  Returns "ok", "replay", or "full".

    Fail-closed at capacity: when the cache is full even after expiring old
    entries, NEW requests are rejected ("full") -- live entries are never
    dropped, so no replay window can be opened by memory pressure.
    """
    now = time.time()
    expiry = _NONCE_MARK.get(nonce)
    if expiry is not None and expiry > now:
        return "replay"
    if len(_NONCE_MARK) >= _NONCE_MARK_MAX:
        for key in [k for k, v in _NONCE_MARK.items() if v <= now]:
            del _NONCE_MARK[key]
        if len(_NONCE_MARK) >= _NONCE_MARK_MAX:
            return "full"
    _NONCE_MARK[nonce] = now + max(900.0, 2.0 * float(ttl_seconds or 0) + 60.0)
    return "ok"


def _auth_error(request_data, kind, consume_nonce=True):
    """Return an error string for unauthenticated/invalid requests, else None.

    *kind* selects the MAC domain: "hello" (capability handshake) or "req"
    (regular SKILL execution).  The MAC covers the complete request for its
    kind, so no field can be tampered with in flight.
    """
    if kind == "req" and _INSTANCE_LEASE is not None and (
            not BRIDGE_TOKEN or request_data.get("protocol_version") != 3
            or not request_data.get("frame_mac") or "auth_token" in request_data
            or request_data.get("daemon_instance") != _RECOVERY.instance_id):
        return "AuthError: registered daemon requires instance-bound execution; update the client"
    if not BRIDGE_TOKEN:
        if kind in ("recoverable", "bound"):
            return "AuthError: recoverable requests require bridge token authentication"
        return None
    nonce = request_data.get("nonce")
    mac = request_data.get("mac")
    if not nonce or not mac:
        return (
            "AuthError: bridge token required - this daemon rejects "
            "unauthenticated SKILL (client too old, or unauthorized)"
        )
    nonce = str(nonce)
    if not _is_hex_token(nonce, 16, 128):
        return "AuthError: invalid nonce"
    try:
        proto = int(request_data.get("proto") or 0)
    except (TypeError, ValueError):
        return "AuthError: invalid protocol field"
    if kind == "hello":
        expected = _mac_hex(_HELLO_DOMAIN, str(proto), nonce)
        ttl = 300.0
    elif kind == "recoverable":
        op = request_data.get("op")
        request_id = request_data.get("request_id")
        daemon_instance = request_data.get("daemon_instance")
        if op not in ("submit", "receipt"):
            return "AuthError: invalid recoverable operation"
        if not isinstance(request_id, basestring):
            return "AuthError: invalid request_id field"
        if not isinstance(daemon_instance, basestring):
            return "AuthError: invalid daemon_instance field"
        skill = request_data.get("skill", "")
        if op == "receipt":
            if skill not in (None, ""):
                return "AuthError: receipt skill field must be empty"
            skill = ""
        elif not isinstance(skill, basestring):
            return "AuthError: invalid skill field"
        expected = _mac_hex(
            _RECOVERABLE_DOMAIN,
            str(proto),
            nonce,
            op,
            request_id,
            daemon_instance,
            skill,
        )
        ttl = 300.0
    else:
        try:
            timeout = float(request_data.get("timeout"))
        except (TypeError, ValueError):
            return "AuthError: invalid timeout field"
        skill = request_data.get("skill")
        if not isinstance(skill, basestring):
            return "AuthError: invalid skill field"
        if kind == "bound":
            instance = request_data.get("daemon_instance")
            if not isinstance(instance, basestring) or not _is_hex_token(instance, 32, 32):
                return "AuthError: invalid daemon_instance field"
            expected = _mac_hex(
                "vb1-execute", str(proto), nonce, instance, "%.6f" % timeout, skill
            )
        else:
            expected = _mac_hex(
                _REQ_DOMAIN, str(proto), nonce, "%.6f" % timeout, skill
            )
        if request_data.get("protocol_version") == 3 or "frame_mac" in request_data:
            if kind == "bound":
                return "AuthError: incompatible execution domains"
            canonical = json.dumps(
                dict((key, value) for key, value in request_data.items()
                     if key not in ("mac", "frame_mac", "auth_token")),
                sort_keys=True, separators=(",", ":"), ensure_ascii=True,
            )
            expected = _mac_hex("vb3-request", canonical)
            if ((_INSTANCE_LEASE or "daemon_instance" in request_data)
                    and request_data.get("daemon_instance") != _RECOVERY.instance_id):
                return "AuthError: daemon_instance mismatch; request was not executed"
        ttl = timeout
    if not _compare_digest(expected, str(mac).lower()):
        return (
            "AuthError: bridge token mismatch - the daemon on this port "
            "belongs to a different user (or the token was rotated); verify "
            "the intended account and endpoint before changing credentials or restarting"
        )
    if kind == "bound" and request_data["daemon_instance"] != _RECOVERY.instance_id:
        return "AuthError: daemon_instance mismatch; request was not executed"
    if consume_nonce:
        with _NONCE_LOCK:
            verdict = _consume_nonce(nonce, ttl)
        if verdict == "replay":
            return (
                "AuthError: replayed request nonce - rejected by server-side "
                "replay protection"
            )
        if verdict == "full":
            return (
                "AuthError: nonce cache at capacity - request rejected "
                "(fail-closed; retry shortly)"
            )
    if proto != _PROTO:
        return "AuthError: protocol version mismatch (daemon speaks v1)"
    return None


def _capabilities_body():
    """Side-effect-free handshake payload describing this daemon."""
    return json.dumps(
        {
            "proto": _PROTO,
            "auth": "on" if BRIDGE_TOKEN else "off",
            "daemon": "ramic-bridge",
            "build": "instance-discovery-3",
            "virtuoso_pid": virtuoso_pid,
            "profile": PROFILE if PROJECT else None,
            "bridge_protocol_versions": list(PROTOCOL_VERSIONS),
            "instance_record": _INSTANCE_LEASE.metadata if _INSTANCE_LEASE else None,
            "recoverable_requests": 1 if BRIDGE_TOKEN and not PROJECT else 0,
            "instance_bound_requests": 1 if BRIDGE_TOKEN else 0,
            "reply_tags": 1 if _REPLY_TAGS else 0,
            "daemon_instance": _RECOVERY.instance_id,
            "server_time_ms": int(time.time() * 1000),
            "lane": _RECOVERY.lane_state(),
        }
    )


# Counters surfaced to the SKILL monitor via stderr [RB-stat] lines.
# Throttled to ~1 Hz so heavy traffic doesn't flood stderr.
_RB_START_T = time.time()
_RB_CALLS = 0
_RB_ERRORS = 0
_RB_LAST_STAT_T = 0.0


def _emit_stat(force=False):
    global _RB_LAST_STAT_T
    now = time.time()
    if not force and now - _RB_LAST_STAT_T < 1.0:
        return
    _RB_LAST_STAT_T = now
    try:
        sys.stderr.write(
            "[RB-stat] count={0} errors={1} uptime={2}\n".format(
                _RB_CALLS, _RB_ERRORS, int(now - _RB_START_T)
            )
        )
        sys.stderr.flush()
    except Exception:
        pass


try:
    import fcntl as _fcntl
except ImportError:
    _fcntl = None

_fcntl_fn = getattr(_fcntl, "fcntl", None)
_f_getfl = getattr(_fcntl, "F_GETFL", 3)
_f_setfl = getattr(_fcntl, "F_SETFL", 4)
_o_nonblock = int(getattr(os, "O_NONBLOCK", 0))


def _fcntl_or_die(*args):
    if _fcntl_fn is None:
        raise RuntimeError("fcntl is unavailable on this platform")
    return _fcntl_fn(*args)

# Python 2.7 compatibility: try to import psutil, fallback to manual PID detection
psutil = None
try:
    import psutil as _psutil
    psutil = _psutil
    PSUTIL_AVAILABLE = True
except ImportError:
    PSUTIL_AVAILABLE = False

# Command line arguments for host and port
HOST = sys.argv[1]
PORT = int(sys.argv[2])
AUTH_TOKEN_FILE = sys.argv[3] if len(sys.argv) > 3 else ""
REQUEST_STATE_FILE = sys.argv[4] if len(sys.argv) > 4 else ""
PROFILE = sys.argv[5] if len(sys.argv) > 5 else ""


def _read_secret(path):
    if not path:
        return ""
    try:
        with io.open(path, "r", encoding="utf-8") as handle:
            return handle.read().strip()
    except (IOError, OSError):
        return ""


PROJECT = any(name.strip().lower() in _PROJECT_PORTS for name in
              (PROFILE, os.getenv("VIRTUOSO_BRIDGE_PROFILE", ""), os.getenv("RB_PROFILE", "")))
BRIDGE_TOKEN = _project_key() if PROJECT else _load_or_create_token()


AUTH_TOKEN = _read_secret(AUTH_TOKEN_FILE)
DAEMON_EPOCH = uuid.uuid4().hex
DAEMON_STARTED_AT_EPOCH = time.time()


def _compute_daemon_build_sha256():
    try:
        with io.open(__file__, "rb") as handle:
            return hashlib.sha256(handle.read()).hexdigest()
    except (IOError, OSError):
        return ""


DAEMON_BUILD_SHA256 = _compute_daemon_build_sha256()
PROTOCOL_VERSIONS = (2, 3)
DAEMON_CAPABILITIES = (
    "auth-token-v1",
    "hmac-sha256-v1",
    "nonce-replay-v1",
    "authenticated-hello-v1",
    "bounded-queue-v1",
    "queue-deadline-v1",
    "daemon-heartbeat-v1",
    "exclusive-admission-v1",
    "late-completion-witness-v1",
    "operation-class-v1",
    "protocol-v3-frame-v1",
    "request-idempotency-v1",
    "request-ledger-v1",
    "terminal-proof-v1",
    "timeout-drain-v1",
)
_V3_MAGIC = b"VBR3\x00"
_V3_FOOTER = b"\x1eVBR3-END\x1e"


def _build_v3_frame(
    request_id,
    status,
    marker,
    payload,
    request_digest_sha256=None,
    **metadata
):
    if not isinstance(payload, bytes):
        payload = _text_type(payload).encode("utf-8")
    header = {
        "protocol_version": 3,
        "request_id": request_id,
        "status": status,
        "marker": marker,
        "payload_length": len(payload),
        "payload_sha256": hashlib.sha256(payload).hexdigest(),
        "daemon_epoch": DAEMON_EPOCH,
        "daemon_build_sha256": DAEMON_BUILD_SHA256 or None,
        "supported_protocol_versions": list(PROTOCOL_VERSIONS),
        "capabilities": list(DAEMON_CAPABILITIES),
        "request_digest_sha256": request_digest_sha256,
    }
    header.update(metadata)
    header_bytes = json.dumps(
        header, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return (
        _V3_MAGIC
        + struct.pack(">I", len(header_bytes))
        + header_bytes
        + payload
        + _V3_FOOTER
    )


def _format_client_response(
    protocol_version,
    request_id,
    status,
    marker,
    payload,
    request_digest_sha256=None,
    **metadata
):
    if protocol_version == 3:
        return _build_v3_frame(
            request_id,
            status,
            marker,
            payload,
            request_digest_sha256=request_digest_sha256,
            **metadata
        )
    marker_byte = b"\x02" if marker == "STX" else b"\x15"
    if not isinstance(payload, bytes):
        payload = _text_type(payload).encode("utf-8")
    return marker_byte + payload


_REQUESTS = {}
_REQUEST_ORDER = []
_RESPONSE_CACHE = {}
_STATE_LOCK = threading.RLock()
_ACTIVE_REQUEST_ID = None
_MAX_REQUESTS = 64
_RESPONSE_CACHE_BYTES = 0
_HEARTBEAT_AT_EPOCH = DAEMON_STARTED_AT_EPOCH
_REJECTED_BUSY_COUNT = 0
_RETIRE_EVENT = threading.Event()


def _bounded_env_number(name, default, minimum, maximum, as_float=False):
    try:
        value = float(os.environ.get(name, default))
    except (TypeError, ValueError):
        value = float(default)
    value = min(float(maximum), max(float(minimum), value))
    return value if as_float else int(value)


_MAX_REQUEST_BYTES = _bounded_env_number(
    "VB_MAX_REQUEST_BYTES", 4 * 1024 * 1024, 1024, 64 * 1024 * 1024
)
_MAX_RESPONSE_BYTES = _bounded_env_number(
    "VB_MAX_RESPONSE_BYTES", 16 * 1024 * 1024, 1024, 128 * 1024 * 1024
)
_MAX_RESPONSE_CACHE_BYTES = _bounded_env_number(
    "VB_MAX_RESPONSE_CACHE_BYTES", 32 * 1024 * 1024, 1024, 256 * 1024 * 1024
)
_REQUEST_READ_TIMEOUT_SECONDS = _bounded_env_number(
    "VB_REQUEST_READ_TIMEOUT", 5, 1, 300, as_float=True
)
_CLIENT_WRITE_TIMEOUT_SECONDS = _bounded_env_number(
    "VB_CLIENT_WRITE_TIMEOUT", 5, 1, 300, as_float=True
)
_RESPONSE_DRAIN_WARNING_SECONDS = _bounded_env_number(
    "VB_RESPONSE_DRAIN_GRACE", 120, 1, 3600, as_float=True
)
# Kept as an alias for callers/tests that used the old internal name.  The
# value is now only the late-wait warning threshold; it never retires the
# daemon or discards the response stream.
_RESPONSE_DRAIN_GRACE_SECONDS = _RESPONSE_DRAIN_WARNING_SECONDS
_MAX_EXECUTION_TIMEOUT_SECONDS = _bounded_env_number(
    "VB_MAX_EXECUTION_TIMEOUT", 86400, 1, 86400, as_float=True
)
_QUEUE_CAPACITY = _bounded_env_number("VB_QUEUE_DEPTH", 4, 1, 64)
_REQUEST_QUEUE = _queue.Queue(maxsize=_QUEUE_CAPACITY)
_EXCLUSIVE_REQUEST_ID = None
_EXCLUSIVE_REQUEST_GENERATION = None
_monotonic = getattr(time, "monotonic", time.time)
_ACTIVE_STATES = ("running", "timed_out_pending", "late_waiting_operator")
_RECOVER_AS_ORPHANED_STATES = (
    "queued", "running", "timed_out_pending", "late_waiting_operator"
)
_TERMINAL_STATES = (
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
)
_EXCLUSIVE_RELEASE_STATES = (
    "expired_before_dispatch",
    "succeeded", "failed", "succeeded_after_timeout", "failed_after_timeout"
)

try:
    _string_types = (basestring,)
except NameError:
    _string_types = (str,)


class RequestProtocolError(Exception):
    pass


class ResponseDrainTimeout(Exception):
    pass

class ResponseStreamClosed(Exception):
    pass


def _load_request_history():
    if not REQUEST_STATE_FILE:
        return
    try:
        with io.open(REQUEST_STATE_FILE, "r", encoding="utf-8") as handle:
            payload = json.load(handle)
    except (IOError, OSError, ValueError):
        return
    for entry in payload.get("requests", [])[-_MAX_REQUESTS:]:
        request_id = str(entry.get("request_id") or "")
        if not request_id:
            continue
        restored = dict(entry)
        restored["restored_from_daemon_epoch"] = payload.get("daemon_epoch")
        if restored.get("state") in _RECOVER_AS_ORPHANED_STATES:
            restored["state"] = "orphaned_unknown_after_daemon_restart"
        _REQUESTS[request_id] = restored
        _REQUEST_ORDER.append(request_id)


_load_request_history()


def _safe_token_equal(left, right):
    try:
        return hmac.compare_digest(str(left), str(right))
    except (AttributeError, TypeError):
        left = str(left)
        right = str(right)
        if len(left) != len(right):
            return False
        result = 0
        for a, b in zip(bytearray(left.encode("utf-8")), bytearray(right.encode("utf-8"))):
            result |= a ^ b
        return result == 0


def _write_request_state():
    if not REQUEST_STATE_FILE:
        return
    payload = {
        "schema_version": 1,
        "protocol_version": 2,
        "protocol_versions": list(PROTOCOL_VERSIONS),
        "daemon_epoch": DAEMON_EPOCH,
        "daemon_build_sha256": DAEMON_BUILD_SHA256 or None,
        "capabilities": list(DAEMON_CAPABILITIES),
        "late_waiting_request_id": (
            _ACTIVE_REQUEST_ID
            if _ACTIVE_REQUEST_ID in _REQUESTS and _REQUESTS[_ACTIVE_REQUEST_ID].get("state") == "late_waiting_operator"
            else None
        ),
        "daemon_started_at_epoch": DAEMON_STARTED_AT_EPOCH,
        "python_major": sys.version_info[0],
        "daemon_pid": os.getpid(),
        "bind_host": HOST,
        "port": PORT,
        "profile": PROFILE or None,
        "auth_enabled": bool(AUTH_TOKEN or BRIDGE_TOKEN),
        "active_request_id": _ACTIVE_REQUEST_ID,
        "exclusive_request_id": _EXCLUSIVE_REQUEST_ID,
        "exclusive_request_generation": _EXCLUSIVE_REQUEST_GENERATION,
        "heartbeat_at_epoch": _HEARTBEAT_AT_EPOCH,
        "queue_depth": _REQUEST_QUEUE.qsize(),
        "queue_capacity": _QUEUE_CAPACITY,
        "rejected_busy_count": _REJECTED_BUSY_COUNT,
        "updated_at_epoch": time.time(),
        "requests": [_REQUESTS[key] for key in _REQUEST_ORDER if key in _REQUESTS],
    }
    directory = os.path.dirname(REQUEST_STATE_FILE)
    if directory and not os.path.isdir(directory):
        os.makedirs(directory, 0o700)
    tmp_path = "%s.tmp.%d" % (REQUEST_STATE_FILE, os.getpid())
    try:
        with io.open(tmp_path, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, sort_keys=True)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp_path, 0o600)
        os.rename(tmp_path, REQUEST_STATE_FILE)
    finally:
        try:
            if os.path.exists(tmp_path):
                os.unlink(tmp_path)
        except OSError:
            pass


def _record_request(request_id, state, **fields):
    global _ACTIVE_REQUEST_ID, _RESPONSE_CACHE_BYTES
    if not request_id:
        return
    with _STATE_LOCK:
        entry = dict(_REQUESTS.get(request_id) or {"request_id": request_id})
        entry.update(fields)
        entry["state"] = state
        entry["updated_at_epoch"] = time.time()
        # No CIW dispatch is allowed until the reservation is durable. A
        # failed write must also undo any eviction from the bounded history.
        requests, order = _REQUESTS.copy(), _REQUEST_ORDER[:]
        cache, size = _RESPONSE_CACHE.copy(), _RESPONSE_CACHE_BYTES
        active = _ACTIVE_REQUEST_ID
        try:
            _REQUESTS[request_id] = entry
            if request_id in _REQUEST_ORDER:
                _REQUEST_ORDER.remove(request_id)
            _REQUEST_ORDER.append(request_id)
            _trim_request_history_locked()
            if state in _ACTIVE_STATES:
                _ACTIVE_REQUEST_ID = request_id
            elif _ACTIVE_REQUEST_ID == request_id:
                _ACTIVE_REQUEST_ID = None
            _write_request_state()
        except Exception:
            _REQUESTS.clear()
            _REQUESTS.update(requests)
            _REQUEST_ORDER[:] = order
            _RESPONSE_CACHE.clear()
            _RESPONSE_CACHE.update(cache)
            _RESPONSE_CACHE_BYTES = size
            _ACTIVE_REQUEST_ID = active
            raise

def _trim_request_history_locked():
    """Evict only terminal history; never forget queued or active work."""
    global _RESPONSE_CACHE_BYTES
    while len(_REQUEST_ORDER) > _MAX_REQUESTS:
        expired = next(
            (
                key for key in _REQUEST_ORDER
                if (_REQUESTS.get(key) or {}).get("state")
                not in _RECOVER_AS_ORPHANED_STATES
            ),
            None,
        )
        if expired is None:
            return
        _REQUEST_ORDER.remove(expired)
        _REQUESTS.pop(expired, None)
        expired_response = _RESPONSE_CACHE.pop(expired, None)
        if expired_response is not None:
            _RESPONSE_CACHE_BYTES -= len(expired_response)


def _mark_request_running(request_id, request_generation):
    global _ACTIVE_REQUEST_ID
    with _STATE_LOCK:
        entry = _REQUESTS.get(request_id)
        if (
            not entry
            or entry.get("request_generation") != request_generation
            or entry.get("state") != "queued"
        ):
            return False
        entry = dict(entry)
        entry["state"] = "running"
        entry["started_at_epoch"] = time.time()
        entry["heartbeat_at_epoch"] = time.time()
        entry["updated_at_epoch"] = time.time()
        _REQUESTS[request_id] = entry
        _ACTIVE_REQUEST_ID = request_id
        _write_request_state()
        return True


def _heartbeat_loop():
    global _HEARTBEAT_AT_EPOCH
    while True:
        time.sleep(1.0)
        with _STATE_LOCK:
            now = time.time()
            _HEARTBEAT_AT_EPOCH = now
            if _ACTIVE_REQUEST_ID in _REQUESTS:
                entry = dict(_REQUESTS[_ACTIVE_REQUEST_ID])
                if entry.get("state") in _ACTIVE_STATES:
                    entry["heartbeat_at_epoch"] = now
                    entry["updated_at_epoch"] = now
                    _REQUESTS[_ACTIVE_REQUEST_ID] = entry
            _write_request_state()


def _mark_request_timed_out(request_id, request_generation):
    with _STATE_LOCK:
        entry = _REQUESTS.get(request_id)
        if (
            not entry
            or entry.get("request_generation") != request_generation
            or entry.get("state") != "running"
        ):
            return False
        entry = dict(entry)
        entry["state"] = "timed_out_pending"
        entry["timed_out_at_epoch"] = time.time()
        entry["updated_at_epoch"] = time.time()
        _REQUESTS[request_id] = entry
        _write_request_state()
        return True


def _mark_request_late_waiting(request_id, request_generation):
    """Keep the serial CIW reader alive after the warning threshold."""
    with _STATE_LOCK:
        entry = _REQUESTS.get(request_id)
        if (
            not entry
            or entry.get("request_generation") != request_generation
            or entry.get("state") not in ("running", "timed_out_pending")
        ):
            return False
        entry = dict(entry)
        entry["state"] = "late_waiting_operator"
        entry["late_waiting_at_epoch"] = time.time()
        entry["updated_at_epoch"] = time.time()
        _REQUESTS[request_id] = entry
        _write_request_state()
        return True


def _build_terminal_proof(
    state,
    request_id,
    request_digest_sha256,
    operation_class,
    protocol_version,
    request_generation,
    response_marker,
    response_digest_sha256,
    payload_digest_sha256,
    response_size_bytes,
    finished_at_epoch,
):
    return {
        "schema_version": 1,
        "complete_frame": True,
        "state": state,
        "request_id": request_id,
        "request_digest_sha256": request_digest_sha256,
        "operation_class": operation_class,
        "protocol_version": protocol_version,
        "request_generation": request_generation,
        "daemon_epoch": DAEMON_EPOCH,
        "daemon_build_sha256": DAEMON_BUILD_SHA256 or None,
        "response_marker": response_marker,
        "response_digest_sha256": response_digest_sha256,
        "payload_digest_sha256": payload_digest_sha256,
        "response_size_bytes": response_size_bytes,
        "finished_at_epoch": finished_at_epoch,
    }


def _store_cached_response_locked(request_id, response_bytes):
    global _RESPONSE_CACHE_BYTES
    previous = _RESPONSE_CACHE.pop(request_id, None)
    if previous is not None:
        _RESPONSE_CACHE_BYTES -= len(previous)
    if len(response_bytes) > _MAX_RESPONSE_CACHE_BYTES:
        return False
    while _RESPONSE_CACHE and _RESPONSE_CACHE_BYTES + len(response_bytes) > _MAX_RESPONSE_CACHE_BYTES:
        expired = next(
            (key for key in _REQUEST_ORDER if key in _RESPONSE_CACHE),
            next(iter(_RESPONSE_CACHE)),
        )
        old = _RESPONSE_CACHE.pop(expired)
        _RESPONSE_CACHE_BYTES -= len(old)
    _RESPONSE_CACHE[request_id] = response_bytes
    _RESPONSE_CACHE_BYTES += len(response_bytes)
    return True


def _finalize_request(request_id, request_generation, state, response_bytes=None, **fields):
    global _ACTIVE_REQUEST_ID, _RESPONSE_CACHE_BYTES
    with _STATE_LOCK:
        entry = _REQUESTS.get(request_id)
        if (
            not entry
            or entry.get("request_generation") != request_generation
            or (entry.get("state") not in _ACTIVE_STATES
                and not (state == "expired_before_dispatch" and entry.get("state") == "queued"))
        ):
            return False
        entry = dict(entry)
        entry.update(fields)
        entry["state"] = state
        entry["updated_at_epoch"] = time.time()
        if response_bytes is not None:
            entry["response_cached"] = _store_cached_response_locked(
                request_id, response_bytes
            )
        if state == "orphaned_unknown_response_stream_closed":
            cached = _RESPONSE_CACHE.pop(request_id, None)
            if cached is not None:
                _RESPONSE_CACHE_BYTES -= len(cached)
            entry.pop("response_cached", None)
            entry.pop("terminal_proof", None)
        _REQUESTS[request_id] = entry
        if _ACTIVE_REQUEST_ID == request_id:
            _ACTIVE_REQUEST_ID = None
        _write_request_state()
        return True


def _handle_stream_closed(request_id, request_generation):
    finalized = _finalize_request(
        request_id,
        request_generation,
        "orphaned_unknown_response_stream_closed",
        finished_at_epoch=time.time(),
        response_stream_closed=True,
    )
    _RETIRE_EVENT.set()
    return finalized


def _record_duplicate(request_id, replayed):
    with _STATE_LOCK:
        entry = dict(_REQUESTS.get(request_id) or {"request_id": request_id})
        entry["duplicate_count"] = int(entry.get("duplicate_count") or 0) + 1
        entry["last_duplicate_at_epoch"] = time.time()
        entry["last_duplicate_replayed"] = bool(replayed)
        entry["updated_at_epoch"] = time.time()
        _REQUESTS[request_id] = entry
        _write_request_state()



_INSTANCE_LEASE = None

# Global timeout control flag
timeout_flag = False

# Get Virtuoso's PID - this is the process we need to send signals to.
# psutil -> /proc -> getppid: diagnostic PID inference only. Signals require
# verified ownership; kernels without /proc must still boot.
def _resolve_virtuoso_pid():
    owner = os.environ.get("RB_VIRTUOSO_PID")
    if owner is not None:
        pid = int(owner)
        if pid <= 1:
            raise ValueError("RB_VIRTUOSO_PID must identify a Virtuoso process")
        return pid, "explicit"
    if PSUTIL_AVAILABLE and psutil is not None:
        try:
            parent_process = psutil.Process().parent()
            if parent_process is not None:
                grandparent_process = parent_process.parent()
                if grandparent_process is not None:
                    return grandparent_process.pid, "psutil"
        except Exception:
            pass
        return os.getppid(), "getppid"
    try:
        # Read current process info from /proc; parent PID is the 4th field.
        with open('/proc/self/stat', 'r') as f:
            parent_pid = int(f.read().split()[3])
        with open('/proc/{0}/stat'.format(parent_pid), 'r') as f2:
            return int(f2.read().split()[3]), "proc"
    except Exception:
        return os.getppid(), "getppid"


virtuoso_pid, _pid_source = _resolve_virtuoso_pid()
_owner = (OwnerProcess(virtuoso_pid, os.environ.get("RB_VIRTUOSO_BOOT_ID"))
          if _pid_source == "explicit" else None)
if _pid_source == "getppid":
    sys.stderr.write(
        "[RB-pid] WARNING: no /proc and no psutil; diagnostic PID falls back to "
        "the direct parent PID {0}; unverified timeout signals are disabled\n".format(
            virtuoso_pid
        )
    )
    sys.stderr.flush()

# Python 2.7 compatibility: print statement instead of print() function
# print("Virtuoso PID: {0}".format(virtuoso_pid))

# Set stdin to non-blocking mode for reading Virtuoso responses
# Note: Only stdin needs to be non-blocking, stdout should remain blocking
stdin_fd = sys.stdin.fileno()
stdin_fl = _fcntl_or_die(stdin_fd, _f_getfl)
_fcntl_or_die(stdin_fd, _f_setfl, stdin_fl | _o_nonblock)

# Keep stdout blocking for reliable writes
stdout_fd = sys.stdout.fileno()
stdout_fl = _fcntl_or_die(stdout_fd, _f_getfl)
_fcntl_or_die(stdout_fd, _f_setfl, stdout_fl & ~_o_nonblock)  # Ensure blocking

_RECOVERY = RecoverableRequestManager(
    max_frame_bytes=_MAX_RESPONSE_BYTES,
    max_cache_bytes=max(_MAX_RESPONSE_BYTES, _MAX_RESPONSE_CACHE_BYTES),
)
# Set by a CIW handler that echoes reply tags (ramic_bridge.il); a daemon
# started by an older handler keeps untagged, in-order replies.
_REPLY_TAGS = os.environ.get("RB_REPLY_TAGS") == "1"


def _to_utf8_bytes(value):
    if isinstance(value, unicode):
        return value.encode("utf-8")
    if isinstance(value, str):
        return value
    return str(value)


def _format_exception(exc):
    try:
        text = str(exc)
    except (UnicodeEncodeError, UnicodeDecodeError):
        try:
            text = unicode(exc)
        except Exception:
            text = repr(exc)
    return _to_utf8_bytes(text)


def _safe_sendall(conn, data):
    try:
        conn.settimeout(min(_CLIENT_WRITE_TIMEOUT_SECONDS, _RESPONSE_WRITE_TIMEOUT))
        conn.sendall(data)
    except socket.error:
        pass


def _safe_close_connection(conn):
    try:
        conn.shutdown(socket.SHUT_RDWR)
    except socket.error:
        pass
    try:
        conn.close()
    except socket.error:
        pass

def watchdog_callback(expired, finished, completion_lock):
    # Timer.cancel() cannot stop a callback that already started. Keep the
    # decision inside the same lock used before releasing the lane. The
    # request is not interrupted: SIGINT cannot dismiss a modal dialog and
    # only made the lane unusable. The reader gives up instead, the lane is
    # poisoned and resynchronized once Virtuoso answers again.
    with completion_lock:
        if finished.is_set() or expired.is_set():
            return
        expired.set()

def _read_legacy_reply(start_ok=b'\x02', start_err=b'\x15', end=b'\x1e'):
    """Read data from Virtuoso's stdout until specific delimiters are found."""
    result = bytearray()

    # Wait for start marker
    while True:
        try:
            ch = sys.stdin.read(1)
            if ch in [start_ok, start_err]:
                break
            if not ch:
                # EOF: Virtuoso (or its pipe) is gone -- fail fast instead
                # of waiting for the watchdog.
                return "\x15TimeoutError"
        except IOError as e:
            if e.errno == errno.EAGAIN or e.errno == errno.EWOULDBLOCK:
                # No data available, check timeout and continue
                if timeout_flag:
                    return "\x15TimeoutError"
                time.sleep(0.001)  # Short sleep to avoid busy waiting
                continue
            else:
                raise
        if timeout_flag:
            # Python 2.7 compatibility: return string directly
            return "\x15TimeoutError"

    # Python 2.7 compatibility: convert string to bytes for bytearray
    if isinstance(ch, str):
        result.extend(ch.encode('latin1'))
    else:
        result.extend(ch)

    # Read content until end marker
    while True:
        try:
            ch = sys.stdin.read(1)
            if timeout_flag:
                # Python 2.7 compatibility: return string directly
                return "\x15TimeoutError"
            if not ch:  # EOF: Virtuoso died mid-response
                return "\x15TimeoutError"
            if ch == end:
                break
            # Python 2.7 compatibility: convert string to bytes for bytearray
            if isinstance(ch, str):
                result.extend(ch.encode('latin1'))
            else:
                result.extend(ch)
        except IOError as e:
            if e.errno == errno.EAGAIN or e.errno == errno.EWOULDBLOCK:
                # No data available, check timeout and continue
                if timeout_flag:
                    return "\x15TimeoutError"
                time.sleep(0.001)  # Short sleep to avoid busy waiting
                continue
            else:
                raise

    return result


def _recv_request(conn, timeout=None):
    clock = getattr(time, "monotonic", time.time)
    budget = _CONNECTION_TIMEOUT if timeout is None else float(timeout)
    deadline = clock() + budget
    chunks = []
    total = 0
    while True:
        remaining = deadline - clock()
        if remaining <= 0:
            raise socket.timeout("request read budget exhausted")
        conn.settimeout(remaining)
        chunk = conn.recv(65536)
        if not chunk:
            break
        total += len(chunk)
        if total > _MAX_REQUEST_BYTES:
            raise ValueError("request exceeds the size limit")
        chunks.append(chunk)
    if not chunks:
        raise ValueError("empty request")
    return "".join(chunks)


def _signed_response(request_nonce, raw):
    if BRIDGE_TOKEN and request_nonce:
        resp_mac = _mac_hex(
            _RESP_DOMAIN, str(request_nonce), raw[:1], raw[1:]
        )
        return raw[:1] + resp_mac + raw[1:]
    return raw


def _send_recovery_reply(conn, request_nonce, payload):
    body = json.dumps(payload, separators=(",", ":"))
    if isinstance(body, unicode):
        body = body.encode("utf-8")
    _safe_sendall(conn, _signed_response(request_nonce, "\x02" + body))


# Multi-line, comment-bearing, CR-containing, or long (>2048-byte) code is
# loaded from a temp file because the IPC channel is line-buffered, inline
# progn(...) wrapping cannot safely enclose trailing ';' SKILL comments, and
# single-line payloads above cdsServIpc's chunk size split mid-expression.
# An error raised inside a loaded file reaches the caller only as load's own
# "error while loading file ... at line N"; the real message is printed to
# the CIW alone. So the file runs the code under errset, and the command
# re-raises the captured error after load() returns, outside the file.
_INLINE_SKILL_MAX_BYTES = 2048
_MULTILINE_PREFIX = "_vb_eval_ok = errset(progn(\n"
_MULTILINE_SUFFIX = "\n) t)\n_vb_eval_err = unless(_vb_eval_ok errset.errset)\n"
_MULTILINE_RESULT = (
    'if(_vb_eval_err then let((m) m = nth(4 _vb_eval_err) '
    'error("%s" if(and(m stringp(car(m))) '
    'strcat(if(substring(car(m) 1 8) == "*Error* " substring(car(m) 9) car(m)) '
    'if(cdr(m) strcat(" - " buildString(mapcar(lambda((x) sprintf(nil "%L" x)) cdr(m)) " ")) "")) '
    'sprintf(nil "%L" _vb_eval_err)))) else car(_vb_eval_ok))'
)


def _prepare_skill(skill_code, tag=None):
    if isinstance(skill_code, unicode):
        skill_code = skill_code.encode("utf-8")
    tmp_il_path = None
    try:
        if (
            "\n" in skill_code
            or "\r" in skill_code
            or ";" in skill_code
            or len(skill_code) > _INLINE_SKILL_MAX_BYTES
        ):
            fd, tmp_il_path = tempfile.mkstemp(suffix=".il", prefix="vb_eval_")
            with os.fdopen(fd, "wb") as handle:
                handle.write(_MULTILINE_PREFIX + skill_code + _MULTILINE_SUFFIX)
            escaped_path = tmp_il_path.replace("\\", "/")
            send_code = (
                '_vb_eval_ok = _vb_eval_err = nil load("%s") hiFlush() %s\n'
                % (escaped_path, _MULTILINE_RESULT)
            )
        else:
            send_code = 'let(((__vb_r progn(' + skill_code + '))) hiFlush() __vb_r)\n'
        if tag is not None:
            send_code = REPLY_TAG_PREFIX + str(tag) + " " + send_code
        return send_code, tmp_il_path
    except Exception as exc:
        if tmp_il_path:
            try:
                os.unlink(tmp_il_path)
            except OSError:
                pass
        raise RequestNotStarted("could not prepare SKILL request: %s" % exc)


# Temp files of requests whose reply was never read; Virtuoso may still
# load() them once the CIW is unblocked.
_DEFERRED_FILES = DeferredFiles()


def _transmit_and_read(skill_code, watchdog_seconds=None):
    tag = new_reply_tag() if _REPLY_TAGS else None
    send_bytes, tmp_il_path = _prepare_skill(skill_code, tag)
    timer = None
    expired = None
    finished = None
    completion_lock = None
    transmitted = False
    answered = False
    try:
        try:
            written = sys.stdout.write(send_bytes)
            if written is not None and written != len(send_bytes):
                if written == 0:
                    raise RequestNotStarted("SKILL request was not transmitted")
                raise ExecutionUncertain("SKILL request was only partially transmitted")
            sys.stdout.flush()
        except RequestNotStarted:
            raise
        except ExecutionUncertain:
            raise
        except Exception as exc:
            raise ExecutionUncertain("SKILL transmission failed: %s" % exc)
        transmitted = True

        if watchdog_seconds is not None:
            expired = threading.Event()
            finished = threading.Event()
            completion_lock = threading.Lock()
            timer = threading.Timer(
                float(watchdog_seconds), watchdog_callback,
                args=(expired, finished, completion_lock)
            )
            timer.daemon = True
            timer.start()

        def read_one():
            if expired is not None and expired.is_set():
                raise ExecutionUncertain(
                    "SKILL did not answer within the request timeout"
                )
            return sys.stdin.read(1)

        while True:
            try:
                response = read_response_frame(read_one, _MAX_RESPONSE_BYTES + (len(tag) if tag else 0))
            except FrameTooLarge as exc:
                if tag is not None and frame_tag(exc.prefix) != tag:
                    _DEFERRED_FILES.release(frame_tag(exc.prefix))
                    continue
                answered = True
                exc.size -= len(tag) if tag else 0
                raise
            if tag is None:
                break
            untagged = strip_reply_tag(response, tag)
            if untagged is not None:
                response = untagged
                break
            # The late reply of an earlier request that was given up on.
            _DEFERRED_FILES.release(frame_tag(response))
        answered = True
        if completion_lock is not None:
            with completion_lock:
                finished.set()
                if expired.is_set():
                    raise ExecutionUncertain(
                        "SKILL answered just as the request timed out"
                    )
        return response
    finally:
        if completion_lock is not None:
            with completion_lock:
                finished.set()
        if timer is not None:
            timer.cancel()
        if tmp_il_path and transmitted and not answered:
            _DEFERRED_FILES.add(tmp_il_path, tag)
        elif tmp_il_path:
            try:
                os.unlink(tmp_il_path)
            except OSError:
                pass


def _send_resync_probe(probe):
    send_bytes, _tmp_il_path = _prepare_skill(
        probe, new_reply_tag() if _REPLY_TAGS else None)
    sys.stdout.write(send_bytes)
    sys.stdout.flush()


def _resync_lane():
    def read_one():
        chunk = sys.stdin.read(1)
        if chunk:
            _DEFERRED_FILES.observe(chunk)
        return chunk

    try:
        return resynchronize(_send_resync_probe, read_one)
    finally:
        # Untagged replies stay in order: the probe is answered after
        # every earlier load().
        _DEFERRED_FILES.release_untagged()


_RECOVERY.set_resync(_resync_lane)


def _execute_recoverable(skill_code):
    global _RB_CALLS, _RB_ERRORS
    success = False
    try:
        raw = _transmit_and_read(skill_code)
        try:
            result = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ExecutionUncertain("Virtuoso response is not valid UTF-8: %s" % exc)
        success = raw[:1] == "\x02"
        return result
    finally:
        _RB_CALLS += 1
        if not success:
            _RB_ERRORS += 1
        _emit_stat()

def late_wait_warning_callback(request_id, request_generation, late_wait_event):
    late_wait_event.set()
    return _mark_request_late_waiting(request_id, request_generation)

def _ledger_watchdog(request_id, request_generation, timed_out_event):
    """Mark timeout without aborting the active Virtuoso IPC callback.

    An asynchronous SIGINT can prevent RBIpcDataHandler from writing its
    response delimiter.  The TCP client owns the external timeout while this
    daemon waits to drain the eventual response and restore stream alignment.
    """
    timed_out_event.set()
    _mark_request_timed_out(request_id, request_generation)

def _receive_request(conn):
    deadline = _monotonic() + _REQUEST_READ_TIMEOUT_SECONDS
    chunks = []
    total = 0
    while True:
        remaining = deadline - _monotonic()
        if remaining <= 0:
            raise RequestProtocolError("REQUEST_READ_TIMEOUT")
        conn.settimeout(remaining)
        try:
            chunk = conn.recv(min(65536, _MAX_REQUEST_BYTES - total + 1))
        except socket.timeout:
            raise RequestProtocolError("REQUEST_READ_TIMEOUT")
        if not chunk:
            break
        total += len(chunk)
        if total > _MAX_REQUEST_BYTES:
            raise RequestProtocolError("REQUEST_TOO_LARGE")
        chunks.append(chunk)
    if not chunks:
        raise RequestProtocolError("EMPTY_REQUEST")
    return b"".join(chunks)


def _validate_request(request_data):
    if not isinstance(request_data, dict):
        raise RequestProtocolError("REQUEST_OBJECT_REQUIRED")
    skill_code = request_data.get("skill")
    if not isinstance(skill_code, _string_types):
        raise RequestProtocolError("SKILL_STRING_REQUIRED")
    try:
        timeout_seconds = float(request_data.get("timeout"))
    except (TypeError, ValueError):
        raise RequestProtocolError("INVALID_TIMEOUT")
    if not 0 < timeout_seconds <= _MAX_EXECUTION_TIMEOUT_SECONDS:
        raise RequestProtocolError("INVALID_TIMEOUT")
    request_id = str(request_data.get("request_id") or "")
    if not request_id or len(request_id) > 256:
        raise RequestProtocolError("INVALID_REQUEST_ID")
    operation_class = str(request_data.get("operation_class") or "unknown")
    if operation_class not in ("unknown", "read_only", "mutating"):
        raise RequestProtocolError("INVALID_OPERATION_CLASS")
    exclusive = request_data.get("exclusive", False)
    if exclusive is None:
        exclusive = False
    if not isinstance(exclusive, bool):
        raise RequestProtocolError("INVALID_EXCLUSIVE_FLAG")
    try:
        protocol_version = int(request_data.get("protocol_version") or 1)
    except (TypeError, ValueError):
        raise RequestProtocolError("PROTOCOL_V2_REQUIRED")
    return (
        skill_code,
        timeout_seconds,
        request_id,
        operation_class,
        protocol_version,
        exclusive,
    )


def read_until_delimiter(
    deadline=None,
    max_response_bytes=None,
    start_ok=b'\x02',
    start_err=b'\x15',
    end=b'\x1e',
    late_wait_callback=None,
):
    """Read one complete response, even after the request watchdog expires.

    Draining a late response keeps the serial request/response stream aligned
    after a modal form or another callback outlives its client timeout.
    """
    if deadline is None and late_wait_callback is None:
        return _read_legacy_reply()
    late_wait_notified = False

    if max_response_bytes is None:
        max_response_bytes = _MAX_RESPONSE_BYTES
    result = bytearray()
    overflow = False
    response_bytes_seen = 0

    # Wait for start marker
    while True:
        if deadline is not None and _monotonic() >= deadline:
            if late_wait_callback is None:
                raise ResponseDrainTimeout("RESPONSE_DRAIN_TIMEOUT")
            if not late_wait_notified:
                late_wait_notified = True
                late_wait_callback()
            deadline = None
        try:
            ch = sys.stdin.read(1)
            if ch is None:
                time.sleep(0.001)  # None means would-block on some streams
                continue
            if ch == b"" or ch == "":
                raise ResponseStreamClosed("RESPONSE_STREAM_CLOSED")
            if ch in [start_ok, start_err]:
                break
        except IOError as e:
            if e.errno == errno.EAGAIN or e.errno == errno.EWOULDBLOCK:
                time.sleep(0.001)  # Short sleep to avoid busy waiting
                continue
            else:
                raise

    # Python 2.7 compatibility: convert string to bytes for bytearray
    if isinstance(ch, str):
        result.extend(ch.encode('latin1'))
    else:
        result.extend(ch)

    # Read content until end marker
    while True:
        if deadline is not None and _monotonic() >= deadline:
            if late_wait_callback is None:
                raise ResponseDrainTimeout("RESPONSE_DRAIN_TIMEOUT")
            if not late_wait_notified:
                late_wait_notified = True
                late_wait_callback()
            deadline = None
        try:
            ch = sys.stdin.read(1)
            if ch is None:
                time.sleep(0.001)  # None means would-block on some streams
                continue
            if ch == b"" or ch == "":  # Python 2.7: empty string means EOF
                raise ResponseStreamClosed("RESPONSE_STREAM_CLOSED")
            if ch == end:
                break
            # Python 2.7 compatibility: convert string to bytes for bytearray
            if isinstance(ch, str):
                encoded = ch.encode('latin1')
            else:
                encoded = ch
            response_bytes_seen += len(encoded)
            if len(result) < max_response_bytes:
                result.extend(encoded[: max_response_bytes - len(result)])
            if response_bytes_seen > max_response_bytes:
                overflow = True
        except IOError as e:
            if e.errno == errno.EAGAIN or e.errno == errno.EWOULDBLOCK:
                time.sleep(0.001)  # Short sleep to avoid busy waiting
                continue
            else:
                raise

    return result, overflow, response_bytes_seen

def _busy_response(protocol_version, request_id, request_digest):
    if protocol_version == 3:
        return _format_client_response(
            3,
            request_id,
            "busy",
            "NAK",
            "BRIDGE_BUSY",
            request_digest_sha256=request_digest,
            retry_after=1.0,
            queue_depth=_REQUEST_QUEUE.qsize(),
            queue_capacity=_QUEUE_CAPACITY,
        )
    return b"\x15BRIDGE_BUSY"


def _late_completion_response(protocol_version, request_id, request_digest):
    if protocol_version == 3:
        return _format_client_response(
            3,
            request_id,
            "busy",
            "NAK",
            "BRIDGE_LATE_COMPLETION_PENDING",
            request_digest_sha256=request_digest,
            retry_after=1.0,
            queue_depth=_REQUEST_QUEUE.qsize(),
            queue_capacity=_QUEUE_CAPACITY,
        )
    return b"\x15BRIDGE_BUSY"



class _AuthenticatedConnection(object):
    """Sign every admission/ledger reply without changing cached frame bytes."""
    def __init__(self, connection, nonce):
        self.connection = connection
        self.nonce = nonce

    def __getattr__(self, name):
        return getattr(self.connection, name)

    def sendall(self, data):
        if data.startswith(b"VBR3\x00"):
            marker, body = b"\x02", data
        else:
            marker, body = data[:1], data[1:]
        signature = _mac_hex(_RESP_DOMAIN, self.nonce, marker, body).encode("ascii")
        return self.connection.sendall(marker + signature + body)


def _authenticate_connection(conn, request):
    """Authenticate before admission; hello never touches the CIW or ledger."""
    if not isinstance(request, dict):
        raise RequestProtocolError("REQUEST_OBJECT_REQUIRED")
    if PROJECT and (not BRIDGE_TOKEN or not _compare_digest(_project_key(), BRIDGE_TOKEN)):
        raise RequestProtocolError("PROJECT_KEY_CHANGED")


    if request.get("op") == "hello":
        error = _auth_error(request, "hello")
        if error:
            _safe_sendall(conn, ("\x15" + error).encode("utf-8"))
        else:
            reply = _AuthenticatedConnection(conn, str(request["nonce"])) if BRIDGE_TOKEN else conn
            _safe_sendall(reply, b"\x02" + _capabilities_body().encode("utf-8"))
        return conn, request, True
    # A supplied fork token explicitly selects the existing authenticated v3
    # protocol. Never allow an omitted/mismatched token to downgrade signed auth.
    if PROJECT and (not BRIDGE_TOKEN or "auth_token" in request
                    or request.get("protocol_version") != 3 or not request.get("frame_mac")
                    or request.get("profile") != PROFILE or request.get("virtuoso_pid") != virtuoso_pid):
        _safe_sendall(conn, b"\x15AuthError: signed project frame required")
        return conn, request, True


    if request.get("op") not in (None, "execute"):
        raise RequestProtocolError("INVALID_EXECUTION_OPERATION")
    if not _INSTANCE_LEASE and AUTH_TOKEN and request.get("auth_token"):
        return conn, request, False
    error = _auth_error(request, "req")
    if not error and BRIDGE_TOKEN and any(key in request for key in ("protocol_version", "frame_mac", "request_id", "operation_class", "exclusive")):
        canonical = json.dumps(
            dict((key, value) for key, value in request.items()
                 if key not in ("mac", "frame_mac", "auth_token")),
            sort_keys=True, separators=(",", ":"), ensure_ascii=True,
        )
        expected = _mac_hex("vb3-request", canonical)
        if not _compare_digest(expected, str(request.get("frame_mac") or "")):
            error = "AuthError: v3 metadata signature mismatch"
    if error:
        _safe_sendall(conn, ("\x15" + error).encode("utf-8"))
        return conn, request, True
    if BRIDGE_TOKEN:
        conn = _AuthenticatedConnection(conn, str(request["nonce"]))
    # Upstream signed-v1 clients have no fork metadata. Admit them through the
    # same serial queue, with a server-owned identity and unknown operation class.
    if "protocol_version" not in request:
        request = dict(request)
        request["protocol_version"] = 2
        request["request_id"] = str(request.get("nonce") or uuid.uuid4().hex)
        request["operation_class"] = "unknown"
    return conn, request, False


def _admit_external_connection(conn, addr, request_data=None):
    """Validate and enqueue one request without touching the CIW stream."""
    global _REJECTED_BUSY_COUNT, _EXCLUSIVE_REQUEST_ID
    global _EXCLUSIVE_REQUEST_GENERATION
    request_id = ""
    protocol_version = 2
    request_digest = None
    try:
        if _RETIRE_EVENT.is_set():
            _safe_sendall(conn, b"\x15BRIDGE_RETIRED")
            return False
        if request_data is None:
            request_data = json.loads(_receive_request(conn).decode("utf-8"))
        conn, request_data, completed = _authenticate_connection(conn, request_data)
        if completed:
            return False

        (
            skill_code,
            timeout_seconds,
            request_id,
            operation_class,
            protocol_version,
            exclusive,
        ) = _validate_request(request_data)
        if protocol_version not in PROTOCOL_VERSIONS:
            _safe_sendall(conn, b"\x15PROTOCOL_V2_REQUIRED")
            return False
        supplied_token = request_data.get("auth_token") or ""
        if AUTH_TOKEN and not isinstance(conn, _AuthenticatedConnection) and not _safe_token_equal(supplied_token, AUTH_TOKEN):
            _safe_sendall(conn, _format_client_response(
                protocol_version, request_id, "rejected", "NAK", "AUTH_REQUIRED"
            ))
            return False
        skill_text = skill_code.decode("utf-8") if isinstance(skill_code, bytes) else skill_code
        request_digest = hashlib.sha256(
            (operation_class + "\x00" + skill_text).encode("utf-8")
        ).hexdigest()
        request_generation = uuid.uuid4().hex
        admitted = (
            conn,
            addr,
            skill_code,
            timeout_seconds,
            request_id,
            operation_class,
            protocol_version,
            request_digest,
            request_generation,
            exclusive,
            _monotonic() + timeout_seconds,
        )
        response = None
        with _STATE_LOCK:
            previous = _REQUESTS.get(request_id)
            if _RETIRE_EVENT.is_set():
                response = _format_client_response(
                    protocol_version, request_id, "rejected", "NAK", "BRIDGE_RETIRED",
                    request_digest_sha256=request_digest,
                )
            elif not previous and _RECOVERY.has_submission(request_id):
                # A submit receipt can outlive the short v3 history. It is
                # never a v3 result and must not authorize another dispatch.
                response = _format_client_response(
                    protocol_version, request_id, "duplicate_pending", "NAK",
                    "REQUEST_ALREADY_SEEN_NO_CACHED_RESPONSE",
                    request_digest_sha256=request_digest,
                )
            elif previous and previous.get("request_digest_sha256") != request_digest:
                response = _format_client_response(
                    protocol_version, request_id, "rejected", "NAK",
                    "REQUEST_ID_CONFLICT", request_digest_sha256=request_digest,
                )
            elif request_id in _RESPONSE_CACHE:
                entry = dict(previous or {"request_id": request_id})
                entry["duplicate_count"] = int(entry.get("duplicate_count") or 0) + 1
                entry["last_duplicate_at_epoch"] = time.time()
                cached_protocol = int(entry.get("protocol_version") or 2)
                if cached_protocol == protocol_version:
                    entry["last_duplicate_replayed"] = True
                    response = _RESPONSE_CACHE[request_id]
                else:
                    entry["last_duplicate_replayed"] = False
                    response = _format_client_response(
                        protocol_version, request_id, "duplicate_pending", "NAK",
                        "REQUEST_PROTOCOL_REPLAY_UNAVAILABLE",
                        request_digest_sha256=request_digest,
                    )
                entry["updated_at_epoch"] = time.time()
                _REQUESTS[request_id] = entry
                _write_request_state()
            elif previous:
                entry = dict(previous)
                entry["duplicate_count"] = int(entry.get("duplicate_count") or 0) + 1
                entry["last_duplicate_at_epoch"] = time.time()
                entry["last_duplicate_replayed"] = False
                entry["updated_at_epoch"] = time.time()
                _REQUESTS[request_id] = entry
                response = _format_client_response(
                    protocol_version, request_id, "duplicate_pending", "NAK",
                    "REQUEST_ALREADY_SEEN_NO_CACHED_RESPONSE",
                    request_digest_sha256=request_digest,
                )
                _write_request_state()
            else:
                exclusive_busy = False
                if exclusive:
                    if _ACTIVE_REQUEST_ID or _REQUEST_QUEUE.qsize() != 0:
                        exclusive_busy = True
                    else:
                        for entry in _REQUESTS.values():
                            if not isinstance(entry, dict):
                                exclusive_busy = True
                                break
                            state = entry.get("state")
                            if state in _RECOVER_AS_ORPHANED_STATES:
                                exclusive_busy = True
                                break
                            if state not in _TERMINAL_STATES:
                                exclusive_busy = True
                                break
                late_waiting = (
                    _ACTIVE_REQUEST_ID in _REQUESTS
                    and (_REQUESTS.get(_ACTIVE_REQUEST_ID) or {}).get("state")
                    == "late_waiting_operator"
                )
                if (_EXCLUSIVE_REQUEST_ID
                        or (_REQUESTS.get(_ACTIVE_REQUEST_ID) or {}).get("channel") in ("legacy", "submit")
                        or _RECOVERY.lane_state().get("detail") == "recoverable"):
                    _REJECTED_BUSY_COUNT += 1
                    response = _busy_response(
                        protocol_version, request_id, request_digest
                    )
                    _write_request_state()
                elif exclusive_busy:
                    _REJECTED_BUSY_COUNT += 1
                    response = _busy_response(
                        protocol_version, request_id, request_digest
                    )
                    _write_request_state()
                elif late_waiting:
                    _REJECTED_BUSY_COUNT += 1
                    response = _late_completion_response(
                        protocol_version, request_id, request_digest
                    )
                    _write_request_state()
                elif _REQUEST_QUEUE.full():
                    _REJECTED_BUSY_COUNT += 1
                    response = _busy_response(protocol_version, request_id, request_digest)
                    _write_request_state()
                else:
                    now = time.time()
                    _REQUESTS[request_id] = {
                        "request_id": request_id,
                        "state": "queued",
                        "operation_class": operation_class,
                        "exclusive": exclusive,
                        "request_digest_sha256": request_digest,
                        "admitted_daemon_epoch": DAEMON_EPOCH,
                        "admitted_daemon_build_sha256": DAEMON_BUILD_SHA256 or None,
                        "queued_at_epoch": now,
                        "heartbeat_at_epoch": now,
                        "queue_position": _REQUEST_QUEUE.qsize() + 1,
                        "protocol_version": protocol_version,
                        "request_generation": request_generation,
                        "updated_at_epoch": now,
                    }
                    _REQUEST_ORDER.append(request_id)
                    if exclusive:
                        _EXCLUSIVE_REQUEST_ID = request_id
                        _EXCLUSIVE_REQUEST_GENERATION = request_generation
                    _trim_request_history_locked()
                    try:
                        _write_request_state()
                    except Exception:
                        _REQUESTS.pop(request_id, None)
                        if request_id in _REQUEST_ORDER:
                            _REQUEST_ORDER.remove(request_id)
                        if _EXCLUSIVE_REQUEST_ID == request_id:
                            _EXCLUSIVE_REQUEST_ID = None
                            _EXCLUSIVE_REQUEST_GENERATION = None
                        raise
                    try:
                        _REQUEST_QUEUE.put_nowait(admitted)
                    except _queue.Full:
                        _REQUESTS.pop(request_id, None)
                        if request_id in _REQUEST_ORDER:
                            _REQUEST_ORDER.remove(request_id)
                        if _EXCLUSIVE_REQUEST_ID == request_id:
                            _EXCLUSIVE_REQUEST_ID = None
                            _EXCLUSIVE_REQUEST_GENERATION = None
                        _REJECTED_BUSY_COUNT += 1
                        response = _busy_response(protocol_version, request_id, request_digest)
                        _write_request_state()
        if response is not None:
            _safe_sendall(conn, response)
            return False
        return True
    except RequestProtocolError as exc:
        _safe_sendall(conn, ("\x15{0}".format(str(exc))).encode("utf-8"))
    except ValueError as exc:
        _safe_sendall(
            conn,
            ("\x15JSONDecodeError: {0}".format(str(exc))).encode("utf-8"),
        )
    except Exception as exc:
        traceback.print_exc()
        _safe_sendall(conn, _format_client_response(
            protocol_version,
            request_id,
            "rejected",
            "NAK",
            str(exc),
            request_digest_sha256=request_digest,
        ))
    return False


def _expire_queued_request(request_id, generation, operation_class, protocol, digest, conn):
    """Persist admission-side evidence without claiming a CIW response."""
    finished = time.time()
    proof = {
        "schema_version": 1, "state": "expired_before_dispatch",
        "execution_dispatched": False, "request_id": request_id,
        "request_generation": generation, "request_digest_sha256": digest,
        "operation_class": operation_class, "protocol_version": protocol,
        "daemon_epoch": DAEMON_EPOCH, "daemon_build_sha256": DAEMON_BUILD_SHA256,
        "finished_at_epoch": finished,
    }
    response = _format_client_response(
        protocol, request_id, "expired_before_dispatch", "NAK",
        "REQUEST_EXPIRED_BEFORE_DISPATCH", request_digest_sha256=digest,
    )
    finalized = _finalize_request(request_id, generation, "expired_before_dispatch",
                      response_bytes=response, finished_at_epoch=finished,
                      execution_dispatched=False, pre_dispatch_proof=proof)
    if finalized:
        _safe_sendall(conn, response)


def _execute_admitted(admitted):
    """Execute one admitted request on the serial CIW stream."""
    (
        conn,
        addr,
        skill_code,
        timeout_seconds,
        request_id,
        operation_class,
        protocol_version,
        request_digest,
        request_generation,
        exclusive,
        deadline,
    ) = admitted
    watchdog_timer = None
    timed_out_event = threading.Event()
    late_wait_event = threading.Event()
    warning_timer = None
    lane_owned = False
    poison = None

    try:
        if _RETIRE_EVENT.is_set() or _monotonic() >= deadline:
            _expire_queued_request(request_id, request_generation, operation_class,
                                   protocol_version, request_digest, conn)
            return
        if not _mark_request_running(request_id, request_generation):
            _safe_sendall(conn, _format_client_response(
                protocol_version, request_id, "transport_unknown", "NAK",
                "REQUEST_ADMISSION_LOST", request_digest_sha256=request_digest,
            ))
            return

        lane_owned, diagnostic = _RECOVERY.try_begin_legacy()
        if not lane_owned:
            _finalize_request(request_id, request_generation, "expired_before_dispatch", finished_at_epoch=time.time())
            _safe_sendall(conn, _busy_response(protocol_version, request_id, request_digest))
            return
        remaining = deadline - _monotonic()
        if remaining <= 0:
            _expire_queued_request(request_id, request_generation, operation_class,
                                   protocol_version, request_digest, conn)
            return
        # Start watchdog timer
        watchdog_timer = threading.Timer(
            remaining,
            _ledger_watchdog,
            args=(request_id, request_generation, timed_out_event),
        )
        watchdog_timer.daemon = True
        watchdog_timer.start()

        # Wait for Virtuoso response
        warning_timer = threading.Timer(
            remaining + _RESPONSE_DRAIN_WARNING_SECONDS, late_wait_warning_callback,
            args=(request_id, request_generation, late_wait_event),
        )
        warning_timer.daemon = True
        warning_timer.start()
        # Drain late replies without interrupting or replaying the original command.
        try:
            returnData = _transmit_and_read(skill_code)
        except FrameTooLarge as exc:
            _finalize_request(request_id, request_generation, "response_too_large",
                              response_size_bytes=exc.size - 1, response_too_large=True,
                              finished_at_epoch=time.time())
            _safe_sendall(conn, _format_client_response(
                protocol_version, request_id, "transport_unknown", "NAK",
                "RESPONSE_TOO_LARGE", request_digest_sha256=request_digest,
            ))
            return
        except RequestNotStarted:
            raise
        except Exception as exc:
            poison = str(exc) or "unknown ledger execution"
            _finalize_request(request_id, request_generation, "transport_unknown",
                              finished_at_epoch=time.time())
            _safe_sendall(conn, _format_client_response(
                protocol_version, request_id, "transport_unknown", "NAK",
                poison, request_digest_sha256=request_digest,
            ))
            return
        response_bytes_seen = len(returnData) - 1
        response_too_large = len(returnData) > _MAX_RESPONSE_BYTES
        was_timed_out = timed_out_event.is_set() or late_wait_event.is_set()

        # Cancel watchdog timer
        watchdog_timer.cancel()

        if isinstance(returnData, bytearray):
            response_bytes = "".join(chr(item) for item in returnData)
        elif isinstance(returnData, unicode):
            response_bytes = returnData.encode("utf-8")
        else:
            response_bytes = returnData
        response_digest = (
            None
            if response_too_large
            else hashlib.sha256(response_bytes).hexdigest()
        )
        first = response_bytes[:1] if response_bytes else b""
        marker = "STX" if first in ("\x02", b"\x02") else "NAK"
        payload_bytes = response_bytes[1:]
        payload_digest = hashlib.sha256(payload_bytes).hexdigest()
        if response_too_large:
            final_state = "response_too_large"
            response_for_client = _format_client_response(
                protocol_version, request_id, "transport_unknown", "NAK",
                "RESPONSE_TOO_LARGE", request_digest_sha256=request_digest,
            )
            response_for_cache = None
        else:
            final_state = (
                ("succeeded_after_timeout" if marker == "STX" else "failed_after_timeout")
                if was_timed_out
                else ("succeeded" if marker == "STX" else "failed")
            )
            response_for_cache = _format_client_response(
                protocol_version, request_id, final_state, marker, payload_bytes,
                request_digest_sha256=request_digest,
            )
            response_for_client = (
                _format_client_response(
                    protocol_version, request_id, "timed_out_unknown", "NAK",
                    "TimeoutError", request_digest_sha256=request_digest,
                )
                if was_timed_out
                else response_for_cache
            )
        finished_at_epoch = time.time()
        terminal_proof = None
        if not response_too_large:
            terminal_proof = _build_terminal_proof(
                final_state,
                request_id,
                request_digest,
                operation_class,
                protocol_version,
                request_generation,
                marker,
                response_digest,
                payload_digest,
                response_bytes_seen,
                finished_at_epoch,
            )
        finalize_fields = {
            "response_bytes": response_for_cache,
            "finished_at_epoch": finished_at_epoch,
            "response_marker": marker,
            "response_digest_sha256": response_digest,
            "payload_digest_sha256": (
                None if response_too_large else payload_digest
            ),
            "response_size_bytes": response_bytes_seen,
            "response_too_large": response_too_large,
        }
        if terminal_proof is not None:
            finalize_fields["terminal_proof"] = terminal_proof
        _finalize_request(
            request_id,
            request_generation,
            final_state,
            **finalize_fields
        )

        _safe_sendall(conn, response_for_client)

        # Stats: count this call and tag as error if SKILL sent NAK
        # (0x15) or the response is empty/malformed.  Throttled emit
        # below pushes the totals to SKILL via stderr.
        global _RB_CALLS, _RB_ERRORS
        _RB_CALLS += 1
        _first = returnData[:1] if returnData else b""
        if isinstance(_first, str):
            _is_ok = (_first == "\x02")
        else:
            _is_ok = (_first == b"\x02")
        if not _is_ok:
            _RB_ERRORS += 1
        _emit_stat()


    except RequestProtocolError as e:
        _safe_sendall(conn, ("\x15{0}".format(str(e))).encode("utf-8"))
    except ValueError as e:
        # Python 2.7 compatibility: handle JSON decode errors
        error_msg = "\x15JSONDecodeError: {0}".format(str(e))
        if hasattr(error_msg, 'encode'):  # Check if it's unicode
            error_msg = error_msg.encode('utf-8')
        _safe_sendall(conn, error_msg)
    except ResponseStreamClosed:
        if request_id and request_generation:
            _handle_stream_closed(request_id, request_generation)
        _safe_sendall(conn, _format_client_response(
            protocol_version if "protocol_version" in locals() else 2,
            request_id, "transport_unknown", "NAK",
            "RESPONSE_STREAM_CLOSED",
            request_digest_sha256=(request_digest if "request_digest" in locals() else None),
        ))
        sys.stderr.write("ERROR: CIW response stream closed; retiring daemon.\n")
        sys.stderr.flush()
        _RETIRE_EVENT.set()
    except ResponseDrainTimeout:
        if request_id and request_generation:
            _finalize_request(
                request_id,
                request_generation,
                "orphaned_unknown_response_drain_timeout",
                finished_at_epoch=time.time(),
            )
        _safe_sendall(conn, _format_client_response(
            protocol_version if "protocol_version" in locals() else 2,
            request_id, "transport_unknown", "NAK",
            "RESPONSE_DRAIN_TIMEOUT_DAEMON_RETIRED",
            request_digest_sha256=(request_digest if "request_digest" in locals() else None),
        ))
        sys.stderr.write("ERROR: response drain deadline exceeded; retiring daemon.\n")
        sys.stderr.flush()
        _RETIRE_EVENT.set()
    except Exception as e:
        # Python 2.7 compatibility: except Exception, e syntax
        traceback.print_exc()
        if request_id and request_generation:
            _finalize_request(
                request_id,
                request_generation,
                "failed_internal",
                finished_at_epoch=time.time(),
            )
        _safe_sendall(conn, _format_client_response(
            protocol_version if "protocol_version" in locals() else 2,
            request_id,
            "transport_unknown" if request_generation else "rejected",
            "NAK",
            str(e),
            request_digest_sha256=(request_digest if "request_digest" in locals() else None),
        ))
    finally:
        if lane_owned:
            _RECOVERY.finish_legacy(poison)
        if warning_timer:
            warning_timer.cancel()
        if watchdog_timer:
            watchdog_timer.cancel()
        _safe_close_connection(conn)


def _finish_exclusive_request(request_id, request_generation):
    """Release a generation-scoped gate only after a proved terminal frame."""
    global _EXCLUSIVE_REQUEST_ID, _EXCLUSIVE_REQUEST_GENERATION
    with _STATE_LOCK:
        if (
            not request_id
            or _EXCLUSIVE_REQUEST_ID != request_id
            or _EXCLUSIVE_REQUEST_GENERATION != request_generation
        ):
            return False
        entry = _REQUESTS.get(request_id)
        if (
            isinstance(entry, dict)
            and entry.get("request_generation") == request_generation
            and entry.get("state") in _EXCLUSIVE_RELEASE_STATES
        ):
            _EXCLUSIVE_REQUEST_ID = None
            _EXCLUSIVE_REQUEST_GENERATION = None
            try:
                _write_request_state()
            except Exception:
                _EXCLUSIVE_REQUEST_ID = request_id
                _EXCLUSIVE_REQUEST_GENERATION = request_generation
                _RETIRE_EVENT.set()
                raise
            return True
        _RETIRE_EVENT.set()
        _write_request_state()
        return False


def _request_worker():
    while True:
        admitted = _REQUEST_QUEUE.get()
        request_id = admitted[4] if len(admitted) > 4 else None
        request_generation = admitted[8] if len(admitted) > 8 else None
        try:
            _execute_admitted(admitted)
        except BaseException:
            traceback.print_exc()
        finally:
            _finish_exclusive_request(request_id, request_generation)
            _REQUEST_QUEUE.task_done()



def _reserve_direct(request_id, skill, channel):
    """Reserve a non-queued execution while holding the shared admission lock."""
    if _RETIRE_EVENT.is_set():
        return None, "BRIDGE_RETIRED"
    if request_id in _REQUESTS or _RECOVERY.has_submission(request_id):
        return None, "REQUEST_ALREADY_SEEN_NO_CACHED_RESPONSE"
    # A worker may already have popped the queue but not yet set ACTIVE.
    if (_EXCLUSIVE_REQUEST_ID or _ACTIVE_REQUEST_ID or not _REQUEST_QUEUE.empty()
            or any(item.get("state") == "queued" for item in _REQUESTS.values())):
        return None, "IPC lane is busy"
    generation = uuid.uuid4().hex
    now = time.time()
    _record_request(
        request_id, "running", request_generation=generation, operation_class="unknown",
        protocol_version=1, channel=channel, admitted_daemon_epoch=DAEMON_EPOCH,
        admitted_daemon_build_sha256=DAEMON_BUILD_SHA256 or None,
        request_digest_sha256=hashlib.sha256(("unknown\x00" + skill).encode("utf-8")).hexdigest(),
        queued_at_epoch=now, started_at_epoch=now, heartbeat_at_epoch=now, exclusive=False,
    )
    return generation, None


def _submit_admitted(request_id, skill):
    """Run submit-once through the same exclusion gate as framed requests."""
    with _STATE_LOCK:
        existing = _RECOVERY.existing_submission(request_id, skill)
        if existing is not None:
            return existing
        generation, reason = _reserve_direct(request_id, skill, "submit")
        if reason:
            if reason == "IPC lane is busy":
                return _RECOVERY.remember_busy(request_id, skill)
            state = "rejected"
            if reason == "REQUEST_ALREADY_SEEN_NO_CACHED_RESPONSE":
                state = "unknown"
            return dict(request_id=request_id, daemon_instance=_RECOVERY.instance_id,
                        state=state, diagnostic=reason)

        def execute(code):
            state = "transport_unknown"
            try:
                response = _execute_recoverable(code)
                state = "succeeded" if response.startswith("\x02") else "failed"
                return response
            except RequestNotStarted:
                state = "expired_before_dispatch"
                raise
            except FrameTooLarge:
                state = "response_too_large"
                raise
            finally:
                _finalize_request(request_id, generation, state, finished_at_epoch=time.time())

        try:
            reply = _RECOVERY.submit(request_id, skill, execute)
        except Exception:
            _finalize_request(request_id, generation, "transport_unknown", finished_at_epoch=time.time())
            raise
        if reply["state"] in ("busy", "rejected"):
            _finalize_request(request_id, generation, "expired_before_dispatch", finished_at_epoch=time.time())
        return reply


def _admit_legacy(request_id, skill):
    with _STATE_LOCK:
        generation, reason = _reserve_direct(request_id, skill, "legacy")
        if reason:
            return None, reason
        acquired, diagnostic = _RECOVERY.try_begin_legacy()
        if not acquired:
            _finalize_request(request_id, generation, "expired_before_dispatch", finished_at_epoch=time.time())
            return None, diagnostic
        return generation, None


def handle_external_connection(conn, addr):
    """Handle incoming TCP connections from Python clients."""
    queued = False
    try:
        data = _recv_request(conn)
        request_data = json.loads(data)
        if PROJECT or "protocol_version" in request_data or "frame_mac" in request_data or "auth_token" in request_data:
            queued = _admit_external_connection(conn, addr, request_data)
            return
        request_nonce = request_data.get("nonce")

        # Capability handshake: describe this daemon WITHOUT executing
        # anything (no "skill" field in the request, so even a pre-token
        # daemon cannot act on it).
        if request_data.get("op") == "hello":
            auth_error = _auth_error(request_data, "hello")
            if BRIDGE_TOKEN:
                if auth_error:
                    _safe_sendall(conn, "\x15" + auth_error)
                    return
                body = _capabilities_body()
                if isinstance(body, unicode):
                    body = body.encode("utf-8")
                resp_mac = _mac_hex(_RESP_DOMAIN, str(request_nonce), "\x02", body)
                _safe_sendall(conn, "\x02" + resp_mac + body)
            else:
                body = _capabilities_body()
                if isinstance(body, unicode):
                    body = body.encode("utf-8")
                _safe_sendall(conn, "\x02" + body)
            return

        if request_data.get("op") in ("submit", "receipt"):
            auth_error = _auth_error(request_data, "recoverable")
            if auth_error:
                if isinstance(auth_error, unicode):
                    auth_error = auth_error.encode("utf-8")
                _safe_sendall(conn, "\x15" + auth_error)
                return
            request_id = request_data.get("request_id")
            if not valid_request_id(request_id):
                reply = {
                    "request_id": request_id if isinstance(request_id, basestring) else "",
                    "daemon_instance": _RECOVERY.instance_id,
                    "state": "rejected",
                    "diagnostic": "request_id must be exactly 32 lowercase hex characters",
                }
            elif request_data.get("daemon_instance") != _RECOVERY.instance_id:
                reply = {
                    "request_id": request_id,
                    "daemon_instance": _RECOVERY.instance_id,
                    "state": "rejected",
                    "diagnostic": "daemon_instance mismatch; request was not executed",
                }
            elif request_data["op"] == "receipt":
                reply = _RECOVERY.receipt(request_id)
            else:
                reply = _submit_admitted(request_id, request_data["skill"])
                # A client may let the reply wait briefly for a quick result.
                wait_ms = request_data.get("wait_ms")
                if (reply.get("state") == "running" and isinstance(wait_ms, int)
                        and not isinstance(wait_ms, bool) and wait_ms > 0):
                    reply = _RECOVERY.wait(request_id, wait_ms / 1000.0)
            _send_recovery_reply(conn, request_nonce, reply)
            return

        auth_error = _auth_error(request_data, "bound" if request_data.get("op") == "execute" else "req")
        if auth_error:
            # Unauthenticated or foreign client: refuse without executing.
            if isinstance(auth_error, unicode):
                auth_error = auth_error.encode("utf-8")
            _safe_sendall(conn, "\x15" + auth_error)
            return

        legacy_id = str(request_nonce or uuid.uuid4().hex)
        generation, diagnostic = _admit_legacy(legacy_id, request_data["skill"])
        if not generation:
            return_data = "\x15BusyError: " + diagnostic
            _safe_sendall(conn, _signed_response(request_nonce, return_data))
            return

        poison = None
        state = "transport_unknown"
        try:
            return_data = _transmit_and_read(
                request_data["skill"], request_data["timeout"]
            )
            state = "succeeded" if return_data[:1] == b"\x02" else "failed"
        except FrameTooLarge:
            state = "response_too_large"
            return_data = b"\x15RESPONSE_TOO_LARGE"
        except RequestNotStarted as exc:
            state = "expired_before_dispatch"
            return_data = "\x15" + _format_exception(exc)
        except ExecutionUncertain as exc:
            poison = _format_exception(exc) or "legacy execution outcome is unknown"
            return_data = "\x15" + poison
        except Exception as exc:
            poison = "unexpected legacy failure after possible transmission: " + _format_exception(exc)
            return_data = "\x15" + poison
        finally:
            with _STATE_LOCK:
                _RECOVERY.finish_legacy(poison)
                _finalize_request(legacy_id, generation, state, finished_at_epoch=time.time())

        _safe_sendall(conn, _signed_response(request_nonce, return_data))

        # Stats: count this call and tag as error if SKILL sent NAK
        # (0x15) or the response is empty/malformed.  Throttled emit
        # below pushes the totals to SKILL via stderr.
        global _RB_CALLS, _RB_ERRORS
        _RB_CALLS += 1
        _first = return_data[:1] if return_data else ""
        if isinstance(_first, str):
            _is_ok = (_first == "\x02")
        else:
            _is_ok = (_first == b"\x02")
        if not _is_ok:
            _RB_ERRORS += 1
        _emit_stat()

    except ValueError as e:
        # Python 2.7 compatibility: handle JSON decode errors
        _safe_sendall(conn, "\x15JSONDecodeError: " + _format_exception(e))
    except socket.timeout:
        _safe_sendall(conn, "\x15TimeoutError: incomplete request")
    except Exception as e:
        # Python 2.7 compatibility: except Exception, e syntax
        traceback.print_exc()
        _safe_sendall(conn, "\x15" + _format_exception(e))
    finally:
        if not queued:
            _safe_close_connection(conn)


def _request_auth_kind(request_data):
    op = request_data.get("op")
    if op == "hello":
        return "hello"
    if op in ("submit", "receipt"):
        return "recoverable"
    if op == "execute":
        return "bound"
    return "req"


def _reject_connection_limit(conn, reject_slots):
    """Reply to overflow connections without consuming a worker slot or nonce.

    Under token auth, read the request with a short bounded timeout and sign
    the BusyError only after verifying the client's request MAC so legitimate
    clients retry instead of hitting DaemonAuthError while unauthorized peers
    never receive a signed frame.
    """
    try:
        try:
            data = _recv_request(conn, timeout=_BUSY_REJECT_TIMEOUT)
            request_data = json.loads(data)
        except Exception:
            if not BRIDGE_TOKEN:
                _safe_sendall(conn, _BUSY_LIMIT_REPLY)
            return
        if not BRIDGE_TOKEN:
            _safe_sendall(conn, _BUSY_LIMIT_REPLY)
            return
        if not isinstance(request_data, dict):
            return
        kind = _request_auth_kind(request_data)
        auth_error = _auth_error(request_data, kind, consume_nonce=False)
        if auth_error:
            _safe_sendall(conn, "\x15" + _to_utf8_bytes(auth_error))
            return
        request_nonce = request_data.get("nonce")
        _safe_sendall(conn, _signed_response(request_nonce, _BUSY_LIMIT_REPLY))
    finally:
        _safe_close_connection(conn)
        reject_slots.release()


def _dispatch_overflow_connection(conn, reject_slots):
    """Handle a connection accepted while all worker slots are occupied."""
    if reject_slots.acquire(False):
        rejector = threading.Thread(
            target=_reject_connection_limit,
            args=(conn, reject_slots),
            name="ramic-busy-reject",
        )
        rejector.daemon = True
        try:
            rejector.start()
            return
        except Exception:
            reject_slots.release()
    if not BRIDGE_TOKEN:
        _safe_sendall(conn, _BUSY_LIMIT_REPLY)
    _safe_close_connection(conn)


def _accept_next(server_sock):
    """Accept one client socket, surviving transient errors without crashing."""
    try:
        return server_sock.accept()
    except socket.timeout:
        return None
    except (socket.error, OSError) as exc:
        err = getattr(exc, "errno", None)
        if err is None and exc.args and isinstance(exc.args[0], int):
            err = exc.args[0]
        if err in _TRANSIENT_ACCEPT_ERRNOS:
            try:
                sys.stderr.write("[RB-accept] transient accept error (%s); continuing\n" % (exc,))
                sys.stderr.flush()
            except Exception:
                pass
            return None
        if err in _RESOURCE_ACCEPT_ERRNOS:
            try:
                sys.stderr.write("[RB-accept] fd limit reached (%s); backing off\n" % (exc,))
                sys.stderr.flush()
            except Exception:
                pass
            time.sleep(0.05)
            return None
        try:
            sys.stderr.write("[RB-accept] fatal accept error (%s); stopping listener\n" % (exc,))
            sys.stderr.flush()
        except Exception:
            pass
        return _ACCEPT_STOP


def _connection_thread(conn, addr, slots):
    try:
        handle_external_connection(conn, addr)
    finally:
        slots.release()

def start_server():
    global PORT, _INSTANCE_LEASE
    """Start the TCP server to accept client connections."""
    # Python 2.7 compatibility: don't use context manager for socket
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        # Socket options for address reuse
        # Only use SO_REUSEADDR to allow quick restart after crash
        # Remove SO_REUSEPORT to prevent multiple daemons on same port
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

        # Try to bind with error handling for port conflicts
        if not PROJECT and (PORT == 0 or os.environ.get("RB_AUTO_PORT") == "1"):
            try:
                from ramic_registry import bind_instance
            except ImportError:
                from virtuoso_bridge.virtuoso.basic.resources.ramic_registry import bind_instance
            try:
                _INSTANCE_LEASE = bind_instance(
                    s, HOST, PORT, pid=virtuoso_pid, backlog=_LISTEN_BACKLOG,
                    work_dir=os.environ.get("RB_VIRTUOSO_WORK_DIR") or os.getcwd())
            except socket.error as exc:
                if exc.errno == errno.EADDRINUSE:
                    sys.stderr.write("ERROR: Requested port is already in use; clear the explicit fixed-port request or choose a free port.\n")
                    raise SystemExit(1)
                raise
            PORT = _INSTANCE_LEASE.metadata["port"]
        else:
            try:
                s.bind((HOST, PORT))
            except socket.error as exc:
                if exc.errno == errno.EADDRINUSE:
                    sys.stderr.write("ERROR: Port %s is already in use. Leave the existing session running; load the automatic bootstrap or use RBSetPort(port).\n" % PORT)
                    raise SystemExit(1)
                raise
            s.listen(_LISTEN_BACKLOG)
        # Banner -- SKILL side parses this from stderr to populate
        # RBLastPid / RBLastBind / RBLastHost / RBLastIP for the monitor
        # display.  Format is frozen:
        #   "[RB-banner] pid=N bind=H:P host=NAME ip=A.B.C.D"
        try:
            _hn = socket.gethostname() or "unknown"
        except Exception:
            _hn = "unknown"
        _ip = ""
        try:
            _probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                _probe.connect(("8.8.8.8", 80))
                _ip = _probe.getsockname()[0]
            finally:
                _probe.close()
        except Exception:
            try:
                _ip = socket.gethostbyname(socket.gethostname())
            except Exception:
                _ip = ""
        sys.stderr.write(
            "[RB-banner] pid={0} bind={1}:{2} host={3} ip={4} auth={5}\n".format(
                os.getpid(), HOST, PORT, _hn, (_ip or "unknown"),
                ("on" if BRIDGE_TOKEN else "off"),
            )
        )
        sys.stderr.flush()
        start_pipe_monitor(stdin_fd)
        if AUTH_TOKEN_FILE and not AUTH_TOKEN:
            sys.stderr.write("ERROR: daemon auth token file is missing or empty.\n")
            sys.exit(2)
        heartbeat = threading.Thread(target=_heartbeat_loop, name="bridge-heartbeat")
        heartbeat.daemon = True
        heartbeat.start()
        worker = threading.Thread(target=_request_worker, name="bridge-ciw-worker")
        worker.daemon = True
        worker.start()
        _write_request_state()
        slots = threading.BoundedSemaphore(_MAX_CONNECTIONS)
        reject_slots = threading.BoundedSemaphore(_MAX_BUSY_REJECTORS)
        s.settimeout(1.0)
        while not _RETIRE_EVENT.is_set():
            accepted = _accept_next(s)
            if accepted is None:
                continue
            if accepted is _ACCEPT_STOP:
                break
            conn, addr = accepted
            try:
                conn.settimeout(_CONNECTION_TIMEOUT)
            except (socket.error, OSError):
                _safe_close_connection(conn)
                continue
            if not slots.acquire(False):
                _dispatch_overflow_connection(conn, reject_slots)
                continue
            worker = threading.Thread(
                target=_connection_thread,
                args=(conn, addr, slots),
                name="ramic-connection",
            )
            worker.daemon = True
            try:
                worker.start()
            except Exception:
                slots.release()
                _safe_close_connection(conn)
    finally:
        s.close()

# Start the server
if __name__ == "__main__":
    if _owner is not None:
        _owner.start_monitor()
    start_server()
