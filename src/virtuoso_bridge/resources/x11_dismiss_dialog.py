#!/usr/bin/env python2
"""X11 dialog finder and dismisser. Runs on the remote Virtuoso host.

Usage:
    python2 x11_dismiss_dialog.py [DISPLAY] [--dismiss]

Output (stdout): JSON lines, one per dialog found:
    {"window_id": "0x2e01f16", "title": "Save Changes", "x": 1010, "y": 378, "w": 239, "h": 142}

With --dismiss: sends Enter key to each dialog found.
DISPLAY auto-detected from running virtuoso process if omitted.

Exit codes: 0 = dialogs found/dismissed, 1 = no dialogs found, 2 = error
"""
import ctypes
import contextlib
import ctypes.util
import hashlib
import json
import os
import re
import socket
import subprocess
import sys
import threading
import time

try:
    string_types = (basestring,)
except NameError:
    string_types = (str,)

try:
    integer_types = (int, long)
except NameError:
    integer_types = (int,)

VIRTUOSO_WM_CLASSES = ["virtuoso", "libManager"]
KNOWN_MODAL_ACTIONS = {
    "ade explorer update and run": "enter",
    "ade assembler message 1749": "alt-o",
}

_INSPECTION_TIMEOUT_SECONDS = 2.0
_INSPECTION_TOTAL_TIMEOUT_SECONDS = 15.0
_MAX_INSPECTION_WINDOWS = 1024
_ACTIVE_INPUT_FENCE_FD = None
_MAX_OWNERSHIP_DEPTH = 16
_MAX_ROOT_WINDOW_CHILDREN = 16384
_MAX_FRAME_SEARCH_DEPTH = 8
_MAX_X11_NATIVE_QUERIES = 4096


# XAUTHORITY of the shell that started this helper (usually unset over SSH).
# Restored whenever a selected X11 environment names no cookie file of its own.
_SHELL_XAUTHORITY = os.environ.get("XAUTHORITY")


class _InspectionFailure(Exception):
    pass


class _InspectionBudgetExceeded(_InspectionFailure):
    pass


class _InspectionBadWindow(_InspectionFailure):
    """X11 BadWindow (error code 3) for a specific queried XID."""
    pass


def find_x11_envs(user=None):
    """Return X11 environments for all interactive Virtuoso processes."""
    candidates = []
    try:
        pids = subprocess.check_output(
            ["pgrep", "-u", user or os.environ.get("USER", ""), "-x", "virtuoso"],
            stderr=subprocess.PIPE
        ).decode().split()
        for pid in pids:
            pid = pid.strip()
            if not pid:
                continue
            # Skip batch processes (have -nograph in cmdline)
            try:
                cmdline = open("/proc/%s/cmdline" % pid, "rb").read()
                if b"-nograph" in cmdline:
                    continue
            except (IOError, OSError):
                pass
            env_file = "/proc/%s/environ" % pid
            try:
                data = open(env_file, "rb").read()
                info = {}
                info["DISPLAY"] = None
                info["XAUTHORITY"] = None
                for chunk in data.split(b"\x00"):
                    if chunk.startswith(b"DISPLAY="):
                        info["DISPLAY"] = chunk.split(b"=", 1)[1].decode()
                    elif chunk.startswith(b"XAUTHORITY="):
                        info["XAUTHORITY"] = chunk.split(b"=", 1)[1].decode()
                if info["DISPLAY"]:
                    candidates.append(info)
            except (IOError, OSError):
                continue
    except (subprocess.CalledProcessError, OSError):
        pass

    unique = []
    seen = set()
    for candidate in candidates:
        key = (candidate.get("DISPLAY"), candidate.get("XAUTHORITY"))
        if key not in seen:
            seen.add(key)
            unique.append(candidate)
    return unique


def _display_key(display):
    """(host, display number) of a DISPLAY string; the screen suffix is ignored.

    ":7", ":7.0" and "unix:7" name the same local server; "localhost:10.0"
    (a TCP or forwarded display) does not.
    """
    if not isinstance(display, string_types):
        return None
    match = re.match(r"^([^:]*):([0-9]+)(?:\.[0-9]+)?$", display.strip())
    if not match:
        return None
    host = match.group(1)
    if host == "unix":
        host = ""
    return (host, int(match.group(2)))


def _same_display(a, b):
    if a == b:
        return True
    key = _display_key(a)
    return key is not None and key == _display_key(b)


def _xauthority_connects(display, xauthority):
    env = os.environ.copy()
    env["DISPLAY"] = display
    if xauthority:
        env["XAUTHORITY"] = xauthority
    else:
        env.pop("XAUTHORITY", None)
    try:
        _bounded_check_output(["xwininfo", "-root"], env=env)
    except _InspectionFailure:
        return False
    return True


def _explicit_display_env(display):
    """X11 environment for one explicitly requested DISPLAY.

    xvfb-run and cdsXvfb-run give each X server its own cookie file, named only
    in the environment of the processes started under it, so the SSH shell's
    XAUTHORITY usually cannot connect. Take the cookie file from this user's
    interactive Virtuoso processes on exactly this display, never from another
    display (window ids repeat across displays), and fall back to the shell's
    own XAUTHORITY when none names one.
    """
    candidates = []
    for env in find_x11_envs():
        xauthority = env.get("XAUTHORITY")
        if xauthority and _same_display(env.get("DISPLAY"), display) and xauthority not in candidates:
            candidates.append(xauthority)
    if len(candidates) > 1:
        working = [xauthority for xauthority in candidates if _xauthority_connects(display, xauthority)]
        candidates = working or candidates
    return {"DISPLAY": display, "XAUTHORITY": candidates[0] if candidates else _SHELL_XAUTHORITY}


def _pinned_process_env(pid_text, display):
    """X11 environment of one explicitly selected Virtuoso process (--pid)."""
    if not (isinstance(pid_text, string_types) and re.match(r"^[0-9]+$", pid_text.strip())) \
            or int(pid_text.strip()) <= 0:
        raise _InspectionFailure("--pid requires a positive integer")
    process_env = _read_process_x11_env(int(pid_text.strip()))
    if display and not _same_display(display, process_env["DISPLAY"]):
        raise _InspectionFailure(
            "supplied DISPLAY %s disagrees with process DISPLAY %s"
            % (display, process_env["DISPLAY"])
        )
    return {"DISPLAY": process_env["DISPLAY"], "XAUTHORITY": process_env.get("XAUTHORITY")}


def find_x11_env(user=None):
    """Return the first interactive Virtuoso X11 environment for compatibility."""
    candidates = find_x11_envs(user)
    if not candidates:
        return {"DISPLAY": None, "XAUTHORITY": None}

    return candidates[0]


def _parse_window_line(line):
    """Parse one xwininfo tree/children line."""
    line = line.strip()
    if not line.startswith("0x"):
        return None
    parts = line.split(None, 1)
    if not parts:
        return None
    win = {"id": parts[0], "title": "", "class": [], "geometry": {}}
    if '"' in line:
        try:
            start = line.index('"') + 1
            end = line.index('"', start)
            win["title"] = line[start:end]
        except ValueError:
            pass
    class_match = re.search(r":\s*\(([^)]*)\)", line)
    if class_match:
        win["class"] = re.findall(r'"([^"]*)"', class_match.group(1))
    geo_match = re.search(r"(\d+)x(\d+)([+-]\d+)([+-]\d+)", line)
    if geo_match:
        win["geometry"] = {
            "w": int(geo_match.group(1)),
            "h": int(geo_match.group(2)),
            "x": int(geo_match.group(3)),
            "y": int(geo_match.group(4)),
        }
    return win


def _is_virtuoso_class(classes):
    lowered = [c.lower() for c in (classes or [])]
    for cls in VIRTUOSO_WM_CLASSES:
        if cls.lower() in lowered:
            return True
    return False


def _read_xprop_metadata(win_id):
    """Read title/class without xwininfo's locale-dependent conversion."""
    try:
        output = subprocess.check_output(
            ["xprop", "-id", win_id, "_NET_WM_NAME", "WM_NAME", "WM_CLASS"],
            stderr=subprocess.PIPE
        ).decode("utf-8", "replace")
    except (subprocess.CalledProcessError, OSError):
        return {"title": "", "class": []}
    titles = {}
    classes = []
    for line in output.splitlines():
        values = [_unescape_xprop_string(v) for v in re.findall(r'"((?:\\.|[^"\\])*)"', line)]
        if line.startswith("WM_NAME(") and values:
            titles["wm"] = values[0]
        elif line.startswith("_NET_WM_NAME(") and values:
            titles["net"] = values[0]
        elif line.startswith("WM_CLASS(") and values:
            classes = values
    return {"title": titles.get("net") or titles.get("wm") or "", "class": classes}


def _repair_locale_damaged_metadata(window):
    title = window.get("title") or ""
    if "failure in conversion" not in title.lower():
        return window
    metadata = _read_xprop_metadata(window["id"])
    if metadata.get("title"):
        window["title"] = metadata["title"]
    if metadata.get("class"):
        window["class"] = metadata["class"]
    return window


def _read_window_info(win_id):
    try:
        info = subprocess.check_output(
            ["xwininfo", "-id", win_id],
            stderr=subprocess.PIPE
        ).decode("utf-8", "replace")
    except (subprocess.CalledProcessError, OSError):
        return {"geometry": {}, "mapped": False}
    geometry = {}
    mapped = False
    for il in info.splitlines():
        il = il.strip()
        try:
            if il.startswith("Absolute upper-left X:"):
                geometry["x"] = int(il.split(":")[1].strip())
            elif il.startswith("Absolute upper-left Y:"):
                geometry["y"] = int(il.split(":")[1].strip())
            elif il.startswith("Width:"):
                geometry["w"] = int(il.split(":")[1].strip())
            elif il.startswith("Height:"):
                geometry["h"] = int(il.split(":")[1].strip())
            elif "Map State:" in il and "IsViewable" in il:
                mapped = True
        except (ValueError, IndexError):
            pass
    return {"geometry": geometry, "mapped": mapped}


WINDOW_INPUT_ACTIONS = ("move", "click", "double-click", "scroll", "drag", "text", "key")


def keyboard_chords(action, text=None, key=None):
    """Validate a bounded request; never interpret text as shortcuts."""
    names = {"Tab": "Tab", "Enter": "Return", "Return": "Return",
             "Esc": "Escape", "Escape": "Escape", "Backspace": "BackSpace",
             "Delete": "Delete", "Left": "Left", "Right": "Right",
             "Up": "Up", "Down": "Down", "Home": "Home", "End": "End",
             "Space": "space", "PageUp": "Prior", "PageDown": "Next",
             "Insert": "Insert"}
    names.update(("F%d" % i, "F%d" % i) for i in range(1, 13))
    if action == "text":
        if key is not None or not text or len(text) > 256:
            raise ValueError("text requires 1-256 printable ASCII characters and no key")
        if any(ord(c) < 32 or ord(c) > 126 for c in text):
            raise ValueError("text supports printable ASCII only; use key for control keys")
        return [[ord(c)] for c in text]
    if action == "key":
        if text is not None or not key:
            raise ValueError("key requires one named key/chord and no text")
        parts = key.split("+")
        mods = {"Ctrl": "Control_L", "Shift": "Shift_L", "Alt": "Alt_L", "Super": "Super_L"}
        if len(parts) > 5 or len(set(parts[:-1])) != len(parts[:-1]):
            raise ValueError("invalid key modifiers")
        if any(p not in mods for p in parts[:-1]):
            raise ValueError("supported modifiers: Ctrl, Shift, Alt, Super")
        last = parts[-1]
        symbol = names.get(last)
        if symbol is None and len(last) == 1 and ord(last) < 128 and last.isalnum():
            symbol = ord(last.lower())
        if symbol is None:
            raise ValueError("unsupported key name")
        return [[mods[p] for p in parts[:-1]] + [symbol]]
    if text is not None or key is not None:
        raise ValueError("text/key payload is only valid for keyboard actions")
    return None


def _configure_keyboard_x11(xlib, xtst):
    p, u = ctypes.c_void_p, ctypes.c_ulong
    xlib.XGetInputFocus.argtypes = [p, ctypes.POINTER(u), ctypes.POINTER(ctypes.c_int)]
    xlib.XQueryTree.argtypes = [p, u, ctypes.POINTER(u), ctypes.POINTER(u),
                              ctypes.POINTER(ctypes.POINTER(u)), ctypes.POINTER(ctypes.c_uint)]
    xlib.XFree.argtypes = [p]
    xlib.XStringToKeysym.argtypes = [ctypes.c_char_p]
    xlib.XStringToKeysym.restype = u
    xlib.XKeysymToKeycode.argtypes = [p, u]
    xlib.XKeysymToKeycode.restype = ctypes.c_ubyte
    xlib.XKeycodeToKeysym.argtypes = [p, ctypes.c_ubyte, ctypes.c_int]
    xlib.XKeycodeToKeysym.restype = u
    xlib.XQueryKeymap.argtypes = [p, ctypes.c_void_p]
    xlib.XQueryPointer.argtypes = [p, u, ctypes.POINTER(u), ctypes.POINTER(u)] + [ctypes.POINTER(ctypes.c_int)] * 4 + [ctypes.POINTER(ctypes.c_uint)]
    xtst.XTestFakeKeyEvent.argtypes = [p, ctypes.c_uint, ctypes.c_int, u]
    xtst.XTestFakeKeyEvent.restype = ctypes.c_int


class KeyboardFocusError(RuntimeError):
    def __init__(self, focus, target, chain):
        RuntimeError.__init__(self, "keyboard focus is outside target window; inspect focus and popup routing before choosing a delivery target")
        self.observation = dict(focus=hex(focus), target=hex(target),
                                ancestor_chain=[hex(item) for item in chain])


def _keyboard_focus(xlib, dpy, target):
    focus, revert = ctypes.c_ulong(), ctypes.c_int()
    xlib.XGetInputFocus(dpy, ctypes.byref(focus), ctypes.byref(revert))
    original = focus.value
    current = original
    chain = []
    for _ in range(64):
        chain.append(current)
        if current == target:
            return original
        if current in (0, 1):
            break
        root, parent, count = ctypes.c_ulong(), ctypes.c_ulong(), ctypes.c_uint()
        children = ctypes.POINTER(ctypes.c_ulong)()
        ok = xlib.XQueryTree(dpy, current, ctypes.byref(root), ctypes.byref(parent),
                            ctypes.byref(children), ctypes.byref(count))
        if children:
            xlib.XFree(children)
        if not ok or parent.value == current:
            break
        current = parent.value
    raise KeyboardFocusError(original, target, chain)


def _keyboard_input_focus(xlib, dpy, prepared, display, refresh_preflight):
    target = int(prepared['window_id'], 0)
    try:
        return _keyboard_focus(xlib, dpy, target)
    except KeyboardFocusError:
        options = prepared.get('input_options', {})
        parent = options.get('expected_parent')
        # Explicit popup-parent routing never redirects to an arbitrary same-PID window.
        if not parent or not options.get('expected_pid') or prepared['fingerprint'].get('transient_for') != parent:
            raise
        refreshed = refresh_preflight()
        if refreshed['fingerprint'] != prepared['fingerprint']:
            raise RuntimeError('popup changed before parent focus routing')
        windows = input_targets(options['expected_pid'], display)
        owner = _input_child_candidate(windows, parent)
        if not owner or not owner.get('mapped'):
            raise RuntimeError('popup parent is no longer a mapped owned window')
        return _keyboard_focus(xlib, dpy, int(parent, 0))


def _keyboard_idle(xlib, dpy, target):
    keys = ctypes.create_string_buffer(32)
    xlib.XQueryKeymap(dpy, keys)
    if any(bytearray(keys.raw)):
        raise RuntimeError("physical keys are held; refusing keyboard input")
    root, child, mask = ctypes.c_ulong(), ctypes.c_ulong(), ctypes.c_uint()
    coords = [ctypes.c_int() for _ in range(4)]
    if not xlib.XQueryPointer(dpy, target, ctypes.byref(root), ctypes.byref(child),
                             ctypes.byref(coords[0]), ctypes.byref(coords[1]),
                             ctypes.byref(coords[2]), ctypes.byref(coords[3]), ctypes.byref(mask)):
        raise RuntimeError("cannot inspect keyboard modifier state")
    # NumLock is harmless for the supported non-keypad symbols; other modifiers
    # (including CapsLock and mouse buttons) can alter input semantics.
    if mask.value & ~16:
        raise RuntimeError("active modifiers/buttons (including CapsLock); refusing input")


def _keyboard_codes(xlib, dpy, chords):
    result = []
    shift = xlib.XKeysymToKeycode(dpy, xlib.XStringToKeysym(b"Shift_L"))
    for chord in chords:
        codes = []
        for symbol in chord:
            sym = symbol if isinstance(symbol, int) else xlib.XStringToKeysym(symbol.encode("ascii"))
            code = xlib.XKeysymToKeycode(dpy, sym)
            if not code:
                raise ValueError("key is absent from current X keyboard map")
            if xlib.XKeycodeToKeysym(dpy, code, 0) != sym:
                if not shift or xlib.XKeycodeToKeysym(dpy, code, 1) != sym:
                    raise ValueError("key requires an unsupported keyboard layout/group")
                if shift not in codes:
                    codes.append(shift)
            if code not in codes:
                codes.append(code)
        result.append(codes)
    return result


def send_keyboard_input(display, prepared, timing, refresh_preflight, dry_run=False, evidence=None):
    """Require existing target focus; release every injected key even on failure."""
    result = dict(prepared)
    result.update(sent=False, events_sent=0, retry_safe=False, completion="not-sent", verified=False)
    dpy, held, backend = None, [], None
    try:
        xlib = ctypes.cdll.LoadLibrary(ctypes.util.find_library("X11") or "libX11.so.6")
        xtst = ctypes.cdll.LoadLibrary(ctypes.util.find_library("Xtst") or "libXtst.so.6")
        _configure_pointer_x11(xlib, xtst)
        _configure_keyboard_x11(xlib, xtst)
        dpy = xlib.XOpenDisplay(display.encode("ascii"))
        if not dpy:
            raise RuntimeError("cannot open display")
        backend = _InputBackend(prepared.get("input_options", {}).get("backend", "xtest"),
                                display, xlib, xtst, dpy)
        target = int(prepared["window_id"], 0)
        result["focus_before"] = hex(_keyboard_input_focus(xlib, dpy, prepared, display, refresh_preflight))
        result['focus_parent'] = prepared.get('input_options', {}).get('expected_parent')
        _keyboard_idle(xlib, dpy, target)
        codes = _keyboard_codes(xlib, dpy, prepared["chords"])
        refreshed = refresh_preflight()
        if refreshed["fingerprint"] != prepared["fingerprint"]:
            raise RuntimeError("target fingerprint changed")
        result["dry_run"] = dry_run
        if dry_run:
            result["planned_chords"] = codes
            return result
        if timing["settle_ms"]:
            time.sleep(timing["settle_ms"] / 1000.0)
        if refresh_preflight()["fingerprint"] != prepared["fingerprint"]:
            raise RuntimeError("target fingerprint changed")
        for chord in codes:
            _keyboard_input_focus(xlib, dpy, prepared, display, refresh_preflight)
            _keyboard_idle(xlib, dpy, target)
            backend.check()
            for code in chord:
                held.append(code)
                result["sent"] = True
                if evidence is not None: evidence.attempt()
                backend.event(("key", code, True))
                result["events_sent"] += 1
                if evidence is not None: evidence.event_done()
            for code in reversed(chord):
                if evidence is not None: evidence.attempt()
                backend.event(("key", code, False))
                held.remove(code)
                result["events_sent"] += 1
                if evidence is not None: evidence.event_done()
            _sync_or_raise(xlib, dpy, "keyboard input")
            backend.check()
            time.sleep(0.005)
        result["delivery"] = "events-sent; application effect requires separate verification"
        result["completion"] = "events-sent"
    except Exception as exc:
        result["error"] = str(exc)
        if isinstance(exc, KeyboardFocusError):
            result['focus_at_refusal'] = exc.observation
        result["completion"] = "unknown" if result["sent"] else "not-sent"
    finally:
        if dpy:
            for code in reversed(held):
                try:
                    backend.event(("key", code, False), cleanup=True)
                    result['events_sent'] += 1
                    if evidence is not None: evidence.event_done()
                except Exception as exc:
                    result.setdefault("cleanup_errors", []).append(str(exc))
            xlib.XSync(dpy, False)
            if backend is not None:
                backend.close()
            xlib.XCloseDisplay(dpy)
    return result
WINDOW_INPUT_POSTCONDITIONS = (
    "none", "still-mapped", "unmapped", "same-fingerprint", "title-contains",
)
_WINDOW_INPUT_MAX_DELAY_MS = 5000
_WINDOW_INPUT_MAX_DRAG_STEPS = 100


def _input_child_candidate(windows, window_id):
    """Return a currently discovered child candidate, never its WM frame."""
    for candidate in windows or []:
        child_id = candidate.get("dismiss_id") or candidate.get("window_id")
        if child_id == candidate.get("frame_id") and not candidate.get("owner_verified"):
            continue
        if child_id == window_id:
            return candidate
    return None


def _input_fingerprint(candidate):
    """Return the stable identity fields that guard a reused X11 id."""
    return {
        "window_id": candidate.get("dismiss_id") or candidate.get("window_id"),
        "frame_id": candidate.get("frame_id"),
        "title": candidate.get("title") or "",
        "class": list(candidate.get("class") or []),
        "pid": candidate.get("pid"),
        "transient_for": candidate.get("transient_for"),
    }


def _capture_window_input_state(display, window_id, expected_pid=None):
    """Capture a fresh discovery plus exact child xwininfo state."""
    windows = input_targets(expected_pid, display) if expected_pid else discover_windows(display)
    candidate = _input_child_candidate(windows, window_id)
    if candidate is None:
        return {"found": False, "window_id": window_id}
    info = candidate if expected_pid else _read_window_info(window_id)
    return {
        "found": True,
        "fingerprint": _input_fingerprint(candidate),
        "mapped": bool(info.get("mapped", False)),
        "geometry": info.get("geometry") or {},
    }


def _prepared_window_input_state(prepared):
    return {
        "found": True,
        "fingerprint": prepared["fingerprint"],
        "mapped": True,
        "geometry": dict(prepared["geometry"]),
    }


def _validate_window_input_timing(settle_ms=50, hold_ms=0,
                                  drag_duration_ms=0, drag_steps=1):
    """Normalize bounded timing knobs without changing the default behavior."""
    values = {
        "settle_ms": settle_ms,
        "hold_ms": hold_ms,
        "drag_duration_ms": drag_duration_ms,
        "drag_steps": drag_steps,
    }
    try:
        for key in values:
            values[key] = int(values[key])
    except (TypeError, ValueError):
        raise ValueError("window-input timing values must be integers")
    for key in ("settle_ms", "hold_ms", "drag_duration_ms"):
        if values[key] < 0 or values[key] > _WINDOW_INPUT_MAX_DELAY_MS:
            raise ValueError("%s must be from 0 to %d" % (key, _WINDOW_INPUT_MAX_DELAY_MS))
    if values["drag_steps"] < 1 or values["drag_steps"] > _WINDOW_INPUT_MAX_DRAG_STEPS:
        raise ValueError("drag_steps must be from 1 to %d" % _WINDOW_INPUT_MAX_DRAG_STEPS)
    return values


def preflight_window_input(windows, window_id, expect_title, action, x=None, y=None,
                           button=1, to_x=None, to_y=None, window_info=None,
                           text=None, key=None):
    """Validate a pointer operation without opening X11 or emitting events.

    ``windows`` must be a freshly discovered list from :func:`discover_windows`
    and ``window_info`` must be a fresh exact-target ``xwininfo`` response.
    This deliberately does not accept a WM frame id or cached geometry.
    """
    if not expect_title:
        raise ValueError("--expect-title is required")
    if action not in WINDOW_INPUT_ACTIONS:
        raise ValueError("unsupported action: %s" % action)
    chords = keyboard_chords(action, text, key)
    if chords is not None:
        if any(v is not None for v in (x, y, to_x, to_y)):
            raise ValueError("keyboard actions do not accept pointer coordinates")
        x, y = 0, 0
    try:
        button = int(button)
    except (TypeError, ValueError):
        raise ValueError("button must be an integer from 1 to 3")
    if button not in (1, 2, 3):
        raise ValueError("button must be from 1 to 3")
    try:
        x, y = int(x), int(y)
    except (TypeError, ValueError):
        raise ValueError("x and y must be integers")

    target = _input_child_candidate(windows, window_id)
    if target is None:
        raise ValueError("window id is not a currently discovered Virtuoso child: %s" % window_id)

    title = target.get("title") or ""
    if expect_title not in title:
        raise ValueError("window title does not contain expected text")

    info = window_info or {}
    if not info.get("mapped", False):
        raise ValueError("target window is not mapped/viewable")
    geometry = info.get("geometry") or {}
    try:
        root_x = int(geometry["x"])
        root_y = int(geometry["y"])
        width = int(geometry["w"])
        height = int(geometry["h"])
    except (KeyError, TypeError, ValueError):
        raise ValueError("target window has incomplete current geometry")
    if width <= 0 or height <= 0:
        raise ValueError("target window has invalid current geometry")

    if action == "drag":
        if to_x is None or to_y is None:
            raise ValueError("drag requires both --to-x and --to-y")
        try:
            to_x, to_y = int(to_x), int(to_y)
        except (TypeError, ValueError):
            raise ValueError("drag endpoint must be integer coordinates")
    elif to_x is not None or to_y is not None:
        raise ValueError("--to-x and --to-y are only valid for drag")

    points = [("x/y", x, y)]
    if action == "drag":
        points.append(("to-x/to-y", to_x, to_y))
    for label, point_x, point_y in points:
        if point_x < 0 or point_x >= width or point_y < 0 or point_y >= height:
            raise ValueError("%s is outside current target bounds" % label)

    prepared = {
        "window_id": window_id,
        "fingerprint": _input_fingerprint(target),
        "title": title,
        "action": action,
        "button": button,
        "geometry": {"x": root_x, "y": root_y, "w": width, "h": height},
        "relative": {"x": x, "y": y},
        "root": {"x": root_x + x, "y": root_y + y},
        "popup_menu": bool(target.get("popup_menu")),
    }
    if chords is not None:
        if expect_title != title:
            raise ValueError("keyboard actions require the exact window title")
        prepared["chords"] = chords
    if action == "drag":
        prepared["relative"].update({"to_x": to_x, "to_y": to_y})
        prepared["root"].update({"to_x": root_x + to_x, "to_y": root_y + to_y})
    return prepared


def build_window_input_events(prepared):
    """Return pointer events without their intervening timing delays."""
    return [step[1] for step in build_window_input_schedule(prepared, _validate_window_input_timing())
            if step[0] == "event"]


def build_window_input_schedule(prepared, timing):
    """Return event/sleep steps for a validated pointer operation."""
    action = prepared["action"]
    button = prepared["button"]
    root = prepared["root"]
    schedule = [("event", ("motion", root["x"], root["y"]))]
    if action == "move":
        return schedule
    if action == "scroll":
        steps = prepared.get("input_options", {}).get("scroll_steps", 1)
        wheel = 4 if steps > 0 else 5
        for _ in range(abs(steps)):
            schedule.extend([("event", ("button", wheel, True)),
                             ("event", ("button", wheel, False))])
        return schedule
    schedule.append(("event", ("button", button, True)))
    if timing["hold_ms"]:
        schedule.append(("sleep", timing["hold_ms"]))
    if action == "drag":
        steps = timing["drag_steps"]
        start_x, start_y = root["x"], root["y"]
        end_x, end_y = root["to_x"], root["to_y"]
        for step in range(1, steps + 1):
            if timing["drag_duration_ms"]:
                schedule.append(("sleep", float(timing["drag_duration_ms"]) / steps))
            schedule.append(("event", (
                "motion",
                start_x + ((end_x - start_x) * step // steps),
                start_y + ((end_y - start_y) * step // steps),
            )))
    schedule.append(("event", ("button", button, False)))
    if action == "double-click":
        schedule.extend([
            ("sleep", prepared.get("input_options", {}).get("click_interval_ms", 100)),
            ("event", ("button", button, True)),
            ("event", ("button", button, False)),
        ])
    return schedule


def validate_input_options(options=None):
    """Reject unknown and unbounded options before touching the display."""
    result = dict(backend="xtest", expected_pid=None, expected_parent=None,
                  modifiers="", scroll_steps=1, click_interval_ms=100,
                  post_timeout_ms=0, expected_geometry=None, expected_fingerprint=None,
                  observe_window_id=None, observe_title=None)
    if options is not None and not isinstance(options, dict):
        raise ValueError("input options must be an object")
    for name, value in (options or {}).items():
        if name not in result:
            raise ValueError("unknown input option: %s" % name)
        result[name] = value
    if result["backend"] not in ("xtest", "xdotool"):
        raise ValueError("backend must be xtest or xdotool")
    for name, low, high in (("scroll_steps", -100, 100),
                            ("click_interval_ms", 20, 1000), ("post_timeout_ms", 0, 10000)):
        value = result[name]
        if isinstance(value, bool) or not isinstance(value, integer_types) or not low <= value <= high:
            raise ValueError("%s must be an integer from %d to %d" % (name, low, high))
    if not result["scroll_steps"]:
        raise ValueError("scroll_steps cannot be zero")
    pid = result["expected_pid"]
    if pid is not None and (isinstance(pid, bool) or not isinstance(pid, integer_types) or pid <= 0):
        raise ValueError("expected_pid must be a positive integer")
    if result["expected_parent"] is not None:
        if pid is None:
            raise ValueError("expected_parent requires expected_pid")
        result["expected_parent"] = _normalize_xid(result["expected_parent"])
    if result['observe_window_id'] is not None or result['observe_title'] is not None:
        if pid is None or not isinstance(result['observe_title'],string_types) or not result['observe_title'] or len(result['observe_title'])>512:
            raise ValueError('Separate observation requires PID, window ID and exact title')
        result['observe_window_id']=_normalize_xid(result['observe_window_id'])
    modifiers = result["modifiers"]
    if not isinstance(modifiers, string_types):
        raise ValueError("modifiers must be a Ctrl+Shift+Alt+Super string")
    parts = modifiers.split("+") if modifiers else []
    if len(set(parts)) != len(parts) or any(p not in ("Ctrl", "Shift", "Alt", "Super") for p in parts):
        raise ValueError("supported modifiers: Ctrl, Shift, Alt, Super (no duplicates)")
    for field in ("expected_geometry", "expected_fingerprint"):
        if result[field] is not None and not isinstance(result[field], dict):
            raise ValueError("%s must be an object" % field)
    return result


def _input_inventory(pid, display=None):
    """Build the bounded, normalized inventory shared by input and capture."""
    validate_input_options({"expected_pid": pid})
    if pid is None:
        raise ValueError("input-targets requires a PID")
    process_env = _read_process_x11_env(pid)
    if display is not None and display != process_env["DISPLAY"]:
        raise ValueError("DISPLAY disagrees with selected process")
    display = _apply_x11_env(process_env)
    records = {}
    for raw in _inspect_window_inventory(display, process_env):
        record = dict(raw)
        for field in ("id", "frame_id", "transient_for", "client_leader"):
            if record.get(field):
                record[field] = _normalize_xid(record[field])
        if record['id'] in records:
            raise ValueError('duplicate window in input inventory')
        records[record["id"]] = record
    return records, display, process_env


def input_targets(pid, display=None):
    """Return mapped shells whose local Virtuoso ownership can be proved."""
    records, display, process_env = _input_inventory(pid, display)
    result = []
    for record in records.values():
        owner, reason = _resolve_window_owner(record["id"], records, pid, _local_hostnames(process_env))
        if owner == pid and record.get("mapped"):
            item = dict(record, window_id=record["id"], dismiss_id=record["id"],
                        pid=pid, owner_verified=True, display=display)
            result.append(item)
    return sorted(result, key=lambda item: item["window_id"])


def owned_window_proof(pid, display, window_id):
    records, display, process_env = _input_inventory(pid, display)
    window_id = _normalize_xid(window_id)
    owner, reason = _resolve_window_owner(window_id, records, pid, _local_hostnames(process_env))
    if owner != pid or not records.get(window_id, {}).get('mapped'):
        raise ValueError(reason or 'window is not mapped and owned by selected process')
    proof = {}
    def visit(current):
        if current in proof: return
        proof[current] = records[current]
        for field in ('transient_for', 'client_leader'):
            if records[current].get(field): visit(records[current][field])
    visit(window_id)
    target = dict(records[window_id],window_id=window_id,dismiss_id=window_id,
                  pid=pid,owner_verified=True,display=display)
    return dict(target=target,ownership=[proof[k] for k in sorted(proof)])


def _input_clock():
    return getattr(time, "monotonic", time.time)()


class _InputBackend(object):
    """Explicit dispatch only; failures never trigger another backend."""
    def __init__(self, name, display, xlib, xtst, dpy):
        self.name, self.xlib, self.xtst, self.dpy = name, xlib, xtst, dpy
        self.env = dict(os.environ, DISPLAY=display)
        self.deadline = _input_clock() + 30
        if name == "xdotool":
            self._command(["version"])
            xlib.XKeysymToString.argtypes = [ctypes.c_ulong]
            xlib.XKeysymToString.restype = ctypes.c_char_p

        self.x_error = False
        self.error_callback = _X_ERROR_HANDLER(self._on_x_error)
        self.previous_handler = xlib.XSetErrorHandler(ctypes.cast(self.error_callback, ctypes.c_void_p))

    def _on_x_error(self, _display, _error):
        self.x_error = True
        return 0

    def check(self):
        self.xlib.XSync(self.dpy, False)
        if self.x_error:
            raise RuntimeError("X11 rejected an input or target request")

    def close(self):
        self.xlib.XSetErrorHandler(self.previous_handler)

    def _command(self, args, cleanup=False):
        remaining = 2 if cleanup else min(2, self.deadline - _input_clock())
        if remaining <= 0:
            raise RuntimeError("input backend deadline exhausted")
        inherited = {} if _ACTIVE_INPUT_FENCE_FD is None else {'input_fence_fd': _ACTIVE_INPUT_FENCE_FD}
        return _bounded_check_output(["xdotool"] + args, env=self.env, timeout=remaining, **inherited)

    def event(self, event, cleanup=False):
        if not cleanup and _input_clock() >= self.deadline:
            raise RuntimeError("input backend deadline exhausted")
        kind, first, second = event
        if self.name == "xdotool":
            if kind == "motion":
                args = ["mousemove", "--", str(first), str(second)]
            elif kind == "button":
                args = ["mousedown" if second else "mouseup", str(first)]
            else:
                sym = self.xlib.XKeycodeToKeysym(self.dpy, first, 0)
                name = self.xlib.XKeysymToString(sym)
                if not name:
                    raise RuntimeError("keycode has no xdotool keysym")
                args = ["keydown" if second else "keyup", name.decode("ascii")]
            self._command(args, cleanup)
        elif kind == "motion":
            _xtest_or_raise(self.xtst.XTestFakeMotionEvent, "XTestFakeMotionEvent",
                            self.dpy, -1, first, second, 0)
        else:
            function = self.xtst.XTestFakeKeyEvent if kind == "key" else self.xtst.XTestFakeButtonEvent
            _xtest_or_raise(function, "XTestFakeKeyEvent" if kind == "key" else "XTestFakeButtonEvent",
                            self.dpy, first, second, 0)


def _configure_pointer_x11(xlib, xtst):
    """Declare ctypes signatures used by window-input XTest calls."""
    xlib.XOpenDisplay.argtypes = [ctypes.c_char_p]
    xlib.XOpenDisplay.restype = ctypes.c_void_p
    xlib.XCloseDisplay.argtypes = [ctypes.c_void_p]
    xlib.XFlush.argtypes = [ctypes.c_void_p]
    xlib.XRaiseWindow.argtypes = [ctypes.c_void_p, ctypes.c_ulong]
    xlib.XSetInputFocus.argtypes = [
        ctypes.c_void_p, ctypes.c_ulong, ctypes.c_int, ctypes.c_ulong,
    ]
    xlib.XSync.argtypes = [ctypes.c_void_p, ctypes.c_int]
    xlib.XSync.restype = ctypes.c_int
    xlib.XSetErrorHandler.argtypes = [ctypes.c_void_p]
    xlib.XSetErrorHandler.restype = ctypes.c_void_p
    xlib.XGetWindowAttributes.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.POINTER(_XWindowAttributes)]
    xlib.XTranslateCoordinates.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.c_ulong,
                                          ctypes.c_int, ctypes.c_int, ctypes.POINTER(ctypes.c_int),
                                          ctypes.POINTER(ctypes.c_int), ctypes.POINTER(ctypes.c_ulong)]
    xtst.XTestFakeMotionEvent.argtypes = [
        ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_ulong,
    ]
    xtst.XTestFakeMotionEvent.restype = ctypes.c_int
    xtst.XTestFakeButtonEvent.argtypes = [
        ctypes.c_void_p, ctypes.c_uint, ctypes.c_int, ctypes.c_ulong,
    ]
    xtst.XTestFakeButtonEvent.restype = ctypes.c_int


def _xtest_or_raise(function, name, *args):
    if not function(*args):
        raise RuntimeError("%s returned failure" % name)


def _sync_or_raise(xlib, dpy, phase):
    if not xlib.XSync(dpy, False):
        raise RuntimeError("XSync failed during %s" % phase)


class PointerPreconditionError(RuntimeError):
    pass


class PointerTargetMismatch(PointerPreconditionError):
    pass


def _point_window_chain(xlib, dpy, target, point):
    """Hit-test a root coordinate without moving the pointer or changing focus."""
    attrs = _XWindowAttributes()
    if not xlib.XGetWindowAttributes(dpy, target, ctypes.byref(attrs)) or attrs.map_state != 2:
        raise PointerPreconditionError("target is no longer viewable")
    current, chain = attrs.root, []
    for _ in range(64):
        if current in chain:
            raise PointerPreconditionError("cyclic window hit chain")
        chain.append(current)
        x, y, child = ctypes.c_int(), ctypes.c_int(), ctypes.c_ulong()
        if not xlib.XTranslateCoordinates(dpy, attrs.root, current, point['x'], point['y'],
                                          ctypes.byref(x), ctypes.byref(y), ctypes.byref(child)):
            raise PointerPreconditionError("cannot inspect input coordinate")
        if not child.value:
            return chain
        current = child.value
    raise PointerPreconditionError("window hit chain exceeds inspection limit")


def _related_pointer_popup(display, prepared, chain):
    pid = prepared.get('input_options', {}).get('expected_pid')
    if not pid:
        return None
    windows = input_targets(pid, display)
    source = _input_child_candidate(windows, prepared['window_id'])
    if not source or _input_fingerprint(source) != prepared['fingerprint']:
        return None
    for xid in reversed(chain):
        popup = _input_child_candidate(windows, hex(xid))
        if not popup or not popup.get('mapped'):
            continue
        if popup['window_id'] == prepared['window_id'] and popup.get('popup_menu'):
            return popup
        if (popup.get('popup_menu') and popup.get('client_leader') and
                popup['client_leader'] in (source.get('client_leader'), prepared['window_id'])):
            return popup
        current = popup
        visited = set()
        while current and current['window_id'] not in visited:
            visited.add(current['window_id'])
            parent = current.get('transient_for')
            if parent == prepared['window_id']:
                return popup
            current = _input_child_candidate(windows, parent)
    return None


def _pointer_geometry_guard(xlib, dpy, target, geometry, hit_test=False, related=None):
    """Use fast Xlib checks between events, keeping double-click timing usable."""
    attrs = _XWindowAttributes()
    if not xlib.XGetWindowAttributes(dpy, target, ctypes.byref(attrs)) or attrs.map_state != 2:
        raise PointerPreconditionError("target is no longer viewable")
    x, y, child = ctypes.c_int(), ctypes.c_int(), ctypes.c_ulong()
    if not xlib.XTranslateCoordinates(dpy, target, attrs.root, 0, 0,
                                      ctypes.byref(x), ctypes.byref(y), ctypes.byref(child)):
        raise PointerPreconditionError("cannot refresh target position")
    if geometry != {"x": x.value, "y": y.value, "w": attrs.width, "h": attrs.height}:
        raise PointerPreconditionError("target geometry changed during input")
    if hit_test:
        current = attrs.root
        chain = []
        for _ in range(64):
            chain.append(current)
            if current == target:
                return
            root, child, mask = ctypes.c_ulong(), ctypes.c_ulong(), ctypes.c_uint()
            coords = [ctypes.c_int() for _ in range(4)]
            if not xlib.XQueryPointer(dpy, current, ctypes.byref(root), ctypes.byref(child),
                                      ctypes.byref(coords[0]), ctypes.byref(coords[1]),
                                      ctypes.byref(coords[2]), ctypes.byref(coords[3]), ctypes.byref(mask)):
                break
            if not child.value or child.value == current:
                break
            current = child.value
        if related is not None and related(chain):
            return
        raise PointerTargetMismatch("pointer is over another window without a verified popup relationship; button was not pressed")


def send_window_input(display, prepared, timing=None, refresh_preflight=None,
                      sleeper=None, evidence=None):
    """Dispatch once, guard identity, and release every injected held input."""
    timing = timing or _validate_window_input_timing()
    sleeper = sleeper or time.sleep
    result = dict(prepared, sent=False, events_sent=0, retry_safe=False,
                  completion="not-sent", verified=False)
    dpy, held, backend = None, [], None
    activation_attempted = False
    button_attempted = False
    try:
        xlib = ctypes.cdll.LoadLibrary(ctypes.util.find_library("X11") or "libX11.so.6")
        xtst = ctypes.cdll.LoadLibrary(ctypes.util.find_library("Xtst") or "libXtst.so.6")
        _configure_pointer_x11(xlib, xtst)
        _configure_keyboard_x11(xlib, xtst)
        dpy = xlib.XOpenDisplay(display.encode("ascii"))
        if not dpy:
            raise RuntimeError("cannot open display %s" % display)
        options = prepared.get("input_options", {})
        backend = _InputBackend(options.get("backend", "xtest"), display, xlib, xtst, dpy)
        target_id = int(prepared["window_id"], 0)
        _keyboard_idle(xlib, dpy, target_id)
        modifiers = options.get("modifiers", "")
        codes = _keyboard_codes(xlib, dpy, keyboard_chords("key", key=modifiers + "+a"))[0][:-1] if modifiers else []
        # Resolve a menu before raising its parent: changing focus can dismiss
        # a popup or disturb its grab. Keep the caller's coordinate space.
        delivery = [None]
        if options.get('expected_pid'):
            chain = _point_window_chain(xlib, dpy, target_id, prepared['root'])
            delivery[0] = _related_pointer_popup(display, prepared, chain)
            backend.check()
        if delivery[0] is None:
            result["sent"], result["completion"] = True, "unknown"
            if evidence is not None: evidence.attempt()
            xlib.XRaiseWindow(dpy, target_id)
            xlib.XSetInputFocus(dpy, target_id, 1, 0)
            _sync_or_raise(xlib, dpy, "focus")
            result['focus_policy'] = 'activate-target'
        else:
            result['focus_policy'] = 'preserve-popup'
            result['delivery_window_id'] = delivery[0]['window_id']
            result['routing'] = 'owned-popup'
        if timing["settle_ms"]:
            sleeper(float(timing["settle_ms"]) / 1000.0)
        if refresh_preflight is not None:
            refreshed = refresh_preflight()
            if refreshed["fingerprint"] != prepared["fingerprint"]:
                raise PointerPreconditionError("target window fingerprint changed after focus")
            prepared = refreshed
        result.update(prepared)
        def related(chain):
            if activation_attempted:
                return False
            popup = _related_pointer_popup(display, prepared, chain)
            if not popup:
                return False
            # Recheck the live hit chain against the newly verified popup geometry.
            _pointer_geometry_guard(xlib, dpy, int(popup['window_id'], 0), popup['geometry'], hit_test=True)
            delivery[0] = popup
            result['delivery_window_id'] = popup['window_id']
            result['routing'] = 'owned-popup'
            return True
        pointer_schedule = build_window_input_schedule(prepared, timing)
        # Check the actual hit before any modifier is injected. A rejected click
        # then has a definite motion-only outcome, rather than a partial chord.
        schedule = pointer_schedule[:1]
        schedule += [("event", ("key", code, True)) for code in codes]
        schedule += pointer_schedule[1:]
        schedule += [("event", ("key", code, False)) for code in reversed(codes)]
        for step in schedule:
            if step[0] == "sleep":
                sleeper(float(step[1]) / 1000.0)
                continue
            event = step[1]
            is_release = event[0] in ("key", "button") and not event[2]
            if not is_release:
                # Pointer dispatch does not require keyboard focus. Menus often
                # keep it on their parent; injected modifiers still require it.
                if codes:
                    try:
                        _keyboard_focus(xlib, dpy, target_id)
                    except KeyboardFocusError:
                        if delivery[0] is None:
                            raise
                        _keyboard_focus(xlib, dpy, int(delivery[0]['window_id'], 0))
                hit_test = event[0] in ('key', 'button') and event[2]
                _pointer_geometry_guard(xlib, dpy, target_id, prepared['geometry'],
                                         hit_test=hit_test and delivery[0] is None, related=related)
                if delivery[0] is not None:
                    # A resolved popup may not disappear and fall through to its
                    # parent. Never reinterpret the second half of an input.
                    popup = delivery[0]
                    _pointer_geometry_guard(xlib, dpy, int(popup['window_id'], 0),
                                             popup['geometry'], hit_test=hit_test)
                backend.check()
            result["sent"], result["completion"] = True, "unknown"
            if evidence is not None: evidence.attempt()
            if event[0] in ("key", "button") and event[2]:
                activation_attempted = True
                button_attempted = button_attempted or event[0] == 'button'
                held.append((event[0], event[1]))
            backend.event(event)
            result["events_sent"] += 1
            if evidence is not None: evidence.event_done()
            if event[0] in ("key", "button") and not event[2]:
                held.remove((event[0], event[1]))
            _sync_or_raise(xlib, dpy, "input")
            backend.check()
        result["completion"] = "events-sent"
        result['action_completion'] = 'events-sent'
        result.setdefault('delivery_window_id', prepared['window_id'])
        result["timing"] = dict(timing)
        result["sync"] = {"after_focus": result['focus_policy'] == 'activate-target', "after_input": True}
    except Exception as exc:
        result["error"] = "input failed: %s" % str(exc)
        if isinstance(exc, (PointerPreconditionError, KeyboardFocusError)) and not activation_attempted:
            try:
                # Do not turn an X11/transport error into a definite rejection.
                if not result['sent']:
                    result['action_completion'] = 'not-sent'
                elif result['events_sent'] > 0:
                    if backend is not None: backend.check()
                    result.update(completion='events-sent', action_completion='not-sent',
                                  pointer_moved=True,
                                  delivery='pointer moved; button action was not sent')
            except Exception as check_error:
                result['completion'] = 'unknown'
                result['verification_error'] = str(check_error)
    finally:
        if dpy:
            for kind, code in reversed(held):
                try:
                    backend.event((kind, code, False), cleanup=True)
                    result['events_sent'] += 1
                    if evidence is not None: evidence.event_done()
                except Exception as exc:
                    result.setdefault("cleanup_errors", []).append(str(exc))
            xlib.XSync(dpy, False)
            if backend is not None:
                backend.close()
            xlib.XCloseDisplay(dpy)
    result['button_press_attempted'] = button_attempted
    return result


def _evaluate_window_input_postcondition(postcondition, before, after,
                                         post_expect_title=None):
    if postcondition not in WINDOW_INPUT_POSTCONDITIONS:
        raise ValueError("unsupported postcondition: %s" % postcondition)
    if postcondition == "none":
        return {"requested": postcondition, "passed": None}
    if postcondition == "still-mapped":
        passed = bool(after.get("found") and after.get("mapped"))
    elif postcondition == "unmapped":
        passed = not (after.get("found") and after.get("mapped"))
    elif postcondition == "same-fingerprint":
        passed = bool(after.get("found") and
                      before.get("fingerprint") == after.get("fingerprint"))
    else:
        if not post_expect_title:
            raise ValueError("title-contains requires --post-expect-title")
        fingerprint = after.get("fingerprint") or {}
        passed = bool(after.get("found") and
                      post_expect_title in (fingerprint.get("title") or ""))
    result = {"requested": postcondition, "passed": passed}
    if postcondition == "title-contains":
        result["expected_title"] = post_expect_title
    return result


def validate_window_input_request(value):
    """Validate the action grammar without discovering, focusing or sending input."""
    strings = set(('window_id', 'expect_title', 'action', 'backend', 'expected_parent',
                   'modifiers', 'text', 'key', 'postcondition', 'post_expect_title','observe_window_id','observe_title'))
    integers = set(('x', 'y', 'to_x', 'to_y', 'button', 'scroll_steps',
                    'click_interval_ms', 'post_timeout_ms', 'settle_ms', 'hold_ms',
                    'drag_duration_ms', 'drag_steps', 'expected_pid'))
    if not isinstance(value, dict) or set(value) - strings - integers - set(('expected_geometry', 'expected_fingerprint')):
        raise ValueError('unknown input request fields')
    if any(not isinstance(value[k], string_types) for k in strings & set(value)):
        raise ValueError('input text fields must be strings')
    if any(isinstance(value[k], bool) or not isinstance(value[k], integer_types)
           for k in integers & set(value)):
        raise ValueError('input numeric fields must be integers')
    if not value.get('expect_title') or len(value['expect_title']) > 512:
        raise ValueError('input requires a bounded expect_title')
    _normalize_xid(value.get('window_id', ''))
    action = value.get('action')
    if action not in ('move', 'click', 'double-click', 'scroll', 'drag', 'text', 'key'):
        raise ValueError('invalid input action')
    keyboard_chords(action, value.get('text'), value.get('key'))
    options = validate_input_options(dict((k, value[k]) for k in
        ('backend', 'expected_pid', 'expected_parent', 'modifiers', 'scroll_steps',
         'click_interval_ms', 'post_timeout_ms', 'expected_geometry', 'expected_fingerprint','observe_window_id','observe_title') if k in value))
    if options['observe_window_id'] is not None and value.get('postcondition','none')=='none':
        raise ValueError('Separate observation requires an explicit postcondition')
    if action in ('text', 'key') and options['modifiers']:
        raise ValueError('use key chords for keyboard modifiers')
    if action in ('text', 'key') and any(k in value for k in ('x','y','to_x','to_y')):
        raise ValueError('keyboard actions cannot include pointer coordinates')
    if action!='drag' and any(k in value for k in ('to_x','to_y')):
        raise ValueError('destination coordinates require drag')
    if action not in ('text', 'key') and not all(k in value for k in ('x', 'y')):
        raise ValueError('pointer action requires x and y')
    if action == 'drag' and not all(k in value for k in ('to_x', 'to_y')):
        raise ValueError('drag requires to_x and to_y')
    for k in ('x', 'y', 'to_x', 'to_y'):
        if k in value and not 0 <= value[k] <= 65535:
            raise ValueError('%s must be from 0 to 65535' % k)
    if value.get('button', 1) not in (1, 2, 3):
        raise ValueError('button must be 1, 2 or 3')
    timing = _validate_window_input_timing(**dict((k, value[k]) for k in
        ('settle_ms', 'hold_ms', 'drag_duration_ms', 'drag_steps') if k in value))
    post = value.get('postcondition', 'none')
    if post not in WINDOW_INPUT_POSTCONDITIONS:
        raise ValueError('unsupported postcondition')
    if post == 'title-contains' and not value.get('post_expect_title'):
        raise ValueError('title-contains requires post_expect_title')
    if value.get('post_expect_title') and post!='title-contains':
        raise ValueError('post_expect_title requires title-contains')
    result = dict(value)
    result.update(options)
    result.update(timing)
    result.update(button=value.get('button', 1), postcondition=post)
    return result


def input_parameters_sha256(value):
    normalized = validate_window_input_request(value)
    return hashlib.sha256(json.dumps(normalized, sort_keys=True, separators=(',', ':'),
                                    ensure_ascii=True).encode('utf-8')).hexdigest()


class _InputEvidence(object):
    """Keep dispatch uncertainty monotonic, including exceptions during cleanup."""
    def __init__(self, recorder=None):
        self.stage = 'preflight'
        self.sent = False
        self.events_sent = 0
        self.recorder = recorder

    def record(self):
        if self.recorder is not None: self.recorder(self)

    def phase(self, stage):
        self.stage = stage
        self.record()

    def attempt(self):
        self.stage, self.sent = 'dispatch-attempted', True
        self.record()

    def event_done(self):
        self.events_sent += 1
        self.record()


def _input_sync_directory(path):
    fd = os.open(path, os.O_RDONLY | getattr(os, 'O_DIRECTORY', 0))
    try: os.fsync(fd)
    finally: os.close(fd)


@contextlib.contextmanager
def _input_fence(run_dir):
    """Cooperating helpers and closure share this stable inode; never unlink it."""
    import fcntl
    import stat
    global _ACTIVE_INPUT_FENCE_FD
    previous = _ACTIVE_INPUT_FENCE_FD
    fd = os.open(os.path.join(run_dir, '.x11-input.lock'),
                 os.O_RDWR | os.O_CREAT | getattr(os, 'O_NOFOLLOW', 0), 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise RuntimeError('input fence is not private and owned')
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        _input_sync_directory(run_dir)
        _ACTIVE_INPUT_FENCE_FD = fd
        yield
    finally:
        _ACTIVE_INPUT_FENCE_FD = previous
        # Do not LOCK_UN: an input child may still own this open file description.
        os.close(fd)


def _input_seal(value):
    # This detects inconsistent copies, not a malicious same-UID writer.
    value = dict(value)
    value.pop('result_sha256', None)
    value['result_sha256'] = hashlib.sha256(json.dumps(value, sort_keys=True,
        separators=(',', ':'), ensure_ascii=True).encode('utf-8')).hexdigest()
    return value


def _input_atomic(path, value):
    import tempfile
    fd, temporary = tempfile.mkstemp(prefix='.input-', dir=os.path.dirname(path))
    try:
        with os.fdopen(fd, 'w') as stream:
            json.dump(_input_seal(value), stream, sort_keys=True)
            stream.flush()
            os.fsync(stream.fileno())
        getattr(os, 'replace', os.rename)(temporary, path)
        _input_sync_directory(os.path.dirname(path))
    finally:
        if os.path.exists(temporary): os.unlink(temporary)


class _InputAuditUncertain(Exception):
    pass


def audited_window_input(payload):
    """Persist a single managed operation before dispatch; never reuse its ID."""
    context = payload['context']
    if context.get('input_fence') != 'flock-v1':
        raise ValueError('input requires the shared dispatch fence protocol')
    with _input_fence(context['run_dir']):
        return _audited_window_input_locked(payload)


def _audited_window_input_locked(payload):
    context = payload['context']
    if not payload.get('display') or payload['display'] != context.get('display'):
        raise ValueError('input DISPLAY differs from admission')
    request = payload['request']
    if not re.match(r'^[a-z][a-z0-9_-]{0,47}$', context.get('session_id','')):
        raise ValueError('invalid managed session ID')
    operation = context['operation_id']
    if not re.match(r'^[0-9a-f]{32}$', operation):
        raise ValueError('invalid operation ID')
    actual_hash = hashlib.sha256(open(__file__, 'rb').read()).hexdigest()
    if actual_hash != context['helper_sha256']:
        raise ValueError('running helper hash differs from admission')
    if input_parameters_sha256(request) != context['parameters_sha256']:
        raise ValueError('input parameter hash differs from admission')
    if type(payload['dry_run']) is not bool or payload['dry_run']!=context['dry_run']:
        raise ValueError('dry-run mode differs from admission')
    with open(os.path.expanduser('~/.virtuoso-sessions/') + context['session_id'] + '.json') as stream:
        state = json.load(stream)
    if (state.get('owner')!=context['owner'] or state.get('config_digest')!=context['config_digest'] or
            (state.get('pending') or {}).get('input')!=context or
            state['binding']['daemon_epoch']!=context['daemon_epoch'] or
            state['process']!=context['process']):
        raise ValueError('managed input admission no longer matches')
    process = context['process']
    pid = context['pid']
    if request.get('expected_pid') != pid or process['pid'] != pid:
        raise ValueError('input PID differs from admission')
    base = '/proc/%d' % pid
    raw = open(base + '/stat').read()
    ticks = raw[raw.rfind(')') + 2:].split()[19]
    boot = open('/proc/sys/kernel/random/boot_id').read().strip()
    env = _read_process_x11_env(pid)
    if (ticks != process['start_ticks'] or boot != process['boot_id'] or
            os.stat(base).st_uid != process['uid'] or
            os.readlink(base + '/cwd') != context['run_dir'] or
            env['DISPLAY'] != context['display']):
        raise ValueError('input process identity changed')
    _apply_x11_env(env)
    directory = os.path.join(context['run_dir'], '.x11-input-results')
    if not os.path.exists(directory):
        os.mkdir(directory, 0o700)
        _input_sync_directory(context['run_dir'])
    if (os.path.islink(directory) or os.stat(directory).st_uid != os.getuid() or
            os.stat(directory).st_mode & 0o077):
        raise ValueError('input ledger is not private and owned')
    path = os.path.join(directory, operation + '.json')
    # An exclusive reservation prevents a second dispatch even after a lost receipt.
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except OSError as exc:
        import errno
        if exc.errno == errno.EEXIST:
            raise _InputAuditUncertain('operation already reserved; never replay it')
        raise
    with os.fdopen(fd, 'w') as stream:
        json.dump(_input_seal(dict(context=context, stage='reserved', completion='unknown',
                       sent=None, events_sent=None, retry_safe=False,helper_pid=os.getpid())), stream)
        stream.flush(); os.fsync(stream.fileno())
    _input_sync_directory(directory)
    result = None
    try:
        def record(evidence):
            _input_atomic(path, dict(context=context, stage=evidence.stage, completion='unknown',
                sent=evidence.sent, events_sent=evidence.events_sent, retry_safe=False,
                helper_sha256=actual_hash, operation_id=operation,
                parameters_sha256=context['parameters_sha256'], helper_pid=os.getpid()))
        evidence = _InputEvidence(record)
        options = dict((k, request[k]) for k in ('backend', 'expected_pid', 'expected_parent',
            'modifiers', 'scroll_steps', 'click_interval_ms', 'post_timeout_ms',
            'expected_geometry', 'expected_fingerprint','observe_window_id','observe_title') if k in request)
        arguments = dict((k, v) for k, v in request.items() if k not in options)
        result = window_input(context['display'], dry_run=payload['dry_run'],
                              input_options=options, evidence=evidence, **arguments)
        result.update(context=context, helper_sha256=actual_hash,
                      operation_id=operation, parameters_sha256=context['parameters_sha256'],
                      recorded_at=time.time())
        result['receipt_protocol'] = 'audited-input-v2'
        result['business_status'] = ('unknown' if result['completion']=='unknown' else
                                     'rejected' if result.get('error') and result['completion']=='not-sent' else
                                     'failed' if result.get('error') else 'ok')
        result = _input_seal(result)
        _input_atomic(path, result)
    except Exception as exc:
        # A final-write failure must leave the durable reserved/unknown receipt.
        raise _InputAuditUncertain(str(exc))
    return result


def window_input(display, window_id, expect_title, action, x=None, y=None, button=1,
                 to_x=None, to_y=None, dry_run=False, settle_ms=50,
                 hold_ms=0, drag_duration_ms=0, drag_steps=1,
                 postcondition='none', post_expect_title=None, text=None, key=None,
                 input_options=None, evidence=None):
    evidence = evidence or _InputEvidence()
    try:
        request = dict(window_id=window_id, expect_title=expect_title, action=action,
                       x=x, y=y, button=button, to_x=to_x, to_y=to_y,
                       settle_ms=settle_ms, hold_ms=hold_ms,
                       drag_duration_ms=drag_duration_ms, drag_steps=drag_steps,
                       postcondition=postcondition, post_expect_title=post_expect_title,
                       text=text, key=key)
        request.update(input_options or {})
        validate_window_input_request(dict((k, v) for k, v in request.items() if v is not None))
        result = _window_input_core(display, window_id, expect_title, action, x, y,
                    button, to_x, to_y, dry_run, settle_ms, hold_ms, drag_duration_ms,
                    drag_steps, postcondition, post_expect_title, text, key,
                    input_options, evidence)
    except Exception as exc:
        result = dict(error=str(exc), completion='unknown' if evidence.sent else 'not-sent')
    result.setdefault('sent', evidence.sent)
    result.setdefault('events_sent', evidence.events_sent)
    result.update(stage=evidence.stage, retry_safe=False)
    result.setdefault('verified', False)
    return result


def _window_input_core(display, window_id, expect_title, action, x=None, y=None, button=1,
                 to_x=None, to_y=None, dry_run=False, settle_ms=50,
                 hold_ms=0, drag_duration_ms=0, drag_steps=1,
                 postcondition="none", post_expect_title=None, text=None, key=None,
                  input_options=None, evidence=None):
    """Discover, refresh, bounds-check, then send one explicit pointer action."""
    options = validate_input_options(input_options)
    window_id = _normalize_xid(window_id)
    if action in ("text", "key") and options["modifiers"]:
        raise ValueError("use key chords for keyboard modifiers")

    observation_before = [None]

    def check_observation(windows):
        if options['observe_window_id'] is None: return
        target=_input_child_candidate(windows,options['observe_window_id'])
        if not target or not target.get('mapped') or target.get('title')!=options['observe_title']:
            raise ValueError('Observed window must be mapped, process-owned and match the exact title')
        current=dict(found=True,mapped=True,fingerprint=_input_fingerprint(target),geometry=target['geometry'])
        if observation_before[0] is not None and observation_before[0]!=current:
            raise ValueError('Observed window changed before input')
        observation_before[0]=current

    def refresh_preflight():
        windows = input_targets(options["expected_pid"], display) if options["expected_pid"] else discover_windows(display)
        check_observation(windows)
        info = (_input_child_candidate(windows, window_id) or {}) if options["expected_pid"] else _read_window_info(window_id)
        value = preflight_window_input(
            windows, window_id, expect_title, action, x, y, button, to_x, to_y, info, text, key)
        if options["expected_parent"] and value["fingerprint"]["transient_for"] != options["expected_parent"]:
            raise ValueError("target transient parent does not match")
        for field in ("geometry", "fingerprint"):
            expected = options["expected_" + field]
            if expected is not None and value[field] != expected:
                raise ValueError("target %s differs from captured state" % field)
        value["input_options"] = options
        return value

    prepared = refresh_preflight()
    timing = _validate_window_input_timing(
        settle_ms, hold_ms, drag_duration_ms, drag_steps,
    )
    if postcondition not in WINDOW_INPUT_POSTCONDITIONS:
        raise ValueError("unsupported postcondition: %s" % postcondition)
    if postcondition == "title-contains" and not post_expect_title:
        raise ValueError("title-contains requires --post-expect-title")
    state_before = _prepared_window_input_state(prepared)
    if observation_before[0] is not None: state_before=observation_before[0]
    if evidence is not None:
        evidence.phase('prepared')
    if dry_run and action not in ("text", "key"):
        result = dict(prepared)
        result.update({
            "sent": False,
            "dry_run": True,
            "timing": timing,
            "planned_events": [step[1] for step in build_window_input_schedule(prepared, timing) if step[0] == "event"],
            "retry_safe": False, "completion": "not-sent", "verified": False,
            "state_before": state_before,
            "state_after": None,
            "postcondition": {"requested": postcondition, "passed": None},
        })
        return result

    if action in ("text", "key"):
        if evidence is not None:
            evidence.phase('dispatch-started')
        result = send_keyboard_input(display, prepared, timing, refresh_preflight, dry_run, evidence=evidence)
        if dry_run:
            result["state_before"] = state_before
            return result
    else:
        if evidence is not None:
            evidence.phase('dispatch-started')
        result = send_window_input(
            display, prepared, timing=timing, refresh_preflight=refresh_preflight, evidence=evidence,
        )
    result["state_before"] = state_before
    result["verified"] = False
    if "error" in result:
        return result
    if postcondition == "none":
        result.update(state_after=None, postcondition={"requested": "none", "passed": None})
        return result
    try:
        deadline = _input_clock() + options["post_timeout_ms"] / 1000.0
        while True:
            try:
                if options["expected_pid"]:
                    state_after = _capture_window_input_state(display, options['observe_window_id'] or window_id, options["expected_pid"])
                else:
                    state_after = _capture_window_input_state(display, window_id)
            except _InspectionFailure as exc:
                # WM frames can disappear between enumeration and attributes.
                # Retry only the observation, never the already-sent input.
                result.setdefault("postcondition_observation_errors", []).append(str(exc))
                if _input_clock() >= deadline:
                    raise
                time.sleep(min(0.1, max(0, deadline - _input_clock())))
                continue
            post = _evaluate_window_input_postcondition(
                postcondition, state_before, state_after, post_expect_title)
            result["state_after"], result["postcondition"] = state_after, post
            if post["passed"] is not False or _input_clock() >= deadline:
                break
            time.sleep(min(0.1, max(0, deadline - _input_clock())))
        result["verified"] = post["passed"] is True
        if post["passed"] is False:
            result["error"] = "window-input postcondition failed (input is not replayable)"
    except Exception as exc:
        result["error"] = "postcondition inspection failed: %s" % exc

    return result


def _root_frames():
    try:
        tree = subprocess.check_output(
            ["xwininfo", "-root", "-children"],
            stderr=subprocess.PIPE
        ).decode("utf-8", "replace")
    except (subprocess.CalledProcessError, OSError) as e:
        print(json.dumps({"error": "xwininfo failed: %s" % str(e)}))
        return []
    frames = []
    in_children = False
    for line in tree.splitlines():
        if re.search(r"\b(?:child|children)\b\s*:", line.lower()):
            in_children = True
            continue
        if not in_children:
            continue
        frame = _parse_window_line(line)
        if not frame:
            continue
        frame = _repair_locale_damaged_metadata(frame)
        info = _read_window_info(frame["id"])
        frame["geometry"] = info.get("geometry") or frame.get("geometry") or {}
        frame["mapped"] = info.get("mapped", False)
        frames.append(frame)
    return frames


def _frame_children(frame_id, recursive=True):
    try:
        option = "-tree" if recursive else "-children"
        subtree = subprocess.check_output(
            ["xwininfo", "-id", frame_id, option],
            stderr=subprocess.PIPE
        ).decode("utf-8", "replace")
    except (subprocess.CalledProcessError, OSError):
        return []
    children = []
    for line in subtree.splitlines():
        child = _parse_window_line(line)
        if child:
            children.append(_repair_locale_damaged_metadata(child))
    return children


def _geometry_is_dialog_sized(geometry):
    geo_w = int(geometry.get("w") or 0)
    geo_h = int(geometry.get("h") or 0)
    if geo_w < 20 or geo_h < 20:
        return False
    if geo_h > 420:
        return False
    if geo_w > 1000 and geo_h > 300:
        return False
    return True


def _known_action(title):
    title_l = (title or "").lower()
    for needle, action in KNOWN_MODAL_ACTIONS.items():
        if needle in title_l:
            return action
    if ("save as" in title_l) or ("save a copy" in title_l):
        return "escape"
    return None


def _representative_app_window(frame, app_children):
    """Choose one actionable application window for a top-level WM frame."""
    meaningful = []
    for child in app_children:
        title = (child.get("title") or "").strip()
        if title and title.lower() not in ("virtuoso", "libmanager"):
            meaningful.append(child)

    for child in meaningful:
        if _known_action(child.get("title") or ""):
            return child
    if meaningful:
        return meaningful[0]
    if _is_virtuoso_class(frame.get("class")):
        return frame
    if app_children:
        return app_children[0]
    return None


def _looks_like_ciw(title):
    title_l = (title or "").lower()
    return (
        "command interpreter" in title_l
        or bool(re.search(r"\bciw\b", title_l))
        or (title_l.startswith("virtuoso") and " - log:" in title_l)
    )


def classify_windows(windows):
    classified = []
    for win in windows:
        item = dict(win)
        action = _known_action(item.get("title") or "")
        if _looks_like_ciw(item.get("title") or ""):
            item["kind"] = "ciw"
            item["suggested_action"] = None
        elif action:
            item["kind"] = "known_modal"
            item["suggested_action"] = action
        elif _geometry_is_dialog_sized(item.get("geometry") or {}):
            item["kind"] = "dialog_candidate"
            item["suggested_action"] = "enter"
        else:
            item["kind"] = "main_window"
            item["suggested_action"] = None
        classified.append(item)
    return classified


def _decode_text(value):
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return value


_XPROP_SIMPLE_ESCAPES = {
    "\\": u"\\",
    '"': u'"',
    "'": u"'",
    "a": u"\a",
    "b": u"\b",
    "f": u"\f",
    "n": u"\n",
    "r": u"\r",
    "t": u"\t",
    "v": u"\v",
}
_XPROP_OCTAL_RE = re.compile(r"([0-3][0-7]{2}|[0-7]{1,2})")


def _unescape_xprop_string(value):
    """Decode xprop C and octal byte escapes into Unicode text (Py2.7/Py3 safe)."""
    text = _decode_text(value)
    if "\\" not in text:
        return text
    out = []
    octal_bytes = bytearray()
    index = 0
    length = len(text)

    def flush_octal():
        if not octal_bytes:
            return
        raw = bytes(octal_bytes)
        del octal_bytes[:]
        try:
            out.append(raw.decode("utf-8", "strict"))
        except UnicodeDecodeError:
            out.append(raw.decode("latin-1", "strict"))

    while index < length:
        ch = text[index]
        if ch != "\\":
            flush_octal()
            out.append(ch)
            index += 1
            continue
        if index + 1 >= length:
            flush_octal()
            out.append(u"\\")
            index += 1
            continue
        nxt = text[index + 1]
        octal_match = _XPROP_OCTAL_RE.match(text, index + 1)
        if octal_match:
            octal_bytes.append(int(octal_match.group(1), 8))
            index = octal_match.end()
        elif nxt in _XPROP_SIMPLE_ESCAPES:
            flush_octal()
            out.append(_XPROP_SIMPLE_ESCAPES[nxt])
            index += 2
        else:
            flush_octal()
            out.append(u"\\" + nxt)
            index += 2
    flush_octal()
    return u"".join(out)


def _bounded_check_output(command, env=None, timeout=_INSPECTION_TIMEOUT_SECONDS, input_fence_fd=None):
    """Run one inspection probe with a Python 2 compatible wall-clock bound."""
    inherited = {}
    if input_fence_fd is not None:
        if sys.version_info[0] < 3:
            raise _InspectionFailure('audited xdotool requires Python 3 descriptor inheritance')
        inherited['pass_fds'] = (input_fence_fd,)
    try:
        process = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            **inherited
        )
    except OSError as exc:
        raise _InspectionFailure("cannot run %s: %s" % (command[0], str(exc)))

    timed_out = [False]

    def terminate_on_timeout():
        if process.poll() is None:
            timed_out[0] = True
            try:
                process.kill()
            except OSError:
                pass

    timer = threading.Timer(timeout, terminate_on_timeout)
    timer.daemon = True
    timer.start()
    try:
        stdout, stderr = process.communicate()
    finally:
        timer.cancel()

    if timed_out[0]:
        raise _InspectionFailure("%s timed out" % command[0])
    if process.returncode:
        detail = (_decode_text(stderr) or "").strip()
        if detail:
            raise _InspectionFailure("%s failed: %s" % (command[0], detail))
        raise _InspectionFailure("%s failed with exit code %s" % (command[0], process.returncode))
    return _decode_text(stdout)


def _read_process_x11_env(pid):
    """Read one explicitly selected process; never enumerate other processes."""
    proc_root = "/proc/%d" % pid
    try:
        stat_data = _decode_text(open(proc_root + "/stat", "rb").read())
        cmdline_data = open(proc_root + "/cmdline", "rb").read()
        environ_data = open(proc_root + "/environ", "rb").read()
    except (IOError, OSError) as exc:
        raise _InspectionFailure(
            "process %d is unavailable or stale: %s" % (pid, str(exc))
        )

    stat_tail = stat_data.rsplit(")", 1)
    if len(stat_tail) != 2 or not stat_tail[1].strip():
        raise _InspectionFailure("process %d metadata is unavailable" % pid)
    if stat_tail[1].strip().split(None, 1)[0] == "Z":
        raise _InspectionFailure("process %d is a zombie" % pid)

    argv = [part for part in cmdline_data.split(b"\x00") if part]
    if not argv:
        raise _InspectionFailure("process %d command line is unavailable" % pid)
    executable = os.path.basename(_decode_text(argv[0])).lower()
    decoded_argv = [_decode_text(part) for part in argv]
    if executable != "virtuoso" or "-nograph" in decoded_argv:
        raise _InspectionFailure(
            "process %d is not a live interactive Virtuoso process" % pid
        )

    process_env = {"DISPLAY": None, "XAUTHORITY": None, "HOSTNAME": None}
    for chunk in environ_data.split(b"\x00"):
        if b"=" not in chunk:
            continue
        key, value = chunk.split(b"=", 1)
        key = _decode_text(key)
        if key in process_env:
            process_env[key] = _decode_text(value)
    if not process_env["DISPLAY"]:
        raise _InspectionFailure("process %d has no DISPLAY in its environment" % pid)
    return process_env


def _normalize_xid(value):
    if isinstance(value, integer_types):
        number = int(value)
    elif isinstance(value, string_types):
        text = value.strip().lower()
        if not re.match(r"^(?:0x[0-9a-f]+|[0-9]+)$", text):
            raise ValueError("invalid X11 window id: %s" % value)
        number = int(text, 16 if text.startswith("0x") else 10)
    else:
        raise ValueError("invalid X11 window id: %s" % value)
    if number <= 0:
        raise ValueError("invalid X11 window id: %s" % value)
    return "0x%x" % number


def _parse_xprop_inspection(output):
    metadata = {
        "pid": None,
        "transient_for": None,
        "client_leader": None,
        "client_machine": None,
        "modal": False,
        "window_types": [],
        "title": "",
        "class": [],
    }
    titles = {}
    for raw_line in output.splitlines():
        line = raw_line.strip()
        values = [_unescape_xprop_string(v) for v in re.findall(r'"((?:\\.|[^"\\])*)"', line)]
        if line.startswith("_NET_WM_PID("):
            match = re.search(r"=\s*([0-9]+)\s*$", line)
            if match and int(match.group(1)) > 0:
                metadata["pid"] = int(match.group(1))
        elif line.startswith("WM_TRANSIENT_FOR("):
            match = re.search(r"(?:#\s*)?(0x[0-9a-fA-F]+|[0-9]+)\s*$", line)
            if match and int(match.group(1), 0) > 0:
                metadata["transient_for"] = _normalize_xid(match.group(1))
        elif line.startswith("WM_CLIENT_LEADER("):
            match = re.search(r"(?:#\s*)?(0x[0-9a-fA-F]+|[0-9]+)\s*$", line)
            if match and int(match.group(1), 0) > 0:
                metadata["client_leader"] = _normalize_xid(match.group(1))
        elif line.startswith("WM_CLIENT_MACHINE(") and values:
            metadata["client_machine"] = values[0]
        elif line.startswith("_NET_WM_STATE("):
            metadata["modal"] = "_NET_WM_STATE_MODAL" in line
        elif line.startswith("_NET_WM_WINDOW_TYPE("):
            metadata["window_types"] = re.findall(r"_NET_WM_WINDOW_TYPE_[A-Z_]+", line)
        elif line.startswith("WM_NAME(") and values:
            titles["wm"] = values[0]
        elif line.startswith("_NET_WM_NAME(") and values:
            titles["net"] = values[0]
        elif line.startswith("WM_CLASS(") and values:
            metadata["class"] = values
    metadata["title"] = titles.get("net") or titles.get("wm") or ""
    return metadata


def _parse_window_info_text(output):
    geometry = {}
    mapped = False
    for raw_line in output.splitlines():
        line = raw_line.strip()
        try:
            if line.startswith("Absolute upper-left X:"):
                geometry["x"] = int(line.split(":", 1)[1].strip())
            elif line.startswith("Absolute upper-left Y:"):
                geometry["y"] = int(line.split(":", 1)[1].strip())
            elif line.startswith("Width:"):
                geometry["w"] = int(line.split(":", 1)[1].strip())
            elif line.startswith("Height:"):
                geometry["h"] = int(line.split(":", 1)[1].strip())
            elif "Map State:" in line and "IsViewable" in line:
                mapped = True
        except (ValueError, IndexError):
            pass
    return {"geometry": geometry, "mapped": mapped}


def _inspection_subprocess_env(process_env):
    env = os.environ.copy()
    env["DISPLAY"] = process_env["DISPLAY"]
    xauthority = process_env.get("XAUTHORITY")
    if xauthority:
        env["XAUTHORITY"] = xauthority
    else:
        env.pop("XAUTHORITY", None)
    return env


class _XWindowAttributes(ctypes.Structure):
    _fields_ = [
        ("x", ctypes.c_int),
        ("y", ctypes.c_int),
        ("width", ctypes.c_int),
        ("height", ctypes.c_int),
        ("border_width", ctypes.c_int),
        ("depth", ctypes.c_int),
        ("visual", ctypes.c_void_p),
        ("root", ctypes.c_ulong),
        ("window_class", ctypes.c_int),
        ("bit_gravity", ctypes.c_int),
        ("win_gravity", ctypes.c_int),
        ("backing_store", ctypes.c_int),
        ("backing_planes", ctypes.c_ulong),
        ("backing_pixel", ctypes.c_ulong),
        ("save_under", ctypes.c_int),
        ("colormap", ctypes.c_ulong),
        ("map_installed", ctypes.c_int),
        ("map_state", ctypes.c_int),
        ("all_event_masks", ctypes.c_long),
        ("your_event_mask", ctypes.c_long),
        ("do_not_propagate_mask", ctypes.c_long),
        ("override_redirect", ctypes.c_int),
        ("screen", ctypes.c_void_p),
    ]


class _XErrorEvent(ctypes.Structure):
    _fields_ = [("type", ctypes.c_int), ("display", ctypes.c_void_p),
               ("resourceid", ctypes.c_ulong), ("serial", ctypes.c_ulong),
               ("error_code", ctypes.c_ubyte), ("request_code", ctypes.c_ubyte),
               ("minor_code", ctypes.c_ubyte)]


_X_ERROR_HANDLER = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p)


class _X11InventoryConnection(object):
    """Small read-only Xlib surface used by bounded dialog inspection."""

    def __init__(self, display, process_env):
        xlib_path = ctypes.util.find_library("X11")
        if not xlib_path:
            raise _InspectionFailure("libX11 not found")
        self._xlib = ctypes.cdll.LoadLibrary(xlib_path)
        self._display = None
        self._closed = False
        self._x_error = False
        self._error_codes = []
        self._previous_error_handler = None
        self._error_handler_installed = False
        self._error_callback = _X_ERROR_HANDLER(self._handle_x_error)
        self._declare_signatures()

        previous = {}
        missing = object()
        for key in ("DISPLAY", "XAUTHORITY"):
            previous[key] = os.environ.get(key, missing)
        try:
            os.environ["DISPLAY"] = display
            xauthority = process_env.get("XAUTHORITY")
            if xauthority:
                os.environ["XAUTHORITY"] = xauthority
            else:
                os.environ.pop("XAUTHORITY", None)
            display_name = display.encode("utf-8") if display else None
            self._display = self._xlib.XOpenDisplay(display_name)
        finally:
            for key, value in previous.items():
                if value is missing:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value
        if not self._display:
            raise _InspectionFailure("cannot open display %s" % display)
        self._previous_error_handler = self._xlib.XSetErrorHandler(
            ctypes.cast(self._error_callback, ctypes.c_void_p)
        )
        self._error_handler_installed = True
        self._root = int(self._xlib.XDefaultRootWindow(self._display))

    def _declare_signatures(self):
        window_pointer = ctypes.POINTER(ctypes.c_ulong)
        self._xlib.XOpenDisplay.argtypes = [ctypes.c_char_p]
        self._xlib.XOpenDisplay.restype = ctypes.c_void_p
        self._xlib.XCloseDisplay.argtypes = [ctypes.c_void_p]
        self._xlib.XDefaultRootWindow.argtypes = [ctypes.c_void_p]
        self._xlib.XDefaultRootWindow.restype = ctypes.c_ulong
        self._xlib.XQueryTree.argtypes = [
            ctypes.c_void_p,
            ctypes.c_ulong,
            ctypes.POINTER(ctypes.c_ulong),
            ctypes.POINTER(ctypes.c_ulong),
            ctypes.POINTER(window_pointer),
            ctypes.POINTER(ctypes.c_uint),
        ]
        self._xlib.XQueryTree.restype = ctypes.c_int
        self._xlib.XGetWindowAttributes.argtypes = [
            ctypes.c_void_p,
            ctypes.c_ulong,
            ctypes.POINTER(_XWindowAttributes),
        ]
        self._xlib.XGetWindowAttributes.restype = ctypes.c_int
        self._xlib.XTranslateCoordinates.argtypes = [
            ctypes.c_void_p,
            ctypes.c_ulong,
            ctypes.c_ulong,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.POINTER(ctypes.c_int),
            ctypes.POINTER(ctypes.c_int),
            ctypes.POINTER(ctypes.c_ulong),
        ]
        self._xlib.XTranslateCoordinates.restype = ctypes.c_int
        self._xlib.XSetErrorHandler.argtypes = [ctypes.c_void_p]
        self._xlib.XSetErrorHandler.restype = ctypes.c_void_p
        self._xlib.XFree.argtypes = [ctypes.c_void_p]
        self._xlib.XFree.restype = ctypes.c_int

    def _handle_x_error(self, _display, _event):
        self._x_error = True
        self._error_codes.append(
            ctypes.cast(_event, ctypes.POINTER(_XErrorEvent)).contents.error_code if _event else 0)
        return 0

    def _begin_request(self):
        self._x_error = False
        self._error_codes = []

    def _request_failed(self, status):
        return not status or self._x_error

    def root(self):
        return self._root

    def window_state(self, window_id):
        """Query the exact XID: only BadWindow proves destruction."""
        attributes = _XWindowAttributes()
        self._begin_request()
        status = self._xlib.XGetWindowAttributes(
            self._display, int(window_id), ctypes.byref(attributes))
        if self._error_codes == [3]:  # BadWindow, not an unavailable display.
            return {"exists": False, "mapped": False}
        if self._request_failed(status):
            raise _InspectionFailure("cannot read exact X11 window attributes")
        # IsUnviewable (mapped child of an unmapped parent) is still mapped.
        return {"exists": True, "mapped": attributes.map_state != 0}

    def children(self, window_id):
        root_return = ctypes.c_ulong()
        parent_return = ctypes.c_ulong()
        children_return = ctypes.POINTER(ctypes.c_ulong)()
        count_return = ctypes.c_uint()
        self._begin_request()
        status = self._xlib.XQueryTree(
            self._display,
            int(window_id),
            ctypes.byref(root_return),
            ctypes.byref(parent_return),
            ctypes.byref(children_return),
            ctypes.byref(count_return),
        )
        if self._request_failed(status):
            if children_return:
                self._xlib.XFree(ctypes.cast(children_return, ctypes.c_void_p))
            raise _InspectionFailure(
                "cannot query X11 window tree for %s" % _normalize_xid(window_id)
            )
        try:
            return [int(children_return[index]) for index in range(count_return.value)]
        finally:
            if children_return:
                self._xlib.XFree(ctypes.cast(children_return, ctypes.c_void_p))

    def attributes(self, window_id):
        attributes = _XWindowAttributes()
        self._begin_request()
        status = self._xlib.XGetWindowAttributes(
            self._display, int(window_id), ctypes.byref(attributes)
        )
        if self._error_codes == [3]:  # BadWindow, not a display I/O failure.
            raise _InspectionBadWindow(
                "cannot read X11 window attributes for %s"
                % _normalize_xid(window_id)
            )
        if self._request_failed(status):
            raise _InspectionFailure(
                "cannot read X11 window attributes for %s"
                % _normalize_xid(window_id)
            )
        absolute_x = ctypes.c_int(attributes.x)
        absolute_y = ctypes.c_int(attributes.y)
        if attributes.map_state == 2:  # IsViewable
            child_return = ctypes.c_ulong()
            self._begin_request()
            translated = self._xlib.XTranslateCoordinates(
                self._display,
                int(window_id),
                self._root,
                0,
                0,
                ctypes.byref(absolute_x),
                ctypes.byref(absolute_y),
                ctypes.byref(child_return),
            )
            if self._error_codes == [3]:  # BadWindow, not a display I/O failure.
                raise _InspectionBadWindow(
                    "cannot translate X11 window coordinates for %s"
                    % _normalize_xid(window_id)
                )
            if self._request_failed(translated):
                raise _InspectionFailure(
                    "cannot translate X11 window coordinates for %s"
                    % _normalize_xid(window_id)
                )
        return {
            "mapped": attributes.map_state == 2,  # IsViewable
            "window_class": int(attributes.window_class),
            "depth": int(attributes.depth),
            "override_redirect": bool(attributes.override_redirect),
            "geometry": {
                "x": int(absolute_x.value),
                "y": int(absolute_y.value),
                "w": int(attributes.width),
                "h": int(attributes.height),
            },
        }

    def close(self):
        if not self._closed and self._display:
            self._xlib.XCloseDisplay(self._display)
        if not self._closed and self._error_handler_installed:
            self._xlib.XSetErrorHandler(self._previous_error_handler)
        self._closed = True
        self._display = None


def _open_x11_inventory(display, process_env):
    return _X11InventoryConnection(display, process_env)


def _inspect_window_inventory(
    display, process_env, timeout=_INSPECTION_TOTAL_TIMEOUT_SECONDS
):
    """Collect bounded read-only metadata for relevant mapped X11 shells.

    Xlib filters the root tree in one process, so hundreds of unmapped menu
    windows do not each spawn xwininfo/xprop. Traversal stops at an application
    shell and does not inventory its widget subtree. Non-WM shells hidden below
    more than ``_MAX_FRAME_SEARCH_DEPTH`` anonymous containers are unsupported
    and fail closed instead of producing a clear result. InputOnly nodes cannot
    render dialogs and are omitted; invisible keyboard/pointer grabs are outside
    this visual dialog-shell inspection contract.
    """
    try:
        budget = float(timeout)
    except (TypeError, ValueError):
        raise _InspectionFailure("inspection timeout must be positive and finite")
    if isinstance(timeout, bool) or budget <= 0 or budget != budget or budget == float("inf"):
        raise _InspectionFailure("inspection timeout must be positive and finite")
    clock = getattr(time, "monotonic", time.time)
    deadline = clock() + budget

    def check_budget():
        remaining = deadline - clock()
        if remaining <= 0:
            raise _InspectionBudgetExceeded("X11 inspection budget exhausted")
        return remaining

    def probe(command, env):
        remaining = check_budget()
        try:
            return _bounded_check_output(
                command,
                env=env,
                timeout=min(_INSPECTION_TIMEOUT_SECONDS, remaining),
            )
        except _InspectionFailure:
            if deadline - clock() <= 0:
                raise _InspectionBudgetExceeded("X11 inspection budget exhausted")
            raise

    def connection_call(callback, *args):
        native_queries[0] += 1
        if native_queries[0] > _MAX_X11_NATIVE_QUERIES:
            raise _InspectionFailure("too many native X11 queries to inspect safely")
        check_budget()
        value = callback(*args)
        check_budget()
        return value

    properties = [
        "_NET_WM_PID",
        "WM_TRANSIENT_FOR",
        "WM_CLIENT_LEADER",
        "WM_CLIENT_MACHINE",
        "_NET_WM_STATE",
        "_NET_WM_NAME",
        "WM_NAME",
        "WM_CLASS",
        "WM_STATE",
        "_NET_WM_WINDOW_TYPE",
    ]
    env = _inspection_subprocess_env(process_env)
    records = {}
    order = []
    native_queries = [0]
    root_geometry = {}

    def add_record(connection, window_number, frame_number, attributes, metadata_only=False):
        window_id = _normalize_xid(window_number)
        if window_id in records:
            return records[window_id]
        if len(order) >= _MAX_INSPECTION_WINDOWS:
            raise _InspectionFailure("too many relevant X11 windows to inspect safely")
        record = {
            "id": window_id,
            "frame_id": _normalize_xid(frame_number),
            "title": "",
            "class": [],
            "geometry": (attributes or {}).get("geometry") or {},
            "mapped": bool((attributes or {}).get("mapped")),
            "pid": None,
            "transient_for": None,
            "client_leader": None,
            "client_machine": None,
            "modal": False,
        }
        if metadata_only:
            record["metadata_only"] = True
        records[window_id] = record
        order.append(window_id)
        try:
            prop_output = probe(["xprop", "-id", window_id] + properties, env)
            record['popup_menu'] = bool(re.search(r'_NET_WM_WINDOW_TYPE_(?:POPUP_MENU|DROPDOWN_MENU|MENU)\b', prop_output))
            metadata = _parse_xprop_inspection(prop_output)
            for key in (
                "pid", "transient_for", "client_leader", "client_machine", "modal"
            ):
                record[key] = metadata[key]
            record["window_types"] = metadata.get("window_types") or []
            record["title"] = metadata.get("title") or ""
            record["class"] = metadata.get("class") or []
            record["client_shell"] = bool(
                re.search(r"(?m)^WM_STATE\(", prop_output)
                or record["pid"] is not None
                or record["transient_for"]
                or record["client_leader"]
                or record["client_machine"]
                or record["modal"]
                or record["class"]
            )
            geometry = record["geometry"]
            root_w = root_geometry.get("w", 0)
            root_h = root_geometry.get("h", 0)
            # A property-free off-screen sentinel is not a visible dialog;
            # this does not assign it a foreign owner or rule out input grabs.
            record["nonvisual_sentinel"] = bool(
                window_number == frame_number
                and not metadata_only
                and not record["client_shell"]
                and not re.search(r"(?m)^\w+\(", prop_output)
                and (attributes or {}).get("override_redirect")
                and geometry.get("w") == 1 and geometry.get("h") == 1
                and root_w > 0 and root_h > 0
                and (geometry.get("x", 0) + 1 <= 0
                     or geometry.get("y", 0) + 1 <= 0
                     or geometry.get("x", 0) >= root_w
                     or geometry.get("y", 0) >= root_h)
            )
        except _InspectionBudgetExceeded:
            raise
        except _InspectionFailure as exc:
            record["metadata_error"] = str(exc)
            record["client_shell"] = False
        return record

    check_budget()
    connection = _open_x11_inventory(display, process_env)
    try:
        check_budget()
        root = connection.root()
        root_attributes = connection_call(connection.attributes, root)
        root_geometry = (root_attributes or {}).get("geometry") or {}
        root_children = connection_call(connection.children, root)
        if len(root_children) > _MAX_ROOT_WINDOW_CHILDREN:
            raise _InspectionFailure("too many root X11 windows to filter safely")

        queue = []
        for window_number in root_children:
            attributes = connection_call(connection.attributes, window_number)
            # InputOnly windows cannot render a dialog. They remain available
            # for on-demand ownership metadata if a client shell references one.
            if (
                attributes is not None
                and attributes.get("mapped")
                and attributes.get("window_class") != 2
            ):
                queue.append((window_number, window_number, 0, attributes))

        visited = set()
        while queue:
            window_number, frame_number, depth, attributes = queue.pop(0)
            window_id = _normalize_xid(window_number)
            if window_id in visited:
                continue
            visited.add(window_id)
            record = add_record(
                connection, window_number, frame_number, attributes
            )
            if record.get("nonvisual_sentinel"):
                continue
            if record.get("client_shell") and (
                depth > 0 or not record.get("metadata_error")
                and record.get("pid") is not None
            ):
                continue
            if depth >= _MAX_FRAME_SEARCH_DEPTH:
                raise _InspectionFailure(
                    "mapped X11 frame %s exceeds supported shell nesting depth"
                    % _normalize_xid(frame_number)
                )
            child_numbers = connection_call(connection.children, window_number)
            for child_number in child_numbers:
                child_attributes = connection_call(
                    connection.attributes, child_number
                )
                if (child_attributes is not None and child_attributes.get("mapped")
                        and child_attributes.get("window_class") != 2):
                    queue.append(
                        (child_number, frame_number, depth + 1, child_attributes)
                    )

        shell_frames = set(
            record["frame_id"] for record in records.values()
            if record.get("client_shell") and record["id"] != record["frame_id"]
        )
        for record in records.values():
            if record["frame_id"] in shell_frames and not record.get("client_shell"):
                record["container"] = True
            elif record.get("mapped") and not record.get("client_shell"):
                record["inspection_unknown"] = True
                if not record.get("metadata_error"):
                    record["metadata_error"] = (
                        "mapped X11 branch has no inspectable client-shell metadata"
                    )

        pending = []
        for record in records.values():
            for field in ("transient_for", "client_leader"):
                if record.get(field):
                    pending.append(record[field])
        seen_related = set()
        while pending:
            related_id = _normalize_xid(pending.pop(0))
            if related_id in records or related_id in seen_related:
                continue
            seen_related.add(related_id)
            related_number = int(related_id, 16)
            try:
                attributes = connection_call(connection.attributes, related_number)
            except _InspectionBadWindow:
                # A stale WM_TRANSIENT_FOR/WM_CLIENT_LEADER on an unrelated
                # desktop window must not abort inspection; _resolve_window_owner()
                # still fails closed if a Virtuoso/candidate window depends on it.
                continue
            related = add_record(
                connection,
                related_number,
                related_number,
                attributes,
                metadata_only=True,
            )
            for field in ("transient_for", "client_leader"):
                if (
                    related.get(field)
                    and related[field] not in records
                    and related[field] not in seen_related
                ):
                    pending.append(related[field])
    finally:
        connection.close()

    return [records[window_id] for window_id in order]


def _local_hostnames(process_env):
    names = set()
    try:
        runtime_hostname = socket.gethostname()
    except (IOError, OSError):
        runtime_hostname = None
    for value in (process_env.get("HOSTNAME"), runtime_hostname):
        if value:
            names.add(value.strip().lower().rstrip("."))
    return names


def _client_machine_status(client_machine, local_hostnames):
    if not client_machine:
        return "absent"
    candidate = client_machine.strip().lower().rstrip(".")
    if not candidate or not local_hostnames:
        return "unknown"
    if candidate in local_hostnames:
        return "local"
    candidate_short = candidate.split(".", 1)[0]
    local_shorts = set(name.split(".", 1)[0] for name in local_hostnames)
    if candidate_short not in local_shorts:
        return "foreign"
    return "unknown"


def _resolve_window_owner(window_id, records, selected_pid, local_hostnames):
    """Resolve an exact PID through bounded X11 ownership relations."""
    def resolve(current_id, trail, depth):
        if depth > _MAX_OWNERSHIP_DEPTH:
            return None, "ownership relation exceeded depth bound"
        if current_id in trail:
            return None, "ownership relation cycle at %s" % current_id
        record = records.get(current_id)
        if record is None:
            return None, "ownership relation references missing window %s" % current_id

        direct_pid = record.get("pid")
        machine = record.get("client_machine")
        machine_status = _client_machine_status(machine, local_hostnames)
        if machine_status == "foreign" and (direct_pid is None or int(direct_pid) == selected_pid):
            return "foreign-client:%s" % machine, None
        if machine_status == "unknown" and (direct_pid is None or int(direct_pid) == selected_pid):
            return None, "cannot match WM_CLIENT_MACHINE %s to the selected process host" % machine
        relation_results = []
        next_trail = trail + (current_id,)
        for field in ("transient_for", "client_leader"):
            related_id = record.get(field)
            if related_id:
                # A group leader may name itself. This is an endpoint, not a
                # cross-window ownership cycle; all other relations still apply.
                if field == "client_leader" and related_id == current_id:
                    continue
                owner, reason = resolve(related_id, next_trail, depth + 1)
                relation_results.append((owner, reason))

        known = set(owner for owner, _reason in relation_results if owner is not None)
        unresolved = [reason for owner, reason in relation_results if owner is None and reason is not None]
        if unresolved:
            return None, unresolved[0]
        if direct_pid is not None:
            known.add(int(direct_pid))
            if len(known) > 1:
                return None, "contradictory ownership metadata for %s" % current_id
            return int(direct_pid), None
        if len(known) > 1:
            return None, "contradictory ownership metadata for %s" % current_id
        unresolved = [reason for owner, reason in relation_results if owner is None and reason is not None]
        if unresolved:
            return None, unresolved[0]
        if known:
            return list(known)[0], None
        if record.get("metadata_error"):
            return None, record["metadata_error"]
        if (record.get("metadata_only") and not record.get("mapped")
                and record.get("client_leader") == current_id
                and not record.get("transient_for")):
            # Qt uses a hidden PID-less group sentinel. It supplies no owner;
            # callers still need an independent exact PID on another record.
            return None, None
        return None, "window %s has no PID or ownership relation" % current_id

    return resolve(window_id, (), 0)


def _inspection_classification(record):
    window = {
        "frame_id": record.get("frame_id") or record["id"],
        "window_id": record["id"],
        "dismiss_id": record["id"],
        "title": record.get("title") or "",
        "class": record.get("class") or [],
        "geometry": record.get("geometry") or {},
        "mapped": bool(record.get("mapped")),
    }
    classified = classify_windows([window])[0]
    # Without a window manager (Xvfb) toolkits never set _NET_WM_STATE_MODAL,
    # and blocking forms can be taller than the size heuristic allows (a PDK
    # information form is 670x708). The window type the client declares is
    # the reliable signal.
    is_dialog_type = "_NET_WM_WINDOW_TYPE_DIALOG" in (record.get("window_types") or [])
    if (record.get("modal") or is_dialog_type) and classified.get("kind") not in ("ciw", "known_modal"):
        classified["kind"] = "dialog_candidate"
        classified["suggested_action"] = "enter"
    classified["modal"] = bool(record.get("modal"))
    classified["suggested_action"] = None
    return classified


def _is_inspection_dialog(record, classified):
    if (
        not record.get("mapped")
        or record.get("metadata_only")
        or record.get("container")
        or record.get("nonvisual_sentinel")
        or classified.get("kind") == "ciw"
    ):
        return False
    if record.get("inspection_unknown"):
        return True
    if record.get("modal"):
        return True
    if not _is_virtuoso_class(record.get("class")):
        return False
    return bool(record.get("metadata_error")) or classified.get("kind") in ("known_modal", "dialog_candidate")


def _inspection_result(pid, display, ciw_window, status="indeterminate", diagnostics=None):
    return {
        "status": status,
        "target": {
            "pid": int(pid),
            "display": display,
            "ciw_window": ciw_window,
        },
        "dialogs": [],
        "diagnostics": list(diagnostics or []),
    }


def inspect_dialogs(
    pid, display=None, ciw_window=None,
    timeout=_INSPECTION_TOTAL_TIMEOUT_SECONDS,
):
    """Inspect dialogs for one exact Virtuoso PID without injecting input."""
    if isinstance(pid, bool):
        return _inspection_result(0, display, ciw_window, diagnostics=["pid must be a positive integer"])
    if isinstance(pid, integer_types):
        selected_pid = int(pid)
    elif isinstance(pid, string_types) and re.match(r"^[0-9]+$", pid.strip()):
        selected_pid = int(pid.strip())
    else:
        return _inspection_result(0, display, ciw_window, diagnostics=["pid must be a positive integer"])
    if selected_pid <= 0:
        return _inspection_result(selected_pid, display, ciw_window, diagnostics=["pid must be a positive integer"])
    try:
        inspection_timeout = float(timeout)
    except (TypeError, ValueError):
        return _inspection_result(selected_pid, display, ciw_window, diagnostics=["inspection timeout must be positive and finite"])
    if (
        isinstance(timeout, bool)
        or inspection_timeout <= 0
        or inspection_timeout != inspection_timeout
        or inspection_timeout == float("inf")
    ):
        return _inspection_result(selected_pid, display, ciw_window, diagnostics=["inspection timeout must be positive and finite"])

    result = _inspection_result(selected_pid, display, ciw_window)
    try:
        process_env = _read_process_x11_env(selected_pid)
    except _InspectionFailure as exc:
        result["diagnostics"].append(str(exc))
        return result

    process_display = process_env.get("DISPLAY")
    result["target"]["display"] = process_display
    if not process_display:
        result["diagnostics"].append(
            "process %d has no DISPLAY in its environment" % selected_pid
        )
        return result
    if display is not None and display != process_display:
        result["diagnostics"].append(
            "supplied DISPLAY %s disagrees with process DISPLAY %s"
            % (display, process_display)
        )
        return result

    try:
        inventory = _inspect_window_inventory(
            process_display, process_env, timeout=inspection_timeout
        )
    except _InspectionFailure as exc:
        result["diagnostics"].append(str(exc))
        return result
    except Exception as exc:
        result["diagnostics"].append("X11 inspection failed: %s" % str(exc))
        return result

    records = {}
    for raw_record in inventory:
        record = dict(raw_record)
        try:
            record["id"] = _normalize_xid(record["id"])
            if record.get("frame_id"):
                record["frame_id"] = _normalize_xid(record["frame_id"])
            for field in ("transient_for", "client_leader"):
                if record.get(field):
                    record[field] = _normalize_xid(record[field])
        except (KeyError, ValueError) as exc:
            result["diagnostics"].append("invalid X11 inventory metadata: %s" % str(exc))
            return result
        records[record["id"]] = record

    local_hostnames = _local_hostnames(process_env)

    ciw_candidates = []
    unknown_ciws = []
    for record in records.values():
        if not record.get("mapped"):
            continue
        if not _looks_like_ciw(record.get("title") or ""):
            continue
        if not _is_virtuoso_class(record.get("class")):
            continue
        owner, reason = _resolve_window_owner(
            record["id"], records, selected_pid, local_hostnames
        )
        if owner == selected_pid:
            ciw_candidates.append(record)
        elif owner is None:
            unknown_ciws.append((record, reason))

    selected_ciw = None
    if ciw_window is not None:
        try:
            requested_ciw = _normalize_xid(ciw_window)
        except ValueError as exc:
            result["diagnostics"].append(str(exc))
            return result
        record = records.get(requested_ciw)
        if record is None or not record.get("mapped") or not _looks_like_ciw(record.get("title") or ""):
            result["diagnostics"].append(
                "selected ciw_window is not a mapped CIW"
            )
            return result
        if not _is_virtuoso_class(record.get("class")):
            result["diagnostics"].append(
                "selected ciw_window is not a Virtuoso CIW"
            )
            return result
        owner, reason = _resolve_window_owner(
            requested_ciw, records, selected_pid, local_hostnames
        )
        if owner != selected_pid:
            if owner is None:
                result["diagnostics"].append(
                    "cannot establish selected CIW ownership: %s" % reason
                )
            elif isinstance(owner, integer_types):
                result["diagnostics"].append(
                    "selected CIW belongs to PID %d, not PID %d"
                    % (owner, selected_pid)
                )
            else:
                result["diagnostics"].append(
                    "selected CIW belongs to %s, not selected PID %d"
                    % (owner, selected_pid)
                )
            return result
        selected_ciw = record
    else:
        if len(ciw_candidates) > 1:
            result["diagnostics"].append(
                "more than one CIW belongs to PID %d" % selected_pid
            )
            return result
        if not ciw_candidates:
            if unknown_ciws:
                result["diagnostics"].append(
                    "cannot establish CIW ownership: %s" % unknown_ciws[0][1]
                )
            else:
                result["diagnostics"].append(
                    "no mapped CIW belongs to PID %d" % selected_pid
                )
            return result
        selected_ciw = ciw_candidates[0]
        result["target"]["ciw_window"] = selected_ciw["id"]

    indeterminate = False
    dialogs = []
    for record in records.values():
        classified = _inspection_classification(record)
        if not _is_inspection_dialog(record, classified):
            continue
        owner, reason = _resolve_window_owner(
            record["id"], records, selected_pid, local_hostnames
        )
        if owner is not None and owner != selected_pid:
            continue
        classified["source"] = "unknown"
        classified["ownership"] = "target" if owner == selected_pid else "unknown"
        dialogs.append(classified)
        if owner is None:
            indeterminate = True
            result["diagnostics"].append(
                "cannot establish ownership for dialog %s: %s"
                % (record["id"], reason)
            )

    def xid_sort_key(window):
        try:
            return int(window.get("window_id") or "0", 16)
        except (TypeError, ValueError):
            return 0

    result["dialogs"] = sorted(dialogs, key=xid_sort_key)
    if indeterminate:
        result["status"] = "indeterminate"
    elif dialogs:
        result["status"] = "blocked"
    else:
        result["status"] = "clear"
    return result


def discover_windows(display, top_level=False):
    """Enumerate Virtuoso windows, optionally returning one item per WM frame."""
    os.environ["DISPLAY"] = display
    windows = []
    seen = set()
    for frame in _root_frames():
        if not frame.get("mapped", False):
            continue
        frame_id = frame["id"]
        geometry = frame.get("geometry") or {}
        children = _frame_children(frame_id, recursive=not top_level)
        app_children = [c for c in children if _is_virtuoso_class(c.get("class"))]
        if _is_virtuoso_class(frame.get("class")):
            app_children.append(frame)
        if top_level and app_children:
            ciw = [c for c in app_children if _looks_like_ciw(c.get("title") or frame.get("title") or "")]
            titled = [c for c in app_children if c.get("title")]
            app_children = [(ciw or titled or app_children)[0]]
        if not top_level:
            representative = _representative_app_window(frame, app_children)
            app_children = [representative] if representative else []
        for child in app_children:
            dismiss_id = child["id"]
            key = frame_id if top_level else (frame_id, dismiss_id)
            if key in seen:
                continue
            seen.add(key)
            windows.append({
                "frame_id": frame_id,
                "window_id": dismiss_id,
                "dismiss_id": dismiss_id,
                "title": child.get("title") or frame.get("title") or "",
                "class": child.get("class") or frame.get("class") or [],
                "geometry": {
                    "w": int(geometry.get("w") or 0),
                    "h": int(geometry.get("h") or 0),
                    "x": int(geometry.get("x") or 0),
                    "y": int(geometry.get("y") or 0),
                },
                "mapped": True,
            })
    return classify_windows(windows)


def _auto_dismissable(win):
    return win.get("kind") in ("known_modal", "dialog_candidate")


def find_dialogs(display):
    """Backward-compatible auto-dismiss candidate view of discover_windows()."""
    dialogs = []
    for win in discover_windows(display):
        if not _auto_dismissable(win):
            continue
        geo = win.get("geometry") or {}
        dialogs.append({
            "window_id": win.get("dismiss_id") or win.get("window_id"),
            "frame_id": win.get("frame_id"),
            "title": win.get("title", ""),
            "x": geo.get("x", 0),
            "y": geo.get("y", 0),
            "w": geo.get("w", 0),
            "h": geo.get("h", 0),
            "kind": win.get("kind"),
            "suggested_action": win.get("suggested_action"),
        })
    return dialogs


def _resolve_dismiss_target(display, requested_id):
    """Accept either a WM frame id or an application's dismissable child id."""
    for window in discover_windows(display):
        if requested_id in (
            window.get("frame_id"),
            window.get("window_id"),
            window.get("dismiss_id"),
        ):
            return window.get("dismiss_id") or requested_id
    return requested_id


def _apply_x11_env(x11_env):
    """Make one discovered X11 environment active for ctypes and xwininfo."""
    display = x11_env.get("DISPLAY")
    os.environ["DISPLAY"] = display
    xauth = x11_env.get("XAUTHORITY")
    if isinstance(xauth, string_types) and xauth:
        os.environ["XAUTHORITY"] = xauth
    elif "XAUTHORITY" not in x11_env and _SHELL_XAUTHORITY:
        os.environ["XAUTHORITY"] = _SHELL_XAUTHORITY
    else:
        os.environ.pop("XAUTHORITY", None)
    return display


def _unique_window_env(x11_envs, requested_id):
    """Resolve an XID before any input; XIDs are only unique within a display."""
    matches = []
    for x11_env in x11_envs:
        active_display = _apply_x11_env(x11_env)
        if any(requested_id in (w.get("frame_id"), w.get("window_id"), w.get("dismiss_id"))
               for w in discover_windows(active_display)):
            matches.append(x11_env)
    if not matches:
        raise ValueError("window id not found on any Virtuoso display")
    if len(matches) != 1:
        error = ValueError("window id found on more than one display; select an explicit DISPLAY")
        error.displays = [env["DISPLAY"] for env in matches]
        raise error
    return _apply_x11_env(matches[0])


def _verify_dismissal(result):
    """An injected action is requested until the exact XID is closed/unmapped."""
    if "error" in result or ("dismissed" not in result and result.get("status") != "requested"):
        return result
    target = result.get("child") or result.get("window_id") or result.get("dismissed")
    result.pop("dismissed", None)
    result.update(status="requested", window_id=target, action_sent=True,
                  closure_confirmed=False, still_mapped=None)
    time.sleep(0.3)
    connection = None
    try:
        connection = _open_x11_inventory(result.get("display") or os.environ.get("DISPLAY"), os.environ)
        state = connection.window_state(int(target, 16) if target.startswith("0x") else int(target))
        result["still_mapped"] = state["mapped"]
        if state["exists"] is False or state["mapped"] is False:
            result.update(status="closed", closure_confirmed=True, dismissed=target)
    except Exception as exc:
        result["verification_error"] = str(exc)
    finally:
        if connection is not None:
            connection.close()
    return result


def _find_app_child(display, frame_id_str):
    """Find the actual app window inside a WM frame (first named child)."""
    try:
        tree = subprocess.check_output(
            ["xwininfo", "-id", frame_id_str, "-children"],
            stderr=subprocess.PIPE
        ).decode("utf-8", "replace")
        for line in tree.splitlines():
            line = line.strip()
            if line.startswith("0x") and '"' in line:
                return line.split()[0]
    except (subprocess.CalledProcessError, OSError):
        pass
    return frame_id_str  # fallback to frame itself


def _send_alt_n(dpy, xlib, xtst):
    """Send Alt+N to trigger the No button mnemonic."""
    keysym_alt_l = 0xffe9  # XK_Alt_L
    keysym_n = 0x006e      # XK_n
    kc_alt = xlib.XKeysymToKeycode(dpy, keysym_alt_l)
    kc_n = xlib.XKeysymToKeycode(dpy, keysym_n)

    xtst.XTestFakeKeyEvent(dpy, kc_alt, True, 0)
    xtst.XTestFakeKeyEvent(dpy, kc_n, True, 0)
    xtst.XTestFakeKeyEvent(dpy, kc_n, False, 0)
    xtst.XTestFakeKeyEvent(dpy, kc_alt, False, 0)
    xlib.XFlush(dpy)
    return kc_alt, kc_n


def _send_alt_y(dpy, xlib, xtst):
    """Send Alt+Y to trigger the Yes button mnemonic."""
    keysym_alt_l = 0xffe9  # XK_Alt_L
    keysym_y = 0x0079      # XK_y
    kc_alt = xlib.XKeysymToKeycode(dpy, keysym_alt_l)
    kc_y = xlib.XKeysymToKeycode(dpy, keysym_y)

    xtst.XTestFakeKeyEvent(dpy, kc_alt, True, 0)
    xtst.XTestFakeKeyEvent(dpy, kc_y, True, 0)
    xtst.XTestFakeKeyEvent(dpy, kc_y, False, 0)
    xtst.XTestFakeKeyEvent(dpy, kc_alt, False, 0)
    xlib.XFlush(dpy)
    return kc_alt, kc_y


def _send_alt_o(dpy, xlib, xtst):
    """Send Alt+O to activate the standard OK button mnemonic."""
    keysym_alt_l = 0xffe9  # XK_Alt_L
    keysym_o = 0x006f      # XK_o
    kc_alt = xlib.XKeysymToKeycode(dpy, keysym_alt_l)
    kc_o = xlib.XKeysymToKeycode(dpy, keysym_o)

    xtst.XTestFakeKeyEvent(dpy, kc_alt, True, 0)
    xtst.XTestFakeKeyEvent(dpy, kc_o, True, 0)
    xtst.XTestFakeKeyEvent(dpy, kc_o, False, 0)
    xtst.XTestFakeKeyEvent(dpy, kc_alt, False, 0)
    xlib.XFlush(dpy)
    return kc_alt, kc_o


def _send_escape(dpy, xlib, xtst):
    """Send Escape key (maps to Cancel on most dialogs)."""
    keysym_esc = 0xff1b  # XK_Escape
    kc_esc = xlib.XKeysymToKeycode(dpy, keysym_esc)
    xtst.XTestFakeKeyEvent(dpy, kc_esc, True, 0)
    xtst.XTestFakeKeyEvent(dpy, kc_esc, False, 0)
    xlib.XFlush(dpy)
    return kc_esc


def _send_enter(dpy, xlib, xtst):
    """Send Return key."""
    keysym = 0xff0d  # XK_Return
    keycode = xlib.XKeysymToKeycode(dpy, keysym)
    xtst.XTestFakeKeyEvent(dpy, keycode, True, 0)
    xtst.XTestFakeKeyEvent(dpy, keycode, False, 0)
    xlib.XFlush(dpy)
    return keycode


def _send_explicit_action(dpy, xlib, xtst, action):
    normalized = (action or "enter").lower().replace("_", "-")
    if normalized == "enter":
        return "enter", {"keycode": int(_send_enter(dpy, xlib, xtst))}
    if normalized in ("escape", "esc"):
        return "escape", {"keycode_esc": int(_send_escape(dpy, xlib, xtst))}
    if normalized in ("alt-y", "yes"):
        kc_alt, kc_y = _send_alt_y(dpy, xlib, xtst)
        return "alt-y", {"keycode_alt": int(kc_alt), "keycode_y": int(kc_y)}
    if normalized in ("alt-o", "ok"):
        kc_alt, kc_o = _send_alt_o(dpy, xlib, xtst)
        return "alt-o", {"keycode_alt": int(kc_alt), "keycode_o": int(kc_o)}
    if normalized in ("alt-n", "no"):
        kc_alt, kc_n = _send_alt_n(dpy, xlib, xtst)
        return "alt-n", {"keycode_alt": int(kc_alt), "keycode_n": int(kc_n)}
    raise ValueError("unsupported action: %s" % action)


_SHIFTED_ASCII = set('~!@#$%^&*()_+{}|:\"<>?')


def _skill_load_expression(setup_path):
    if not setup_path or not setup_path.startswith("/"):
        raise ValueError("setup path must be absolute")
    if os.path.basename(setup_path) != "virtuoso_setup.il":
        raise ValueError("setup path must name generated virtuoso_setup.il")
    if "\n" in setup_path or "\r" in setup_path or "\x00" in setup_path:
        raise ValueError("setup path contains unsupported control characters")
    escaped = setup_path.replace("\\", "\\\\").replace('"', '\\"')
    return 'load("%s")' % escaped


def _type_ascii_into_window(display, window_id, text):
    """Focus one explicit X11 window, type ASCII with XTest, then Return."""
    try:
        text.encode("ascii")
    except UnicodeError:
        return {"error": "bootstrap path must contain ASCII characters"}
    os.environ["DISPLAY"] = display
    xlib_path = ctypes.util.find_library("X11")
    xtst_path = ctypes.util.find_library("Xtst")
    if not xlib_path or not xtst_path:
        return {"error": "libX11 or libXtst not found"}

    xlib = ctypes.cdll.LoadLibrary(xlib_path)
    xtst = ctypes.cdll.LoadLibrary(xtst_path)
    xlib.XOpenDisplay.argtypes = [ctypes.c_char_p]
    xlib.XOpenDisplay.restype = ctypes.c_void_p
    xlib.XCloseDisplay.argtypes = [ctypes.c_void_p]
    xlib.XFlush.argtypes = [ctypes.c_void_p]
    xlib.XRaiseWindow.argtypes = [ctypes.c_void_p, ctypes.c_ulong]
    xlib.XSetInputFocus.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.c_int, ctypes.c_ulong]
    xlib.XKeysymToKeycode.argtypes = [ctypes.c_void_p, ctypes.c_ulong]
    xlib.XKeysymToKeycode.restype = ctypes.c_uint
    xtst.XTestFakeKeyEvent.argtypes = [ctypes.c_void_p, ctypes.c_uint, ctypes.c_int, ctypes.c_ulong]
    xtst.XTestFakeKeyEvent.restype = ctypes.c_int

    dpy = xlib.XOpenDisplay(None)
    if not dpy:
        return {"error": "cannot open display %s" % display}
    target = int(window_id, 16) if window_id.startswith("0x") else int(window_id)
    shift_keycode = xlib.XKeysymToKeycode(dpy, 0xffe1)  # XK_Shift_L
    return_keycode = xlib.XKeysymToKeycode(dpy, 0xff0d)  # XK_Return
    strokes = []
    for char in text:
        keycode = xlib.XKeysymToKeycode(dpy, ord(char))
        if not keycode:
            xlib.XCloseDisplay(dpy)
            return {"error": "cannot map bootstrap character %r" % char}
        strokes.append((keycode, char.isupper() or char in _SHIFTED_ASCII))
    if not shift_keycode or not return_keycode:
        xlib.XCloseDisplay(dpy)
        return {"error": "cannot map required Shift/Return key"}

    xlib.XRaiseWindow(dpy, target)
    xlib.XSetInputFocus(dpy, target, 1, 0)
    xlib.XFlush(dpy)
    time.sleep(0.15)
    try:
        for keycode, shifted in strokes:
            if shifted:
                xtst.XTestFakeKeyEvent(dpy, shift_keycode, True, 0)
            xtst.XTestFakeKeyEvent(dpy, keycode, True, 0)
            xtst.XTestFakeKeyEvent(dpy, keycode, False, 0)
            if shifted:
                xtst.XTestFakeKeyEvent(dpy, shift_keycode, False, 0)
        xtst.XTestFakeKeyEvent(dpy, return_keycode, True, 0)
        xtst.XTestFakeKeyEvent(dpy, return_keycode, False, 0)
        xlib.XFlush(dpy)
    except Exception as exc:
        xlib.XCloseDisplay(dpy)
        return {"error": "XTest bootstrap failed: %s" % str(exc)}
    xlib.XCloseDisplay(dpy)
    return {"bootstrapped": window_id, "command": text}


def bootstrap_ciw(display, requested_id, setup_path):
    """Inject only the generated load expression into one verified CIW."""
    matches = []
    for window in discover_windows(display, top_level=True):
        if requested_id in (
            window.get("frame_id"),
            window.get("window_id"),
            window.get("dismiss_id"),
        ):
            matches.append(window)
    if not matches:
        return {"error": "window id is not a top-level Virtuoso window", "window_id": requested_id}
    window = matches[0]
    if window.get("kind") != "ciw":
        return {
            "error": "refusing bootstrap: selected window is not identified as a CIW",
            "window_id": requested_id,
            "title": window.get("title") or "",
        }
    try:
        expression = _skill_load_expression(setup_path)
    except ValueError as exc:
        return {"error": str(exc), "window_id": requested_id}
    target = window.get("dismiss_id") or window.get("window_id") or requested_id
    # Read the selected application's PID before injection. Missing metadata
    # permits the explicit input, but cannot prove which daemon later started.
    pid = None
    try:
        metadata = _parse_xprop_inspection(_bounded_check_output(
            ["xprop", "-id", target, "_NET_WM_PID", "WM_CLIENT_MACHINE"],
            env=dict(os.environ, DISPLAY=display), timeout=2.0))
        candidate = metadata.get("pid")
        if candidate and _client_machine_status(metadata.get("client_machine"), _local_hostnames(os.environ)) == "local":
            process_env = _read_process_x11_env(candidate)
            if process_env.get("DISPLAY") == display:
                pid = candidate
    except _InspectionFailure:
        pass
    result = _type_ascii_into_window(display, target, expression)
    result["pid"] = pid
    result["requested_window_id"] = requested_id
    result["display"] = display
    result["title"] = window.get("title") or ""
    return result


def dismiss_window(display, win_id_str, title="", x=0, y=0, w=0, h=0, action=None):
    """Dismiss a window via XTest.

    Default behavior is Enter.
    For Save As prompts, prefer 'n' (No) to avoid Save/Copy dialog loops.
    """
    os.environ["DISPLAY"] = display
    xlib_path = ctypes.util.find_library("X11")
    xtst_path = ctypes.util.find_library("Xtst")
    if not xlib_path or not xtst_path:
        return {"error": "libX11 or libXtst not found"}

    xlib = ctypes.cdll.LoadLibrary(xlib_path)
    xtst = ctypes.cdll.LoadLibrary(xtst_path)

    # Declare 64-bit-safe signatures. Without argtypes/restype, ctypes defaults
    # to c_int (32-bit) and truncates Display*/Window pointers on x86_64,
    # segfaulting inside libX11 (e.g. XRaiseWindow with a truncated display).
    xlib.XOpenDisplay.argtypes = [ctypes.c_char_p]
    xlib.XOpenDisplay.restype = ctypes.c_void_p
    xlib.XCloseDisplay.argtypes = [ctypes.c_void_p]
    xlib.XFlush.argtypes = [ctypes.c_void_p]
    xlib.XRaiseWindow.argtypes = [ctypes.c_void_p, ctypes.c_ulong]
    xlib.XSetInputFocus.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.c_int, ctypes.c_ulong]
    xlib.XKeysymToKeycode.argtypes = [ctypes.c_void_p, ctypes.c_ulong]
    xlib.XKeysymToKeycode.restype = ctypes.c_uint
    xtst.XTestFakeKeyEvent.argtypes = [ctypes.c_void_p, ctypes.c_uint, ctypes.c_int, ctypes.c_ulong]
    xtst.XTestFakeKeyEvent.restype = ctypes.c_int

    dpy = xlib.XOpenDisplay(None)
    if not dpy:
        return {"error": "cannot open display %s" % display}

    # Legacy auto mode accepts a WM frame and resolves to the app child.
    # Explicit dismiss-window mode focuses the exact caller-provided target.
    child_id_str = win_id_str if action else _find_app_child(display, win_id_str)
    child_id = int(child_id_str, 16) if child_id_str.startswith("0x") else int(child_id_str)

    xlib.XRaiseWindow(dpy, child_id)
    xlib.XSetInputFocus(dpy, child_id, 1, 0)  # RevertToParent
    xlib.XFlush(dpy)

    time.sleep(0.15)

    if action:
        try:
            action_name, extra = _send_explicit_action(dpy, xlib, xtst, action)
        except ValueError as exc:
            xlib.XCloseDisplay(dpy)
            return {"error": str(exc), "status": "not_started", "action_sent": False,
                    "window_id": win_id_str, "child": child_id_str}
        xlib.XCloseDisplay(dpy)
        result = {
            "window_id": win_id_str,
            "status": "requested",
            "action_sent": True,
            "child": child_id_str,
            "action": action_name,
            "title": title,
        }
        result.update(extra)
        return result

    title_l = (title or "").lower()
    # Policy values:
    # - smart   : choose action by explicit context (dedupe -> No, default -> Cancel)
    # - discard : always choose No
    # - save    : always choose Yes
    # - cancel  : always choose Cancel
    save_policy = (os.environ.get("VB_SAVE_DIALOG_POLICY", "smart") or "smart").lower()
    save_context = (os.environ.get("VB_SAVE_DIALOG_CONTEXT", "") or "").lower()
    if ("save as" in title_l) or ("save a copy" in title_l):
        try:
            if save_policy == "discard":
                kc_alt, kc_n = _send_alt_n(dpy, xlib, xtst)
                xlib.XCloseDisplay(dpy)
                return {
                    "dismissed": win_id_str,
                    "child": child_id_str,
                    "action": "alt_n_no",
                    "title": title,
                    "policy": save_policy,
                    "keycode_alt": int(kc_alt),
                    "keycode_n": int(kc_n),
                }
            elif save_policy == "save":
                kc_alt, kc_y = _send_alt_y(dpy, xlib, xtst)
                xlib.XCloseDisplay(dpy)
                return {
                    "dismissed": win_id_str,
                    "child": child_id_str,
                    "action": "alt_y_yes",
                    "title": title,
                    "policy": save_policy,
                    "keycode_alt": int(kc_alt),
                    "keycode_y": int(kc_y),
                }
            elif save_policy == "cancel":
                kc_esc = _send_escape(dpy, xlib, xtst)
                xlib.XCloseDisplay(dpy)
                return {
                    "dismissed": win_id_str,
                    "child": child_id_str,
                    "action": "esc_cancel",
                    "title": title,
                    "policy": save_policy,
                    "keycode_esc": int(kc_esc),
                }
            else:
                if save_context == "dedupe":
                    kc_alt, kc_n = _send_alt_n(dpy, xlib, xtst)
                    xlib.XCloseDisplay(dpy)
                    return {
                        "dismissed": win_id_str,
                        "child": child_id_str,
                        "action": "alt_n_no_dedupe",
                        "title": title,
                        "policy": "smart",
                        "context": save_context,
                        "keycode_alt": int(kc_alt),
                        "keycode_n": int(kc_n),
                    }

                kc_esc = _send_escape(dpy, xlib, xtst)
                xlib.XCloseDisplay(dpy)
                return {
                    "dismissed": win_id_str,
                    "child": child_id_str,
                    "action": "esc_cancel_smart",
                    "title": title,
                    "policy": "smart",
                    "context": save_context,
                    "keycode_esc": int(kc_esc),
                }
        except Exception:
            # Fallback: send bare 'n' key and return immediately.
            keysym_n = 0x006e  # XK_n
            kc_n = xlib.XKeysymToKeycode(dpy, keysym_n)
            xtst.XTestFakeKeyEvent(dpy, kc_n, True, 0)
            xtst.XTestFakeKeyEvent(dpy, kc_n, False, 0)
            xlib.XSync(dpy, False)
            xlib.XCloseDisplay(dpy)
            return {
                "dismissed": win_id_str,
                "child": child_id_str,
                "keycode": int(kc_n),
                "action": "no_fallback",
                "title": title,
            }
    else:
        keycode = _send_enter(dpy, xlib, xtst)
        action = "enter"

    xlib.XCloseDisplay(dpy)
    return {
        "dismissed": win_id_str,
        "child": child_id_str,
        "keycode": int(keycode),
        "action": action,
        "title": title,
    }


def main():
    args = sys.argv[1:]
    display = None
    do_dismiss = False
    inspect_only = "--inspect-dialogs" in args
    inspect_pid = None
    inspect_ciw = None
    inspect_timeout = _INSPECTION_TOTAL_TIMEOUT_SECONDS
    list_windows = False
    top_level = False
    dismiss_target = None
    bootstrap_target = None
    setup_path = None
    action = "enter"
    input_target = None
    input_options = {}
    targets_only = False
    expect_title = None
    input_x = None
    input_text = None
    input_key = None
    input_y = None
    input_to_x = None
    input_to_y = None
    input_button = 1
    allow_live = False
    dry_run = False
    settle_ms = 50
    hold_ms = 0
    drag_duration_ms = 0
    drag_steps = 1
    postcondition = "none"
    post_expect_title = None

    i = 0
    while i < len(args):
        if args[i] == "--dismiss":
            do_dismiss = True
        elif args[i] == "--inspect-dialogs":
            inspect_only = True
        elif args[i] == "--pid":
            if i + 1 >= len(args):
                print(json.dumps(_inspection_result(
                    0, display, inspect_ciw,
                    diagnostics=["--pid requires a positive integer"],
                )))
                sys.exit(2)
            inspect_pid = args[i + 1]
            i += 1
        elif args[i] == "--ciw-window":
            if i + 1 >= len(args):
                print(json.dumps(_inspection_result(
                    0, display, None,
                    diagnostics=["--ciw-window requires an X11 window id"],
                )))
                sys.exit(2)
            inspect_ciw = args[i + 1]
            i += 1
        elif args[i] == "--timeout" and inspect_only:
            if i + 1 >= len(args):
                print(json.dumps(_inspection_result(
                    0, display, inspect_ciw,
                    diagnostics=["--timeout requires a positive finite number"],
                )))
                sys.exit(1)
            try:
                inspect_timeout = float(args[i + 1])
            except ValueError:
                inspect_timeout = 0
            i += 1
        elif args[i] == "--input-targets":
            targets_only = True
        elif args[i] == "--input-options-base64":
            import base64
            try:
                input_options = validate_input_options(json.loads(base64.b64decode(args[i + 1]).decode("utf-8")))
            except Exception as exc:
                print(json.dumps({"error": "invalid input options: %s" % exc}))
                sys.exit(2)
            i += 1
        elif args[i] == "--list-windows":
            list_windows = True
        elif args[i] == "--top-level":
            top_level = True
        elif args[i] == "--dismiss-window":
            if i + 1 >= len(args):
                print(json.dumps({"error": "--dismiss-window requires a window id"}))
                sys.exit(2)
            dismiss_target = args[i + 1]
            i += 1
        elif args[i] == "--bootstrap-window":
            if i + 1 >= len(args):
                print(json.dumps({"error": "--bootstrap-window requires a window id"}))
                sys.exit(2)
            bootstrap_target = args[i + 1]
            i += 1
        elif args[i] == "--setup-path":
            if i + 1 >= len(args):
                print(json.dumps({"error": "--setup-path requires a path"}))
                sys.exit(2)
            setup_path = args[i + 1]
            i += 1
        elif args[i] == "--action":
            if i + 1 >= len(args):
                print(json.dumps({"error": "--action requires a value"}))
                sys.exit(2)
            action = args[i + 1]
            i += 1
        elif args[i] == "--window-input":
            if i + 1 >= len(args):
                print(json.dumps({"error": "--window-input requires a window id"}))
                sys.exit(2)
            input_target = args[i + 1]
            i += 1
        elif args[i] in ("--text", "--text-base64", "--key"):
            if i + 1 >= len(args):
                print(json.dumps({"error": "keyboard payload is missing"}))
                sys.exit(2)
            if args[i] == "--text-base64":
                import base64
                try:
                    input_text = base64.b64decode(args[i + 1]).decode("utf-8")
                except Exception:
                    print(json.dumps({"error": "invalid base64 text payload"}))
                    sys.exit(2)
            elif args[i] == "--text":
                input_text = args[i + 1]
            else:
                input_key = args[i + 1]
            i += 1
        elif args[i] in ("--expect-title-base64", "--post-expect-title-base64"):
            import base64
            try:
                decoded_title = base64.b64decode(args[i + 1]).decode("utf-8")
            except Exception:
                print(json.dumps({"error": "invalid base64 title payload", "sent": False, "completion": "not-sent"}))
                sys.exit(2)
            if args[i] == "--expect-title-base64":
                expect_title = decoded_title
            else:
                post_expect_title = decoded_title
            i += 1
        elif args[i] == "--expect-title":
            if i + 1 >= len(args):
                print(json.dumps({"error": "--expect-title requires a value"}))
                sys.exit(2)
            expect_title = args[i + 1]
            i += 1
        elif args[i] in (
                "--x", "--y", "--to-x", "--to-y", "--button", "--settle-ms",
                "--hold-ms", "--drag-duration-ms", "--drag-steps"):
            if i + 1 >= len(args):
                print(json.dumps({"error": "%s requires an integer" % args[i]}))
                sys.exit(2)
            try:
                value = int(args[i + 1])
            except ValueError:
                print(json.dumps({"error": "%s requires an integer" % args[i]}))
                sys.exit(2)
            if args[i] == "--x":
                input_x = value
            elif args[i] == "--y":
                input_y = value
            elif args[i] == "--to-x":
                input_to_x = value
            elif args[i] == "--to-y":
                input_to_y = value
            elif args[i] == "--settle-ms":
                settle_ms = value
            elif args[i] == "--hold-ms":
                hold_ms = value
            elif args[i] == "--drag-duration-ms":
                drag_duration_ms = value
            elif args[i] == "--drag-steps":
                drag_steps = value
            else:
                input_button = value
            i += 1
        elif args[i] == "--postcondition":
            if i + 1 >= len(args):
                print(json.dumps({"error": "--postcondition requires a value"}))
                sys.exit(2)
            postcondition = args[i + 1]
            i += 1
        elif args[i] == "--post-expect-title":
            if i + 1 >= len(args):
                print(json.dumps({"error": "--post-expect-title requires a value"}))
                sys.exit(2)
            post_expect_title = args[i + 1]
            i += 1
        elif args[i] == "--allow-live":
            allow_live = True
        elif args[i] == "--dry-run":
            dry_run = True
        elif args[i] == "--json":
            pass
        elif not args[i].startswith("-"):
            display = args[i]
        i += 1

    if targets_only:
        try:
            windows = input_targets(int(inspect_pid), display)
            print(json.dumps({"windows": windows}))
            sys.exit(0)
        except Exception as exc:
            print(json.dumps({"error": str(exc)}))
            sys.exit(1)

    if input_target and input_options.get("expected_pid"):
        try:
            process_env = _read_process_x11_env(input_options["expected_pid"])
            if display and display != process_env["DISPLAY"]:
                raise ValueError("DISPLAY disagrees with selected process")
            display = _apply_x11_env(process_env)
        except Exception as exc:
            print(json.dumps({"error": str(exc), "sent": False, "completion": "not-sent"}))
            sys.exit(1)

    if inspect_only:
        if inspect_pid is None:
            result = _inspection_result(
                0, display, inspect_ciw,
                diagnostics=["--inspect-dialogs requires --pid"],
            )
        else:
            result = inspect_dialogs(
                inspect_pid,
                display=display,
                ciw_window=inspect_ciw,
                timeout=inspect_timeout,
            )
        print(json.dumps(result, sort_keys=True))
        sys.exit(1 if result.get("status") == "indeterminate" else 0)

    if inspect_pid is not None:
        try:
            x11_envs = [_pinned_process_env(inspect_pid, display)]
        except _InspectionFailure as exc:
            print(json.dumps({"error": str(exc)}))
            sys.exit(2)
    elif display:
        x11_envs = [_explicit_display_env(display)]
    else:
        x11_envs = find_x11_envs()
        if not x11_envs:
            print(json.dumps({"error": "cannot detect DISPLAY"}))
            sys.exit(2)

    if input_target:
        try:
            if not dry_run and not allow_live:
                raise ValueError("--allow-live is required")
            if action not in ("text", "key") and (input_x is None or input_y is None):
                raise ValueError("--window-input requires --x and --y")
            active_display = display if input_options.get("expected_pid") else _unique_window_env(x11_envs, input_target)
            result = window_input(
                active_display, input_target, expect_title, action, input_x, input_y,
                input_button, input_to_x, input_to_y, dry_run, settle_ms,
                hold_ms, drag_duration_ms, drag_steps, postcondition,
                post_expect_title, input_text, input_key, input_options,
            )
            result["display"] = active_display
        except Exception as exc:
            # window_input catches every exception after its dispatch boundary.
            result = {"error": str(exc), "window_id": input_target, "completion": "not-sent",
                      "retry_safe": False, "sent": False, "events_sent": 0, "stage": "preflight"}
        print(json.dumps(result))
        sys.exit(1 if "error" in result else 0)

    if dismiss_target:
        try:
            active_display = _unique_window_env(x11_envs, dismiss_target)
            resolved_target = _resolve_dismiss_target(active_display, dismiss_target)
            result = dismiss_window(active_display, resolved_target, action=action)
            result["display"] = active_display
            result["requested_window_id"] = dismiss_target
            result = _verify_dismissal(result)
        except ValueError as exc:
            result = {"error": str(exc), "window_id": dismiss_target}
            if hasattr(exc, "displays"):
                result["displays"] = exc.displays
        print(json.dumps(result))
        sys.exit(1 if "error" in result or not result.get("closure_confirmed", False) else 0)

    if bootstrap_target:
        if not setup_path:
            print(json.dumps({"error": "bootstrap requires --setup-path"}))
            sys.exit(2)
        matches = []
        refusal = None
        for x11_env in x11_envs:
            active_display = _apply_x11_env(x11_env)
            for window in discover_windows(active_display, top_level=True):
                if bootstrap_target not in (
                    window.get("frame_id"),
                    window.get("window_id"),
                    window.get("dismiss_id"),
                ):
                    continue
                if window.get("kind") != "ciw":
                    refusal = {
                        "error": "refusing bootstrap: selected window is not identified as a CIW",
                        "window_id": bootstrap_target,
                        "title": window.get("title") or "",
                    }
                else:
                    matches.append(x11_env)
        if len(matches) != 1:
            if len(matches) > 1:
                result = {"error": "window id matched more than one display; set VB_DISPLAY explicitly"}
            else:
                result = refusal or {
                    "error": "window id not found on any Virtuoso display",
                    "window_id": bootstrap_target,
                }
            print(json.dumps(result))
            sys.exit(1)
        selected_display = _apply_x11_env(matches[0])
        result = bootstrap_ciw(selected_display, bootstrap_target, setup_path)
        print(json.dumps(result))
        if "error" in result:
            sys.exit(1)
        sys.exit(0)

    if list_windows:
        windows = []
        for x11_env in x11_envs:
            active_display = _apply_x11_env(x11_env)
            for window in discover_windows(active_display, top_level=top_level):
                window["display"] = active_display
                windows.append(window)
                print(json.dumps(window))
        sys.exit(0 if windows else 1)

    dialogs = []
    for x11_env in x11_envs:
        active_display = _apply_x11_env(x11_env)
        for dialog in find_dialogs(active_display):
            dialog["display"] = active_display
            dialogs.append((x11_env, dialog))
            print(json.dumps(dialog))
    if not dialogs:
        sys.exit(1)

    if do_dismiss:
        failed = False
        for x11_env, d in dialogs:
            if "window_id" in d:
                _apply_x11_env(x11_env)
                explicit_action = d.get("suggested_action")
                result = dismiss_window(
                    d["display"],
                    d["window_id"],
                    d.get("title", ""),
                    d.get("x", 0),
                    d.get("y", 0),
                    d.get("w", 0),
                    d.get("h", 0),
                    explicit_action,
                )
                result.setdefault("display", d["display"])
                _apply_x11_env(x11_env)
                verified = _verify_dismissal(result)
                print(json.dumps(verified))
                failed = failed or "error" in verified or not verified.get("closure_confirmed", False)
        if failed:
            sys.exit(1)

    sys.exit(0)


def audited_input_response(payload):
    """Transport success means a durable receipt, not successful UI behavior."""
    try:
        value = audited_window_input(payload)
        return value, 0
    except Exception as exc:
        uncertain = isinstance(exc, _InputAuditUncertain)
        value = dict(error=str(exc), completion='unknown' if uncertain else 'not-sent',
                     sent=None if uncertain else False, events_sent=None if uncertain else 0,
                     stage='audit-uncertain' if uncertain else 'audit-preflight',
                     helper_sha256=hashlib.sha256(open(__file__,'rb').read()).hexdigest(),
                     retry_safe=False, verified=False)
        if isinstance(payload,dict) and isinstance(payload.get('context'),dict):
            value.update(context=payload['context'],operation_id=payload['context'].get('operation_id'),
                         parameters_sha256=payload['context'].get('parameters_sha256'))
        if not uncertain:
            value.update(receipt_protocol='audited-input-v2', business_status='rejected',
                         recorded_at=time.time())
            return _input_seal(value), 0
        return value, 1


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == '--audited-input-base64':
        import base64
        payload = None
        try:
            payload = json.loads(base64.b64decode(sys.argv[2]).decode('utf-8'))
            value, exit_code = audited_input_response(payload)
        except Exception as exc:
            exit_code = 1
            uncertain = isinstance(exc, _InputAuditUncertain)
            value = dict(error=str(exc), completion='unknown' if uncertain else 'not-sent',
                         sent=None if uncertain else False,events_sent=None if uncertain else 0,
                         stage='audit-uncertain' if uncertain else 'audit-preflight',
                         helper_sha256=hashlib.sha256(open(__file__,'rb').read()).hexdigest(),
                         retry_safe=False, verified=False)
            if isinstance(payload,dict) and isinstance(payload.get('context'),dict):
                value.update(context=payload['context'],operation_id=payload['context'].get('operation_id'),
                             parameters_sha256=payload['context'].get('parameters_sha256'))
        print(json.dumps(value))
        sys.exit(exit_code)
    else:
        main()
