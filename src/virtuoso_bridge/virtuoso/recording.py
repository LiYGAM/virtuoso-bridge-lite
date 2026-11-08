"""Profile-scoped screen recording, independent of SKILL and input pending."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import tempfile
from uuid import uuid4

from virtuoso_bridge.transport.remote_paths import default_virtuoso_bridge_dir, resolve_client_id
from virtuoso_bridge.virtuoso.x11 import _detect_remote_python, _run

HELPER = Path(__file__).parents[1] / 'resources' / 'record_desktop.py'


def _deploy(runner, user, profile):
    if runner is None:
        return str(HELPER)
    root = default_virtuoso_bridge_dir(user, 'recording', resolve_client_id(profile))
    remote = root + '/record_' + hashlib.sha256(HELPER.read_bytes()).hexdigest()[:16] + '.py'
    temp = remote + '.' + uuid4().hex
    result = runner.run_command('mkdir -p ' + shlex.quote(root), timeout=15)
    if result.returncode:
        raise RuntimeError(result.stderr)
    result = runner.upload(HELPER, temp, timeout=20)
    if result.returncode:
        raise RuntimeError(result.stderr)
    result = runner.run_command('chmod 600 ' + shlex.quote(temp) + ' && mv -- ' + shlex.quote(temp) + ' ' + shlex.quote(remote), timeout=15)
    if result.returncode:
        raise RuntimeError(result.stderr)
    return remote


def record(runner, user, action, *, profile=None, recording_id=None, display=None,
           expected_pid=None, duration=300, fps=10, max_mib=128, output=None):
    """Start/status/stop/fetch; start IDs are never silently replayed."""
    if action not in ('start', 'status', 'stop', 'fetch'):
        raise ValueError('Invalid recording action')
    recording_id = recording_id or (uuid4().hex if action == 'start' else '')
    if not re.fullmatch(r'[a-f0-9]{32}', recording_id):
        raise ValueError('A 32-character recording ID is required')
    if action == 'start':
        display = display or (os.getenv('VB_DISPLAY_' + profile) if profile else None) or os.getenv('VB_DISPLAY')
        if not display or not re.fullmatch(r':[0-9]+(?:\.0)?', display):
            raise ValueError('Use --display or configure VB_DISPLAY for this profile')
        if not 1 <= duration <= 3600 or not 1 <= fps <= 30 or not 1 <= max_mib <= 512:
            raise ValueError('duration 1..3600, fps 1..30, max-mib 1..512 required')
        if expected_pid is not None and expected_pid <= 0:
            raise ValueError('Invalid expected PID')
    if action == 'fetch':
        if not output:
            raise ValueError('record-fetch requires an output .webm path')
        output = Path(output).resolve()
        if output.suffix.lower() != '.webm' or output.exists() or Path(str(output)+'.json').exists():
            raise ValueError('Use a new .webm output path (including metadata sidecar)')
    scope = hashlib.sha256(json.dumps([resolve_client_id(profile), profile or 'default'], separators=(',', ':')).encode()).hexdigest()
    script = _deploy(runner, user, profile)
    python = _detect_remote_python(runner)
    args = [python, script, 'status' if action == 'fetch' else action, '--scope', scope, '--id', recording_id]
    if action == 'start':
        args += ['--display', display, '--duration', str(duration), '--fps', str(fps), '--max-mib', str(max_mib)]
        if expected_pid is not None:
            args += ['--pid', str(expected_pid)]
    try:
        result = _run(runner, ' '.join(shlex.quote(x) for x in args), 25, retry_transport_errors=False)
        if result.returncode:
            detail = result.stdout or result.stderr or 'SSH failed'
            try:
                detail = json.loads(result.stdout).get('error', detail)
            except (ValueError, AttributeError):
                pass
            raise RuntimeError('exit %s: %s' % (result.returncode, detail))
        value = json.loads(result.stdout)
        if value.get('recording_id') != recording_id or value.get('scope') != scope:
            raise RuntimeError('Recording receipt identity mismatch')
    except (OSError, RuntimeError, ValueError) as exc:
        raise RuntimeError('Recording %s: %s. Query this ID; do not repeat start.' % (recording_id, exc)) from exc
    if action != 'fetch':
        return value
    if value['status'] != 'completed' or not re.fullmatch(r'[a-f0-9]{64}', value.get('sha256', '')):
        raise RuntimeError('Only finalized successful recordings can be fetched')
    if not 0 < value['bytes'] <= 520*1024*1024:
        raise RuntimeError('Recording exceeds download limit')
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='vb-record-') as temp:
        staged = Path(temp)/'desktop.webm'
        if runner is not None:
            result = runner.download(value['remote_video'], staged, timeout=120)
            if result.returncode:
                raise RuntimeError(result.stderr or 'Video download failed')
        else:
            shutil.copyfile(value['remote_video'], staged)
        checksum = hashlib.sha256()
        with staged.open('rb') as stream:
            for block in iter(lambda: stream.read(1024*1024), b''):
                checksum.update(block)
        if staged.stat().st_size != value['bytes'] or checksum.hexdigest() != value['sha256']:
            raise RuntimeError('Downloaded recording size/hash mismatch')
        # Exclusive creation prevents concurrent fetches from replacing evidence.
        with output.open('xb') as dest, staged.open('rb') as source:
            shutil.copyfileobj(source, dest)
    value['local_video'] = str(output)
    with Path(str(output)+'.json').open('x', encoding='utf-8') as stream:
        json.dump(value, stream, ensure_ascii=False, indent=2)
    return value
