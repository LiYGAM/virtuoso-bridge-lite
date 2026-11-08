"""Linux recording supervisor. Python 2.7/3 compatible; no SKILL or X11 input."""
from __future__ import print_function
import argparse
import errno
import fcntl
import hashlib
import json
import os
import re
import signal
import stat
import subprocess
import sys
import time

TERMINAL = ('completed', 'failed', 'lost')


def atomic(path, value):
    tmp = path + '.tmp-' + str(os.getpid())
    with open(tmp, 'w') as stream:
        json.dump(value, stream, sort_keys=True)
        stream.flush()
        os.fsync(stream.fileno())
    os.rename(tmp, path)


def read(path):
    with open(path) as stream:
        return json.load(stream)


def private_dir(path):
    try:
        os.mkdir(path, 0o700)
    except OSError as exc:
        if exc.errno != errno.EEXIST:
            raise
    info = os.lstat(path)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError('Recording directory must be private and owned by current user')


def folder(scope, recording_id):
    if not re.match(r'^[a-f0-9]{32}$', recording_id):
        raise ValueError('Invalid recording ID')
    root = os.path.expanduser('~/.virtuoso-bridge-recordings')
    private_dir(root)
    scoped = os.path.join(root, hashlib.sha256(scope.encode('utf-8')).hexdigest()[:32])
    private_dir(scoped)
    return os.path.join(scoped, recording_id)


def identity(pid):
    base = '/proc/' + str(int(pid))
    with open(base + '/stat') as stream:
        fields = stream.read().rsplit(')', 1)[1].split()
    if fields[0] == 'Z':
        raise ValueError('Process is a zombie')
    with open('/proc/sys/kernel/random/boot_id') as stream:
        boot = stream.read().strip()
    return dict(pid=int(pid), ticks=fields[19], boot=boot, uid=os.stat(base).st_uid)


def alive(proof):
    try:
        return identity(proof['pid']) == proof
    except (OSError, IOError, ValueError, KeyError):
        return False


def target(display, pid):
    if not display or not re.match(r'^:[0-9]+(?:\.0)?$', display):
        raise ValueError('An explicit local DISPLAY is required')
    matches = []
    for candidate in ([str(pid)] if pid else os.listdir('/proc')):
        if not candidate.isdigit():
            continue
        try:
            proof = identity(int(candidate))
            base = '/proc/' + candidate
            if proof['uid'] != os.getuid() or 'virtuoso' not in os.path.basename(os.readlink(base+'/exe')).lower():
                continue
            with open(base+'/environ', 'rb') as stream:
                env = dict(item.decode('utf-8', 'replace').split('=', 1) for item in stream.read().split(b'\0') if b'=' in item)
            if env.get('DISPLAY', '').replace('.0', '') != display.replace('.0', ''):
                continue
            authority = env.get('XAUTHORITY') or os.path.expanduser('~/.Xauthority')
            if not os.path.isfile(authority) or not os.access(authority, os.R_OK):
                raise ValueError('Cannot read target Xauthority')
            matches.append((proof, authority))
        except (OSError, IOError):
            continue
    if len(matches) != 1:
        raise ValueError('Select exactly one live Virtuoso PID on the requested DISPLAY')
    return matches[0]


def status(path):
    value = read(os.path.join(path, 'state.json'))
    if value['status'] not in TERMINAL and not alive(value.get('supervisor', {})):
        value.update(status='lost', error='Supervisor is absent; no automatic restart')
    video = os.path.join(path, 'desktop.webm')
    value['bytes'] = os.path.getsize(video) if os.path.isfile(video) else 0
    value['remote_video'] = video
    return value


def supervise(path):
    # Keep the per-recording lease until final metadata has been persisted.
    lease = open(os.path.join(path, 'lease'), 'a+')
    fcntl.flock(lease, fcntl.LOCK_EX | fcntl.LOCK_NB)
    value = read(os.path.join(path, 'request.json'))
    state = os.path.join(path, 'state.json')
    value.update(status='starting', supervisor=identity(os.getpid()), started_at=time.time())
    atomic(state, value)
    env = dict(os.environ, DISPLAY=value['display'], XAUTHORITY=value['authority'], GST_REGISTRY_UPDATE='no')
    for key in ('LD_LIBRARY_PATH', 'LD_PRELOAD'):
        env.pop(key, None)
    video = os.path.join(path, 'desktop.webm')
    # The watchdog also bounds the child if the Python supervisor crashes.
    args = ['timeout', '--signal=INT', '--kill-after=8', str(value['duration']+10),
            'gst-launch-1.0', '-e', 'ximagesrc', 'display-name='+value['display'],
            'use-damage=false', 'show-pointer=true', '!', 'video/x-raw,framerate=%d/1' % value['fps'],
            '!', 'videoconvert', '!', 'vp8enc', 'deadline=1', 'cpu-used=8', 'threads=2',
            '!', 'webmmux', '!', 'filesink', 'location='+video]
    child = None
    clock = getattr(time, 'monotonic', time.time)
    began = clock()
    reason = 'pipeline-exit'
    try:
        if not alive(value['target']):
            raise ValueError('Target instance changed before recording')
        with open(os.path.join(path, 'pipeline.log'), 'wb') as log:
            child = subprocess.Popen(args, env=env, stdin=open(os.devnull, 'rb'), stdout=log, stderr=log, close_fds=True, preexec_fn=os.setsid)
            value.update(status='running', recorder=identity(child.pid))
            atomic(state, value)
            while child.poll() is None:
                if os.path.exists(os.path.join(path, 'stop')):
                    reason = 'requested'
                elif clock()-began >= value['duration']:
                    reason = 'duration-limit'
                elif os.path.isfile(video) and os.path.getsize(video) >= value['max_mib']*1024*1024:
                    reason = 'size-limit'
                elif not alive(value['target']):
                    reason = 'target-exited'
                else:
                    time.sleep(0.2)
                    continue
                child.send_signal(signal.SIGINT)
                deadline = clock()+8
                while child.poll() is None and clock() < deadline:
                    time.sleep(0.1)
                if child.poll() is None:
                    os.killpg(child.pid, signal.SIGKILL)
                    child.wait()
                    raise RuntimeError('Recorder did not finalize within 8 seconds')
                break
        value.update(exit_code=child.returncode, stop_reason=reason)
        with open(os.path.join(path, 'pipeline.log')) as stream:
            pipeline_log = stream.read()
        # gst-launch 1.10 returns 2 for an orderly interrupt, even after EOS.
        orderly_interrupt = (child.returncode == 2 and reason != 'pipeline-exit'
                             and 'EOS received - stopping pipeline' in pipeline_log)
        if (child.returncode != 0 and not orderly_interrupt) or not os.path.isfile(video) or os.path.getsize(video) == 0:
            raise RuntimeError('Recording failed; inspect pipeline.log')
        value['status'] = 'finalizing'
        atomic(state, value)
        with open(os.path.join(path, 'decode.log'), 'wb') as log:
            decode = subprocess.call(['timeout', '60', 'gst-launch-1.0', '-v', 'filesrc', 'location='+video,
                                      '!', 'matroskademux', '!', 'vp8dec', '!', 'fakesink', 'sync=false'],
                                     env=env, stdin=open(os.devnull, 'rb'), stdout=log, stderr=log, close_fds=True)
        with open(os.path.join(path, 'decode.log')) as stream:
            decode_log = stream.read()
        if decode != 0 or 'video/x-raw' not in decode_log or 'Got EOS' not in decode_log:
            raise RuntimeError('Final video did not pass complete decode validation')
        value['decode_verified'] = True
        for field in ('width', 'height'):
            match = re.search(field + r'=\(int\)(\d+)', decode_log)
            if match:
                value[field] = int(match.group(1))
        checksum = hashlib.sha256()
        with open(video, 'rb') as stream:
            for block in iter(lambda: stream.read(1024*1024), b''):
                checksum.update(block)
        value.update(status='completed', sha256=checksum.hexdigest())
    except Exception as exc:
        if child is not None and child.poll() is None:
            os.killpg(child.pid, signal.SIGKILL)
            child.wait()
        value.update(status='failed', error=str(exc))
    finally:
        value.pop('authority', None)
        value['finished_at'] = time.time()
        atomic(state, value)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser()
    parser.add_argument('action', choices=['start', 'status', 'stop', 'supervise'])
    parser.add_argument('--scope', required=True)
    parser.add_argument('--id', required=True)
    parser.add_argument('--display')
    parser.add_argument('--pid', type=int)
    parser.add_argument('--duration', type=int, default=300)
    parser.add_argument('--fps', type=int, default=10)
    parser.add_argument('--max-mib', type=int, default=128)
    args = parser.parse_args()
    path = folder(args.scope, args.id)
    if args.action == 'supervise':
        private_dir(path)
        supervise(path)
        return
    if args.action == 'start':
        if not 1 <= args.duration <= 3600 or not 1 <= args.fps <= 30 or not 1 <= args.max_mib <= 512:
            raise ValueError('duration 1..3600, fps 1..30, max-mib 1..512 required')
        proof, authority = target(args.display, args.pid)
        # Exclusive creation makes an ID non-replayable, including after SSH loss.
        os.mkdir(path, 0o700)
        value = dict(schema_version=1, format='webm', codec='vp8', recording_id=args.id, scope=args.scope, display=args.display, target=proof,
                     authority=authority, duration=args.duration, fps=args.fps, max_mib=args.max_mib)
        atomic(os.path.join(path, 'request.json'), value)
        with open(os.path.join(path, 'supervisor.log'), 'wb') as log:
            child = subprocess.Popen([sys.executable, os.path.abspath(__file__), 'supervise', '--scope', args.scope, '--id', args.id],
                                     stdin=open(os.devnull, 'rb'), stdout=log, stderr=log, close_fds=True, preexec_fn=os.setsid)
        for unused in range(30):
            if os.path.exists(os.path.join(path, 'state.json')):
                break
            if child.poll() is not None:
                raise RuntimeError('Supervisor failed to start')
            time.sleep(0.1)
    else:
        if not os.path.isdir(path):
            raise ValueError('Recording not found in this profile/client scope')
        private_dir(path)
    value = status(path)
    if args.action == 'stop' and value['status'] not in TERMINAL:
        atomic(os.path.join(path, 'stop'), {'requested_at':time.time()})
        for unused in range(100):
            value = status(path)
            if value['status'] in TERMINAL:
                break
            time.sleep(0.1)
    value.pop('authority', None)
    print(json.dumps(value))


if __name__ == '__main__':
    try:
        main()
    except Exception as exc:
        print(json.dumps({'status':'error', 'error':str(exc)}))
        sys.exit(1)
