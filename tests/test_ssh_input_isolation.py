"""Mutation dispatch never joins a mux master or retries a failed transport."""
import os
import subprocess

import pytest
from virtuoso_bridge.transport.ssh import SSHRunner


@pytest.fixture
def clean_env(monkeypatch):
    monkeypatch.setattr('virtuoso_bridge.transport.ssh.load_vb_env',lambda:None)
    monkeypatch.setattr('virtuoso_bridge.transport.ssh._setup_command_log',lambda:None)
    monkeypatch.delenv('VB_FORCE_CONTROL_MASTER',raising=False)
    monkeypatch.delenv('VB_DISABLE_CONTROL_MASTER',raising=False)


@pytest.mark.parametrize('rc,stderr',[(0,b''),(255,b'mm_send_fd: Broken pipe\nmux_client_request_session: send fds failed')])
def test_nonretryable_input_is_independent_even_when_mux_is_forced(clean_env,monkeypatch,rc,stderr):
    monkeypatch.setenv('VB_FORCE_CONTROL_MASTER','1')
    runner=SSHRunner(host='fixture',user='test',ssh_cmd='ssh',control_master=True,persistent_shell=True)
    commands=[]
    def run(cmd,**kw):
        commands.append(cmd)
        assert kw['input']==b'printf readonly-fixture'
        return subprocess.CompletedProcess(cmd,rc,b'',stderr)
    monkeypatch.setattr('virtuoso_bridge.transport.ssh.subprocess.run',run)
    monkeypatch.setattr(runner,'_run_via_persistent_shell_with_retry',lambda *a,**kw:pytest.fail('Persistent shell must not receive input'))
    result=runner.run_command('printf readonly-fixture',retry_transport_errors=False)
    assert len(commands)==1 and result.returncode==rc
    assert 'ControlMaster=auto' not in commands[0]
    assert all(x in commands[0] for x in ('ControlMaster=no','ControlPath=none','ControlPersist=no'))


def test_platform_default_and_explicit_opt_in(clean_env,monkeypatch):
    runner=SSHRunner(host='fixture',ssh_cmd='ssh')
    assert runner._use_control_master==(os.name!='nt')
    monkeypatch.setenv('VB_FORCE_CONTROL_MASTER','1')
    assert SSHRunner(host='fixture',ssh_cmd='ssh')._use_control_master
    options=SSHRunner(host='fixture',ssh_cmd='ssh',control_master=False)._common_ssh_options()
    assert all(x in options for x in ('ControlMaster=no','ControlPath=none','ControlPersist=no'))
