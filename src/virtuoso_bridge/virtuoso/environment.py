"""Read runtime identity without requiring an editor window."""
from datetime import datetime, timezone
import re

from virtuoso_bridge.models import CompletionStatus, ExecutionStatus, OperationClass
from virtuoso_bridge.virtuoso.development import skill_string
from virtuoso_bridge.virtuoso.skill_output import parse_sexpr, is_single_complete_skill_list


def environment_expression():
    return '''let((p line stat host os)
      p=infile("/proc/self/stat") when(p gets(stat p) close(p))
      p=infile("/proc/sys/kernel/hostname") when(p gets(host p) close(p))
      p=infile("/etc/os-release")
      when(p while(gets(line p) os=cons(line os)) close(p))
      list(getVersion(t) ipcGetPid() if(boundp('RBLastEpoch) RBLastEpoch nil)
        getShellEnvVar("DISPLAY") stat host reverse(os)))'''


def release_for_build(build):
    match = re.match(r"^(ICADVM\d+\.\d+|IC\d+\.\d+|IC\d{3})(?:-|$)", normalize_build(build))
    if not match:
        raise ValueError(f"Unrecognized Virtuoso build: {build!r}")
    return match.group(1)


def normalize_build(build):
    return re.sub(r"^sub-version\s+", "", str(build).strip())


def environment_context(client, *, timeout=15):
    result = client.execute_skill(environment_expression(), timeout=timeout, operation_class=OperationClass.READ_ONLY)
    if result.status != ExecutionStatus.SUCCESS or result.completion != CompletionStatus.CONFIRMED:
        raise RuntimeError("Environment read was not confirmed: " + "; ".join(result.errors))
    row = parse_sexpr(result.output) if is_single_complete_skill_list(result.output) else None
    if not isinstance(row, list) or len(row) != 7:
        raise ValueError("Malformed environment response")
    if not row[2] or row[2] != result.metadata.get("daemon_epoch"):
        raise ValueError("Environment epoch does not match response identity")
    stat = str(row[4] or "")
    fields = stat[stat.rfind(")") + 1:].split()
    ticks = int(fields[19]) if len(fields) > 19 else None
    os_info = {}
    for line in row[6] or []:
        key, sep, value = str(line).strip().partition("=")
        if sep:
            os_info[key] = value.strip('"')
    return {"schema_version": 1, "profile": getattr(client, "_profile", None),
            "runtime_build": normalize_build(row[0]), "runtime_build_raw": row[0], "release": release_for_build(row[0]), "ciw_pid": int(row[1]),
            "daemon_epoch": row[2], "display": row[3], "start_ticks": ticks,
            "host": str(row[5] or "").strip(), "os": os_info,
            "daemon_build_sha256": result.metadata.get("daemon_build_sha256"), "protocol_version": result.protocol_version,
            "observed_at": datetime.now(timezone.utc).isoformat(),
            "source": "confirmed CIW read: getVersion(t), /proc/self/stat, /etc/os-release",
            "request_id": result.request_id}


def guard_environment(command, expected):
    if (expected.get("schema_version") != 1 or not expected.get("daemon_epoch")
            or not isinstance(expected.get("ciw_pid"), int) or expected["ciw_pid"] <= 0
            or not expected.get("runtime_build") or not expected.get("display")
            or not isinstance(expected.get("start_ticks"), int)):
        raise ValueError("A complete observed runtime identity is required")
    # Compare the fields needed by this operation, not focus/title/selection.
    return f'''let((vbEnv p stat)
      unless(equal(getVersion(t) {skill_string(expected.get('runtime_build_raw', expected['runtime_build']))}) error("runtime-build-changed\\n"))
      unless(ipcGetPid()=={expected['ciw_pid']} && boundp('RBLastEpoch) &&
        equal(RBLastEpoch {skill_string(expected['daemon_epoch'])}) error("runtime-identity-changed\\n"))
      unless(equal(getShellEnvVar("DISPLAY") {skill_string(expected['display'])}) error("runtime-display-changed\\n"))
      p=infile("/proc/self/stat") when(p gets(stat p) close(p))
      unless(stat && equal(nth(19 parseString(car(reverse(parseString(stat ")")))))
        {skill_string(expected['start_ticks'])}) error("runtime-start-ticks-changed\\n"))
      {command}
    )'''
