#!/usr/bin/python3 -I

import ctypes
import json
import os
import re
import resource
import signal
import stat
import subprocess
import sys
import tempfile
from pathlib import Path


LAUNCHER = "/usr/local/libexec/veilbridge-readonly"
BWRAP = "/usr/bin/bwrap"
EVIDENCE = Path("/var/lib/veilbridge/evidence")
MAX_OUTPUT = 16 * 1024
MAX_EVIDENCE = 16 * 1024 * 1024
ENV = {"PATH": "/usr/bin:/usr/sbin", "LC_ALL": "C.UTF-8", "SYSTEMD_COLORS": "0"}
COLLECTORS = {
    "services": ["/usr/bin/systemctl", "--no-pager", "--plain", "--no-legend", "list-units", "--type=service", "--all"],
    "ports": ["/usr/bin/ss", "-H", "-lntu"],
    "mounts": ["/usr/bin/df", "-hP", "-l", "-x", "tmpfs", "-x", "devtmpfs"],
}


def approve_evidence(root, destination):
    for parent in root.parents:
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError("untrusted evidence parent")
    remaining = MAX_EVIDENCE
    count = 0
    directories = [(root, destination)]
    while directories:
        source_dir, target_dir = directories.pop()
        directory = source_dir.lstat()
        if not stat.S_ISDIR(directory.st_mode) or directory.st_uid != 0 or directory.st_mode & 0o022:
            raise ValueError("untrusted evidence directory")
        for source in source_dir.iterdir():
            count += 1
            if count > 1024:
                raise ValueError("too many evidence entries")
            target = target_dir / source.name
            info = source.lstat()
            if info.st_uid != 0 or info.st_mode & 0o022 or info.st_dev != directory.st_dev:
                raise ValueError("untrusted evidence entry")
            if stat.S_ISDIR(info.st_mode):
                target.mkdir(mode=0o700)
                directories.append((source, target))
                continue
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > remaining:
                raise ValueError("invalid evidence file")
            with os.fdopen(os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as file:
                opened = os.fstat(file.fileno())
                if (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
                    raise ValueError("evidence changed during snapshot")
                data = file.read(remaining + 1)
            remaining -= len(data)
            if remaining < 0:
                raise ValueError("evidence exceeds byte limit")
            target.write_bytes(data)


def export_seccomp(file):
    library = ctypes.CDLL("libseccomp.so.2")
    library.seccomp_init.argtypes = [ctypes.c_uint32]
    library.seccomp_init.restype = ctypes.c_void_p
    library.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
    library.seccomp_rule_add.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int, ctypes.c_uint]
    library.seccomp_export_bpf.argtypes = [ctypes.c_void_p, ctypes.c_int]
    library.seccomp_release.argtypes = [ctypes.c_void_p]
    policy = library.seccomp_init(0x7FFF0000)
    if not policy:
        raise RuntimeError("could not initialize seccomp")
    try:
        for name in (b"socket", b"socketpair", b"socketcall", b"io_uring_setup", b"io_uring_enter", b"io_uring_register",
                     b"bpf", b"perf_event_open", b"ptrace", b"process_vm_readv", b"process_vm_writev", b"pidfd_getfd", b"userfaultfd",
                     b"add_key", b"keyctl", b"request_key", b"mount", b"umount2", b"fsopen", b"fsconfig", b"fsmount", b"fspick",
                     b"open_tree", b"move_mount", b"mount_setattr", b"unshare", b"setns"):
            syscall = library.seccomp_syscall_resolve_name(name)
            if syscall != -1 and library.seccomp_rule_add(policy, 0x00050001, syscall, 0) != 0:
                raise RuntimeError("could not install seccomp rule")
        if library.seccomp_export_bpf(policy, file.fileno()) != 0:
            raise RuntimeError("could not export seccomp")
        file.seek(0)
    finally:
        library.seccomp_release(policy)


def capture(command, stdin=subprocess.DEVNULL, pass_fds=()):
    with subprocess.Popen(["/usr/bin/timeout", "--kill-after=1s", "10s", *command], stdin=stdin,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=ENV, cwd="/",
                          start_new_session=True, pass_fds=pass_fds) as child:
        output = child.stdout.read(MAX_OUTPUT + 1)
        truncated = len(output) > MAX_OUTPUT
        if truncated:
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        code = child.wait()
    return {"version": 2, "exit_code": code if code >= 0 else 128 - code,
            "output": output[:MAX_OUTPUT].decode("utf-8", errors="ignore"), "truncated": truncated}


def isolated_query(script):
    with tempfile.TemporaryDirectory(prefix="veilbridge-", dir="/tmp") as path, \
            tempfile.TemporaryFile(dir=path) as policy, tempfile.TemporaryFile(dir=path) as stdin:
        evidence = Path(path) / "evidence"
        evidence.mkdir(mode=0o700)
        if EVIDENCE.exists():
            approve_evidence(EVIDENCE, evidence)
        elif EVIDENCE.is_symlink():
            raise ValueError("invalid evidence directory")
        export_seccomp(policy)
        stdin.write(script.encode("utf-8"))
        stdin.write(b"\n")
        stdin.seek(0)
        command = [BWRAP, "--unshare-all", "--unshare-user", "--disable-userns", "--die-with-parent", "--new-session",
                   "--cap-drop", "ALL", "--clearenv", "--setenv", "PATH", "/usr/bin:/bin", "--setenv", "LC_ALL", "C.UTF-8",
                   "--ro-bind", "/usr/bin", "/usr/bin", "--ro-bind", "/usr/lib", "/usr/lib", "--ro-bind-try", "/usr/lib64", "/usr/lib64",
                   "--symlink", "usr/bin", "/bin", "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64",
                   "--ro-bind", str(evidence), "/evidence", "--dev", "/dev", "--size", str(8 * 1024 * 1024), "--tmpfs", "/tmp",
                   "--remount-ro", "/", "--chdir", "/evidence", "--seccomp", str(policy.fileno()), "--", "/bin/bash", "--noprofile", "--norc", "-s"]
        return capture(command, stdin=stdin, pass_fds=(policy.fileno(),))


def main():
    if os.getuid() == 0 or os.environ.get("SSH_ORIGINAL_COMMAND") != LAUNCHER:
        raise ValueError("expected a restricted diagnostic SSH account")
    os.umask(0o077)
    signal.alarm(18)
    for limit, value in ((resource.RLIMIT_CORE, 0), (resource.RLIMIT_FSIZE, MAX_EVIDENCE), (resource.RLIMIT_CPU, 5),
                         (resource.RLIMIT_AS, 256 * 1024 * 1024), (resource.RLIMIT_NPROC, 32)):
        _, hard = resource.getrlimit(limit)
        value = min(value, hard) if hard != resource.RLIM_INFINITY else value
        resource.setrlimit(limit, (value, value))
    payload = sys.stdin.buffer.read(24577)
    if len(payload) > 24576:
        raise ValueError("request too large")
    request = json.loads(payload)
    if not isinstance(request, dict):
        raise ValueError("invalid diagnostic request")
    kind = request.get("kind")
    if kind == "query" and request.keys() == {"kind", "script"}:
        script = request["script"]
        if not isinstance(script, str) or not script.strip() or "\0" in script or len(script.encode("utf-8")) > 4096:
            raise ValueError("invalid query")
        report = isolated_query(script)
    elif kind in COLLECTORS and request.keys() == {"kind"}:
        report = capture(COLLECTORS[kind])
    elif kind == "service" and request.keys() == {"kind", "unit"} and re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.@:-]{0,119}\.service", request["unit"]):
        report = capture(["/usr/bin/systemctl", "--no-pager", "show", "-p", "Id,LoadState,ActiveState,SubState,Result,ExecMainCode,ExecMainStatus", "--", request["unit"]])
    else:
        raise ValueError("invalid diagnostic request")
    print(json.dumps(report, ensure_ascii=False))


if __name__ == "__main__":
    try:
        main()
    except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
        sys.exit("VeilBridge diagnostic launcher rejected or could not complete the request")
