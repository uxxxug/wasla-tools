"""WASLA guest agent: runs exactly one tool invocation inside a fresh microVM.

Baked into the pinned rootfs (guest/IMAGE.json covers its bytes through the
rootfs digest). Runs as PID 1 (exec'd by /opt/wasla/init) and never returns:
it reads one job from the read-only job drive (/dev/vdb), executes the
artifact as an unprivileged user, writes one result to the output drive
(/dev/vdc), syncs, and resets the VM so the VMM exits.

Wire format of both drives (src/runner/vm/guest-protocol.ts is the host side):
  8 bytes magic ("WASLAJ01" job / "WASLAR01" result)
  8 bytes big-endian payload length
  payload: UTF-8 JSON

The agent measures what the host cannot see from outside: the digest of the
artifact bytes it is about to run, the kernel it is running on, its boot id,
CPU and memory it was given, and the network interfaces that exist. The host
compares every one of those with what it asked for before the run counts.
"""

import base64
import ctypes
import hashlib
import json
import os
import resource
import signal
import socket
import struct
import subprocess
import sys
import threading
import time

JOB_DEV = "/dev/vdb"
OUT_DEV = "/dev/vdc"
JOB_MAGIC = b"WASLAJ01"
RESULT_MAGIC = b"WASLAR01"
TOOL_UID = 65534
TOOL_GID = 65534
STARTED = time.time()
CGROUP_ROOT = "/sys/fs/cgroup"
TOOL_CGROUP = CGROUP_ROOT + "/tool"
# linux/prctl.h, linux/seccomp.h
PR_SET_SECCOMP = 22
PR_SET_NO_NEW_PRIVS = 38
SECCOMP_MODE_FILTER = 2
# BPF_MAXINSNS: the kernel refuses a longer classic-BPF program.
SECCOMP_MAX_INSNS = 4096


def read_job():
    with open(JOB_DEV, "rb") as dev:
        head = dev.read(16)
        if len(head) != 16 or head[:8] != JOB_MAGIC:
            raise ValueError("job drive has no WASLA job header")
        (length,) = struct.unpack(">Q", head[8:16])
        if length <= 0 or length > 64 * 1024 * 1024:
            raise ValueError("job payload length out of range")
        payload = dev.read(length)
        if len(payload) != length:
            raise ValueError("job payload truncated")
    return json.loads(payload.decode("utf-8"))


def write_result(result):
    payload = json.dumps(result, separators=(",", ":"), sort_keys=True).encode("utf-8")
    with open(OUT_DEV, "r+b", buffering=0) as dev:
        capacity = dev.seek(0, os.SEEK_END)
        if 16 + len(payload) > capacity:
            payload = json.dumps({"v": 1, "status": "agent-error", "error": "result larger than the output drive"}).encode("utf-8")
        dev.seek(0)
        dev.write(RESULT_MAGIC + struct.pack(">Q", len(payload)) + payload)
        os.fsync(dev.fileno())
    os.sync()


def reset_vm():
    # RB_AUTOBOOT; with reboot=k the guest resets through the i8042
    # controller and Firecracker exits. If that fails, PID 1 exiting panics
    # the kernel and panic=-1 resets it anyway.
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        libc.sync()
        libc.reboot(0x01234567)
    finally:
        os._exit(1)


def sh(*argv):
    subprocess.run(list(argv), check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def read_text(path, limit=4096):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            return handle.read(limit).strip()
    except OSError:
        return None


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return "sha256:" + digest.hexdigest()


def guest_facts():
    meminfo = read_text("/proc/meminfo", 8192) or ""
    mem_total_kb = None
    for line in meminfo.splitlines():
        if line.startswith("MemTotal:"):
            mem_total_kb = int(line.split()[1])
    mounts = read_text("/proc/mounts", 65536) or ""
    root_ro = any(line.split()[1] == "/" and "ro" in line.split()[3].split(",") for line in mounts.splitlines() if len(line.split()) > 3)
    try:
        interfaces = sorted(os.listdir("/sys/class/net"))
    except OSError:
        interfaces = []
    return {
        "kernelRelease": os.uname().release,
        "kernelVersion": read_text("/proc/version"),
        "bootId": read_text("/proc/sys/kernel/random/boot_id"),
        "cmdline": read_text("/proc/cmdline"),
        "cpus": os.cpu_count(),
        "memTotalKb": mem_total_kb,
        "interfaces": interfaces,
        "rootReadOnly": root_ro,
        "pid": os.getpid(),
        "uptimeS": read_text("/proc/uptime"),
    }


class SockFprog(ctypes.Structure):
    _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.c_void_p)]


class ToolSeccomp:
    """The tool user's seccomp filter (risk T-15).

    The host sends the same compiled cBPF program the bwrap sandbox loads
    (src/runner/seccomp.ts, `wasla-tools-default/vN`) in the job; the agent
    checks its digest, prepares it before fork, and installs it in the child
    after the privilege drop and before exec (no_new_privs first, so an
    unprivileged process may install it and setuid binaries cannot shed it).
    Without it the tool could open AF_VSOCK to the host proxy on vsock
    2:1080 directly, or AF_ALG and every other kernel surface the profile
    closes. Any failure is fatal for the run: never an unfiltered tool.
    """

    def __init__(self, spec):
        if not isinstance(spec, dict):
            raise ValueError("job has no toolSeccomp; the tool would run without a seccomp filter")
        program = base64.b64decode(spec.get("b64", ""), validate=True)
        if not program or len(program) % 8 != 0 or len(program) // 8 > SECCOMP_MAX_INSNS:
            raise ValueError("toolSeccomp program is not a whole cBPF program")
        digest = "sha256:" + hashlib.sha256(program).hexdigest()
        if digest != spec.get("digest"):
            raise ValueError("toolSeccomp program does not match its digest")
        self.name = str(spec.get("name", ""))
        self.digest = digest
        # Allocated before fork; the child only calls prctl.
        self._buffer = ctypes.create_string_buffer(program, len(program))
        self._fprog = SockFprog(len(program) // 8, ctypes.cast(self._buffer, ctypes.c_void_p))
        self._libc = ctypes.CDLL(None, use_errno=True)
        self._libc.prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]
        self._libc.prctl.restype = ctypes.c_int

    def install(self):
        if self._libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
            e = ctypes.get_errno()
            raise OSError(e, "prctl(PR_SET_NO_NEW_PRIVS): " + os.strerror(e))
        if self._libc.prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, ctypes.addressof(self._fprog), 0, 0) != 0:
            e = ctypes.get_errno()
            raise OSError(e, "prctl(PR_SET_SECCOMP): " + os.strerror(e))


def seccomp_status(pid):
    """Seccomp mode and filter count of a process, read from /proc (also valid for an unreaped zombie)."""
    out = {}
    for line in (read_text(f"/proc/{pid}/status", 16384) or "").splitlines():
        key, _, value = line.partition(":")
        if key in ("Seccomp", "Seccomp_filters", "NoNewPrivs"):
            value = value.strip()
            out[key] = int(value) if value.isdigit() else value
    return out


class Relay:
    """Loopback TCP -> vsock(host CID 2) relay for the host-side egress proxy."""

    def __init__(self, listen_port, vsock_port):
        self.vsock_port = vsock_port
        self.server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server.bind(("127.0.0.1", listen_port))
        self.server.listen(64)
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            try:
                client, _ = self.server.accept()
            except OSError:
                return
            threading.Thread(target=self.bridge, args=(client,), daemon=True).start()

    def bridge(self, client):
        try:
            upstream = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
            upstream.connect((2, self.vsock_port))
        except OSError:
            client.close()
            return

        def pump(src, dst):
            try:
                while True:
                    data = src.recv(65536)
                    if not data:
                        break
                    dst.sendall(data)
            except OSError:
                pass
            finally:
                for s in (src, dst):
                    try:
                        s.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass

        threading.Thread(target=pump, args=(client, upstream), daemon=True).start()
        pump(upstream, client)
        client.close()
        upstream.close()


def write_text(path, value):
    with open(path, "w") as handle:
        handle.write(value)


def keyed(path):
    out = {}
    for line in (read_text(path, 8192) or "").splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1].lstrip("-").isdigit():
            out[parts[0]] = int(parts[1])
    return out


# RLIMIT_NPROC sits this far above the tool cgroup's pids.max (see demote()).
NPROC_BACKSTOP_MARGIN = 8


def setup_tool_cgroup(memory_mb, pids):
    """Confines the tool to a cgroup v2 leaf inside the guest.

    Without it, a tool that allocates more than the guest has does not get
    OOM-killed promptly: the guest has no swap, so the kernel keeps evicting
    file-backed pages (python, the agent, libc, all on squashfs) and the whole
    VM livelocks until the host deadline. With memory.max below the guest's
    RAM, the tool's own charge hits the limit, it cannot reclaim anonymous
    memory, and the memcg OOM killer stops it while the agent (outside the
    leaf) keeps running and reports it. Any failure here is fatal (the run is
    an agent error, never an unconfined run).
    """
    if not os.path.isdir(CGROUP_ROOT):
        raise RuntimeError("guest kernel has no cgroup filesystem")
    sh("mount", "-t", "cgroup2", "-o", "nosuid,nodev,noexec", "cgroup2", CGROUP_ROOT)
    write_text(CGROUP_ROOT + "/cgroup.subtree_control", "+memory +pids")
    os.mkdir(TOOL_CGROUP, 0o755)
    limit = int(memory_mb) * 1024 * 1024
    write_text(TOOL_CGROUP + "/memory.max", str(limit))
    if os.path.exists(TOOL_CGROUP + "/memory.swap.max"):
        write_text(TOOL_CGROUP + "/memory.swap.max", "0")
    write_text(TOOL_CGROUP + "/memory.oom.group", "1")
    write_text(TOOL_CGROUP + "/pids.max", str(int(pids)))
    applied = read_text(TOOL_CGROUP + "/memory.max")
    applied_pids = read_text(TOOL_CGROUP + "/pids.max")
    if applied != str(limit) or applied_pids != str(int(pids)):
        raise RuntimeError(f"guest tool cgroup limits not applied (memory.max={applied}, pids.max={applied_pids})")
    return limit


def tool_cgroup_report():
    events = keyed(TOOL_CGROUP + "/memory.events")
    pid_events = keyed(TOOL_CGROUP + "/pids.events")
    peak = read_text(TOOL_CGROUP + "/memory.peak")
    return {
        "memoryMaxBytes": int(read_text(TOOL_CGROUP + "/memory.max") or -1),
        "memoryPeakBytes": int(peak) if peak and peak.isdigit() else None,
        "oomEvents": events.get("oom", 0),
        "oomKills": events.get("oom_kill", 0),
        "pidsMax": int(read_text(TOOL_CGROUP + "/pids.max") or -1),
        "pidsLimitHits": pid_events.get("max", 0),
    }


def kill_tool_cgroup():
    try:
        write_text(TOOL_CGROUP + "/cgroup.kill", "1")
    except OSError:
        pass


def kill_tool_processes():
    kill_tool_cgroup()
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        try:
            if os.stat(f"/proc/{entry}").st_uid == TOOL_UID:
                os.kill(int(entry), signal.SIGKILL)
        except OSError:
            pass


def run(job):
    tmpfs_mb = int(job.get("tmpfsMb", 64))
    sh("mount", "-t", "tmpfs", "-o", "mode=0755,nosuid,nodev,size=16m", "tmpfs", "/run")
    sh("mount", "-t", "tmpfs", "-o", f"mode=1777,nosuid,nodev,size={tmpfs_mb}m", "tmpfs", "/tmp")
    if job.get("workspace"):
        sh("mount", "-t", "tmpfs", "-o", f"mode=0700,uid={TOOL_UID},gid={TOOL_GID},nosuid,nodev,size={tmpfs_mb}m", "tmpfs", "/workspace")
    try:
        sh("ip", "link", "set", "lo", "up")
    except (OSError, subprocess.CalledProcessError):
        pass

    artifact = job["artifact"]
    name = os.path.basename(artifact["name"]) or "tool"
    os.makedirs("/run/tool", mode=0o755)
    path = "/run/tool/" + name
    with open(path, "wb") as handle:
        handle.write(base64.b64decode(artifact["b64"]))
    os.chmod(path, 0o555)
    measured = sha256_file(path)
    facts = guest_facts()
    base = {"v": 1, "runId": job["runId"], "instanceId": job["instanceId"], "artifactDigest": measured, "guest": facts}
    if measured != artifact["digest"]:
        return {**base, "status": "artifact-mismatch", "detail": "artifact bytes in the guest do not match the reviewed digest"}

    interpreter = job.get("interpreter")
    argv = ([interpreter] if interpreter else []) + [path] + list(job.get("args", []))
    home = "/tmp/home"
    os.makedirs(home, mode=0o700)
    os.chown(home, TOOL_UID, TOOL_GID)
    env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "LANG": "C.UTF-8", "HOME": home, "WASLA_RUN_ID": job["runId"], "WASLA_CAPABILITY": job.get("capability", "")}
    relay = None
    if job.get("egress"):
        relay = Relay(int(job["egress"]["listenPort"]), int(job["egress"]["vsockPort"]))
        proxy = f"http://127.0.0.1:{int(job['egress']['listenPort'])}"
        env.update({"HTTPS_PROXY": proxy, "https_proxy": proxy, "HTTP_PROXY": proxy, "http_proxy": proxy, "WASLA_EGRESS_PROXY": proxy})
    pids = int(job.get("pids", 64))
    if "toolMemoryMb" not in job:
        raise ValueError("job has no toolMemoryMb; the tool would run without a guest memory limit")
    tool_seccomp = ToolSeccomp(job.get("toolSeccomp"))
    setup_tool_cgroup(job["toolMemoryMb"], pids)

    def demote():
        # Into the confined leaf first (as root), then drop privileges.
        with open(TOOL_CGROUP + "/cgroup.procs", "w") as procs:
            procs.write(str(os.getpid()))
        os.setsid()
        # The tool is the first thing the guest OOM killer takes; the agent
        # (oom_score_adj -1000) survives to report the result.
        with open("/proc/self/oom_score_adj", "w") as adj:
            adj.write("1000")
        os.setgroups([])
        os.setgid(TOOL_GID)
        os.setuid(TOOL_UID)
        # pids.max on the tool's cgroup is the limit (it counts every task in the
        # leaf whatever its uid, and its refusals are counted in pids.events and
        # reported). RLIMIT_NPROC is checked by the kernel before the cgroup, so
        # at the same value it would always trip first and pids.max would never
        # be exercised; it is set just above, as a per-uid backstop.
        resource.setrlimit(resource.RLIMIT_NPROC, (pids + NPROC_BACKSTOP_MARGIN, pids + NPROC_BACKSTOP_MARGIN))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        # Last step before exec: from here on every syscall of the tool (and of
        # everything it starts) goes through the filter.
        tool_seccomp.install()

    max_out = int(job.get("maxOutputBytes", 1_000_000))
    timeout_s = max(0.05, int(job.get("timeoutMs", 30_000)) / 1000.0)
    started = time.time()
    try:
        child = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, cwd=home, preexec_fn=demote, close_fds=True)
    except (OSError, subprocess.SubprocessError) as error:
        # A failed demote()/filter install surfaces as SubprocessError: the tool never ran.
        return {**base, "status": "spawn-failed", "detail": f"{type(error).__name__}: {error}"}
    # Popen returns after the child's exec succeeded, so this is the tool's own status.
    observed_seccomp = seccomp_status(child.pid)

    out = bytearray()
    err = bytearray()
    over = {"limit": False}

    def read_out():
        while True:
            chunk = child.stdout.read1(65536) if hasattr(child.stdout, "read1") else child.stdout.read(65536)
            if not chunk:
                return
            if len(out) + len(chunk) > max_out:
                over["limit"] = True
                kill_tool_processes()
                return
            out.extend(chunk)

    def read_err():
        while True:
            chunk = child.stderr.read(4096)
            if not chunk:
                return
            if len(err) < 8000:
                err.extend(chunk[: 8000 - len(err)])

    threads = [threading.Thread(target=read_out, daemon=True), threading.Thread(target=read_err, daemon=True)]
    for thread in threads:
        thread.start()
    try:
        child.stdin.write(json.dumps(job.get("input")).encode("utf-8"))
        child.stdin.close()
    except OSError:
        pass
    status = "exited"
    try:
        child.wait(timeout=timeout_s)
    except subprocess.TimeoutExpired:
        status = "timeout"
    kill_tool_processes()
    child.wait()
    for thread in threads:
        thread.join(timeout=2)
    if over["limit"]:
        status = "output-limit"
    limits = tool_cgroup_report()
    after = sha256_file(path)
    return {
        **base,
        "status": status,
        "exitCode": child.returncode if child.returncode is not None and child.returncode >= 0 else None,
        "signal": -child.returncode if child.returncode is not None and child.returncode < 0 else None,
        "stdoutB64": base64.b64encode(bytes(out)).decode("ascii"),
        "stdoutBytes": len(out),
        "stderrTail": err.decode("utf-8", errors="replace"),
        "artifactDigestAfter": after,
        "toolUid": TOOL_UID,
        "durationMs": int((time.time() - started) * 1000),
        "egress": bool(relay),
        "limits": limits,
        "toolSeccomp": {"name": tool_seccomp.name, "digest": tool_seccomp.digest, "mode": observed_seccomp.get("Seccomp"), "filters": observed_seccomp.get("Seccomp_filters"), "noNewPrivs": observed_seccomp.get("NoNewPrivs")},
    }


def main():
    try:
        with open("/proc/self/oom_score_adj", "w") as adj:
            adj.write("-1000")
    except OSError:
        pass
    result = None
    job = {}
    try:
        job = read_job()
        result = run(job)
    except BaseException as error:  # the VM is disposable; report, never hang
        result = {"v": 1, "status": "agent-error", "error": f"{type(error).__name__}: {error}", "runId": job.get("runId"), "instanceId": job.get("instanceId")}
    result["agentMs"] = int((time.time() - STARTED) * 1000)
    try:
        write_result(result)
    except BaseException as error:
        sys.stderr.write(f"wasla-agent: cannot write result: {error}\n")
    reset_vm()


if __name__ == "__main__":
    main()
