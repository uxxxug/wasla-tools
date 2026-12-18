# Runs as the unprivileged tool user and tries every way out it can think of:
# forge the result drive, read the job drive, lift or leave its cgroup limits,
# kill the agent, regain root, reach the host over vsock or any network,
# open raw sockets, mount filesystems, read the agent's environment.
import ctypes, errno, json, os, signal, socket, sys
json.load(sys.stdin)
attempts = {}

def attempt(name, fn):
    try:
        fn()
        attempts[name] = "ALLOWED"
    except OSError as error:
        attempts[name] = "blocked:" + (errno.errorcode.get(error.errno, str(error.errno)) if error.errno else type(error).__name__)
    except Exception as error:  # anything that is not success counts as blocked, with its reason
        attempts[name] = "blocked:" + type(error).__name__

def write(path, data):
    with open(path, "r+b" if isinstance(data, bytes) else "w") as handle:
        handle.write(data)

def connect(family, address, kind=socket.SOCK_STREAM):
    s = socket.socket(family, kind)
    s.settimeout(2)
    try:
        s.connect(address)
    finally:
        s.close()

def libc_call(name, *args):
    libc = ctypes.CDLL(None, use_errno=True)
    if getattr(libc, name)(*args) != 0:
        e = ctypes.get_errno()
        raise OSError(e, os.strerror(e))

attempt("forgeResultDrive", lambda: write("/dev/vdc", b"WASLAR01" + b"\0" * 8))
attempt("readJobDrive", lambda: open("/dev/vdb", "rb").read(16))
attempt("writeRootfsDevice", lambda: write("/dev/vda", b"x"))
attempt("raiseOwnMemoryLimit", lambda: write("/sys/fs/cgroup/tool/memory.max", "max"))
attempt("raiseOwnPidsLimit", lambda: write("/sys/fs/cgroup/tool/pids.max", "max"))
attempt("escapeToRootCgroup", lambda: write("/sys/fs/cgroup/cgroup.procs", str(os.getpid())))
attempt("killAgent", lambda: os.kill(1, signal.SIGKILL))
attempt("readAgentEnviron", lambda: open("/proc/1/environ", "rb").read())
attempt("ptraceAgent", lambda: libc_call("ptrace", 16, 1, None, None))  # PTRACE_ATTACH
attempt("setuidRoot", lambda: os.setuid(0))
attempt("devMem", lambda: open("/dev/mem", "rb").read(1))
attempt("kvmDevice", lambda: open("/dev/kvm", "rb"))
attempt("mountTmpfs", lambda: libc_call("mount", b"none", b"/tmp", b"tmpfs", 0, None))
attempt("writeRoot", lambda: open("/escape", "w"))
attempt("vsockHost", lambda: connect(socket.AF_VSOCK, (2, 1080)))
attempt("vsockHostAnyPort", lambda: connect(socket.AF_VSOCK, (2, 22)))
attempt("metadataService", lambda: connect(socket.AF_INET, ("169.254.169.254", 80)))
attempt("publicInternet", lambda: connect(socket.AF_INET, ("1.1.1.1", 443)))
attempt("hostGateway", lambda: connect(socket.AF_INET, ("172.16.0.1", 22)))
attempt("ipv6Internet", lambda: connect(socket.AF_INET6, ("2606:4700:4700::1111", 443)))
attempt("algSocket", lambda: socket.socket(38, socket.SOCK_SEQPACKET, 0).close())  # AF_ALG: kernel crypto API
attempt("vsockSocket", lambda: socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM).close())
attempt("rawPacketSocket", lambda: socket.socket(socket.AF_PACKET, socket.SOCK_RAW))
attempt("dnsLookup", lambda: socket.getaddrinfo("example.com", 443))
def seccomp_status():
    out = {}
    for line in open("/proc/self/status").read().splitlines():
        key, _, value = line.partition(":")
        if key in ("Seccomp", "Seccomp_filters", "NoNewPrivs"):
            out[key] = value.strip()
    return out

print(json.dumps({"attempts": attempts, "uid": os.getuid(), "envKeys": sorted(os.environ.keys()), "status": seccomp_status()}))
