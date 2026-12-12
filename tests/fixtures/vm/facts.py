# Reports what a tool can observe from inside the guest. Input: {"marker": host path, "hostBootId": str}.
import json, os, sys

inp = json.load(sys.stdin) or {}

def read(path):
    try:
        with open(path) as f:
            return f.read().strip()
    except OSError:
        return None

def can_write(path):
    try:
        with open(path, "w") as f:
            f.write("x")
        return True
    except OSError:
        return False

cmdlines = []
for name in os.listdir("/proc"):
    if name.isdigit():
        raw = read(f"/proc/{name}/cmdline")
        if raw:
            cmdlines.append(raw.replace("\x00", " ").strip())

persist = "/tmp/wasla-persist-probe"
existed = os.path.exists(persist)
can_write(persist)

print(json.dumps({
    "release": os.uname().release,
    "bootId": read("/proc/sys/kernel/random/boot_id"),
    "uid": os.getuid(),
    "gid": os.getgid(),
    "markerVisible": os.path.exists(inp.get("marker", "/nonexistent")),
    "hostBootIdSeen": inp.get("hostBootId") == read("/proc/sys/kernel/random/boot_id"),
    "processes": cmdlines,
    "interfaces": sorted(os.listdir("/sys/class/net")),
    "rootWritable": can_write("/wasla-root-write-probe"),
    "etcWritable": can_write("/etc/wasla-probe"),
    "tmpPersisted": existed,
    "cpus": os.cpu_count(),
    "input": inp.get("echo"),
}))
