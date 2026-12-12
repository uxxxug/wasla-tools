# Burns CPU in `workers` processes for `seconds`; the VM's vCPU count and the
# host cgroup cpu.max must keep the total CPU time to what the profile grants.
import json, os, sys, time
args = json.load(sys.stdin)
workers, seconds = int(args["workers"]), float(args["seconds"])
pids = []
for _ in range(workers):
    pid = os.fork()
    if pid == 0:
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            pass
        os._exit(0)
    pids.append(pid)
start = time.monotonic()
for pid in pids:
    os.waitpid(pid, 0)
wall = time.monotonic() - start
t = os.times()
print(json.dumps({"workers": workers, "wallS": wall, "childCpuS": t.children_user + t.children_system, "cpus": os.cpu_count()}))
