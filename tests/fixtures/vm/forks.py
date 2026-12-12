# Tries to create n processes; RLIMIT_NPROC inside the guest must cap it.
import json, os, sys, time
n = int(json.load(sys.stdin)["n"])
made, refused = 0, 0
children = []
for _ in range(n):
    try:
        pid = os.fork()
    except OSError:
        refused += 1
        break
    if pid == 0:
        time.sleep(30)
        os._exit(0)
    children.append(pid)
    made += 1
print(json.dumps({"made": made, "refused": refused}))
sys.stdout.flush()
os._exit(0)
