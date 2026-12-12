# A real fork bomb: every process forks forever and never exits. The guest's
# pids limit must hold it, the agent must stay responsive and stop it at the
# deadline, and the VM must be destroyed.
import json, os, sys, time
json.load(sys.stdin)
sys.stdout.close()
while True:
    try:
        os.fork()
    except OSError:
        time.sleep(0.005)
