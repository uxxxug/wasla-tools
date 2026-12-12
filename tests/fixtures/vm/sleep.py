# Sleeps far beyond any test budget; used for timeout and cancellation.
import json, sys, time
json.load(sys.stdin)
time.sleep(3600)
print("{}")
