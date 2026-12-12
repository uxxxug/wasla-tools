# Touches mib MiB of memory; inside a small VM the guest kernel must stop it.
import json, sys
mib = int(json.load(sys.stdin)["mib"])
blocks = []
for _ in range(mib):
    blocks.append(bytearray(b"\x01") * (1024 * 1024))  # touched, not calloc-lazy
print(json.dumps({"allocatedMib": len(blocks)}))
