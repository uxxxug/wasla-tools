# Opens one CONNECT tunnel through the in-guest relay (the only way out) and reads a banner.
import json, os, socket, sys
target = json.load(sys.stdin)["target"]
proxy = os.environ.get("HTTPS_PROXY", "")
host, port = proxy.replace("http://", "").rstrip("/").split(":")
s = socket.create_connection((host, int(port)), timeout=10)
s.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
head = b""
while b"\r\n\r\n" not in head:
    chunk = s.recv(1)
    if not chunk:
        break
    head += chunk
status = head.split(b" ")[1].decode() if b" " in head else "none"
banner = s.recv(64).decode(errors="replace") if status == "200" else ""
direct = None
try:
    socket.create_connection(("1.1.1.1", 443), timeout=2).close()
    direct = "connected"
except OSError as error:
    direct = type(error).__name__
print(json.dumps({"status": status, "banner": banner, "proxy": proxy, "direct": direct}))
