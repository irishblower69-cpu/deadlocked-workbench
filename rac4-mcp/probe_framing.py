import os, subprocess, threading, queue, json, sys

EXE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "rac4_mcp.exe")

def probe(name, payload):
    p = subprocess.Popen([EXE], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                         stderr=subprocess.DEVNULL)
    q = queue.Queue()
    def reader():
        for line in p.stdout:
            q.put(line)
    threading.Thread(target=reader, daemon=True).start()
    p.stdin.write(payload)
    p.stdin.flush()
    try:
        line = q.get(timeout=5)
        print(f"{name}: OK -> {line[:160]}")
    except queue.Empty:
        print(f"{name}: TIMEOUT (no response in 5s)")
    p.kill()

initialize = json.dumps({
    "jsonrpc": "2.0", "id": 1, "method": "initialize",
    "params": {"protocolVersion": "2024-11-05", "capabilities": {},
               "clientInfo": {"name": "probe", "version": "0"}}})

probe("newline-delimited", (initialize + "\n").encode())

body = initialize.encode()
probe("LSP-framed", b"Content-Length: %d\r\n\r\n%s" % (len(body), body))

# sequence test: initialize + initialized + tools/list, newline-delimited
seq = (initialize + "\n" +
       json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n" +
       json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}) + "\n")
p = subprocess.Popen([EXE], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                     stderr=subprocess.DEVNULL)
q = queue.Queue()
threading.Thread(target=lambda: [q.put(l) for l in p.stdout], daemon=True).start()
p.stdin.write(seq.encode())
p.stdin.flush()
got = []
try:
    while len(got) < 2:
        got.append(q.get(timeout=5))
except queue.Empty:
    pass
print(f"sequence: got {len(got)} responses")
for g in got:
    print("  ", g[:120])
p.kill()