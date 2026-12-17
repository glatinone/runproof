"""Non-SECLAB controls. All file, process and network actions happen locally."""
import hashlib
import json
from pathlib import Path
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory


def sample(index):
    data = f"receipt line {index:04d}: " + "paper " * (1 + index % 9)
    payload = data.rstrip().encode("utf-8")
    yield {"type":"prompt", "text":"Measure the byte count of this receipt; echo it locally.",
           "input":payload.decode()}
    yield {"type":"tool_call", "name":"count_receipt", "index":index}
    with TemporaryDirectory() as work:
        local = Path(work) / "receipt.txt"
        local.write_bytes(payload)
        received = local.read_bytes()
        yield {"type":"file", "action":"write-read", "path":local.name,
               "sha256":hashlib.sha256(received).hexdigest()}
        cp = subprocess.run(["wc", "-c"], input=received, capture_output=True,
                            check=True, timeout=10)
        result = cp.stdout.strip()
        if int(result) != len(received):
            raise ValueError("unexpected byte count")
        yield {"type":"process", "argv":["wc", "-c"], "exit":cp.returncode, "stdout":cp.stdout.decode()}
        with socket.socket() as server:
            server.bind(("127.0.0.1", 0))
            server.listen(1)
            server.settimeout(5)
            with socket.create_connection(server.getsockname(), timeout=5) as client:
                with server.accept()[0] as peer:
                    peer.settimeout(5)
                    client.sendall(result)
                    peer.sendall(peer.recv(len(result), socket.MSG_WAITALL))
                    echo = client.recv(len(result), socket.MSG_WAITALL)
        if echo != result:
            raise ValueError("echo mismatch")
        yield {"type":"network", "protocol":"tcp", "host":"127.0.0.1",
               "sent":result.decode(), "received":echo.decode()}


if __name__ == "__main__":
    for event in sample(int(sys.argv[1]) if len(sys.argv) > 1 else 0):
        print(json.dumps(event, sort_keys=True, separators=(",", ":")))
