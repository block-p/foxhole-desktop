import json
import os
import re
import secrets
import socket
import subprocess
import sys
import threading
import time

EXE = os.path.abspath(sys.argv[1])
TOKEN = secrets.token_hex(16)
RESULT = {}


def pump(stream, name):
    for raw in iter(stream.readline, b""):
        line = raw.decode("utf-8", "replace").rstrip()
        if line:
            print(f"[{name}] {line}", flush=True)


def run_ps(script):
    out = subprocess.run(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
        capture_output=True,
        text=True,
        timeout=60,
    )
    text = (out.stdout or "") + (out.stderr or "")
    print(text.strip(), flush=True)
    return text


def default_route_via_tunnel():
    text = run_ps("route print -4")
    return "172.31.255.1" in text


def main():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    port = server.getsockname()[1]
    print(f"control port {port}", flush=True)

    proc = subprocess.Popen(
        [EXE, "--tun-helper-ipc", str(port), TOKEN],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    threading.Thread(target=pump, args=(proc.stdout, "helper-out"), daemon=True).start()
    threading.Thread(target=pump, args=(proc.stderr, "helper-err"), daemon=True).start()

    server.settimeout(90)
    conn, _ = server.accept()
    conn.settimeout(180)
    stream = conn.makefile("rb")
    token = stream.readline().decode("utf-8", "replace").strip()
    print(f"helper token matches: {token == TOKEN}", flush=True)
    if token != TOKEN:
        raise SystemExit("token mismatch")

    payload = {
        "local": "127.0.0.1:1080",
        "upstream": "1.1.1.1:443",
        "bypass": ["1.1.1.1/32"],
    }
    conn.sendall((json.dumps(payload) + "\n").encode())

    line = stream.readline().decode("utf-8", "replace").strip()
    print(f"helper response: {line}", flush=True)
    RESULT["response"] = line

    if line.startswith("READY "):
        name = line.split(" ", 1)[1]
        print(f"adapter: {name}", flush=True)
        print("== default routes after READY ==", flush=True)
        run_ps("route print -4")
        print("== IPv6 routes after READY ==", flush=True)
        run_ps(
            "Get-NetRoute -AddressFamily IPv6 -ErrorAction SilentlyContinue | "
            "Where-Object { $_.DestinationPrefix -eq '::/0' } | "
            "Format-Table InterfaceAlias,InterfaceIndex,NextHop,RouteMetric"
        )
        print("== adapter DNS ==", flush=True)
        run_ps(
            f"Get-DnsClientServerAddress -InterfaceAlias '{name}' -ErrorAction SilentlyContinue | "
            "Format-Table InterfaceAlias,AddressFamily,ServerAddresses"
        )
        RESULT["ready"] = True
    else:
        RESULT["ready"] = False

    conn.close()
    server.close()

    try:
        proc.wait(timeout=90)
    except subprocess.TimeoutExpired:
        proc.kill()
        print("helper did not exit after control connection closed", flush=True)
        RESULT["clean_exit"] = False
    else:
        print(f"helper exit code {proc.returncode}", flush=True)
        RESULT["clean_exit"] = True

    time.sleep(2)
    print("== default routes after helper exit ==", flush=True)
    routes = run_ps("route print -4")
    RESULT["route_left"] = "172.31.255.1" in routes

    print(json.dumps(RESULT), flush=True)
    if not RESULT.get("ready"):
        raise SystemExit(1)
    if RESULT.get("route_left"):
        raise SystemExit(2)
    if not RESULT.get("clean_exit"):
        raise SystemExit(3)


if __name__ == "__main__":
    main()
