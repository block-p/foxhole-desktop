import json
import os
import secrets
import socket
import struct
import subprocess
import sys
import threading
import time

EXE = os.path.abspath(sys.argv[1])
TOKEN = secrets.token_hex(16)
RESULT = {}
CONNECTIONS = []


def recv_exact(conn, size):
    data = b""
    while len(data) < size:
        chunk = conn.recv(size - len(data))
        if not chunk:
            raise ConnectionError("closed")
        data += chunk
    return data


def pipe(src, dst):
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def handle_socks(client):
    try:
        ver, count = recv_exact(client, 2)
        recv_exact(client, count)
        client.sendall(b"\x05\x00")
        ver, cmd, _, atyp = recv_exact(client, 4)
        if atyp == 1:
            host = socket.inet_ntoa(recv_exact(client, 4))
        elif atyp == 3:
            length = recv_exact(client, 1)[0]
            host = recv_exact(client, length).decode("utf-8", "replace")
        elif atyp == 4:
            host = socket.inet_ntop(socket.AF_INET6, recv_exact(client, 16))
        else:
            raise ConnectionError("bad address type")
        port = struct.unpack("!H", recv_exact(client, 2))[0]
        print(f"socks connect: {host}:{port}", flush=True)
        if cmd != 1:
            raise ConnectionError("unsupported command")
        target = socket.create_connection((host, port), timeout=20)
        client.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
        CONNECTIONS.append(f"{host}:{port}")
        threading.Thread(target=pipe, args=(client, target), daemon=True).start()
        pipe(target, client)
    except Exception as error:  # noqa: BLE001
        print(f"socks error: {error}", flush=True)
        try:
            client.sendall(b"\x05\x01\x00\x01\x00\x00\x00\x00\x00\x00")
        except OSError:
            pass
    finally:
        try:
            client.close()
        except OSError:
            pass


def start_socks():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", 0))
    server.listen(16)
    port = server.getsockname()[1]

    def accept_loop():
        while True:
            try:
                client, _ = server.accept()
            except OSError:
                return
            threading.Thread(target=handle_socks, args=(client,), daemon=True).start()

    threading.Thread(target=accept_loop, daemon=True).start()
    return server, port


def pump(stream, name):
    for raw in iter(stream.readline, b""):
        line = raw.decode("utf-8", "replace").rstrip()
        if line:
            print(f"[{name}] {line}", flush=True)


def run_ps(script, timeout=90):
    out = subprocess.run(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    text = (out.stdout or "") + (out.stderr or "")
    print(text.strip(), flush=True)
    return text


def main():
    socks, socks_port = start_socks()
    print(f"socks port {socks_port}", flush=True)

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
        "local": f"127.0.0.1:{socks_port}",
        "upstream": "1.1.1.1:443",
        "bypass": ["1.1.1.1/32"],
    }
    conn.sendall((json.dumps(payload) + "\n").encode())

    line = ""
    deadline = time.time() + 300
    while time.time() < deadline:
        line = stream.readline().decode("utf-8", "replace").strip()
        if not line:
            break
        print(f"helper: {line}", flush=True)
        if line.startswith("STATUS "):
            continue
        break
    print(f"helper response: {line}", flush=True)
    RESULT["response"] = line
    RESULT["ready"] = line.startswith("READY ")

    if RESULT["ready"]:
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
        print("== fetching a page through the tunnel ==", flush=True)
        body = run_ps(
            "try { (Invoke-WebRequest -UseBasicParsing -Uri 'http://api.ipify.org' "
            "-TimeoutSec 45).Content } catch { 'REQUEST FAILED: ' + $_.Exception.Message }",
            timeout=120,
        )
        RESULT["fetch"] = body.strip()
        RESULT["socks_connections"] = list(CONNECTIONS)

    try:
        stream.close()
    except OSError:
        pass
    conn.close()
    server.close()

    try:
        proc.wait(timeout=60)
    except subprocess.TimeoutExpired:
        proc.kill()
        print("helper did not exit after control connection closed", flush=True)
        RESULT["clean_exit"] = False
    else:
        print(f"helper exit code {proc.returncode}", flush=True)
        RESULT["clean_exit"] = True

    socks.close()
    time.sleep(2)
    print("== default routes after helper exit ==", flush=True)
    routes = run_ps("route print -4")
    RESULT["route_left"] = "172.31.255.1" in routes

    print(json.dumps(RESULT), flush=True)
    if not RESULT.get("ready"):
        raise SystemExit(1)
    if not CONNECTIONS:
        raise SystemExit(2)
    if RESULT.get("route_left"):
        raise SystemExit(3)
    if not RESULT.get("clean_exit"):
        raise SystemExit(4)


if __name__ == "__main__":
    main()
