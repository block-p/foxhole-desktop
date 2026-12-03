import os
import json
import socket
import struct
import subprocess
import sys
import threading
import time

EXE = os.path.abspath(sys.argv[1])
TEST_IP = "198.51.100.10"
TEST_IPV6 = "2001:db8::10"
TEST_HOST = "foxray-tunnel-smoke.example.com"
TEST_PORT = 18080
RESULT = {"socks_requests": []}


def recv_exact(conn, size):
    data = b""
    while len(data) < size:
        chunk = conn.recv(size - len(data))
        if not chunk:
            raise ConnectionError("socket closed")
        data += chunk
    return data


def handle_socks(client):
    try:
        version, count = recv_exact(client, 2)
        if version != 5:
            raise ConnectionError("unexpected SOCKS version")
        recv_exact(client, count)
        client.sendall(b"\x05\x00")

        version, command, _, address_type = recv_exact(client, 4)
        if version != 5 or command != 1:
            raise ConnectionError("unsupported SOCKS request")
        if address_type == 1:
            host = socket.inet_ntoa(recv_exact(client, 4))
        elif address_type == 3:
            size = recv_exact(client, 1)[0]
            host = recv_exact(client, size).decode("ascii")
        elif address_type == 4:
            host = socket.inet_ntop(socket.AF_INET6, recv_exact(client, 16))
        else:
            raise ConnectionError("invalid SOCKS address type")
        port = struct.unpack("!H", recv_exact(client, 2))[0]
        RESULT["socks_requests"].append(f"{host}:{port}")
        if (host, port) not in {
            (TEST_IP, TEST_PORT),
            (TEST_IPV6, TEST_PORT),
            (TEST_HOST, TEST_PORT),
        }:
            client.sendall(b"\x05\x04\x00\x01\x00\x00\x00\x00\x00\x00")
            raise ConnectionError(f"unexpected target {host}:{port}")

        client.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
        request = bytearray()
        while b"\r\n\r\n" not in request and len(request) < 16_384:
            request.extend(client.recv(1024))
        if not request:
            raise ConnectionError("no HTTP request reached the SOCKS server")
        body = b"Foxray tunnel route OK"
        client.sendall(
            b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: text/plain\r\nContent-Length: "
            + str(len(body)).encode()
            + b"\r\n\r\n"
            + body
        )
    except Exception as error:  # noqa: BLE001
        print(f"SOCKS test server: {error}", flush=True)
    finally:
        try:
            client.close()
        except OSError:
            pass


def start_socks():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", 0))
    server.listen(8)

    def accept_loop():
        while True:
            try:
                client, _ = server.accept()
            except OSError:
                return
            threading.Thread(target=handle_socks, args=(client,), daemon=True).start()

    threading.Thread(target=accept_loop, daemon=True).start()
    return server, server.getsockname()[1]


def pump(stream, name):
    for raw in iter(stream.readline, b""):
        line = raw.decode("utf-8", "replace").rstrip()
        if line:
            print(f"[{name}] {line}", flush=True)


def run_ps(script, timeout=30):
    out = subprocess.run(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    output = ((out.stdout or "") + (out.stderr or "")).strip()
    print(output, flush=True)
    if out.returncode != 0:
        raise RuntimeError(f"PowerShell command failed: {script}\n{output}")
    return output


def main():
    socks, socks_port = start_socks()
    control_server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    control_server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    control_server.bind(("127.0.0.1", 0))
    control_server.listen(1)
    control_port = control_server.getsockname()[1]
    token = os.urandom(16).hex()
    helper = subprocess.Popen(
        [EXE, "--tun-helper-ipc", str(control_port), token, str(os.getpid())],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    threading.Thread(target=pump, args=(helper.stdout, "helper-out"), daemon=True).start()
    threading.Thread(target=pump, args=(helper.stderr, "helper-err"), daemon=True).start()
    control = None
    cleaned = False

    try:
        control_server.settimeout(45)
        control, _ = control_server.accept()
        control.settimeout(120)
        reader = control.makefile("rb")
        supplied = reader.readline().decode("utf-8", "replace").strip()
        if supplied != token:
            raise RuntimeError("helper IPC token mismatch")

        request = {
            "local": f"127.0.0.1:{socks_port}",
            "upstream": "1.1.1.1:443",
            "bypass": ["1.1.1.1/32"],
            "kill_switch": True,
            "firewall_bypass": [],
            "vpn_endpoints": ["1.1.1.1:443"],
        }
        control.sendall((json.dumps(request) + "\n").encode())
        line = reader.readline().decode("utf-8", "replace").strip()
        print(f"helper response: {line}", flush=True)
        if not line.startswith("READY Foxray"):
            raise RuntimeError(f"tunnel did not become ready: {line}")

        body = run_ps(
            f"(Invoke-WebRequest -UseBasicParsing -Uri 'http://{TEST_IP}:{TEST_PORT}/' -TimeoutSec 30).Content",
            timeout=45,
        )
        if "Foxray tunnel route OK" not in body:
            raise RuntimeError("test HTTP response did not pass through the tunnel")
        if f"{TEST_IP}:{TEST_PORT}" not in RESULT["socks_requests"]:
            raise RuntimeError("the local SOCKS test server received no tunneled request")

        body = run_ps(
            f"(Invoke-WebRequest -UseBasicParsing -Uri 'http://[{TEST_IPV6}]:{TEST_PORT}/' -TimeoutSec 30).Content",
            timeout=45,
        )
        if "Foxray tunnel route OK" not in body:
            raise RuntimeError("test IPv6 HTTP response did not pass through the tunnel")
        if f"{TEST_IPV6}:{TEST_PORT}" not in RESULT["socks_requests"]:
            raise RuntimeError("the local SOCKS test server received no tunneled IPv6 request")

        body = run_ps(
            f"(Invoke-WebRequest -UseBasicParsing -Uri 'http://{TEST_HOST}:{TEST_PORT}/' -TimeoutSec 30).Content",
            timeout=45,
        )
        if "Foxray tunnel route OK" not in body:
            raise RuntimeError("test DNS-mapped HTTP response did not pass through the tunnel")
        if f"{TEST_HOST}:{TEST_PORT}" not in RESULT["socks_requests"]:
            raise RuntimeError("virtual DNS did not map the test name into a tunneled SOCKS request")

        routes = run_ps(
            "Get-NetRoute -AddressFamily IPv4 -ErrorAction SilentlyContinue | "
            "Where-Object { $_.DestinationPrefix -in @('0.0.0.0/1','128.0.0.0/1') -and $_.NextHop -eq '172.31.255.1' } | "
            "Select-Object -ExpandProperty DestinationPrefix"
        )
        if "0.0.0.0/1" not in routes or "128.0.0.0/1" not in routes:
            raise RuntimeError(f"both IPv4 tunnel routes were not active: {routes}")

        control.shutdown(socket.SHUT_WR)
        stopped = reader.readline().decode("utf-8", "replace").strip()
        print(f"helper cleanup response: {stopped}", flush=True)
        if stopped != "STOPPED":
            raise RuntimeError(f"helper did not confirm cleanup: {stopped}")
        reader.close()
        control.close()
        if helper.wait(timeout=15) != 0:
            raise RuntimeError(f"tunnel helper exited with {helper.returncode}")

        routes = run_ps(
            "Get-NetRoute -AddressFamily IPv4 -ErrorAction SilentlyContinue | "
            "Where-Object { $_.DestinationPrefix -in @('0.0.0.0/1','128.0.0.0/1') -and $_.NextHop -eq '172.31.255.1' } | "
            "Select-Object -ExpandProperty DestinationPrefix"
        )
        if routes:
            raise RuntimeError(f"tunnel routes remained after helper exit: {routes}")
        marker_check = "if (Test-Path (Join-Path $env:SystemRoot 'System32\\Foxray\\tunnel-session-v1.json')) { 'marker remains' }"
        if run_ps(marker_check):
            raise RuntimeError("tunnel session marker remained after graceful cleanup")
        cleaned = True
        print("Windows tunnel smoke test passed", flush=True)
    finally:
        control_server.close()
        socks.close()
        if control is not None:
            try:
                control.shutdown(socket.SHUT_WR)
            except OSError:
                pass
            control.close()
        if helper.poll() is None:
            try:
                helper.wait(timeout=15)
            except subprocess.TimeoutExpired:
                helper.kill()
                helper.wait(timeout=10)
        if not cleaned:
            subprocess.run([EXE, "--tun-helper-cleanup"], check=True, timeout=75)


if __name__ == "__main__":
    main()
