#!/usr/bin/env python3
"""Real TUN forwarding regressions, restricted to a fresh network namespace.

Build the binary first. Run normally to create a user+network namespace, or run
`sudo unshare --net python3 tests/netns_regression.py --inside` on CI hosts that
disable unprivileged user namespaces. All proxies and destinations are local mocks.
"""

import argparse
import contextlib
import json
import os
from pathlib import Path
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request


ROOT = Path(__file__).resolve().parents[1]
TOKEN = "regression-test-token"


def ip(*args):
    return subprocess.run(["ip", *map(str, args)], check=True, capture_output=True, text=True).stdout.strip()


def exact(stream, length):
    data = bytearray()
    while len(data) < length:
        chunk = stream.recv(length - len(data))
        if not chunk:
            raise EOFError()
        data.extend(chunk)
    return bytes(data)


def address(stream, atyp):
    if atyp == 1:
        host = socket.inet_ntop(socket.AF_INET, exact(stream, 4))
    elif atyp == 4:
        host = socket.inet_ntop(socket.AF_INET6, exact(stream, 16))
    elif atyp == 3:
        host = exact(stream, exact(stream, 1)[0]).decode()
    else:
        raise ValueError("invalid SOCKS address")
    return host, int.from_bytes(exact(stream, 2), "big")


class SocksMock:
    def __init__(self, label, stall=False):
        self.label = label.encode()
        self.stall = stall
        self.closed = threading.Event()
        self.usernames = []
        self.udp_endpoints = set()
        self.connections = []
        self.lock = threading.Lock()
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen()
        self.listener.settimeout(0.1)
        self.port = self.listener.getsockname()[1]
        self.thread = threading.Thread(target=self.accept, daemon=True)
        self.thread.start()

    def url(self, username="alice+info"):
        return f"socks5://{username}:password@127.0.0.1:{self.port}"

    def accept(self):
        while not self.closed.is_set():
            try:
                stream, _ = self.listener.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with self.lock:
                self.connections.append(stream)
            threading.Thread(target=self.handle, args=(stream,), daemon=True).start()

    def handle(self, stream):
        udp = None
        try:
            stream.settimeout(5)
            version, count = exact(stream, 2)
            assert version == 5
            exact(stream, count)
            if self.stall:
                self.closed.wait(10)
                return
            stream.sendall(b"\x05\x02")
            version, length = exact(stream, 2)
            assert version == 1
            username = exact(stream, length).decode()
            exact(stream, exact(stream, 1)[0])
            with self.lock:
                self.usernames.append(username)
            stream.sendall(b"\x01\x00")
            version, command, _, atyp = exact(stream, 4)
            assert version == 5
            address(stream, atyp)
            if command == 1:
                # Coalesce early server bytes with the CONNECT response.
                stream.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00" + self.label + b"\n")
                while True:
                    data = stream.recv(16384)
                    if not data:
                        break
                    stream.sendall(self.label + b":" + data)
            elif command == 3:
                udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                udp.bind(("127.0.0.1", 0))
                udp.settimeout(0.1)
                stream.sendall(b"\x05\x00\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", udp.getsockname()[1]))
                stop = threading.Event()
                worker = threading.Thread(target=self.echo_udp, args=(udp, stop), daemon=True)
                worker.start()
                try:
                    while stream.recv(16):
                        pass
                finally:
                    stop.set()
                    worker.join(1)
        except (EOFError, OSError):
            pass
        finally:
            if udp:
                udp.close()
            stream.close()

    def echo_udp(self, udp, stop):
        while not stop.is_set() and not self.closed.is_set():
            try:
                packet, peer = udp.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            with self.lock:
                self.udp_endpoints.add(peer)
            atyp = packet[3]
            if atyp == 1:
                end = 10
                header = packet[:end]
            elif atyp == 4:
                end = 22
                header = packet[:end]
            else:
                end = 7 + packet[4]
                # A real SOCKS server returns the resolved address, not Fake IP.
                header = b"\x00\x00\x00\x01" + socket.inet_aton("203.0.113.2") + packet[end - 2:end]
            udp.sendto(header + self.label + b":" + packet[end:], peer)

    def close(self):
        self.closed.set()
        self.listener.close()
        with self.lock:
            for stream in self.connections:
                with contextlib.suppress(OSError):
                    stream.shutdown(socket.SHUT_RDWR)
        self.thread.join(1)


def http(port, path, method="GET", payload=None):
    body = None if payload is None else json.dumps(payload).encode()
    request = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=body, method=method,
                                     headers={"Authorization": f"Bearer {TOKEN}", "Content-Type": "application/json"})
    try:
        response = urllib.request.urlopen(request, timeout=2)
    except urllib.error.HTTPError as error:
        response = error
    with response:
        return response.status, json.load(response)


@contextlib.contextmanager
def proxy(binary, directory, routes, extra=()):
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    port = listener.getsockname()[1]
    listener.close()
    routes_file = directory / "routes.json"
    routes_file.write_text(json.dumps(routes))
    log_path = directory / f"runtime-{port}.log"
    with log_path.open("w") as log:
        process = subprocess.Popen([str(binary), "--setup", "--routes-file", str(routes_file), "--ip-pool", "10.128.0.0/29",
                                    "--admin-listen", f"127.0.0.1:{port}", "--admin-token", TOKEN,
                                    "--udp-timeout", "2", "--proxy-connect-timeout", "1", *extra], stdout=log, stderr=log)
        try:
            for _ in range(100):
                if process.poll() is not None:
                    raise AssertionError(f"startup failed ({process.returncode}): {log_path.read_text()}")
                try:
                    if http(port, "/ready")[0] == 200:
                        break
                except (OSError, urllib.error.URLError):
                    pass
                time.sleep(0.05)
            else:
                raise AssertionError(f"readiness timeout: {log_path.read_text()}")
            yield process, port, routes_file
        except Exception:
            log.flush()
            print(log_path.read_text(), file=sys.stderr)
            raise
        finally:
            if process.poll() is None:
                process.send_signal(signal.SIGINT)
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


def udp_client(source):
    stream = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    stream.bind((source, 0))
    stream.settimeout(2)
    return stream


def tcp_client(source, label):
    stream = socket.socket()
    stream.bind((source, 0))
    stream.settimeout(3)
    stream.connect(("203.0.113.1", 27016))
    assert exact(stream, len(label) + 1) == label.encode() + b"\n"
    return stream


def tun_forwarding(binary, directory, multi):
    one, two = SocksMock("one"), SocksMock("two")
    routes = [{"src_ip": "10.128.0.1", "proxy": one.url()}, {"src_ip": "10.128.0.2", "proxy": two.url()}]
    extra = ["--multi-tun", "--tun-prefix", "review"] if multi else ["--tun", "reviewtun0"]
    try:
        with proxy(binary, directory, routes, [*extra, "--dns", "virtual"]) as (process, port, routes_file):
            with udp_client("10.128.0.1") as a, udp_client("10.128.0.1") as b, udp_client("10.128.0.2") as c:
                dst = ("203.0.113.1", 27015)
                a.sendto(b"A", dst)
                assert a.recvfrom(1024) == (b"one:A", dst)
                b.sendto(b"B", dst)
                assert b.recvfrom(1024) == (b"one:B", dst)
                c.sendto(b"C", dst)
                assert c.recvfrom(1024) == (b"two:C", dst)
                a.settimeout(0.15)
                try:
                    leaked = a.recvfrom(1024)
                    raise AssertionError(f"cross-client UDP reply: {leaked}")
                except socket.timeout:
                    pass
                assert len(one.udp_endpoints) == 2
                assert f"alice|udp|10.128.0.1|{a.getsockname()[1]}" in one.usernames
            with udp_client("10.128.0.1") as dns:
                name = b"\x04game\x07example\x00"
                query = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + name + b"\x00\x01\x00\x01"
                dns.sendto(query, ("8.8.8.8", 53))
                response, _ = dns.recvfrom(4096)
                fake_ip = socket.inet_ntoa(response[-4:])
                assert fake_ip.startswith("198.18."), fake_ip
                dns.sendto(b"domain", (fake_ip, 27015))
                assert dns.recvfrom(4096) == (b"one:domain", (fake_ip, 27015))
            before = http(port, "/routes")[1]
            assert http(port, "/routes", "PUT", {"src_ip": "10.128.0.1", "proxy": "invalid://x"})[0] == 400
            assert http(port, "/routes")[1] == before
            assert http(port, "/stats")[1]["pool_allocated"] == 2
            for malformed in [{"routs": routes}, {}, {"routes": [], "unexpected": True}]:
                routes_file.write_text(json.dumps(malformed))
                assert http(port, "/reload", "POST")[0] == 400
                assert http(port, "/routes")[1] == before
                assert http(port, "/stats")[1]["pool_allocated"] == 2
            routes_file.write_text(json.dumps(routes))
            with tcp_client("10.128.0.1", "one") as old:
                assert f"alice|tcp|10.128.0.1|{old.getsockname()[1]}" in one.usernames
                updated = [dict(routes[0], proxy=two.url("bob+info")), routes[1]]
                routes_file.write_text(json.dumps(updated))
                process.send_signal(signal.SIGHUP)
                for _ in range(100):
                    if "bob" in http(port, "/routes")[1][0]["proxy"]:
                        break
                    time.sleep(0.02)
                else:
                    raise AssertionError("SIGHUP failed to publish new route")
                # Wait for the multi-TUN event consumer to apply its update.
                time.sleep(0.1)
                with tcp_client("10.128.0.1", "two") as new:
                    new.sendall(b"new")
                    assert exact(new, 7) == b"two:new"
                old.sendall(b"old")
                assert exact(old, 7) == b"one:old", "reload interrupted a live TCP stream"
        print(f"PASS: {'multi-TUN' if multi else 'single-TUN'} UDP isolation, source routing, Virtual DNS, +info, failed PUT and live SIGHUP")
    finally:
        one.close()
        two.close()


def udp_datagram_boundaries(binary, directory):
    upstream = SocksMock("one")
    routes = [{"src_ip": "10.128.0.1", "proxy": upstream.url()}]
    destination = ("203.0.113.1", 27015)
    try:
        for reuse in ["true", "false"]:
            for mtu in [1500, 9000]:
                extra = ["--tun", "reviewtun0", "--mtu", str(mtu), "--udp-relay-reuse", reuse]
                with proxy(binary, directory, routes, extra) as (_, _, _):
                    with udp_client("10.128.0.1") as client:
                        payload_size = 8000 if mtu == 9000 else mtu - 28 - 4
                        payload = bytes(index % 251 for index in range(payload_size))
                        client.sendto(payload, destination)
                        assert client.recvfrom(65536) == (b"one:" + payload, destination)
                    if mtu == 1500:
                        with udp_client("10.128.0.1") as client:
                            client.settimeout(0.2)
                            client.sendto(bytes(mtu - 28), destination)
                            try:
                                partial = client.recvfrom(65536)
                                raise AssertionError(f"oversized reply emitted a partial datagram: {partial!r}")
                            except socket.timeout:
                                pass
                        with udp_client("10.128.0.1") as client:
                            client.sendto(b"healthy", destination)
                            assert client.recvfrom(65536) == (b"one:healthy", destination)
        print("PASS: shared/independent UDP preserve large payloads and MTU boundaries; oversized replies emit no datagrams")
    finally:
        upstream.close()


def routing_ownership(binary, directory):
    ip("link", "add", "oldroute0", "type", "dummy")
    ip("link", "set", "oldroute0", "up")
    ip("route", "add", "default", "dev", "oldroute0")
    routes_file = directory / "ownership-routes.txt"
    routes_file.write_text("socks5://127.0.0.1:1080\n")
    base = [str(binary), "--tun", "reviewtun0", "--setup", "--routes-file", str(routes_file), "--ip-pool", "10.128.0.0/29"]
    before = ip("route", "show", "table", "main")
    for table in (0, 253, 254, 255):
        result = subprocess.run([*base, "--route-table", str(table)], capture_output=True, text=True, timeout=5)
        assert result.returncode != 0
        assert ip("route", "show", "table", "main") == before
    ip("route", "add", "default", "dev", "oldroute0", "table", "100")
    ip("route", "add", "local", "10.128.0.0/29", "dev", "lo")
    ip("rule", "add", "from", "10.128.0.0/29", "lookup", "100", "pref", "200")
    rules = ip("rule", "show")
    local = ip("route", "show", "table", "local")
    table = ip("route", "show", "table", "100")
    result = subprocess.run([*base, "--route-table", "100"], capture_output=True, text=True, timeout=5)
    assert result.returncode != 0, "conflicting table should be rejected"
    assert ip("rule", "show") == rules
    assert ip("route", "show", "table", "local") == local
    # Carrier flags change when a persistent TUN queue is attached/detached;
    # compare route identity and settings independently of that kernel flag.
    assert ip("route", "show", "table", "100").replace(" linkdown", "") == table.replace(" linkdown", ""), (table, ip("route", "show", "table", "100"))
    ip("route", "del", "default", "dev", "oldroute0", "table", "100")
    ip("tuntap", "add", "dev", "reviewexisting", "mode", "tun")
    ip("addr", "add", "10.0.0.33/24", "dev", "reviewexisting")
    ip("link", "set", "reviewexisting", "up")
    ip("route", "add", "default", "dev", "reviewexisting", "table", "100")
    table = ip("route", "show", "table", "100")
    with proxy(binary, directory, [{"proxy": "socks5://127.0.0.1:1080"}], ["--tun", "reviewexisting"]):
        pass
    assert ip("rule", "show") == rules
    assert "local 10.128.0.0/29 dev lo" in ip("route", "show", "table", "local")
    # Carrier flags change when a persistent TUN queue is attached/detached;
    # compare route identity and settings independently of that kernel flag.
    assert ip("route", "show", "table", "100").replace(" linkdown", "") == table.replace(" linkdown", ""), (table, ip("route", "show", "table", "100"))
    print("PASS: reserved tables rejected; conflicting and adopted external routing state preserved")


def client_worker():
    """A client in a second network namespace, reached through a veth pair."""
    print(os.getpid(), flush=True)
    assert sys.stdin.readline().strip() == "configure"
    ip("link", "set", "lo", "up")
    ip("link", "set", "clientveth", "up")
    ip("addr", "add", "172.31.0.2/30", "dev", "clientveth")
    ip("addr", "add", "10.128.0.1/32", "dev", "lo")
    ip("addr", "add", "10.128.0.2/32", "dev", "lo")
    ip("route", "add", "default", "via", "172.31.0.1", "dev", "clientveth")
    print("ready", flush=True)
    assert sys.stdin.readline().strip() == "probe"
    with udp_client("10.128.0.1") as bad, udp_client("10.128.0.2") as good:
        dst = ("203.0.113.1", 27015)
        bad.sendto(b"stall", dst)
        time.sleep(0.05)
        begin = time.monotonic()
        good.sendto(b"healthy", dst)
        assert good.recvfrom(4096) == (b"two:healthy", dst)
        elapsed = time.monotonic() - begin
        assert elapsed < 0.75, f"bad route blocked healthy UDP for {elapsed:.3f}s"
    with tcp_client("10.128.0.2", "two") as tcp:
        tcp.sendall(b"tcp")
        assert exact(tcp, 7) == b"two:tcp"
    print(json.dumps({"healthy_udp_seconds": elapsed}), flush=True)
    sys.stdin.readline()


def tproxy_forwarding(binary, directory):
    one, two = SocksMock("one", stall=True), SocksMock("two")
    worker = subprocess.Popen(["unshare", "--net", sys.executable, str(Path(__file__).resolve()), "--client-worker", "--parent-netns", os.readlink("/proc/self/ns/net")],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    try:
        pid = int(worker.stdout.readline())
        ip("link", "add", "gatewayveth", "type", "veth", "peer", "name", "clientveth")
        ip("link", "set", "clientveth", "netns", pid)
        ip("addr", "add", "172.31.0.1/30", "dev", "gatewayveth")
        ip("link", "set", "gatewayveth", "up")
        # Return packets must reach the client, rather than a local AnyIP route.
        ip("route", "add", "10.128.0.0/29", "via", "172.31.0.2", "dev", "gatewayveth")
        worker.stdin.write("configure\n")
        worker.stdin.flush()
        assert worker.stdout.readline().strip() == "ready"
        nft = """table inet regression_tproxy {
            chain prerouting {
                type filter hook prerouting priority mangle; policy accept;
                meta mark 255 return
                iifname "gatewayveth" ip saddr 10.128.0.0/29 meta l4proto { tcp, udp } tproxy ip to :12345 meta mark set 1 accept
            }
        }"""
        subprocess.run(["nft", "-f", "-"], input=nft, text=True, check=True)
        routes = [{"src_ip": "10.128.0.1", "proxy": one.url()}, {"src_ip": "10.128.0.2", "proxy": two.url()}]
        with proxy(binary, directory, routes, ["--tproxy-listen", "0.0.0.0:12345", "--route-table", "101",
                                               "--socks-pool-size", "0", "--udp-relay-reuse", "false"]) as (process, _, _):
            baseline_fds = len(list(Path(f"/proc/{process.pid}/fd").iterdir()))
            worker.stdin.write("probe\n")
            worker.stdin.flush()
            result = json.loads(worker.stdout.readline())
            time.sleep(3)
            idle_fds = len(list(Path(f"/proc/{process.pid}/fd").iterdir()))
            assert idle_fds <= baseline_fds + 1, (baseline_fds, idle_fds)
        print(f"PASS: TPROXY TCP/UDP with pools disabled; bad-route isolation ({result['healthy_udp_seconds']:.3f}s), original destinations and idle FD reclaim")
    finally:
        if worker.poll() is None:
            with contextlib.suppress(BrokenPipeError):
                worker.stdin.write("exit\n")
                worker.stdin.flush()
            try:
                worker.wait(timeout=2)
            except subprocess.TimeoutExpired:
                worker.kill()
                worker.wait()
        one.close()
        two.close()
        subprocess.run(["nft", "delete", "table", "inet", "regression_tproxy"], capture_output=True)
        subprocess.run(["ip", "link", "del", "gatewayveth"], capture_output=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--inside", action="store_true")
    parser.add_argument("--parent-netns")
    parser.add_argument("--with-tproxy", action="store_true")
    parser.add_argument("--client-worker", action="store_true")
    parser.add_argument("--binary", type=Path, default=ROOT / "target/debug/tun2proxy-bin")
    args = parser.parse_args()
    if args.client_worker:
        if not args.parent_netns or os.readlink("/proc/self/ns/net") == args.parent_netns:
            raise SystemExit("client worker requires a fresh network namespace")
        client_worker()
        return
    if not args.inside:
        command = ["unshare", "--user", "--map-root-user", "--net", sys.executable, str(Path(__file__).resolve()),
                   "--inside", "--parent-netns", os.readlink("/proc/self/ns/net"), "--binary", str(args.binary.resolve())]
        if args.with_tproxy:
            command.append("--with-tproxy")
        subprocess.run(command, check=True)
        return
    # --inside is deliberately gated on root in the fresh namespace. CI invokes
    # it through unshare; never run it directly in a host's network namespace.
    if os.geteuid() != 0:
        raise SystemExit("--inside requires a fresh privileged network namespace")
    parent_namespace = args.parent_netns or os.readlink("/proc/1/ns/net")
    if os.readlink("/proc/self/ns/net") == parent_namespace:
        raise SystemExit("refusing to modify the host network namespace")
    ip("link", "set", "lo", "up")
    with tempfile.TemporaryDirectory(prefix="tun2proxy-netns-") as temporary:
        directory = Path(temporary)
        tun_forwarding(args.binary, directory, multi=False)
        tun_forwarding(args.binary, directory, multi=True)
        udp_datagram_boundaries(args.binary, directory)
        if args.with_tproxy:
            tproxy_forwarding(args.binary, directory)
        routing_ownership(args.binary, directory)


if __name__ == "__main__":
    main()
