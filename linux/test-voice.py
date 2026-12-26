"""Private UDP echo across two synthetic namespaces. Run with linux/isolate.sh."""
import json
import os
from pathlib import Path
import select
import socket
import subprocess as sp
import sys
import time

root = Path(__file__).resolve().parents[1]
if (os.readlink("/proc/self/ns/net") != os.getenv("KITSUNE_TEST_NETNS")
        or os.readlink("/proc/self/ns/mnt") != os.getenv("KITSUNE_TEST_MNTNS")
        or set(os.listdir("/sys/class/net")) != {"lo", "dummy0"}):
    sys.exit("use linux/isolate.sh")


def ip(*args):
    sp.run(["/usr/bin/ip", *args], check=True, timeout=5)


def serve(link):
    os.unshare(os.CLONE_NEWNET)
    assert os.readlink("/proc/self/ns/net") != os.environ["KITSUNE_TEST_NETNS"]
    link.send(b"R")
    assert link.recv(1) == b"C"
    ip("addr", "add", "198.18.0.2/30", "dev", "echo0")
    ip("link", "set", "echo0", "up")
    ip("addr", "add", "203.0.113.9/32", "dev", "echo0")
    servers = []
    for port in (50001, 19132):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(("203.0.113.9", port))
        servers.append(s)
    link.send(b"Y")
    while True:
        readable, _, _ = select.select([link, *servers], [], [], 140)
        if not readable or link in readable:
            return
        for s in readable:
            data, addr = s.recvfrom(1024)
            assert addr[0] == "198.18.0.1"
            s.sendto(addr[1].to_bytes(2, "big") + data, addr)


def run(peer, link):
    assert link.recv(1) == b"R"
    assert not os.path.samefile(f"/proc/{peer}/ns/net", "/proc/self/ns/net")
    ip("link", "add", "lab0", "type", "veth", "peer", "name", "echo0", "netns", str(peer))
    ip("addr", "add", "198.18.0.1/30", "dev", "lab0")
    ip("link", "set", "lab0", "up")
    link.send(b"C")
    assert link.recv(1) == b"Y"
    ip("route", "replace", "default", "via", "198.18.0.2", "dev", "lab0")
    # Keep a minimal fixture so the test is repeatable without a vault or a
    # previously built client. --stdin accepts a generated synthetic profile.
    config = json.load(sys.stdin) if "--stdin" in sys.argv else {
        "inbounds": [{"protocol": "tun", "tag": "tun-in", "settings": {
            "name": "ks_tun", "mtu": 1280, "autoOutboundsInterface": "auto",
            "gateway": ["172.28.91.1/30", "fd80:7744::1/126"],
            "autoSystemRoutingTable": ["0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"]},
            "sniffing": {"enabled": True, "routeOnly": True,
                         "destOverride": ["http", "tls", "quic"]}}],
        "outbounds": [{"protocol": "freedom", "tag": "kitsune-udp",
                       "settings": {"userLevel": 61006}}],
        "policy": {"levels": {"61006": {"connIdle": 45}}},
    }
    assert config["policy"]["levels"]["61006"]["connIdle"] == 45
    proc = sp.Popen([root/"linux/dist/xray", "run", "-format", "json", "-c", "stdin:"],
                    stdin=sp.PIPE, stdout=sp.DEVNULL, stderr=sp.DEVNULL)
    try:
        with proc.stdin:
            proc.stdin.write(json.dumps(config).encode())
        time.sleep(2)
        assert proc.poll() is None
        assert b"ks_tun" in sp.check_output(["ip", "route", "get", "203.0.113.9"])
        sockets = []
        for port in (50001, 19132):
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(3)
            s.connect(("203.0.113.9", port))
            sockets.append(s)

        def exchange(seq):
            ports = []
            for n, s in enumerate(sockets):
                data = seq.to_bytes(4, "big") + bytes(92 if n == 0 else 60)
                s.send(data)
                packet = s.recv(1024)
                assert packet[2:] == data
                ports.append(packet[:2])
            return ports

        started = time.monotonic()
        initial = exchange(0)
        print("PASS echo through TUN", flush=True)
        for i in range(1, 2601):
            time.sleep(max(0, started + i * .04 - time.monotonic()))
            assert exchange(i) == initial, "premature UDP remap"
            if i % 650 == 0:
                print("echo pairs", i, "elapsed", round(time.monotonic() - started, 1), flush=True)
        print("PASS active UDP", flush=True)
        time.sleep(98)
        ports = exchange(2601)
        print("PASS resumed UDP, remapped flows", sum(a != b for a,b in zip(initial,ports)), flush=True)
    finally:
        if proc.poll() is None:
            proc.terminate()
        proc.wait(timeout=6)
        assert not Path("/sys/class/net/ks_tun").exists()


parent, child = socket.socketpair()
pid = os.fork()
if pid == 0:
    parent.close()
    with child:
        serve(child)
    sys.exit(0)
child.close()
try:
    parent.settimeout(8)
    run(pid, parent)
finally:
    parent.close()
    os.waitpid(pid, 0)
