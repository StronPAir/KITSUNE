"""Called by isolated_discord_processes with a synthetic Xray config on stdin."""
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parent.parent
if (os.readlink("/proc/self/ns/net") != os.environ.get("KITSUNE_TEST_NETNS")
        or set(os.listdir("/sys/class/net")) != {"lo", "dummy0"}):
    sys.exit("linux/isolate.sh required")


def ip(*args):
    subprocess.run(["/usr/bin/ip", *args], check=True)


def observe(capture, folder, name, port):
    # Keep sockets alive long enough for Xray to identify the owner.
    exe = folder / name
    shutil.copy("/usr/bin/python3", exe)
    subprocess.run([exe, "-I", "-c", """
import socket, sys, time
sockets = []
for family, addr in [(socket.AF_INET,"203.0.113.8"), (socket.AF_INET6,"2001:db8:2::8")]:
    for kind in [socket.SOCK_DGRAM, socket.SOCK_STREAM]:
        s = socket.socket(family, kind)
        sockets.append(s)
        s.settimeout(.3)
        try:
            s.connect((addr, int(sys.argv[1])))
            s.send(b"synthetic-voice")
        except OSError:
            pass
time.sleep(1.5)
""", str(port)], check=True, timeout=8)
    exe.unlink()
    found = set()
    while True:
        try:
            frame = capture.recv(2048)
        except TimeoutError:
            break
        # Synthetic Ethernet frames have no VLAN or IPv6 extension headers.
        if frame[12:14] == b"\x08\x00":
            version, protocol, offset = 4, frame[23], 14 + (frame[14] & 15) * 4
        elif frame[12:14] == b"\x86\xdd":
            version, protocol, offset = 6, frame[20], 54
        else:
            continue
        if int.from_bytes(frame[offset+2:offset+4], "big") == port:
            found.add((version, protocol))
    return found


def check_tls(capture):
    # An unresolvable synthetic CDN IP must survive SNI sniffing. The remote
    # side never sends a reply. Only the outgoing SYN on dummy0 is observed.
    import ssl
    for i, host in enumerate(["cdn.discordapp.com", "media.discordapp.net",
                              "discord.com", "gateway.discord.gg",
                              "discord.com.example.org"]):
        addr = f"203.0.113.{80+i}"
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        out = ssl.MemoryBIO()
        tls = context.wrap_bio(ssl.MemoryBIO(), out, server_hostname=host)
        try:
            tls.do_handshake()
        except ssl.SSLWantReadError:
            pass
        with socket.create_connection((addr,443), timeout=3) as sock:
            sock.sendall(out.read())
            end = time.monotonic() + 1.5
            seen = False
            while time.monotonic() < end:
                try:
                    frame = capture.recv(2048)
                except TimeoutError:
                    continue
                if (frame[12:14] == b"\x08\x00" and frame[23] == 6
                        and frame[30:34] == socket.inet_aton(addr)
                        and frame[36:38] == b"\x01\xbb"):
                    seen = True
                    break
            assert seen == (i < 4), (host,seen)


def cold_start(capture):
    import ssl
    from contextlib import ExitStack
    hosts = ["cdn.discordapp.com", "media.discordapp.net", "gateway.discord.gg",
             "discord.com", "images-ext-1.discordapp.net", "cdn.discordapp.com"] * 3
    with ExitStack() as stack:
        pending = set()
        for i, host in enumerate(hosts):
            addr = f"203.0.113.{150+i}"
            out = ssl.MemoryBIO()
            tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).wrap_bio(
                ssl.MemoryBIO(), out, server_hostname=host)
            try:
                tls.do_handshake()
            except ssl.SSLWantReadError:
                pass
            sock = stack.enter_context(socket.create_connection((addr,443), timeout=3))
            sock.sendall(out.read())
            pending.add(socket.inet_aton(addr))
        deadline = time.monotonic() + 4
        while pending and time.monotonic() < deadline:
            try:
                frame = capture.recv(2048)
            except TimeoutError:
                continue
            if (frame[12:14] == b"\x08\x00" and frame[23] == 6 and
                    frame[36:38] == b"\x01\xbb" and frame[47] & 2):
                pending.discard(frame[30:34])
        assert not pending, len(pending)
        print("PASS concurrent CDN SYN", len(hosts))


def run(folder):
    config = json.load(sys.stdin)
    config["log"] = {"access": str(folder / "access.log"), "loglevel": "warning"}
    proc = subprocess.Popen([ROOT / "linux/dist/xray", "run", "-format", "json", "-c", "stdin:"],
                            stdin=subprocess.PIPE)
    try:
        with proc.stdin:
            proc.stdin.write(json.dumps(config).encode())
        time.sleep(2)
        assert Path("/sys/class/net/ks_tun").exists()
        with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)) as capture:
            capture.bind(("dummy0", 0))
            capture.settimeout(.2)
            check_tls(capture)
            cold_start(capture)
            direct = ["Discord", "vesktop", "equibop", "DiscordPTB", "DiscordCanary"]
            control = ["control", "electron", "firefox", "chrome", "java", "FreeSMLauncher", "steam"]
            for i, name in enumerate(direct + control):
                flows = observe(capture, folder, name, 50000+i)
                expected = set() if name in control else {(4,6), (4,17), (6,6), (6,17)}
                assert flows == expected, (name, flows)
    finally:
        if proc.poll() is None:
            proc.terminate()
        try:
            proc.wait(timeout=6)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            raise
    assert not Path("/sys/class/net/ks_tun").exists()
    log = (folder / "access.log").read_text()
    for port in range(50000 + len(direct), 50000 + len(direct) + len(control)):
        assert log.count(f":{port} [tun-in -> vpn]") == 4


# Non-routable documentation addresses. No listener or peer outside dummy0.
ip("neigh", "replace", "192.0.2.2", "lladdr", "02:00:00:00:00:02", "dev", "dummy0", "nud", "permanent")
ip("-6", "addr", "add", "2001:db8:1::1/64", "dev", "dummy0", "nodad")
try:
    ip("-6", "route", "add", "default", "via", "2001:db8:1::2")
    ip("-6", "neigh", "replace", "2001:db8:1::2", "lladdr", "02:00:00:00:00:02", "dev", "dummy0", "nud", "permanent")
    with tempfile.TemporaryDirectory(dir=ROOT / "target") as folder:
        run(Path(folder))
finally:
    ip("-6", "route", "del", "default", "via", "2001:db8:1::2")
    ip("-6", "addr", "del", "2001:db8:1::1/64", "dev", "dummy0")
    ip("neigh", "del", "192.0.2.2", "dev", "dummy0")
