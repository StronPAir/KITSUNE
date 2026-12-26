"""Small bounded synthetic load. Run via linux/isolate.sh only."""
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess as sp
import sys
import time

if (os.readlink("/proc/self/ns/net") != os.getenv("KITSUNE_TEST_NETNS")
        or os.readlink("/proc/self/ns/mnt") != os.getenv("KITSUNE_TEST_MNTNS")
        or set(os.listdir("/sys/class/net")) != {"lo", "dummy0"}):
    sys.exit("use linux/isolate.sh")
root = Path(__file__).resolve().parents[1]
tun = Path("/sys/class/net/ks_tun")
# The only physical default is IPv4. There is no reply from the gateway.
sp.run(["ip", "neigh", "replace", "192.0.2.2", "lladdr", "02:00:00:00:00:02",
        "dev", "dummy0", "nud", "permanent"], check=True)
config = json.load(sys.stdin) if "--stdin" in sys.argv else {
    "inbounds": [{"protocol": "tun", "tag": "tun-in", "settings": {
        "name": "ks_tun", "mtu": 1280,
        "gateway": ["172.28.91.1/30", "fd80:7744::1/126"],
        "autoSystemRoutingTable": ["0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"],
        "autoOutboundsInterface": "auto"},
        "sniffing": {"enabled": True, "destOverride": ["http","tls","quic"], "routeOnly": True}}],
    "outbounds": [{"protocol":"freedom","tag":"direct"}],
    "log": {"loglevel":"none"}}
# Repeat the identical rules with just the UDP inactivity policy removed.
# This is a measurement control, not a regression pass.
if "--control" in sys.argv:
    assert "--stdin" in sys.argv and config.pop("policy")=={"levels":{"61006":{"connIdle":45}}}
engine = Path(sys.argv[sys.argv.index("--core")+1]).resolve(strict=True) if "--core" in sys.argv else root/"linux/dist/xray"
proc = sp.Popen([engine,"run","-format","json","-c","stdin:"],
                stdin=sp.PIPE, stdout=sp.DEVNULL, stderr=sp.DEVNULL)
task = Path("/proc")/str(proc.pid)
start = time.monotonic()
last = None

def sample(label):
    global last
    assert proc.poll() is None and tun.exists()
    stat = (task/"stat").read_text().split()
    rss, pss = [int(s.split()[1]) for s in (task/"smaps_rollup").read_text().splitlines()
                if s.startswith(("Rss:", "Pss:"))]
    user, kernel = map(int, stat[13:15])
    ticks = user + kernel
    now = time.monotonic()
    cpu = 0 if last is None else round((ticks-last[1])*100/os.sysconf("SC_CLK_TCK")/(now-last[0]), 2)
    last = (now, ticks)
    owned = set()
    fds = list((task/"fd").iterdir())
    for f in fds:
        try:
            owned.add(os.readlink(f))
        except FileNotFoundError:
            pass
    fields = {}
    for proto in ["tcp","tcp6","udp","udp6"]:
        fields[proto] = sum("socket:["+s.split()[9]+"]" in owned for s in
                            (task/"net"/proto).read_text().splitlines()[1:])
    for dev in ["ks_tun", "dummy0"]:
        for metric in ("tx_packets", "tx_bytes", "rx_packets", "rx_bytes"):
            fields[dev+"_"+metric] = int((tun.parent/dev/"statistics"/metric).read_text())
    print(json.dumps(dict(stage=label, sec=round(now-start,2), cpu=cpu, rss=rss, pss=pss,
                          fd=len(fds), user_ticks=user, kernel_ticks=kernel, threads=int(stat[19]), **fields)),flush=True)
    if cpu>175 or len(fds)>512 or fields["ks_tun_tx_packets"]>6000 or rss>160000:
        raise RuntimeError("amplification or load limit")
    return fields

def udp(addr, port, payload):
    with socket.socket(socket.AF_INET6 if ":" in addr else socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.sendto(payload, (addr,port))

try:
    with proc.stdin:
        proc.stdin.write(json.dumps(config).encode())
    time.sleep(1)
    sample("idle")
    udp("2001:db8:2::9", 50000, b"voice")
    time.sleep(.25)
    sample("v6")
    dns = bytes.fromhex("4b5301000001000000000000") + b"\x04demo\x07invalid\0\0\1\0\1"
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as voice, socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as game:
        for i in range(400):
            voice.sendto(b"v"*96,("203.0.113.9",50001))
            game.sendto(b"g"*64,("203.0.113.10",19132))
            if i%4==0:
                udp("203.0.113.11",443,b"unreachable")
                udp("2001:db8:2::9",50000,b"voice")
            if i%10==0:
                udp("203.0.113.53",53,dns)
            if i%40==0:
                out=ssl.MemoryBIO()
                tls=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).wrap_bio(ssl.MemoryBIO(),out,
                                              server_hostname="cdn.discordapp.com")
                try:
                    tls.do_handshake()
                except ssl.SSLWantReadError:
                    pass
                for port,payload in [(80,b"GET / HTTP/1.1\r\nHost: example.ru\r\n\r\n"),(443,out.read())]:
                    with socket.create_connection(("203.0.113.12",port),timeout=2) as s:
                        s.sendall(payload)
            time.sleep(.025)
            if i%100==99:
                sample("traffic")
    if "--short" in sys.argv:
        assert "--stdin" in sys.argv and sample("end")["dummy0_tx_packets"]>800
        sys.exit(0)
    for t in (2, 15, 35, 65, 125, 185, 315, 625):
        time.sleep(t-(0 if t==2 else prev))
        prev=t
        values=sample("idle+"+str(t))
        if "--control" in sys.argv and t==125:
            assert values["dummy0_tx_packets"]>800
            sys.exit(0)
        if "--stdin" in sys.argv and t==125:
            assert values["udp"]+values["udp6"]==0 and values["dummy0_tx_packets"]>800
        if not any(values[k] for k in ("udp","udp6","tcp","tcp6")):
            break
    assert not any(values[k] for k in ("udp","udp6","tcp","tcp6"))
finally:
    if proc.poll() is None:
        proc.terminate()
    try:
        proc.wait(timeout=5)
    except sp.TimeoutExpired:
        proc.kill()
        proc.wait()
        raise
assert not tun.exists()
