"""Isolated DNS data-plane smoke test without the system resolver."""
import json
import os
from pathlib import Path
import socket
import subprocess
import time

if (os.readlink("/proc/self/ns/net") != os.environ.get("KITSUNE_TEST_NETNS")
        or set(os.listdir("/sys/class/net")) != {"lo", "dummy0"}):
    raise SystemExit("use linux/isolate.sh")
root = Path(__file__).resolve().parents[1]
config = {
    "dns": {"servers": ["fakedns"], "queryStrategy": "UseIPv4"},
    "fakedns": {"ipPool": "198.18.0.0/15", "poolSize": 4096},
    "inbounds": [{"protocol": "tun", "tag": "tun-in", "settings": {
        "name": "ks_tun", "mtu": 1280,
        "gateway": ["172.28.91.1/30", "fd80:7744::1/126"],
        "autoSystemRoutingTable": ["0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"],
        "autoOutboundsInterface": "auto"},
        "sniffing": {"enabled": True,"destOverride": ["fakedns"],"routeOnly": False}}],
    "outbounds": [{"protocol":"blackhole","tag":"drop"},
                  {"protocol":"dns","tag":"kitsune-dns","settings":{}}],
    "routing":{"rules":[{"type":"field","inboundTag":["tun-in"],"port":"53",
                         "network":"tcp,udp","outboundTag":"kitsune-dns"}]}}
proc = subprocess.Popen([root/"linux/dist/xray","run","-format","json","-c","stdin:"],
                        stdin=subprocess.PIPE, stdout=subprocess.DEVNULL)
try:
    with proc.stdin:
        proc.stdin.write(json.dumps(config).encode())
    time.sleep(2)
    assert proc.poll() is None
    packet = bytes.fromhex("4b5301000001000000000000") + b"\x04demo\x07invalid\0\0\1\0\1"
    for family,addr in [(socket.AF_INET,"203.0.113.53"),(socket.AF_INET6,"2001:db8::53")]:
        with socket.socket(family,socket.SOCK_DGRAM) as sock:
            sock.settimeout(4)
            sock.sendto(packet,(addr,53))
            reply,source = sock.recvfrom(1024)
            assert source[:2]==(addr,53)
            assert reply[:2]==packet[:2] and reply[2]&128 and reply[3]&15==0
            assert reply[6:8]==b"\x00\x01" and reply[-4]==198 and reply[-3] in (18,19)
            print("FakeDNS UDP",family.name,"OK")
finally:
    if proc.poll() is None:
        proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
        raise
assert not Path("/sys/class/net/ks_tun").exists()

# Local DoH with a fresh, process-scoped CA and no system DNS takeover.
# Keep the server outside TUN on loopback. Only A queries for a fixture name
# are answered. A second request must reuse the Xray DNS cache.
import tempfile

if os.readlink("/proc/self/ns/mnt") != os.environ.get("KITSUNE_TEST_MNTNS"):
    raise SystemExit("use linux/isolate.sh")
# HTTP/2 is required by the Xray DoH client. The event file records only
# successful requests to this temporary loopback endpoint.
server = r"""
const fs = require("node:fs"), http2 = require("node:http2");
const http = http2.createSecureServer({cert:fs.readFileSync("ca.pem"),key:fs.readFileSync("key.pem")});
http.on("stream", (stream,headers) => {
    if(headers[":path"]!="/dns-query" || headers[":method"]!="POST") process.exit(2);
    const parts=[];
    stream.on("data", data=>parts.push(data));
    stream.on("end", ()=>{
        const req=Buffer.concat(parts);
        const q=Buffer.from("0464656d6f07696e76616c69640000010001","hex");
        if(!req.subarray(12,12+q.length).equals(q)) process.exit(3);
        fs.appendFileSync("count","1");
        stream.respond({":status":200,"content-type":"application/dns-message"});
        stream.end(Buffer.concat([req.subarray(0,2),Buffer.from("81800001000100000000","hex"),
            q,Buffer.from("c00c00010001000000780004cb007107","hex")]));
    });
});
http.listen(0,"127.0.0.1",()=>console.log(http.address().port));
"""

def stop(child):
    if child.poll() is None:
        child.terminate()
    try:
        child.wait(timeout=5)
    except subprocess.TimeoutExpired:
        child.kill()
        child.wait()
        raise

with tempfile.TemporaryDirectory(dir="/run") as tmp:
    cert, key = Path(tmp)/"ca.pem", Path(tmp)/"key.pem"
    subprocess.run(["openssl","req","-x509","-newkey","ec","-pkeyopt","ec_paramgen_curve:prime256v1",
                    "-nodes","-days","1","-subj","/CN=lab.invalid","-addext","subjectAltName=IP:127.0.0.1",
                    "-keyout",key,"-out",cert],check=True,stderr=subprocess.DEVNULL)
    http=subprocess.Popen(["/usr/bin/node","-e",server],cwd=tmp,stdout=subprocess.PIPE)
    try:
        port=int(http.stdout.readline())
        del config["fakedns"]
        config["dns"]["servers"] = [f"https://127.0.0.1:{port}/dns-query"]
        config["outbounds"][0] = {"protocol":"freedom","tag":"direct"}
        config["inbounds"][0]["sniffing"] = {"enabled":True,"destOverride":["http","tls","quic"],"routeOnly":True}
        proc=subprocess.Popen([root/"linux/dist/xray","run","-format","json","-c","stdin:"],
            stdin=subprocess.PIPE,stdout=subprocess.DEVNULL,env={**os.environ,"SSL_CERT_FILE":str(cert)})
        try:
            with proc.stdin:
                proc.stdin.write(json.dumps(config).encode())
            time.sleep(2)
            assert proc.poll() is None
            for seq in range(10):
                data=seq.to_bytes(2,"big")+packet[2:]
                with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
                    sock.settimeout(5)
                    sock.sendto(data,("203.0.113.53",53))
                    reply,source = sock.recvfrom(1024)
                    assert source==("203.0.113.53",53) and reply[:2]==data[:2]
                    assert reply[-4:]==socket.inet_aton("203.0.113.7")
            assert (Path(tmp)/"count").read_text()=="1"
            print("DoH HTTP/2 OK, 10 DNS queries, 1 resolver request")
        finally:
            stop(proc)
    finally:
        stop(http)
assert not Path("/sys/class/net/ks_tun").exists()
