"""Private Weston and D-Bus. Exercise the normal binary via its tray."""
import json
import os
from pathlib import Path
import sqlite3
import shutil
import socket
import ssl
import atexit
import signal
import subprocess as sp
import sys
import time
from gi.repository import Gio, GLib

home = Path.home()
if not (home.parent == Path("/run") and home.name.startswith("kitsune.")
        and os.path.samefile(home/"polkit", "/usr/bin/pkexec")
        and os.path.samefile(home/"vault", "/usr/bin/secret-tool")
        and set(os.listdir("/sys/class/net")) == {"lo","dummy0"}):
    sys.exit("use linux/isolate.sh linux/test-desktop.sh")
# A sleeping Python interpreter with synthetic argv, no real packet handler.
root = home/"zapret-linux"
lists = root/"zapret-latest/lists"
lists.mkdir(parents=True)
(lists/"list-google.txt").write_text("youtube.com\ncloudfront.net\n")
shutil.copy("/usr/bin/python3",root/"nfqws")
standin=sp.Popen([root/"nfqws","-I","-c","import time;time.sleep(390)",
                  "--filter-tcp=443","--hostlist=lists/list-google.txt"])
@atexit.register
def cleanup():
    standin.terminate()
    standin.wait(timeout=4)

for addr in ("192.0.2.2","192.0.2.3"):
    sp.run(["ip","neigh","replace",addr,"lladdr","02:00:00:00:00:02",
            "dev","dummy0","nud","permanent"],check=True)

def tls_routes(cases=None):
    # Send a genuine ClientHello. Only check the outer destination, not
    # DNS or a remote response. All addresses are isolated RFC 5737 fixtures.
    with socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(3)) as capture:
        capture.bind(("dummy0",0))
        capture.settimeout(.2)
        for i,(host,direct) in enumerate(cases or [("www.youtube.com",True),("gosuslugi.ru",True),
                ("cdn.discordapp.com",True),("example.cloudfront.net",False),
                ("media.discordapp.net", True), ("gateway.discord.gg",True), ("api.openai.com",False),
                ("ws.chatgpt.com",False), ("codex.openai.com",False), ("claude.ai",False),
                ("gemini.google.com",False),("www.twitch.tv",False), ("api.minecraftservices.com",False),
                ("vk.com",True), ("xn--e1afmkfd.xn--p1ai", True), ("example.su",True),
                ("www.ozon.ru",True),("www.wildberries.ru",True),("www.avito.ru",True),
                ("sberbank.ru",True),("tbank.ru",True),("vtb.ru",True),("mail.ru",True)]):
            addr=f"203.0.113.{100+i}"
            out=ssl.MemoryBIO()
            ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            tls=ctx.wrap_bio(ssl.MemoryBIO(),out,server_hostname=host)
            try:
                tls.do_handshake()
            except ssl.SSLWantReadError:
                pass
            with socket.create_connection((addr,443), timeout=4) as sock:
                sock.sendall(out.read())
                end=time.monotonic()+3
                while time.monotonic()<end:
                    try:
                        frame=capture.recv(2048)
                    except TimeoutError:
                        continue
                    if frame[12:14]!=b"\x08\x00" or frame[23]!=6 or frame[36:38]!=b"\x01\xbb":
                        continue
                    dst=socket.inet_ntoa(frame[30:34])
                    if dst==addr or dst=="192.0.2.3":
                        assert (dst==addr)==direct, host
                        break
                else:
                    raise RuntimeError(host)
            print("TLS route OK",host)

def transfer():
    # A local SOCKS5 fixture terminates the connection itself. It never dials
    # the requested host. Receiving an exact IP here exercises routeOnly on
    # proxied traffic as well as a real TLS handshake and bidirectional bytes.
    from concurrent.futures import ThreadPoolExecutor
    hosts = ["chatgpt.com", "ws.chatgpt.com", "api.openai.com", "codex.openai.com",
             "files.oaiusercontent.com", "cdn.oaistatic.com", "api.anthropic.com",
             "generativelanguage.googleapis.com", "aistudio.google.com", "gateway.discord.gg"]
    cert, key = home/"test.crt", home/"test.key"
    sp.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-nodes", "-days", "1", "-subj", "/CN=lab.invalid", "-addext",
            "subjectAltName="+",".join("DNS:"+s for s in hosts), "-keyout", key, "-out", cert],
           check=True, stderr=sp.DEVNULL)
    server=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(cert,key)
    client=ssl.create_default_context(cafile=str(cert))
    upload=b"fixture"*8192
    response=b"data: start\n\n"+b"data: " + b"synthetic"*8192 + b"\n\ndata: [DONE]\n\n"
    def take(sock,n):
        data=bytearray()
        while len(data)<n:
            part=sock.recv(n-len(data))
            assert part
            data.extend(part)
        return data
    # Minimal WebSocket upgrade and Ping/Pong for the two synthetic gateways.
    # These use the explicitly saved VPN route for Discord on launch 2.
    def websocket(sock,host,serving):
        request=(f"GET /gateway HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\n"
                 "Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\n"
                 "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n").encode()
        upgrade=(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                 b"Connection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n")
        if serving:
            assert take(sock,len(request))==request
            sock.sendall(upgrade)
        else:
            sock.sendall(request)
            assert take(sock,len(upgrade))==upgrade
        frames = [(9,10,b"test"),(1,1,b"hello")] * 32 + [(8,8,b"\x03\xe8")]
        for opcode,reply,payload in frames:
            if serving:
                assert take(sock,2)==bytes([128+opcode,128+len(payload)])
                mask=take(sock,4)
                data=take(sock,len(payload))
                assert bytes(x^mask[n%4] for n,x in enumerate(data))==payload
                sock.sendall(bytes([128+reply,len(payload)])+payload)
            else:
                mask=os.urandom(4)
                data=bytes(x^mask[n%4] for n,x in enumerate(payload))
                sock.sendall(bytes([128+opcode,128+len(payload)])+mask+data)
                assert take(sock,2+len(payload))==bytes([128+reply,len(payload)])+payload
    def serve(listener,dest,host,ws):
        with listener.accept()[0] as raw:
            raw.settimeout(6)
            assert take(raw,1)==b"\x05"
            assert 0 in take(raw,take(raw,1)[0])
            raw.sendall(b"\x05\0")
            assert take(raw,4)==b"\x05\x01\0\x01"
            assert take(raw,4)==socket.inet_aton(dest) and take(raw,2)==b"\x01\xbb"
            raw.sendall(b"\x05\0\0\x01\x7f\0\0\x01\x01\xbb")
            with server.wrap_socket(raw,server_side=True) as tls:
                if ws:
                    return websocket(tls,host,True)
                assert take(tls,len(upload))==upload
                tls.sendall(response[:13])
                time.sleep(.04)
                for offset in range(13, len(response), 4096):
                    tls.sendall(response[offset:offset+4096])
                    time.sleep(.01)
                assert take(tls,2)==b"ok"
    with socket.create_server(("127.0.0.1",18443)) as listener, ThreadPoolExecutor(1) as pool:
        listener.settimeout(6)
        for i,host in enumerate(hosts+["ws.chatgpt.com","gateway.discord.gg"]*2):
            dest=f"203.0.113.{150+i}"
            ws=i>=len(hosts)
            work=pool.submit(serve,listener,dest,host,ws)
            with socket.create_connection((dest,443), timeout=7) as raw:
                with client.wrap_socket(raw,server_hostname=host) as tls:
                    if ws:
                        websocket(tls,host,False)
                    else:
                        tls.sendall(upload)
                        assert take(tls,len(response))==response
                        tls.sendall(b"ok")
            work.result(timeout=7)
            if ws:
                print("SOCKS WSS upgrade, ping, text and close OK",host)
            else:
                print("SOCKS TLS transfer OK",host,len(upload),len(response))

exe = sys.argv[1]
tun = Path("/sys/class/net/ks_tun")
source = home/".local/share/incy/incy.db"
source.parent.mkdir(parents=True)
prefs = home/".config/incy"
prefs.mkdir(parents=True)
(prefs/"preferences.json").write_text('{"selectedServerId":1}')
config = json.dumps({"outbounds":[{"protocol":"trojan","tag":"vpn","streamSettings":{"security":"tls","tlsSettings":{"serverName":"demo.invalid"}},"settings":{
    "servers":[{"address":"192.0.2.3","port":443,"password":"test"}]}}]})
db = sqlite3.connect(source)
db.executescript("""CREATE TABLE subscriptions(orderIndex INTEGER,id INTEGER,profileName TEXT);
INSERT INTO subscriptions VALUES(1,1,'Lab');
CREATE TABLE servers(orderIndex INTEGER,id INTEGER,subscriptionId INTEGER,
name TEXT,favorite INTEGER,fullConfigJson TEXT);""")
db.executemany("INSERT INTO servers VALUES(?,?,1,?,?,?)",
               [(i,i,"Demo"+str(i),int(i==2),config) for i in range(1,181)])
db.execute("UPDATE servers SET fullConfigJson=? WHERE id=3",(json.dumps({
    "outbounds":[{"protocol":"socks","tag":"vpn","settings":{
        "servers":[{"address":"127.0.0.1","port":18443}]}}]}),))
db.commit()
db.close()
before = source.read_bytes()
bus = Gio.bus_get_sync(Gio.BusType.SESSION,None)
watcher = "org.kde.StatusNotifierWatcher"
menu = "com.canonical.dbusmenu"
address = None
def register(bus,sender,path,iface,method,args,reply):
    global address
    assert args.unpack() == ("/StatusNotifierItem",)
    address = sender
    reply.return_value(None)
info = Gio.DBusNodeInfo.new_for_xml(f"""<node><interface name="{watcher}">
<method name="RegisterStatusNotifierItem"><arg type="s" direction="in"/></method>
</interface></node>""")
bus.register_object("/StatusNotifierWatcher",info.interfaces[0],register,None,None)
def call(dest,path,iface,method,args):
    return bus.call_sync(dest,path,iface,method,args,None,Gio.DBusCallFlags.NONE,4000,None).unpack()
def name(on):
    return call("org.freedesktop.DBus","/org/freedesktop/DBus","org.freedesktop.DBus",
                "RequestName" if on else "ReleaseName",
                GLib.Variant("(su)",(watcher,0)) if on else GLib.Variant("(s)",(watcher,)))
def layout():
    if not address:
        return {}
    _,tree=call(address,"/Menu",menu,"GetLayout",GLib.Variant("(iias)",(0,-1,[])))
    def walk(row):
        yield row[1].get("label",""),row[0]
        for child in row[2]:
            yield from walk(child)
    return dict(walk(tree))
def until(check,label):
    end=time.monotonic()+18
    while time.monotonic()<end:
        GLib.MainContext.default().iteration(False)
        assert app.poll() is None, ("client exited",app.returncode)
        if check():
            return
        time.sleep(.12)
    raise RuntimeError(label)
def click(label):
    until(lambda:label in layout(),label)
    row=layout()[label]
    call(address,"/Menu",menu,"Event",GLib.Variant("(isvu)",(row,"clicked",GLib.Variant("i",0),0)))
    time.sleep(.25)
def children():
    return [int(x) for x in Path(f"/proc/{app.pid}/task/{app.pid}/children").read_text().split()]
def measure(stage):
    pids=[app.pid]+children()
    if tun.exists():
        pids+=list({int(x) for path in Path(f"/proc/{app.pid}/task").glob("*/children")
                    for x in path.read_text().split()}-set(pids))
    for pid in pids:
        path=Path(f"/proc/{pid}")
        stats=(path/"smaps_rollup").read_text().splitlines()
        mem=[int(s.split()[1]) for s in stats if s.startswith(("Rss:","Pss:"))]
        ticks=sum(map(int,(path/"stat").read_text().split()[13:15]))
        print(stage,pid,(path/"comm").read_text().strip(),"RSS PSS KiB",*mem,"ticks",ticks)
name(True)
# Optional upgrade rehearsal in the private HOME. The running process must
# keep its old inode and remain responsive through replacement and rollback.
if os.getenv("PREVIOUS"):
    import hashlib
    bundle=Path(exe).parent
    dest=home/".local/opt/kitsune"
    dest.mkdir(parents=True)
    for f in ("xray","geoip.dat","geosite.dat","mark.svg"):
        (dest/f).symlink_to(bundle/f)
    old=dest/"KITSUNE"
    shutil.copy(os.environ["PREVIOUS"], old)
    def digest(path):
        with open(path,"rb") as f:
            return hashlib.file_digest(f,"sha256").digest()
    prior=digest(old)
    app=sp.Popen([old])
    try:
        until(lambda:"✓ Demo1" in layout(),"old launch")
        running=Path(f"/proc/{app.pid}/exe")
        assert running.samefile(old)
        sp.run([bundle/"update-client.sh"],check=True,timeout=30)
        backup,=[f for f in dest.glob("KITSUNE.before-*") if f.suffix!=".sha256"]
        assert running.stat().st_ino!=old.stat().st_ino
        assert digest(backup)==prior==digest(running) and digest(old)==digest(exe)
        click("Скрыть окно")
        click("Открыть KITSUNE")
        sp.run([bundle/"update-client.sh","--rollback",backup.name],check=True,timeout=30)
        assert digest(old)==prior and app.poll() is None
        sp.run([bundle/"update-client.sh"],check=True,timeout=30)
        assert digest(old)==digest(exe) and digest(running)==prior
        click("Выход")
        assert app.wait(timeout=10)==0
        print("PASS update and rollback while previous client alive")
    finally:
        if app.poll() is None:
            app.kill()
            app.wait()
    address=None
sp.run([exe,"--check"],check=True,timeout=30)
for run in range(2):
    address=None
    app=sp.Popen([exe])
    try:
        until(lambda:("✓ Demo1" if run==0 else "✓ Demo2") in layout(),"selection")
        assert "Избранное" in layout()
        props=call(address,"/StatusNotifierItem","org.freedesktop.DBus.Properties","GetAll",
                   GLib.Variant("(s)",("org.kde.StatusNotifierItem",)))[0]
        assert props["Id"]=="kitsune" and props["Menu"]=="/Menu" and Path(props["IconName"]).is_file()
        assert ("✓ Напрямую · Zapret" if run==0 else "✓ Через VPN") in layout()
        assert len([k for k in layout() if k.startswith(("Demo","✓ Demo"))])==181
        sp.run([exe],check=True,timeout=5)
        if run==0:
            # A conflicting adapter must prevent even the authorization attempt.
            sp.run(["ip","link","add","tun_incy","type","dummy"],check=True)
            click("Подключить")
            time.sleep(1)
            assert not tun.exists() and not (home/"polkit-called").exists()
            sp.run(["ip","link","del","tun_incy"],check=True)
            click("✓ Default")
            until(lambda:"Demo2" in layout(),"profile saved")
            click("Demo2")
            until(lambda:"✓ Demo2" in layout(),"selection change")
            time.sleep(1)
            measure("open")
            click("Скрыть окно")
            time.sleep(1)
            measure("hidden")
            time.sleep(5)
            measure("hidden+5")
            call(address,"/StatusNotifierItem","org.kde.StatusNotifierItem","Activate",GLib.Variant("(ii)",(0,0)))
            time.sleep(1)
            measure("restored")
            click("Скрыть окно")
            name(False)
            address=None
            time.sleep(1)
            measure("watcher-lost")
            name(True)
            until(lambda:address,"registration after watcher restart")
            click("Правила провайдера")
            until(lambda:"✓ Правила провайдера" in layout(),"provider policy")
            click("Напрямую · Zapret")
            until(lambda:"✓ Напрямую · Zapret" in layout(),"direct policy")
            (home/"deny").touch()
            click("Подключить")
            until(lambda:(home/"polkit-called").exists(),"Polkit denied")
            until(lambda:"Подключить" in layout(),"recover after denial")
            assert not tun.exists()
            (home/"deny").unlink()
            (home/"polkit-called").unlink()
            (home/"hold").touch()
            click("Подключить")
            until(lambda:(home/"polkit-called").exists(),"Polkit prompt")
            click("Остановить")
            until(lambda:"Подключить" in layout(),"cancel")
            assert not tun.exists()
            (home/"hold").unlink()
            for i in range(21):
                if i==4:
                    (lists/"list-google.txt").write_text("twitch.tv\nchatgpt.com\n")
                    click("Через VPN")
                    until(lambda:"✓ Через VPN" in layout(),"vpn policy")
                click("Подключить")
                until(lambda:tun.exists() and "Отключить" in layout(),"connect")
                for ip in ["203.0.113.1","2001:db8:2::1"]:
                    assert b"ks_tun" in sp.check_output(["ip","route","get",ip])
                measure(f"connected-{i+1}")
                if i==0:
                    # Only the test client's own child, in this network namespace.
                    pids=[int(x) for path in Path(f"/proc/{app.pid}/task").glob("*/children")
                          for x in path.read_text().split()]
                    engines=[pid for pid in pids if Path(f"/proc/{pid}/comm").read_text().strip()=="xray"]
                    assert len(engines)==1
                    pid=engines[0]
                    fd=os.pidfd_open(pid)
                    try:
                        assert os.path.samefile(f"/proc/{pid}/ns/net","/proc/self/ns/net")
                        assert os.path.samefile(f"/proc/{pid}/exe",os.environ["TEST_XRAY"])
                        signal.pidfd_send_signal(fd,signal.SIGKILL)
                    finally:
                        os.close(fd)
                else:
                    if i==3:
                        tls_routes()
                        sp.run([sys.executable,"-I",Path(__file__).with_name("xray-stats.py"),
                                "--client",exe,"--samples","1","--interval","2"],check=True,timeout=10)
                    if i==4:
                        tls_routes([("cdn.discordapp.com",False),("youtube.com",False),
                                    ("www.twitch.tv",True),("chatgpt.com",False)])
                    if i==1:
                        # Simulate one missing half of the TUN in our netns only.
                        sp.run(["ip","route","del","128.0.0.0/1","dev","ks_tun"],check=True)
                        until(lambda:"Остановить" in layout(),"lost route")
                        sp.run(["ip","route","add","128.0.0.0/1","dev","ks_tun","metric","1"],check=True)
                        until(lambda:"Отключить" in layout(),"route recovery")
                    click("Отключить")
                until(lambda:not tun.exists() and "Подключить" in layout(),"stop")
                assert not any(Path(f"/proc/{pid}/comm").read_text().strip()=="xray"
                               for file in Path(f"/proc/{app.pid}/task").glob("*/children")
                               for pid in file.read_text().split())
                time.sleep(.25)
                task=Path(f"/proc/{app.pid}")
                fd=len(list((task/"fd").iterdir()))
                threads=len(list((task/"task").iterdir()))
                rss=int((task/"statm").read_text().split()[1])*os.sysconf("SC_PAGE_SIZE")//1024
                print("stopped",i+1,fd,threads,rss)
                assert fd<256 and threads<64 and rss<131072
                if i==4:
                    baseline=fd,threads,rss
                if i>4:
                    assert fd<=baseline[0]+6 and threads<=baseline[1]+3 and rss<=baseline[2]+16384
        if run==1:
            # One final start using only the persisted server and Discord policy.
            click("Подключить")
            until(lambda:tun.exists() and "Отключить" in layout(),"restart connect")
            tls_routes([("media.discordapp.net",False),("www.twitch.tv",True)])
            click("Отключить")
            until(lambda:not tun.exists() and "Подключить" in layout(),"restart stop")
            click("Demo3")
            until(lambda:"✓ Demo3" in layout(),"local fixture")
            click("Подключить")
            until(lambda:tun.exists() and "Отключить" in layout(),"transfer connect")
            # Exercise mixed traffic during TLS, SSE and repeated WS upgrades.
            from concurrent.futures import ThreadPoolExecutor
            def background():
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as game:
                    for n in range(160):
                        game.sendto(b"g"*64, ("192.168.10.13",19132))
                        if n%40==0:
                            with socket.create_connection(("203.0.113.230",80),timeout=2) as stream:
                                stream.sendall(b"GET / HTTP/1.1\r\nHost: example.ru\r\n\r\n")
                        time.sleep(.025)
            with ThreadPoolExecutor(1) as pool:
                work=pool.submit(background)
                transfer()
                work.result(timeout=10)
            click("Отключить")
            until(lambda:not tun.exists() and "Подключить" in layout(),"transfer stop")
        click("Выход")
        assert app.wait(timeout=10)==0
        assert not tun.exists() and source.read_bytes()==before
        print("PASS launch",run+1)
    finally:
        if app.poll() is None:
            app.kill()
            app.wait()

# Become the reaper of our own synthetic grandchildren on simulated crash.
# Only the pidfd of an identified child or the Popen object itself can be signaled.
import ctypes
assert ctypes.CDLL(None).prctl(36,1,0,0,0)==0  # PR_SET_CHILD_SUBREAPER

def own_child(binary):
    pids=[int(x) for path in Path(f"/proc/{app.pid}/task").glob("*/children")
          for x in path.read_text().split()]
    # A crashed helper may already be a zombie with no /proc/PID/exe.
    matches=[]
    for n in pids:
        try:
            if Path(f"/proc/{n}/exe").samefile(binary):
                matches.append(n)
        except FileNotFoundError:
            continue
    pid,=matches
    assert os.path.samefile(f"/proc/{pid}/ns/net","/proc/self/ns/net")
    return pid

def reap(pid):
    end=time.monotonic()+8
    while time.monotonic()<end:
        if os.waitpid(pid,os.WNOHANG)[0]==pid:
            return
        time.sleep(.1)
    raise RuntimeError("child did not exit after loss of parent")

for failure in ("tray", "client", "relaunch"):
    address=None
    app=sp.Popen([exe])
    try:
        until(lambda:"✓ Demo3" in layout(),"persisted selection")
        if failure=="relaunch":
            click("Выход")
            assert app.wait(timeout=10)==0
        else:
            click("Подключить")
            until(lambda:tun.exists() and "Отключить" in layout(),"crash test session")
            engine=own_child(os.environ["TEST_XRAY"])
            helper=own_child(exe)
            if failure=="tray":
                click("Скрыть окно")
                fd=os.pidfd_open(helper)
                try:
                    assert own_child(exe)==helper
                    signal.pidfd_send_signal(fd,signal.SIGKILL)
                finally:
                    os.close(fd)
                until(lambda:not Path(f"/proc/{helper}").exists(),"reap failed tray before client exit")
                assert tun.exists() and own_child(os.environ["TEST_XRAY"])==engine
                assert app.poll() is None
            app.kill()
            assert app.wait(timeout=6)==-signal.SIGKILL
            reap(engine)
            if failure!="tray":
                reap(helper)
        assert not tun.exists() and source.read_bytes()==before
        print("PASS crash recovery",failure)
    finally:
        if app.poll() is None:
            app.kill()
            app.wait()
