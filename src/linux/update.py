"""User-initiated component updates. Validate the staged pair before publishing."""
import hashlib, json, os, re, subprocess, sys, tempfile, zipfile
from pathlib import Path
from urllib.request import urlopen

channel, folder = sys.argv[1:]
root = Path(folder)
repos = {"xray":"XTLS/Xray-core", "geo":"runetfreedom/russia-v2ray-rules-dat"}
def latest(key):
    with urlopen(f"https://api.github.com/repos/{repos[key]}/releases/latest", timeout=20) as r:
        data = json.loads(r.read(4*1024*1024))
    if not re.fullmatch(r"v?[0-9.]+",data["tag_name"]):
        raise ValueError("tag")
    return data

def fetch(release, name, dest, start, weight):
    asset = next(a for a in release["assets"] if a["name"] == name)
    url = f'https://github.com/{repos[channel]}/releases/download/{release["tag_name"]}/{name}'
    if asset["browser_download_url"] != url or not 0 < asset["size"] <= 256*1024*1024:
        raise ValueError("asset")
    h = hashlib.sha256()
    with urlopen(url,timeout=60) as src, dest.open("xb") as out:
        while part := src.read(512*1024):
            out.write(part)
            h.update(part)
            if out.tell() > asset["size"]:
                raise ValueError("overflow")
            print(start+weight*out.tell()//asset["size"],flush=True)
        if out.tell()!=asset["size"] or "sha256:"+h.hexdigest()!=asset["digest"]:
            raise ValueError("digest")

def version():
    return subprocess.check_output([root/"xray","version"],timeout=8,text=True).split()[1]

if channel == "check":
    print(f'Xray {version()} → {latest("xray")["tag_name"]}    ·    Geo {latest("geo")["tag_name"]}')
    sys.exit()
release = latest(channel)
names = ["xray"] if channel=="xray" else ["geoip.dat","geosite.dat"]
with tempfile.TemporaryDirectory(dir=root) as tmp:
    stage = Path(tmp)
    if channel=="xray":
        fetch(release,"Xray-linux-64.zip",stage/"xray.zip",0,100)
        with zipfile.ZipFile(stage/"xray.zip") as z:
            if z.getinfo("xray").file_size > 150*1024*1024:
                raise ValueError("size")
            z.extract("xray",stage)
        (stage/"xray").chmod(0o755)
    else:
        for i,name in enumerate(names):
            fetch(release,name,stage/name,i*50,50)
    for name in ["xray","geoip.dat","geosite.dat"]:
        if name not in names:
            os.link(root/name,stage/name)
    config={"outbounds":[{"tag":"direct","protocol":"freedom"}],"routing":{"rules":[
        {"type":"field","domain":["geosite:openai","geosite:ru-blocked","geosite:discord","geosite:category-ru"],"outboundTag":"direct"},
        {"type":"field","ip":["geoip:telegram","geoip:ru","geoip:private"],"outboundTag":"direct"}]}}
    subprocess.run([stage/"xray","run","-test","-c","stdin:"],input=json.dumps(config).encode(),
        cwd=stage,check=True,timeout=30,stdout=subprocess.DEVNULL,env={"PATH":"/usr/bin","XRAY_LOCATION_ASSET":str(stage)})
    if channel == "xray":
        # Match the shapes emitted by import.rs, including pre-flat profiles.
        # A core that only accepts flat settings must not replace this one.
        probes = [{"protocol":"trojan","settings":{"servers":[
            {"address":"demo.invalid","port":443,"password":"test"}]},
            "streamSettings":{"security":"tls","tlsSettings":{"serverName":"demo.invalid"}}}]
        for proto in ("vless", "vmess"):
            user = {"id":"12345678-1234-4234-8234-123456789abc"}
            if proto == "vless":
                user["encryption"] = "none"
            probes.append({"protocol":proto,"settings":{"vnext":[
                {"address":"demo.invalid","port":443,"users":[user]}]}})
        check = subprocess.run([stage/"xray","run","-test","-format","json","-c","stdin:"],
            input=json.dumps({"outbounds":probes}).encode(), cwd=stage,timeout=30,
            stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
            env={"PATH":"/usr/bin","XRAY_LOCATION_ASSET":str(stage)})
        if check.returncode:
            sys.exit(42)
    for name in names:
        os.link(root/name,stage/(name+".old"))
    try:
        for name in names:
            os.replace(stage/name,root/name)
    except BaseException:
        for name in names:
            os.replace(stage/(name+".old"),root/name)
        raise
print(f'{channel} · {release["tag_name"]}')
