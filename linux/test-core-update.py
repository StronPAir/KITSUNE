"""Offline rehearsal with a real release ZIP and a private copy of the core."""
import hashlib
import io
import json
import os
from pathlib import Path
import runpy
import shutil
import sys
from unittest.mock import patch

home = Path.home()
if (os.readlink("/proc/self/ns/net") != os.getenv("KITSUNE_TEST_NETNS")
        or os.readlink("/proc/self/ns/mnt") != os.getenv("KITSUNE_TEST_MNTNS")
        or home.parent != Path("/run") or set(os.listdir("/sys/class/net")) != {"lo","dummy0"}):
    sys.exit("use linux/isolate.sh with private HOME")
archive, tag, digest, expected = sys.argv[1:]
data = Path(archive).read_bytes()
assert hashlib.sha256(data).hexdigest() == digest
root = home/"test-update"
root.mkdir()
for name in ("xray","geoip.dat","geosite.dat"):
    shutil.copyfile(Path("linux/dist")/name, root/name)
(root/"xray").chmod(0o755)
base = "https://github.com/XTLS/Xray-core/releases/download/"
url = base+tag+"/Xray-linux-64.zip"
meta = {"tag_name":tag, "assets":[{"name":"Xray-linux-64.zip","size":len(data),
        "digest":"sha256:"+digest,"browser_download_url":url}]}

def local(address, timeout):
    if address == "https://api.github.com/repos/XTLS/Xray-core/releases/latest":
        return io.BytesIO(json.dumps(meta).encode())
    assert address == url
    return io.BytesIO(data)

before = (root/"xray").stat().st_ino
sys.argv = ["update.py","xray",str(root)]
code = 0
with patch("urllib.request.urlopen", local):
    try:
        runpy.run_path("src/linux/update.py")
    except SystemExit as result:
        code = result.code
assert code == int(expected), code
assert ((root/"xray").stat().st_ino == before) == (code != 0)
assert (root/"xray").read_bytes() == Path("linux/dist/xray").read_bytes()
print("PASS update rehearsal", tag, code)
