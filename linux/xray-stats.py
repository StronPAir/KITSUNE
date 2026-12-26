"""One-off local measurement. Print only counts for KITSUNE's own Xray."""
import argparse
import os
from pathlib import Path
import time

def locate(client):
    found=[]
    for p in Path("/proc").glob("[0-9]*"):
        try:
            if (p/"comm").read_text().strip()!="xray":
                continue
            if not (p/"exe").samefile(client.with_name("xray")):
                continue
            parent=(p/"stat").read_text().rsplit(")",1)[1].split()[1]
            if (Path("/proc")/parent/"exe").samefile(client):
                found.append(p)
        except (OSError,IndexError):
            continue
    if len(found)!=1:
        raise SystemExit("Нет единственного доступного Xray этого клиента / No unique readable child")
    return found[0]

def clock(proc):
    stats=(proc/"stat").read_text().rsplit(")",1)[1].split()
    return int(stats[19]),int(stats[11]),int(stats[12]),time.monotonic()

def threads(proc):
    result = {}
    for task in (proc/"task").iterdir():
        try:
            born, user, kernel, _ = clock(task)
            result[(task.name, born)] = user + kernel
        except (FileNotFoundError, ProcessLookupError):
            continue
    return result

def counts(proc):
    links=set()
    fds=list((proc/"fd").iterdir())
    for f in fds:
        try:
            links.add(os.readlink(f))
        except FileNotFoundError:
            pass
    totals=[]
    for proto in ["tcp","tcp6","udp","udp6"]:
        try:
            table = (proc/"net"/proto).open()
        except FileNotFoundError:
            if proto.endswith("6"):
                totals.append(0)
                continue
            raise
        with table:
            next(table,None)
            totals.append(sum("socket:["+s.split()[9]+"]" in links for s in table))
    rss,pss=[int(row.split()[1])/1024 for row in (proc/"smaps_rollup").read_text().splitlines()
             if row.startswith(("Rss:","Pss:"))]
    return (len(fds),*totals,rss,pss)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--client",type=Path,default=Path.home()/".local/opt/kitsune/KITSUNE")
    parser.add_argument("--samples",type=int,default=2)
    parser.add_argument("--interval",type=int,default=5)
    options=parser.parse_args()
    if not (1<=options.samples<=60 and 2<=options.interval<=300):
        parser.error("samples 1..60, interval 2..300")
    proc=locate(options.client)
    previous = threads(proc)
    identity,user,kernel,when=clock(proc)
    print("CPU% user% sys% threads FD TCP TCP6 UDP UDP6 RSS_MiB PSS_MiB top_TID:% (100%=1 CPU)")
    for _ in range(options.samples):
        time.sleep(options.interval)
        stats=counts(proc)
        current = threads(proc)
        check,u,k,now=clock(proc)
        if check!=identity or not (proc/"exe").samefile(options.client.with_name("xray")):
            raise SystemExit("Процесс изменился / Process changed")
        scale = 100 / os.sysconf("SC_CLK_TCK") / (now-when)
        hot = sorted(((ticks - previous[key], key[0]) for key, ticks in current.items()
                      if key in previous and ticks > previous[key]), reverse=True)
        top = " ".join(f"{tid}:{ticks*scale:.1f}" for ticks, tid in hot[:5])
        print(f"{(u-user+k-kernel)*scale:.2f} {(u-user)*scale:.2f} {(k-kernel)*scale:.2f}",
              len(current), *stats[:5], f"{stats[5]:.2f} {stats[6]:.2f}", top or "-", flush=True)
        previous, user, kernel, when = current, u, k, now

if __name__=="__main__":
    try:
        main()
    except (OSError,ValueError,IndexError):
        raise SystemExit("Измерение недоступно / Measurement unavailable") from None
