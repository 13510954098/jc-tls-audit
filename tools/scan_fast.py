#!/usr/bin/env python3
"""
scan_fast.py — Top-1M 全量 Cloudflare 分级扫描(流水线优化版)

优化点:
  1) 官方 NS 主机名(*.ns.cloudflare.com)直接判定为 CF_OFFICIAL_NS,不再解析 NS 主机 IP
  2) 全局 LRU 缓存 NS 主机 -> IP 映射(awsdns/domaincontrol 被大量域名共享,命中率极高)
  3) 全部域名预入队,不按批等待;写盘由独立协程消费
  4) 结果断点续跑

用法:
  python3 tools/scan_fast.py data/top-1m.csv -c 400            # 全量
  python3 tools/scan_fast.py data/top-1m.csv --shard 3/8 -c 80 # 第 3 分片(共 8 份)
"""
import argparse
import asyncio
import json
import os
import sys
import time

import aiohttp

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from cfprobe import in_cf, doh  # noqa

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "out")
DOH_URL = "https://cloudflare-dns.com/dns-query"


class NSIPCache:
    def __init__(self):
        self.CACHE_FILE = os.path.join(OUT, "nsip_cache.json")
        self.cache = {}
        self.locks = {}
        self.hits = 0
        self.miss = 0
        if os.path.exists(self.CACHE_FILE):
            try:
                self.cache.update(json.load(open(self.CACHE_FILE)))
            except Exception:
                pass

    def save(self):
        try:
            json.dump(self.cache, open(self.CACHE_FILE, "w"))
        except Exception:
            pass

    async def get(self, session, host):
        if host in self.cache:
            self.hits += 1
            return self.cache[host]
        lock = self.locks.setdefault(host, asyncio.Lock())
        async with lock:
            if host in self.cache:
                self.hits += 1
                return self.cache[host]
            self.miss += 1
            ips = await doh(session, host, "A")
            self.cache[host] = ips
            return ips


def classify(ns, ns_ips):
    if not ns:
        return "-"
    if all(n.endswith(".ns.cloudflare.com") for n in ns):
        return "CF_OFFICIAL_NS"
    if any(in_cf(i) for i in ns_ips):
        return "CF_CUSTOM_NS"
    return "OTHER_NS"


async def scan_one(session, domain, npmap, sem):
    async with sem:
        try:
            ns_raw = await doh(session, domain, "NS")
            ns = [n.rstrip(".").lower() for n in ns_raw]
            if not ns:
                return {"domain": domain, "ns": [], "ns_ips": [], "dns_class": "-",
                        "verdict": "ERROR"}
            ns_ips = []
            if not all(n.endswith(".ns.cloudflare.com") for n in ns):
                for host in ns[:4]:
                    ns_ips += await npmap.get(session, host)
            cls = classify(ns, ns_ips)
            if cls == "CF_CUSTOM_NS":
                verdict = "ENT_LIKELY"
            elif cls == "CF_OFFICIAL_NS":
                verdict = "CF_OFFICIAL"
            else:
                verdict = "OTHER"
            return {"domain": domain, "ns": ns, "ns_ips": ns_ips,
                    "dns_class": cls, "verdict": verdict}
        except Exception as e:
            return {"domain": domain, "dns_class": "-", "verdict": "ERROR",
                    "ns": [], "ns_ips": [], "err": repr(e)[:80]}


async def main_async(domains, conc, results_path):
    sem = asyncio.Semaphore(conc)
    npmap = NSIPCache()
    conn = aiohttp.TCPConnector(limit=conc * 2, ttl_dns_cache=3600,
                                enable_cleanup_closed=True)
    queue = asyncio.Queue(maxsize=5000)

    async with aiohttp.ClientSession(connector=conn) as session:
        done = set()
        if os.path.exists(results_path):
            with open(results_path) as f:
                for line in f:
                    try:
                        done.add(json.loads(line)["domain"])
                    except Exception:
                        pass
        todo = [d for d in domains if d not in done]
        print(f"[scan_fast] total={len(domains)} done={len(done)} todo={len(todo)}", flush=True)

        stats = {"scanned": 0, "CF_CUSTOM_NS": 0, "CF_OFFICIAL_NS": 0,
                 "OTHER_NS": 0, "no_ns": 0, "ERROR": 0}
        t0 = time.time()

        async def writer():
            with open(results_path, "a") as out:
                while True:
                    rec = await queue.get()
                    if rec is None:
                        break
                    out.write(json.dumps(rec, ensure_ascii=False) + "\n")
                    stats["scanned"] += 1
                    k = rec["dns_class"] if rec["dns_class"] != "-" else "no_ns"
                    stats[k] = stats.get(k, 0) + 1
                    if stats["scanned"] % 25000 == 0:
                        el = time.time() - t0
                        print(f"[scan_fast] {stats['scanned']}/{len(todo)} "
                              f"rate={stats['scanned']/el:.0f}/s "
                              f"custom_ns={stats['CF_CUSTOM_NS']} "
                              f"nscache_hit={npmap.hits} miss={npmap.miss}", flush=True)
                        with open(os.path.join(OUT, "dns_summary.json"), "w") as sf:
                            json.dump(stats, sf, indent=2)
                        npmap.save()

        wtask = asyncio.create_task(writer())

        async def worker(d):
            rec = await scan_one(session, d, npmap, sem)
            await queue.put(rec)

        tasks = [asyncio.create_task(worker(d)) for d in todo]
        await asyncio.gather(*tasks)
        await queue.put(None)
        await wtask

        el = time.time() - t0
        print(f"[scan_fast] FINISHED in {el:.0f}s ({stats['scanned']/el:.0f}/s) "
              f"nscache hit={npmap.hits} miss={npmap.miss}", flush=True)
        print(json.dumps(stats), flush=True)
        with open(os.path.join(OUT, "dns_summary.json"), "w") as sf:
            json.dump(stats, sf, indent=2)
        npmap.save()


def load_domains(path, skip, limit, shard=None):
    doms = []
    with open(path, encoding="utf-8", errors="ignore") as f:
        for i, line in enumerate(f):
            if i < skip:
                continue
            p = line.strip().split(",")
            if len(p) >= 2:
                doms.append(p[1].lower())
            if limit and len(doms) >= limit:
                break
    if shard:
        i, n = shard
        doms = doms[i::n]          # 交错切片,避免同类域名堆在同一分片
    return doms


def parse_shard(s):
    i, n = s.split("/")
    i, n = int(i), int(n)
    if not (0 <= i < n):
        raise SystemExit(f"非法分片 {s}:需满足 0 <= i < n")
    return i, n


def main():
    global OUT
    ap = argparse.ArgumentParser()
    ap.add_argument("list")
    ap.add_argument("--skip", type=int, default=0)
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("-c", "--concurrency", type=int, default=400)
    ap.add_argument("--fresh", action="store_true")
    ap.add_argument("--out", default=OUT, help="结果输出目录,默认仓库根下 out/")
    ap.add_argument("--shard", help='只扫第 i 片,写法 "i/n",例如 "0/8"')
    a = ap.parse_args()
    OUT = os.path.abspath(a.out)
    os.makedirs(OUT, exist_ok=True)
    rp = os.path.join(OUT, "dns_results.jsonl")
    if a.fresh and os.path.exists(rp):
        os.remove(rp)
    doms = load_domains(a.list, a.skip, a.limit, parse_shard(a.shard) if a.shard else None)
    print(f"[scan_fast] out={OUT} domains={len(doms)}", flush=True)
    asyncio.run(main_async(doms, a.concurrency, rp))


if __name__ == "__main__":
    main()
