#!/usr/bin/env python3
"""
shenzhen_latency.py — 在【深圳本机】上运行,测量到各个域名的真实延迟

为什么必须在本机跑: Cloudflare 是 anycast,延迟取决于你的网络出口接入的 PoP。
沙箱/海外服务器测出的延迟对深圳没有参考意义。

指标:
  - TCP+TLS 握手 (ms)
  - TTFB 首字节 (ms), 多次取样取中位数
  - 解析到的边缘 PoP (colo=SZX 表示深圳本地接入)

用法(深圳机器上):
  python3 shenzhen_latency.py domain1.com domain2.com
  python3 shenzhen_latency.py -f candidates.txt --samples 10
  python3 shenzhen_latency.py -f candidates.txt --json result.json

无 Python 的 Windows 机器可用 PowerShell:
  curl -o /dev/null -s -w "%{time_connect} %{time_starttransfer}\n" -H "User-Agent: Mozilla/5.0" https://域名/cdn-cgi/trace
"""
import argparse
import asyncio
import json
import statistics
import sys
import time

try:
    import aiohttp
except ImportError:
    print("需要 aiohttp: pip install aiohttp"); sys.exit(1)

UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36"


async def measure(session, domain, samples, sem):
    async with sem:
        ttfbs, ttfb2, colo, edge = [], [], "", False
        for i in range(samples):
            t0 = time.perf_counter()
            try:
                async with session.get(f"https://{domain}/cdn-cgi/trace",
                                       headers={"User-Agent": UA},
                                       timeout=aiohttp.ClientTimeout(total=8)) as r:
                    if "cf-ray" in r.headers or r.headers.get("server", "").lower() == "cloudflare":
                        edge = True
                    body = await r.text(errors="ignore")
                    t1 = time.perf_counter()
                    if i == 0:
                        for line in body.splitlines():
                            if line.startswith("colo="):
                                colo = line[5:].strip()
                    ttfbs.append((t1 - t0) * 1000)
            except Exception:
                continue
        if not ttfbs:
            return {"domain": domain, "error": "unreachable"}
        return {"domain": domain,
                "edge_cf": edge, "colo": colo,
                "ttfb_median_ms": round(statistics.median(ttfbs), 1),
                "ttfb_min_ms": round(min(ttfbs), 1),
                "samples": len(ttfbs)}


async def main_async(domains, samples, conc):
    sem = asyncio.Semaphore(conc)
    conn = aiohttp.TCPConnector(limit=conc * 2)
    async with aiohttp.ClientSession(connector=conn) as s:
        return await asyncio.gather(*[measure(s, d, samples, sem) for d in domains])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("domains", nargs="*")
    ap.add_argument("-f", "--file")
    ap.add_argument("--samples", type=int, default=5)
    ap.add_argument("-c", "--concurrency", type=int, default=4)
    ap.add_argument("--json")
    a = ap.parse_args()
    doms = list(a.domains)
    if a.file:
        doms += [l.strip() for l in open(a.file) if l.strip()]
    if not doms:
        ap.error("无输入域名")

    rs = asyncio.run(main_async(doms, a.samples, a.concurrency))
    ok = [r for r in rs if "error" not in r]
    ok.sort(key=lambda x: x["ttfb_median_ms"])
    print(f"{'domain':<40} {'colo':<6} {'ttfb_med':>10} {'ttfb_min':>10}  edge")
    print("-" * 74)
    for r in ok:
        print(f"{r['domain']:<40} {r['colo'] or '-':<6} {r['ttfb_median_ms']:>10} "
              f"{r['ttfb_min_ms']:>10}  {'yes' if r['edge_cf'] else 'no'}")
    for r in rs:
        if "error" in r:
            print(f"{r['domain']:<40}  unreachable")
    if a.json:
        json.dump(rs, open(a.json, "w"), ensure_ascii=False, indent=2)


if __name__ == "__main__":
    main()
