#!/usr/bin/env python3
"""
cfprobe.py — Cloudflare 套餐推断探针 (IP-based, v2)

核心判定（Cloudflare 无公开套餐查询接口,只能外部推断）:

  DNS 层  (DoH 查询 NS 记录,再解析 NS 主机的 A 记录)
    - NS 主机名以 .ns.cloudflare.com 结尾          -> CF_OFFICIAL_NS   (任何套餐)
    - NS 主机名非官方但 A 记录落在 CF IP 段          -> CF_CUSTOM_NS     (★ Enterprise 强信号)
    - 其他                                          -> OTHER_NS

  HTTP 层 (GET /cdn-cgi/trace,看 cf-ray / server 头 / colo)
    - 有 CF 边缘特征                                -> edge_cf = True

  套餐推断:
    CF_CUSTOM_NS + edge_cf     -> ENT_LIKELY    (自定义 NS 为 Enterprise 专属功能)
    OTHER_NS     + edge_cf     -> ENT_POSSIBLE  (partial/CNAME 接入,常见于 Enterprise 大账户)
    CF_OFFICIAL_NS + edge_cf   -> CF_PROXIED    (经过代理,套餐 Free~Ent 无法从外部区分)
    CF_OFFICIAL_NS + no edge   -> CF_DNS_ONLY   (灰云,大概率 Free)

注意:
  - 延迟由运行机器的网络位置决定(anycast),不是域名属性。深圳应命中 SZX PoP。
  - CF_CUSTOM_NS 是外部可观测的最强 Enterprise 证据,但不排除个别大客户走特殊配置。

用法:
  python3 cfprobe.py domain.com other.org
  python3 cfprobe.py -f domains.txt --csv out.csv --json out.json
  python3 cfprobe.py -f d.txt --latency-samples 5     # 更多延迟取样
"""
import argparse
import asyncio
import ipaddress
import json
import statistics
import sys
import time
from dataclasses import dataclass, field, asdict

import aiohttp

DOH = "https://cloudflare-dns.com/dns-query"
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")

CF_V4 = ['173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22',
         '141.101.64.0/18', '108.162.192.0/18', '190.93.240.0/20', '188.114.96.0/20',
         '197.234.240.0/22', '198.41.128.0/17', '162.158.0.0/15', '104.16.0.0/13',
         '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22']
CF_V6 = ['2400:cb00::/32', '2606:4700::/32', '2803:f800::/32',
         '2405:b500::/32', '2405:8100::/32', '2a06:98c0::/29', '2c0f:f248::/32']
CF_NETS = [ipaddress.ip_network(n) for n in CF_V4 + CF_V6]


def in_cf(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
        return any(a in n for n in CF_NETS)
    except ValueError:
        return False


@dataclass
class Result:
    domain: str
    ns: list = field(default_factory=list)
    ns_ips: list = field(default_factory=list)
    dns_class: str = "-"           # CF_OFFICIAL_NS / CF_CUSTOM_NS / OTHER_NS / -
    edge_cf: bool = False
    trace_colo: str = ""
    http_status: int = 0
    ttfb_ms: float = -1.0
    tls_ms: float = -1.0
    verdict: str = ""
    error: str = ""


async def doh(session, name, rtype, timeout=8):
    try:
        async with session.get(DOH, params={"name": name, "type": rtype},
                               headers={"Accept": "application/dns-json"},
                               timeout=aiohttp.ClientTimeout(total=timeout)) as r:
            if r.status != 200:
                return []
            d = await r.json(content_type=None)
            ans = d.get("Answer") or []
            tmap = {"A": 1, "NS": 2, "CNAME": 5, "AAAA": 28}
            want = tmap.get(rtype)
            return [x["data"] for x in ans if x.get("type") == want]
    except Exception:
        return []


async def dns_phase(session, domain):
    ns_raw = await doh(session, domain, "NS")
    ns = [n.rstrip(".").lower() for n in ns_raw]
    ns_ips = []
    if ns:
        for host in ns[:4]:                       # 最多解析 4 台 NS
            a = await doh(session, host, "A")
            ns_ips += a
    if not ns:
        return Result(domain=domain, dns_class="-", error="no_ns")
    official = all(n.endswith(".ns.cloudflare.com") for n in ns)
    any_cf_ip = any(in_cf(i) for i in ns_ips if ":" not in i or True)
    if official and any_cf_ip:
        cls = "CF_OFFICIAL_NS"
    elif (not official) and any_cf_ip:
        cls = "CF_CUSTOM_NS"
    else:
        cls = "OTHER_NS"
    return Result(domain=domain, ns=ns, ns_ips=ns_ips, dns_class=cls)


async def http_phase(session, r: Result, samples=3):
    # trace 探测边缘
    try:
        async with session.get(f"https://{r.domain}/cdn-cgi/trace",
                               headers={"User-Agent": UA},
                               timeout=aiohttp.ClientTimeout(total=10)) as resp:
            r.http_status = resp.status
            if "cf-ray" in resp.headers or resp.headers.get("server", "").lower() == "cloudflare":
                r.edge_cf = True
            if resp.status == 200:
                body = await resp.text(errors="ignore")
                for line in body.splitlines():
                    if line.startswith("colo="):
                        r.trace_colo = line[5:].strip()
    except Exception:
        pass
    if not r.edge_cf:
        try:
            async with session.get(f"https://{r.domain}/", headers={"User-Agent": UA},
                                   timeout=aiohttp.ClientTimeout(total=10),
                                   allow_redirects=False) as resp:
                if "cf-ray" in resp.headers or resp.headers.get("server", "").lower() == "cloudflare":
                    r.edge_cf = True
        except Exception:
            pass
    # 延迟取样
    lat, tls = [], []
    for _ in range(samples):
        t0 = time.perf_counter()
        try:
            async with session.get(f"https://{r.domain}/", headers={"User-Agent": UA},
                                   timeout=aiohttp.ClientTimeout(total=10),
                                   allow_redirects=False) as resp:
                t1 = time.perf_counter()
                await resp.content.read(16)
                lat.append((t1 - t0) * 1000)      # 首字节
        except Exception:
            pass
    if lat:
        r.ttfb_ms = round(statistics.median(lat), 1)
    return r


def judge(r: Result):
    if r.dns_class == "CF_CUSTOM_NS" and r.edge_cf:
        r.verdict = "ENT_LIKELY"
    elif r.dns_class == "CF_CUSTOM_NS":
        r.verdict = "ENT_LIKELY_DNS"     # 自定义 NS,但未代理
    elif r.dns_class == "OTHER_NS" and r.edge_cf:
        r.verdict = "ENT_POSSIBLE"       # partial/CNAME 接入
    elif r.dns_class == "CF_OFFICIAL_NS" and r.edge_cf:
        r.verdict = "CF_PROXIED"
    elif r.dns_class == "CF_OFFICIAL_NS":
        r.verdict = "CF_DNS_ONLY"
    elif r.dns_class == "OTHER_NS":
        r.verdict = "NOT_CF"
    else:
        r.verdict = "ERROR"
    return r


async def probe(session, domain, sem, samples=3, http=True):
    async with sem:
        try:
            r = await dns_phase(session, domain)
            if http and r.dns_class != "-":
                r = await http_phase(session, r, samples)
            judge(r)
            return r
        except Exception as e:
            return Result(domain=domain, verdict="ERROR", error=repr(e)[:120])


async def main_async(domains, conc, samples, http):
    sem = asyncio.Semaphore(conc)
    conn = aiohttp.TCPConnector(limit=conc * 3, ttl_dns_cache=600)
    async with aiohttp.ClientSession(connector=conn) as s:
        return await asyncio.gather(*[probe(s, d, sem, samples, http) for d in domains])


def main():
    ap = argparse.ArgumentParser(description="Cloudflare 套餐推断探针 v2")
    ap.add_argument("domains", nargs="*")
    ap.add_argument("-f", "--file")
    ap.add_argument("--csv"); ap.add_argument("--json")
    ap.add_argument("-c", "--concurrency", type=int, default=30)
    ap.add_argument("--latency-samples", type=int, default=3)
    ap.add_argument("--no-http", action="store_true", help="仅 DNS 层")
    a = ap.parse_args()
    doms = list(a.domains)
    if a.file:
        doms += [l.strip() for l in open(a.file) if l.strip() and not l.startswith("#")]
    seen, uniq = set(), []
    for d in doms:
        d = d.lower().strip().rstrip(".")
        if d and d not in seen:
            seen.add(d); uniq.append(d)
    if not uniq:
        ap.error("无输入域名")

    t0 = time.time()
    rs = asyncio.run(main_async(uniq, a.concurrency, a.latency_samples, not a.no_http))
    dt = time.time() - t0

    hdr = (f"{'domain':<36} {'verdict':<16} {'dns_class':<15} {'edge':<5} "
           f"{'colo':<5} {'ttfb_ms':>8}")
    print(hdr); print("-" * len(hdr))
    for r in sorted(rs, key=lambda x: (x.verdict, x.ttfb_ms if x.ttfb_ms > 0 else 9e9)):
        print(f"{r.domain:<36} {r.verdict:<16} {r.dns_class:<15} "
              f"{'yes' if r.edge_cf else 'no':<5} {r.trace_colo or '-':<5} {r.ttfb_ms:>8}")
    summ = {}
    for r in rs:
        summ[r.verdict] = summ.get(r.verdict, 0) + 1
    print(f"\n{len(rs)} domains in {dt:.1f}s", json.dumps(summ, ensure_ascii=False))

    rows = [asdict(r) for r in rs]
    if a.csv:
        import csv
        with open(a.csv, "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=list(rows[0]))
            w.writeheader()
            for row in rows:
                row["ns"] = ";".join(row["ns"]); row["ns_ips"] = ";".join(row["ns_ips"])
                w.writerow(row)
        print("CSV ->", a.csv)
    if a.json:
        json.dump(rows, open(a.json, "w"), ensure_ascii=False, indent=2)
        print("JSON ->", a.json)


if __name__ == "__main__":
    main()
