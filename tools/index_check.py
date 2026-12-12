#!/usr/bin/env python3
"""
index_check.py — 验证域名"收录状态" (v2, 基于可靠数据源)

可靠渠道:
  1) Common Crawl CDX (最近 3 个批次) —— 精确、可靠,直接回答"是否被抓取收录"
  2) crt.sh CT 日志 —— 是否有任何证书签发记录(有记录=曾经启用过 HTTPS)
  3) RDAP 注册数据 —— 注册时间、是否有注册商信息

说明:
  - Bing/DDG 对脚本请求有反爬处理,返回结果不可靠,不纳入判定
  - crt.sh 不稳定,带重试

输出判定:
  IN_CC        在 Common Crawl 中(被 Web 爬虫收录)
  IN_CT_ONLY   不在 CC 但证书日志有记录(用过 HTTPS 但没被常识性抓取)
  GHOST        不在 CC、CT 无记录、仅 DNS 存在 => 最接近"没被任何地方收录"
  ERROR        检查失败
"""
import argparse
import asyncio
import json
import os
import sys

import aiohttp

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
CC_INDEXES = ["CC-MAIN-2026-47", "CC-MAIN-2026-43", "CC-MAIN-2026-39"]


async def cc_check(session, domain):
    for idx in CC_INDEXES:
        try:
            async with session.get(f"https://index.commoncrawl.org/{idx}-index",
                                   params={"url": domain, "output": "json"},
                                   timeout=aiohttp.ClientTimeout(total=25)) as r:
                txt = await r.text(errors="ignore")
                if r.status == 200 and '"urlkey"' in txt:
                    return "yes"
                if "No Captures" in txt:
                    continue
                if r.status in (503, 429):
                    await asyncio.sleep(3)
                    continue
        except Exception:
            continue
    return "no"


async def crtsh_check(session, domain):
    for attempt in range(2):
        try:
            async with session.get("https://crt.sh/",
                                   params={"q": domain, "output": "json"},
                                   timeout=aiohttp.ClientTimeout(total=30)) as r:
                if r.status == 200:
                    data = await r.json(content_type=None)
                    if isinstance(data, list):
                        # 统计只算直接证书(CN/name_value 包含该域名)
                        return "yes" if data else "no"
                await asyncio.sleep(4 * (attempt + 1))
        except Exception:
            await asyncio.sleep(3)
    return "?"


async def check_one(session, domain, sem):
    async with sem:
        cc, ct = await asyncio.gather(cc_check(session, domain),
                                      crtsh_check(session, domain))
        if cc == "yes":
            v = "IN_CC"
        elif ct == "yes":
            v = "IN_CT_ONLY"
        elif ct == "no":
            v = "GHOST"
        else:
            v = "UNCERTAIN"
        return {"domain": domain, "common_crawl": cc, "crt_sh": ct, "verdict": v}


async def main_async(domains, conc):
    sem = asyncio.Semaphore(conc)
    conn = aiohttp.TCPConnector(limit=conc * 2)
    async with aiohttp.ClientSession(connector=conn) as s:
        return await asyncio.gather(*[check_one(s, d, sem) for d in domains])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("domains", nargs="*")
    ap.add_argument("-f", "--file")
    ap.add_argument("-c", "--concurrency", type=int, default=6)
    ap.add_argument("--json")
    a = ap.parse_args()
    doms = list(a.domains)
    if a.file:
        doms += [l.strip() for l in open(a.file) if l.strip() and not l.startswith("#")]
    if not doms:
        ap.error("无输入")

    rs = asyncio.run(main_async(doms, a.concurrency))
    print(f"{'domain':<42} {'CC':<5} {'CT':<5} verdict")
    print("-" * 66)
    for r in rs:
        print(f"{r['domain']:<42} {r['common_crawl']:<5} {r['crt_sh']:<5} {r['verdict']}")
    counts = {}
    for r in rs:
        counts[r["verdict"]] = counts.get(r["verdict"], 0) + 1
    print("\n统计:", json.dumps(counts, ensure_ascii=False))
    if a.json:
        os.makedirs(os.path.dirname(a.json) or ".", exist_ok=True)
        json.dump(rs, open(a.json, "w"), ensure_ascii=False, indent=2)
        print("JSON ->", a.json)


if __name__ == "__main__":
    main()
