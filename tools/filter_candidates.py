#!/usr/bin/env python3
"""
filter_candidates.py — 从全量扫描结果中分级筛选候选 (v2, 修正误报)

分级体系(外部可观测信号):
  TIER_A  NS 主机名是【扫描域名自己的子域】+ IP 在 CF 段
          (如 ns1.pixiv.net 之于 pixiv.net) —— 自定义 NS,Enterprise 专属功能,最强证据
  TIER_B  Foundation DNS (gold/blue.foundationdns.com) —— Cloudflare 企业版 DNS 产品
  TIER_S  secondary.cloudflare.com —— Cloudflare Secondary DNS(付费/企业功能)
  TIER_X  NS 主机名是其他域名的子域(可能同公司,如 izatcloud.net 用 qualcomm-inc.com)
          —— 定制 NS 但跨域名,需人工确认归属
  TIER_C  已知 DNS 服务商共享主机名(白标/托管) —— 不直接证明 Enterprise
  (其余 CF_OFFICIAL_NS 不进入候选)

“像个人用途”启发式排序:
  域名长度、连字符、TLD、企业/机构关键词、是否为知名品牌
"""
import argparse
import json
import os
import re
from collections import defaultdict

FOUNDATION_DNS = ("foundationdns.com", "foundationdns.net", "foundationdns.org")

SHARED_NS_PATTERNS = [
    r"\.dns-parking\.com$", r"\.dnsowl\.com$", r"\.mybluehost\.me$",
    r"\.gandi\.net$", r"\.registrar-servers\.com$", r"\.namecheaphosting\.com$",
    r"\.hostgator\.com$", r"\.bluehost\.com$", r"\.hostinger\.com$",
    r"\.worldnic\.com$", r"\.value-domain\.com$", r"\.share-dns\.com$",
    r"\.share-dns\.net$", r"\.rsp-dns\.com$", r"\.dreamhost\.com$",
    r"\.dnspod\.(net|com|cn|org)$", r"\.alidns\.com$", r"\.hichina\.com$",
    r"\.dns\.com$", r"\.dynadot\.com$", r"\.porkbun\.com$", r"\.sedo\.com$",
    r"\.parkingcrew\.net$", r"\.bodis\.com$", r"\.above\.com$",
    r"\.afternic\.com$", r"\.dan\.com$", r"\.sav\.com$", r"\.dns\.name\.com$",
    r"\.godaddy\.com$", r"\.domaincontrol\.com$", r"\.nsone\.net$",
    r"\.ultradns\.(com|net|org|biz|info)$", r"\.akam\.net$", r"\.awsdns-",
    r"\.azure-dns\.(com|net|info|org)$", r"\.digitalocean\.com$",
    r"\.linode\.com$", r"\.vultr\.com$", r"\.name\.com$", r"\.wsdvs\.com$",
    r"\.networksolutions\.com$", r"\.1and1\.com$", r"\.ionos\.",
    r"\.udag\.(com|net|org)$", r"\.stackpathdns\.com$", r"\.ns\.worldnic\.com$",
    r"\.byet\.org$", r"\.cloudns\.(net|org|in|eu)$", r"\.hover\.com$",
    r"\.iwantmyname\.com$", r"\.mirrorhost\.net$", r"\.siteground\.(net|com)$",
    r"\.ns\.interserver\.net$", r"\.spaceship\.com$", r"\.netlify\.com$",
    r"\.vercel-dns\.com$", r"\.wixdns\.net$", r"\.squarespacedns\.com$",
    r"\.shopify\.com$", r"\.myshopify\.com$", r"\.envoy\.phpmyadmin",
]

CORP_WORDS = re.compile(
    r"(corp|inc|llc|ltd|group|holdings|company|enterprise|industries|"
    r"bank|finance|insurance|hospital|university|gov|edu|school|"
    r"solutions|systems|services|consulting|technologies|global)", re.I)

KNOWN_BIG = set("""google microsoft amazon apple facebook meta instagram whatsapp
netflix spotify twitter x adobe oracle ibm salesforce sap siemens bosch
telekom deutsche vodafone orange tmobile att verizon comcast china telecom
unicom mobile alibaba baidu tencent jd tmall taobao wechat qq bytedance
tiktok douyin huawei xiaomi meituan pinduoduo didi bilibili netease
accenture basf dell shopify zoom cloudflare akamai fastly mimecast
qualcomm intel nvidia samsung lg sony panasonic toshiba canonical redhat
autodesk vmware citrix workday servicenow paypal stripe square visa
mastercard americanexpress hsbc ubs barclays deustche jpmorgan goldmansachs
morganstanley cisco juniper paloaltonetworks fortinet checkpoint
""".split())

TLD_PERSONAL = (".me", ".dev", ".xyz", ".io", ".cc", ".top", ".site",
                ".app", ".net", ".org", ".tech", ".cloud", ".one", ".live")


def registrable(domain: str) -> str:
    parts = domain.split(".")
    if len(parts) >= 3 and parts[-2] in ("com", "net", "org", "co", "gov", "edu", "ac", "or", "ne", "go"):
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def classify(domain, ns_list):
    nss = [n.rstrip(".").lower() for n in ns_list or []]
    if not nss:
        return "NONE", "no_ns"
    reg = registrable(domain)
    if any(any(f in n for f in FOUNDATION_DNS) for n in nss):
        return "TIER_B", "foundation_dns"
    if any(n.endswith("secondary.cloudflare.com") for n in nss):
        return "TIER_S", "cf_secondary_dns"
    # 自有子域 NS 优先(最高信号)
    if any(n.endswith("." + reg) for n in nss):
        return "TIER_A", "own_subdomain_custom_ns"
    # 共享服务商
    for n in nss:
        for pat in SHARED_NS_PATTERNS:
            if re.search(pat, n):
                return "TIER_C", "shared_provider"
    # 其他域名的子域 => 跨域名定制 NS
    return "TIER_X", "cross_domain_custom_ns"


def personal_score(domain):
    score = 0
    base = domain.split(".")[0]
    reg = registrable(domain)
    if reg.split(".")[0] in KNOWN_BIG:
        score -= 10
    if CORP_WORDS.search(domain):
        score -= 5
    L = len(domain)
    score += 3 if L <= 12 else 2 if L <= 18 else 1 if L <= 25 else 0
    if "-" in base:
        score += 1
    if re.fullmatch(r"[a-z]+", base):
        score += 1
    if domain.endswith(TLD_PERSONAL):
        score += 1
    if re.search(r"\d{3,}", base):
        score -= 1
    return score


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("jsonl")
    ap.add_argument("--out", default="out/candidates.json")
    a = ap.parse_args()

    entries, seen = [], set()
    with open(a.jsonl, encoding="utf-8", errors="ignore") as f:
        for line in f:
            try:
                r = json.loads(line)
            except Exception:
                continue
            if r["domain"] in seen:
                continue
            seen.add(r["domain"])
            if r.get("dns_class") not in ("CF_CUSTOM_NS", "CF_OFFICIAL_NS"):
                continue
            tier, why = classify(r["domain"], r.get("ns"))
            if tier in ("TIER_C", "NONE"):
                continue
            r["tier"], r["tier_reason"] = tier, why
            r["personal_score"] = personal_score(r["domain"])
            entries.append(r)

    tiers = defaultdict(list)
    for e in entries:
        tiers[e["tier"]].append(e)
    for t in tiers:
        tiers[t].sort(key=lambda x: (-x["personal_score"], x["domain"]))

    print("=== 分级统计 ===")
    for t in sorted(tiers):
        print(f"  {t}: {len(tiers[t])}")
    print(f"  CF 总扫描(去重): {len(seen)}")

    labels = {"TIER_A": "自有子域自定义 NS(Enterprise 最强信号)",
              "TIER_B": "Foundation DNS",
              "TIER_S": "Cloudflare Secondary DNS",
              "TIER_X": "跨域名定制 NS(需人工确认归属)"}
    for t in ("TIER_A", "TIER_B", "TIER_S", "TIER_X"):
        lst = tiers.get(t, [])
        if not lst:
            continue
        print(f"\n=== {t} {labels[t]} ({len(lst)} 个) ===")
        for e in lst[:25]:
            print(f"  [{e['personal_score']:>3}] {e['domain']:<42} {';'.join((e.get('ns') or [])[:2])}")

    os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
    with open(a.out, "w") as f:
        json.dump({k: list(v) for k, v in tiers.items()}, f, ensure_ascii=False, indent=2)
    print(f"\n-> {a.out}")

    outdir = os.path.dirname(os.path.abspath(a.out))
    os.makedirs(outdir, exist_ok=True)
    tier_a = os.path.join(outdir, "tier_a_domains.txt")
    with open(tier_a, "w") as f:
        for e in tiers.get("TIER_A", []):
            f.write(e["domain"] + "\n")
    print(f"TIER_A 域名列表 ({len(tiers.get('TIER_A', []))}) -> {tier_a}")


if __name__ == "__main__":
    main()
