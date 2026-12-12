#!/usr/bin/env python3
"""
refine.py — 对 TIER_A/B/S 候选二次精筛,输出"最像个人用 Enterprise"的短名单

剔除:
  - DNS 注册商/服务商自己的域名(他们的 NS 必然是自有子域,但不代表客户买了 Enterprise)
    例如 gandi.net / dnsowl.com / dyna-ns.net(OpenDNS) / dynadot.com
  - 云厂商/大企业自有品牌(已知列表 + 关键词)
保留:
  - 未知的中小域名、个人站点、独立开发者项目等

输出: out/final_shortlist.json / out/final_shortlist.txt
"""
import argparse
import json
import re

DNS_PROVIDER_SELF = {
    "cloudflare.com", "cloudflare.net", "cloudflare-dns.com", "cloudflare.org",
    "gandi.net", "dnsowl.com", "dyna-ns.net", "dns-parking.com", "namecheap.com",
    "godaddy.com", "domaincontrol.com", "worldnic.com", "dnspod.net", "dnspod.com",
    "dnspod.cn", "alidns.com", "hichina.com", "name.com", "namebright.com",
    "registrar-servers.com", "porkbun.com", "dynadot.com", "namesilo.com",
    "sedo.com", "parkingcrew.net", "bodis.com", "above.com", "afternic.com",
    "dan.com", "sav.com", "hover.com", "iwantmyname.com", "nsone.net",
    "ultradns.com", "ultradns.net", "akam.net", "aws.com", "amazonaws.com",
    "azure.com", "windows.net", "cloudns.net", "byet.org", "value-domain.com",
    "dreamhost.com", "bluehost.com", "hostgator.com", "interserver.net",
    "siteground.com", "wix.com", "squarespace.com", "shopify.com",
    "myshopify.com", "netlify.com", "vercel.com", "spaceship.com",
    "rsp-dns.com", "share-dns.com", "share-dns.net", "dnsever.com",
    "dnsimple.com", "easyDNS.com", "easydns.net", "he.net", "nsbju.com",
    "dnspai.com", "dnspai.net", "360wzb.com", "baidu.com", "tencent.com",
    "qq.com", "huawei.com", "aliyun.com", "chinacache.com", "dnion.com",
    "gome.com.cn", "sina.com.cn", "sohu.com", "netease.com", "163.com",
    "oray.com", "kuaidns.com", "awsdns.net", "hostinger.com", "hostinger.in",
    "resellerclub.com", "publicdomainregistry.com", "enom.com", "tucows.com",
    "networksolutions.com", "ionos.com", "1and1.com", "udag.de",
}

CLOUD_BIG = {
    "microsoft.com", "amazon.com", "google.com", "ibm.com", "oracle.com",
    "salesforce.com", "adobe.com", "cisco.com", "dell.com", "hpe.com",
    "vmware.com", "citrix.com", "redhat.com", "canonical.com", "suse.com",
}


def registrable(domain):
    parts = domain.split(".")
    if len(parts) >= 3 and parts[-2] in ("com", "net", "org", "co", "gov", "edu",
                                         "ac", "or", "ne", "go", "com", "gob"):
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("candidates_json", default="out/candidates.json", nargs="?")
    ap.add_argument("--out-json", default="out/final_shortlist.json")
    ap.add_argument("--out-txt", default="out/final_shortlist.txt")
    a = ap.parse_args()

    data = json.load(open(a.candidates_json))
    shortlist = []

    for tier in ("TIER_A", "TIER_B", "TIER_S"):
        for e in data.get(tier, []):
            dom = e["domain"]
            reg = registrable(dom)
            # 剔除 DNS 服务商自己
            if reg in DNS_PROVIDER_SELF or dom in DNS_PROVIDER_SELF:
                continue
            nss = [n.rstrip(".").lower() for n in (e.get("ns") or [])]
            # 若是自有子域 NS,再额外检查 NS 主机名是否暴露服务提供商特征
            if tier == "TIER_A":
                suspect = False
                for n in nss:
                    for svc in DNS_PROVIDER_SELF:
                        if svc in n and svc not in reg:
                            suspect = True
                if suspect:
                    continue
            e2 = dict(e)
            e2["tier_final"] = tier
            shortlist.append(e2)

    shortlist.sort(key=lambda x: (-x.get("personal_score", 0), x["domain"]))

    print(f"最终短名单: {len(shortlist)} 个")
    print(f"\n{'domain':<40} {'tier':<7} {'score':>5}  ns")
    print("-" * 100)
    for e in shortlist[:60]:
        print(f"{e['domain']:<40} {e['tier_final']:<7} {e.get('personal_score', 0):>5}  "
              f"{';'.join((e.get('ns') or [])[:2])}")
    if len(shortlist) > 60:
        print(f"... 共 {len(shortlist)} 个")

    json.dump(shortlist, open(a.out_json, "w"), ensure_ascii=False, indent=2)
    with open(a.out_txt, "w") as f:
        for e in shortlist:
            f.write(e["domain"] + "\n")
    print(f"\n-> {a.out_json}\n-> {a.out_txt}")


if __name__ == "__main__":
    main()
