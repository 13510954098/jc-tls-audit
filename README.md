# cfprobe — Cloudflare 套餐探测工具包

用于批量探测域名是否使用 Cloudflare、推断是否为 Enterprise 套餐、并测量延迟。
已用真实域名（cloudflare.com / shopify.com / zoom.us / google.com 等）验证过判定逻辑。

仓库同时带一套 **8 分片并行扫描** 的 GitHub Actions 流水线（见「五、CI 分片扫描」）。

---

## 仓库结构

```
tools/                  探针与筛选脚本
  cfprobe.py            单域名/少量域名细查(核心探针)
  scan_fast.py          批量扫描(支持 --shard i/n 分片、--out 指定输出目录)
  filter_candidates.py  分级 TIER_A/B/S/X/C 并剔除白标误报
  refine.py             精筛"像个人用"的短名单
  index_check.py        收录状态检查(Common Crawl + CT 日志)
  shenzhen_latency.py   深圳本机真实延迟测试
data/top-1m.csv         Tranco Top-1M 排名表(100 万行,分片扫描的输入)
example_output/         前 5.2 万域名的实测样例结果
results/                CI 产出的结果(summary.json + final_shortlist.txt)
.github/workflows/cfprobe-scan.yml   8 分片扫描流水线
requirements.txt        aiohttp
```

---

## 一、核心原理（务必先读）

Cloudflare **没有公开接口**可以查询某个域名是哪个套餐。任何工具都只能靠"外部可观测特征"推断，本工具包的判定链如下：

### 1. DNS 层

| 特征 | 含义 |
|---|---|
| NS 主机名以 `.ns.cloudflare.com` 结尾 | 官方 NS，任何套餐都可能（Free/Pro/Business/Ent） |
| NS 主机名是**来自其他域名**（HSTS case）且 IP 落在 CF 网段 | **自定义 NS —— Enterprise 专属功能**，最强信号 |
| NS 主机名是**域名自己的子域**（如 `ns1.pixiv.net`）且 IP 在 CF 网段 | 自定义 NS，Enterprise 强信号 |
| NS 是 `gold/blue.foundationdns.com` | Cloudflare **Foundation DNS**（企业级 DNS 产品） |
| NS 是 `secondary.cloudflare.com` | Cloudflare **Secondary DNS**（付费/企业功能） |
| NS 在 AWS/Azure 等第三方 + HTTP 边缘是 CF | **partial / CNAME 接入**，常见于 Enterprise 大账户 |

### 2. HTTP 层

- `GET /cdn-cgi/trace` 返回内容且响应头有 `cf-ray` → 流量确实经过 CF 边缘
- `colo=` 字段告诉你接入的 PoP（深圳应为 `SZX`）

### 3. 判定结论分级

| verdict | 含义 | 可信度 |
|---|---|---|
| `ENT_LIKELY` | 自定义 NS + 边缘 CF → Enterprise | 高 |
| `ENT_POSSIBLE` | partial/CNAME 接入 | 中 |
| `CF_PROXIED` | 经过 CF 代理，套餐无法外部区分 | — |
| `CF_DNS_ONLY` | 只有 DNS 在 CF（灰云），大概率 Free | — |
| `NOT_CF` | 不是 Cloudflare | 高 |

### ⚠️ 已知误报来源（已在 filter 脚本中处理）

大量 **DNS 服务商**的 NS 主机名也解析到 Cloudflare IP（CF 的白标/Secondary DNS 业务），例如：
`*.dns-parking.com`（Hostinger）、`*.dnsowl.com`（NameSilo）、`mybluehost.me`、`*.gandi.net`（部分）、`*.worldnic.com`、`*.value-domain.com`。

它们不代表"客户买了 Enterprise"。`filter_candidates.py` / `refine.py` 已内置剔除名单。

---

## 二、快速开始

### 0. 环境

```bash
pip install -r requirements.txt
python3 --version   # 需要 3.9+
```

### 1. 单个/少量域名细查

```bash
python3 tools/cfprobe.py example.com cloudflare.com zoom.us
```

输出示例：
```
domain          verdict      dns_class       edge  colo   ttfb_ms
shopify.com     ENT_LIKELY   CF_CUSTOM_NS    yes   SEA       11.0
zoom.us         ENT_POSSIBLE OTHER_NS        yes   SEA        8.5
google.com      NOT_CF       OTHER_NS        no    -          6.6
```

### 2. 批量扫描域名列表

输入列表为 `排名,域名` 两列 CSV（每行一个纯域名也兼容，脚本会跳过不足两列的行）。

**全量扫 Top-1M**（单进程约 750 域名/秒，100 万约 22 分钟）：

```bash
python3 tools/scan_fast.py data/top-1m.csv -c 400
```

结果写入 `out/dns_results.jsonl`，中断后重跑自动跳过已扫部分（断点续跑）。

**只扫自己给的列表**：把列表转成 `排名,域名` 两列（排名随便填，如 `1,example.com`）再跑同上命令。

**分片跑**（CI 或本机多进程都用这个）：

```bash
python3 tools/scan_fast.py data/top-1m.csv --shard 0/8 -c 80 --out out/shard-0
```

`--shard i/n` 按索引交错取 `list[i::n]`，所以 8 个分片的负载天然均衡；每个分片要用**独立的 `--out`**，否则会写到同一个 `dns_results.jsonl`。

### 3. 分级筛选

```bash
python3 tools/filter_candidates.py out/dns_results.jsonl --out out/candidates.json
python3 tools/refine.py out/candidates.json
```

输出：
- `out/candidates.json` — 全部分级结果
- `out/final_shortlist.txt` — **精筛短名单（纯域名，每行一个）**

### 4. 检查收录状态

```bash
python3 tools/index_check.py -f out/final_shortlist.txt --json out/index.json
```

判定说明：
- `IN_CC` — 被 Common Crawl 抓取收录
- `IN_CT_ONLY` — 证书日志有记录但没被网页收录
- `GHOST` — CC 无记录且 CT 无记录（最接近"没被任何地方收录"）
- `UNCERTAIN` — crt.sh 超时等原因无法判定

### 5. 深圳本地延迟测试（重要）

**在你自己深圳的机器上跑**，不要在海外服务器跑；CI 跑在 GitHub 机房，那里的延迟数字没有参考价值。

```bash
python3 tools/shenzhen_latency.py -f out/final_shortlist.txt --samples 10 --json sz.json
```

结果按 TTFB 中位数排序，`colo=SZX` 表示接入深圳节点。

无 Python 的 Windows 机器可用 PowerShell 一行版：
```powershell
curl.exe -o NUL -s -w "%{time_connect} %{time_starttransfer}`n" "https://域名/cdn-cgi/trace"
```

---

## 三、CI 分片扫描（`.github/workflows/cfprobe-scan.yml`）

流水线用 **matrix 策略**把 100 万域名拆成 8 份，同时在 8 台 runner 上扫：

- `strategy.matrix.shard: [0..7]` + `max-parallel: 8`，8 个 job 并发，`fail-fast: false` 让单片失败不连坐；
- 每片跑 `scan_fast.py --shard i/8 --out out` → `filter_candidates.py`，结果各自上传 artifact `cfscan-i`；
- 汇总 job `merge` 下载全部 artifact、拼接 `dns_results.jsonl`、**只跑一次** `filter` + `refine`，然后提交到 `results/`；
- 结果提交只发生在 merge 里，避免 8 个 job 同时 push 打架；
- 触发方式：手动 `workflow_dispatch`、`schedule` 每周一 02:00、或改动 `tools/**` 时自动跑。

手动触发时可填两个参数：`concurrency`（每片并发，默认 80，8 片合计 640）和 `limit`（只扫前 N 个域名，0 为全量，用于快速验证）。

并发上限参考：GitHub Free 账号级 20 个并发 job，一个 matrix 最多 256 个 job，8 片远低于上限；public 仓库 Linux runner 为 4 vCPU / 16 GB，分钟数不计费。

产出物：
- `results/summary.json` — 各分片扫描统计 + 合计
- `results/final_shortlist.txt` — 精筛短名单（入库）
- artifact `cfprobe-candidates` — `candidates.json` 等明细（30 天保留）

---

## 四、重要认知（避免踩坑）

### 1. "延迟高低"不是域名属性

Cloudflare 是 **anycast**。从深圳访问任何 CF 代理域名，都会就近接入 SZX/香港节点，延迟基本一致（通常 10–40ms）。不存在"某个域名到深圳延迟特别低"这回事——除非它走了中国大陆特殊线路（那属于另外的产品，如中国网络接入，仅 Enterprise 且需备案）。

**真正的差异**：
- 是否走了 CF 代理（灰云 DNS-only 域名没有加速效果）
- 源站响应速度（回源慢 → TTFB 慢）
- 是否启用 Argo（智能路由，Enterprise 典型功能）

### 2. "没被任何地方收录"与"能找到"本质矛盾

发现域名的途径（CT 日志、搜索引擎、DNS 数据库、Top 排名表）**本身就是"收录"**。
如果真的"任何数据库都没有"，唯一发现方法是暴力枚举，命中率极低，也无法命中"恰好是个人 Enterprise"这种稀有组合。

因此本工具的设计是：**从已知列表出发做筛选**，再对结果做收录状态验证（第 4 步），找出"确实存在但收录很少"的域名（`GHOST` 级别）。

### 3. Enterprise 判定无法 100% 确定

自定义 NS / Foundation DNS / Secondary DNS 是 **Enterprise（或高价位套餐）专属功能**，但：
- Cloudflare 自己的域名、合作方域名会被误标
- 个别大客户走特殊配置
- DNS 服务商的白标 NS 会造成大量误报（已剔除）

结论请当作"高概率候选"，重要用途前建议人工复核（看 WHOIS、官网、免责声明页等）。

---

## 五、示例输出（前 5.2 万域名扫描结果）

`example_output/final_shortlist.txt` 是实测跑出来的短名单节选，包含类似这样的域名：

```
cums.net         ns1.cums.net;ns2.cums.net          # 自有 NS，小站
pushover.net     ns1.pushover.net;ns2.pushover.net  # 独立开发者服务
hide.me          ns1.hide.me;ns2.hide.me            # VPN 小公司
theqoo.net       ns1.theqoo.net;ns2.theqoo.net      # 韩国小众论坛
fanbox.cc        ns1.fanbox.cc;ns2.fanbox.cc        # 创作者平台
```

`example_output/sample_52k_candidates.json` 是全量分级结果样例。

---

## 六、常见问题

**Q: 扫描需要多久？**
A: 本地单进程 750 域名/秒左右；100 万域名约 22 分钟。CI 上 8 片并行，每片约 15 分钟。

**Q: 会被 Cloudflare 限流吗？**
A: DoH 接口实测 400 并发零失败率。若出现大量 ERROR，把 `-c` 降到 200（CI 里改 `concurrency` 输入）。

**Q: crt.sh 一直超时？**
A: crt.sh 本身不稳定（常年 502）。`index_check.py` 已内置重试，若仍失败则该域名标 `UNCERTAIN`，可稍后重跑。

**Q: 为什么不查搜索引擎收录？**
A: Bing/DDG 对脚本请求有反爬，返回结果与实际不符（实测 `site:zoom.us` 返回微软官网）。已从判定逻辑中移除，避免误导。
