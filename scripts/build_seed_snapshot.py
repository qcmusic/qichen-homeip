#!/usr/bin/env python3
"""种子快照持续积累流水线（独立实现）。

数据源（只用公开合法来源）：
  1. VPNGate 官方 API www.vpngate.net/api/iphone/（一次约 96 节点，
     仅当前在线；HTTPS 不通时回退 HTTP，内容为公开列表无凭据）
  2. 公开镜像滚动池 GeorgeXie2333/vpngate-list-mirror（MIT，见 NOTICE）
     pool/servers.json：该项目自 2026-09 起每 30 分钟镜像官方 API
     累积的端点元数据（first/last seen、国家、端口），只导入元数据，
     不导入其完整配置。
积累口径：按端点 ip:port:proto 去重合并，失效端点保留降级不删；
ASN/IP 类型预判定（ip-api 批量，按唯一 IP 去重、限速分批）。
种子 gzip 随 Release 分发，安装时导入，装完即大池子。

建议 cron 每 45 分钟跑一轮（云机上跑，不占用户小鸡）。
用法：
  build_seed_snapshot.py [--pool seed/seed_pool.json.gz]
      [--feed file.csv] [--mirror-file pool_servers.json]
      [--no-mirror] [--no-enrich] [--enrich-limit 1500]
"""
import argparse
import datetime
import hashlib
import json
import sys
import time
import urllib.request
from pathlib import Path

APP_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(APP_DIR))
import laobing_seed as seed  # noqa: E402

FEED_URLS = ["https://www.vpngate.net/api/iphone/",
             "http://www.vpngate.net/api/iphone/"]
MIRROR_URL = ("https://cdn.jsdelivr.net/gh/GeorgeXie2333/"
              "vpngate-list-mirror@latest/pool/servers.json")


def fetch(url, timeout=60):
    req = urllib.request.Request(url, headers={"User-Agent": "laobing-homeip"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def fetch_feed():
    last = None
    for url in FEED_URLS:
        try:
            return fetch(url, 40).decode("utf-8", "ignore"), url
        except Exception as e:  # HTTPS 出口受限时回退 HTTP 公开列表
            last = e
    raise last


def _ts(iso):
    try:
        return int(datetime.datetime.fromisoformat(
            iso.replace("Z", "+00:00")).timestamp())
    except Exception:
        return int(time.time())


def mirror_rows(data):
    """镜像滚动池 → 种子行（只取元数据）。"""
    rows = []
    for s in data.get("servers", []):
        targets = s.get("probe_targets") or [{}]
        port = targets[0].get("port")
        rows.append({
            "host": s.get("hostname", ""), "ip": s.get("ip", ""),
            "country": s.get("country_code", ""),
            "country_long": s.get("country_name", ""),
            "score": s.get("score") or 0,
            "ping": s.get("ping_ms") or 0,
            "speed": s.get("speed_bps") or 0,
            "sessions": s.get("num_vpn_sessions") or 0,
            "port": port, "proto": "tcp",
            "ip_type": "unknown",
            "first_seen": _ts(s.get("first_seen_at", "")),
            "last_seen": _ts(s.get("last_seen_at", "")),
            "seen_count": 1, "probe_state": "seed", "probe_failures": 0,
            "source": "mirror-pool",
        })
    return [r for r in rows if r["ip"]]


def enrich_ip_types(pool, limit):
    """ip-api 批量判定 hosting/residential；按唯一 IP 去重，
    每批 100、批间隔 4.5s（免费档 15 请求/分钟）；失败不阻塞。"""
    unknown_ips = []
    seen = set()
    for n in pool:
        if n.get("ip_type") in (None, "unknown") and n["ip"] not in seen:
            seen.add(n["ip"])
            unknown_ips.append(n["ip"])
    todo = unknown_ips[:limit]
    verdict = {}
    for i in range(0, len(todo), 100):
        batch = todo[i:i + 100]
        body = json.dumps([{"query": ip,
                            "fields": "query,hosting,isp,as"}
                           for ip in batch]).encode()
        try:
            req = urllib.request.Request(
                "http://ip-api.com/batch", data=body,
                headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=20) as r:
                results = json.loads(r.read())
        except Exception:
            break
        for res in results:
            if res.get("query"):
                verdict[res["query"]] = (
                    "hosting" if res.get("hosting") else "residential",
                    res.get("isp", ""), res.get("as", ""))
        if i + 100 < len(todo):
            time.sleep(4.5)
    for n in pool:
        v = verdict.get(n["ip"])
        if v and n.get("ip_type") in (None, "unknown"):
            n["ip_type"], n["isp"], n["asn"] = v
    return len(verdict)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pool", default=str(APP_DIR / "seed" / "seed_pool.json.gz"))
    ap.add_argument("--feed", default="", help="本地 feed 文件，缺省拉官方源")
    ap.add_argument("--mirror-file", default="", help="本地镜像池 JSON")
    ap.add_argument("--no-mirror", action="store_true")
    ap.add_argument("--no-enrich", action="store_true")
    ap.add_argument("--enrich-limit", type=int, default=1500,
                    help="每轮最多新判定唯一 IP 数")
    args = ap.parse_args()
    pool_path = Path(args.pool)
    pool_path.parent.mkdir(parents=True, exist_ok=True)
    pool = seed.load_pool(pool_path) if pool_path.exists() else []
    before = len(pool)

    sources = {}
    if args.feed:
        text, src = Path(args.feed).read_text(errors="ignore"), "file"
    else:
        text, src = fetch_feed()
    rows = seed.parse_feed(text)
    for r in rows:
        r["source"] = "vpngate-official"
    sources["official"] = {"url": src, "rows": len(rows)}
    pool = seed.merge_pool(pool, rows)

    if not args.no_mirror:
        try:
            raw = (Path(args.mirror_file).read_bytes() if args.mirror_file
                   else fetch(MIRROR_URL, 90))
            mrows = mirror_rows(json.loads(raw))
            sources["mirror_pool"] = {"rows": len(mrows)}
            pool = seed.merge_pool(pool, mrows)
        except Exception as e:
            sources["mirror_pool"] = {"error": str(e)[:120]}

    enriched = 0 if args.no_enrich else enrich_ip_types(
        pool, args.enrich_limit)
    seed.save_pool(pool, pool_path)
    stats = seed.pool_stats(pool)
    stats.update(before=before, added=len(pool) - before,
                 enriched_ips=enriched, sources=sources,
                 built_at=int(time.time()),
                 pool_file=str(pool_path),
                 pool_bytes=pool_path.stat().st_size,
                 sha256=hashlib.sha256(pool_path.read_bytes()).hexdigest())
    Path(str(pool_path) + ".stats.json").write_text(
        json.dumps(stats, ensure_ascii=False, indent=2))
    with open(pool_path.parent / "growth.jsonl", "a") as f:
        f.write(json.dumps({k: stats[k] for k in
                            ("built_at", "total", "servers", "countries",
                             "added", "pool_bytes")}) + "\n")
    print(json.dumps(stats, ensure_ascii=False))


if __name__ == "__main__":
    main()
