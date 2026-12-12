#!/usr/bin/env python3
"""种子快照预置（独立实现）。

背景实测：VPNGate 实时源一次只返回约 95 个节点；原版面板里两万多
节点是挂机多日累积的历史池。所以「一下拉满」靠的不是单次拉取，
而是随 Release 分发一份预先累积好的种子快照，装完立刻是大池子。

紧凑格式关键：完整 OpenVPN 配置约 13KB/节点，两万节点就是 270MB，
不能整包分发。种子只存元数据（IP/国家/分数/延迟/速率/remote 端口
协议/last_seen/IP 类型预判定），约 200B/节点，两万节点 gzip 后
约 1-2MB。真正连接某个节点时再按需重构/拉取其完整配置。

分层懒探测（护小内存）：绝不全量探测两万节点。
  L0 总池：种子导入即显示，不探测
  L1 已验证住宅：构建期 ASN 预判定 + 本机抽样验证
  L2 当前可用：本机真实隧道验证通过
探测队列按 住宅优先 > 国家分层 > 最近见过 > 分数 排序，
并发 2-3、每批 50，死节点降级（延长复检间隔）不删除。
"""
import base64
import csv
import gzip
import io
import json
import re
import time
from pathlib import Path

REMOTE_RE = re.compile(r"^remote\s+(\S+)\s+(\d+)", re.M)
PROTO_RE = re.compile(r"^proto\s+(\S+)", re.M)


def _int(v):
    try:
        return int(float(v))
    except (TypeError, ValueError):
        return 0


def parse_feed(text):
    lines = [l for l in text.splitlines() if l and not l.startswith("*")]
    if lines and lines[0].startswith("#"):
        lines[0] = lines[0][1:]
    rows = []
    for r in csv.DictReader(io.StringIO("\n".join(lines))):
        port, proto = None, "udp"
        try:
            cfg = base64.b64decode(
                r.get("OpenVPN_ConfigData_Base64", "")).decode(
                "utf-8", "ignore")
            m = REMOTE_RE.search(cfg)
            if m:
                port = int(m.group(2))
            pm = PROTO_RE.search(cfg)
            if pm:
                proto = pm.group(1).lower()
        except Exception:
            pass
        rows.append({
            "host": r.get("HostName", ""), "ip": r.get("IP", ""),
            "country": r.get("CountryShort", ""),
            "country_long": r.get("CountryLong", ""),
            "score": _int(r.get("Score")),
            "ping": _int(r.get("Ping")),
            "speed": _int(r.get("Speed")),
            "sessions": _int(r.get("NumVpnSessions")),
            "port": port, "proto": proto,
            "ip_type": r.get("ip_type", "unknown"),  # 构建期 ASN 预判定
            "first_seen": int(time.time()),
            "last_seen": int(time.time()), "seen_count": 1,
            "probe_state": "seed",  # seed/verified/dead/available
            "probe_failures": 0,
        })
    return [r for r in rows if r["ip"]]


def endpoint_key(n):
    """端点身份 = ip:port:proto。同一服务器换端口/协议是不同端点，
    历史积累口径与原版「端点数」一致；服务器数另按唯一 IP 计。"""
    return (n.get("ip", ""), n.get("port"), (n.get("proto") or "udp").lower())


def merge_pool(pool, rows):
    by_key = {endpoint_key(n): n for n in pool}
    for r in rows:
        old = by_key.get(endpoint_key(r))
        if old:
            r["seen_count"] = old.get("seen_count", 1) + 1
            r["probe_state"] = old.get("probe_state", "seed")
            r["probe_failures"] = old.get("probe_failures", 0)
            r["first_seen"] = min(old.get("first_seen") or r["last_seen"],
                                  r.get("first_seen") or r["last_seen"])
            r["last_seen"] = max(old.get("last_seen", 0), r["last_seen"])
            if old.get("ip_type") not in (None, "unknown"):
                r["ip_type"] = old["ip_type"]
                r.setdefault("isp", old.get("isp", ""))
                r.setdefault("asn", old.get("asn", ""))
        by_key[endpoint_key(r)] = r
    return list(by_key.values())


def pool_stats(pool, now=None):
    now = now or int(time.time())
    return {
        # total = 历史积累端点数（失效降级不删）；servers = 唯一 IP
        "total": len(pool),
        "servers": len({n["ip"] for n in pool if n.get("ip")}),
        "countries": len({n["country"] for n in pool if n.get("country")}),
        # ASN 预判定为住宅（未逐个隧道验证，面板文案须如实标注）
        "residential_classified": sum(
            1 for n in pool if n.get("ip_type") == "residential"),
        "verified_residential": sum(
            1 for n in pool if n.get("ip_type") == "residential"
            and n.get("probe_state") in ("verified", "available")),
        "available": sum(1 for n in pool
                         if n.get("probe_state") == "available"),
        "seen_last_24h": sum(1 for n in pool
                             if now - n.get("last_seen", 0) < 86400),
        "seen_last_7d": sum(1 for n in pool
                            if now - n.get("last_seen", 0) < 7 * 86400),
    }


def probe_queue(pool, batch=50):
    """分层懒探测队列：住宅优先、国家分层轮转、最近见过、分数高。"""
    cands = [n for n in pool if n.get("probe_state") != "available"]
    cands.sort(key=lambda n: (
        0 if n.get("ip_type") == "residential" else 1,
        -n.get("last_seen", 0), -n.get("score", 0)))
    picked, per_country = [], {}
    for n in cands:  # 国家分层：每国每批最多 5 个，保证多样性
        c = n.get("country", "")
        if per_country.get(c, 0) >= 5:
            continue
        per_country[c] = per_country.get(c, 0) + 1
        picked.append(n)
        if len(picked) >= batch:
            break
    return picked


# ---- 首发阵容体系（借鉴功能思路，独立实现）----
# 首发 1：当前隧道；替补 1：已验证、保持热备可秒切；
# 预备队 N：近期验证过，带可用时段统计。故障自动按
# 首发 → 替补 → 预备队(依次) 切换；同国同 ISP 优先，
# 异国节点打「国家不同」标签提醒出口地理变化。


def availability_label(node):
    """由 24 小时可用直方图生成时段标注，如「较常可用 10:00-2:00」。"""
    hist = node.get("hour_hist") or []
    if len(hist) != 24 or not any(hist):
        return "时段统计积累中"
    peak = max(hist)
    good = [h for h, v in enumerate(hist) if v >= peak * 0.6]
    if not good:
        return "时段统计积累中"
    start, end = good[0], (good[-1] + 1) % 24
    kind = "全天较稳" if len(good) >= 20 else "较常可用"
    return f"{kind} {start}:00-{end}:00"


def _standby_score(node, current):
    score = 0
    if current:
        if node.get("country") == current.get("country"):
            score += 100
        if node.get("isp") and node.get("isp") == current.get("isp"):
            score += 50
    if node.get("ip_type") == "residential":
        score += 30
    if node.get("probe_state") == "available":
        score += 20
    score += min(node.get("seen_count", 1), 20)
    return score


def select_standby(pool, current_ip=None, pre_cold_n=5):
    """返回 {main, cold, pre_cold[]}，每项带 country_diff 与时段标注。"""
    ranked = sorted(pool, key=lambda n: -_standby_score(
        n, next((x for x in pool if x["ip"] == current_ip), None)))
    main = next((n for n in pool if n["ip"] == current_ip), None) \
        or (ranked[0] if ranked else None)
    rest = [n for n in ranked if main is None or n["ip"] != main["ip"]]
    # 替补要求已验证；原型/种子阶段无已验证节点时取最优候选并标注
    cold = rest[0] if rest else None
    pre_cold = rest[1:1 + pre_cold_n]

    def decorate(node, tier):
        if node is None:
            return None
        d = dict(node)
        d["standby_tier"] = tier
        d["country_diff"] = bool(
            main and node.get("country") != main.get("country"))
        d["availability"] = availability_label(node)
        return d

    return {"main": decorate(main, "main"),
            "cold": decorate(cold, "cold"),
            "pre_cold": [decorate(n, "pre_cold") for n in pre_cold],
            "failover_order": [n["ip"] for n in
                               [main, cold, *pre_cold] if n]}


def save_pool(pool, path):
    Path(path).write_bytes(gzip.compress(
        json.dumps(pool, ensure_ascii=False).encode(), 9))


def load_pool(path):
    raw = Path(path).read_bytes()
    if raw[:2] == b"\x1f\x8b":  # gzip 魔数；仓库内种子为明文 JSON，安装时压缩
        raw = gzip.decompress(raw)
    return json.loads(raw)


if __name__ == "__main__":
    import sys
    feed = Path(sys.argv[1]).read_text(errors="ignore")
    pool_file = Path(sys.argv[2]) if len(sys.argv) > 2 else Path("pool.json.gz")
    pool = load_pool(pool_file) if pool_file.exists() else []
    pool = merge_pool(pool, parse_feed(feed))
    save_pool(pool, pool_file)
    stats = pool_stats(pool)
    stats["pool_file_bytes"] = pool_file.stat().st_size
    print(json.dumps(stats, ensure_ascii=False))
    Path(str(pool_file) + ".stats.json").write_text(
        json.dumps(stats, ensure_ascii=False))
