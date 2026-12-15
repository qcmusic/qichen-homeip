import gzip
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import laobing_features as lb
import laobing_seed as seed
import laobing_update as upd

# 测试不吃仓库随包种子（7,561 端点），自愈合并单独用假种子测
os.environ["LAOBING_BUNDLED_SEED"] = "/nonexistent/seed_pool.json"

NOW = int(time.time())


def meta(ip, country="US", port=443, proto="tcp", ip_type="residential",
         last_seen=NOW, score=100):
    return {"host": "h", "ip": ip, "country": country,
            "country_long": "United States", "score": score, "ping": 10,
            "speed": 1000, "sessions": 1, "port": port, "proto": proto,
            "ip_type": ip_type, "first_seen": last_seen,
            "last_seen": last_seen, "seen_count": 1,
            "probe_state": "seed", "probe_failures": 0}


class SeedCountryTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.data = Path(self.td.name)
        pool = [meta("1.1.1.1", last_seen=NOW - 90000),          # 旧
                meta("2.2.2.2", ip_type="hosting"),               # 近24机房
                meta("3.3.3.3"),                                  # 近24住宅
                meta("4.4.4.4", country="JP"),
                meta("5.5.5.5", port=None)]                       # 无端口
        seed.save_pool(pool, self.data / "seed_pool.json.gz")

    def tearDown(self):
        self.td.cleanup()

    def test_countries_aggregate(self):
        countries = {c["code"]: c for c in lb.seed_countries(self.data)}
        self.assertEqual(4, countries["US"]["count"])
        self.assertEqual(3, countries["US"]["recent24"])

    def test_country_nodes_recent_residential_first(self):
        rows = lb.seed_country_nodes(self.data, "US")
        self.assertEqual(["3.3.3.3", "2.2.2.2", "1.1.1.1"],
                         [r["ip"] for r in rows])

    def test_bad_code(self):
        self.assertEqual([], lb.seed_country_nodes(self.data, "USA"))


class DynamicPoolStatsTests(unittest.TestCase):
    def test_seen_24h_recomputed_and_live_union(self):
        with tempfile.TemporaryDirectory() as td:
            data = Path(td)
            seed.save_pool([meta("1.1.1.1", last_seen=NOW - 90000),
                            meta("2.2.2.2", country="JP")],
                           data / "seed_pool.json.gz")
            tiers = lb.pool_tiers([], data, now=NOW)
            self.assertEqual((2, 1), (tiers["total"],
                                      tiers["seen_last_24h"]))
            # 时间推进后近24h 动态衰减，不吃缓存旧值
            tiers = lb.pool_tiers([], data, now=NOW + 90000)
            self.assertEqual(0, tiers["seen_last_24h"])
            # 本机实时新端点去重合并进总池与近24h
            live = [{"ip": "8.8.8.8", "remote_port": 1194,
                     "proto": "udp", "country_short": "KR",
                     "ip_type": "residential", "fetched_at": NOW,
                     "probe_status": "available"}]
            tiers = lb.pool_tiers(live, data, now=NOW)
            self.assertEqual(3, tiers["total"])
            self.assertEqual(3, tiers["countries"])
            self.assertEqual(2, tiers["seen_last_24h"])

    def test_record_live_updates_last_seen_and_total(self):
        with tempfile.TemporaryDirectory() as td:
            data = Path(td)
            seed.save_pool([meta("1.1.1.1", last_seen=NOW - 90000)],
                           data / "seed_pool.json.gz")
            live = [{"ip": "1.1.1.1", "remote_port": 443,
                     "proto": "tcp", "country_short": "US"},
                    {"ip": "8.8.8.8", "remote_port": 1194,
                     "proto": "udp", "country_short": "KR"}]
            self.assertEqual(2, lb.record_live_nodes(data, live, now=NOW))
            tiers = lb.pool_tiers([], data, now=NOW)
            self.assertEqual((2, 2), (tiers["total"],
                                      tiers["seen_last_24h"]))


class MergeSeedTests(unittest.TestCase):
    def test_merge_keeps_local_and_adds_new(self):
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            app, data = home / "app", home / "data"
            (app / "seed").mkdir(parents=True)
            data.mkdir()
            (app / "seed" / "seed_pool.json").write_text(json.dumps(
                [meta("1.1.1.1"), meta("9.9.9.9")]))
            seed.save_pool([meta("1.1.1.1")], data / "seed_pool.json.gz")
            total = upd.merge_seed(app, data)
            self.assertEqual(2, total)
            ips = {n["ip"] for n in seed.load_pool(data / "seed_pool.json.gz")}
            self.assertEqual({"1.1.1.1", "9.9.9.9"}, ips)

    def test_bundled_seed_self_heal_after_update(self):
        # 东京机场景：旧版 worker 更新没执行种子合并，data 仍是旧池，
        # 新版面板首次统计应自愈合并随包种子，且只合并一次
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            data = home / "data"
            data.mkdir()
            seed.save_pool([meta("1.1.1.1", last_seen=NOW - 90000)],
                           data / "seed_pool.json.gz")
            bundled = home / "seed_pool.json"
            bundled.write_text(json.dumps(
                [meta("1.1.1.1"), meta("9.9.9.9", country="JP"),
                 meta("8.8.8.8", country="KR")]))
            lb._seed_cache["bundled_checked"] = None
            total = lb.ensure_bundled_seed_merged(data, bundled)
            self.assertEqual(3, total)
            tiers = lb.pool_tiers([], data, now=NOW)
            self.assertEqual((3, 3, 3), (tiers["total"],
                                         tiers["countries"],
                                         tiers["seen_last_24h"]))
            # 标记已写：重复调用不重复合并（seen_count 不再涨）
            lb._seed_cache["bundled_checked"] = None
            self.assertEqual(
                0, lb.ensure_bundled_seed_merged(data, bundled))
            pool = seed.load_pool(data / "seed_pool.json.gz")
            self.assertEqual(3, len(pool))

    def test_status_percent(self):
        with tempfile.TemporaryDirectory() as td:
            upd._status(Path(td), "downloading", "abc")
            status = json.loads(
                (Path(td) / "update_status.json").read_text())
            self.assertEqual(15, status["percent"])
            upd._status(Path(td), "done", "abc")
            status = json.loads(
                (Path(td) / "update_status.json").read_text())
            self.assertEqual(100, status["percent"])


if __name__ == "__main__":
    unittest.main()
