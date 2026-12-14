import gzip
import json
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import laobing_features as lb
import laobing_seed as seed
import laobing_update as upd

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
