import os, socket, sys, tempfile, threading, time, unittest
from pathlib import Path
from unittest import mock
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("VPNGATE_DATA_DIR", tempfile.mkdtemp())
import vpngate_manager as manager

class ProbeSpeedTests(unittest.TestCase):
    def test_tcp_prescreen_dead_port_fast(self):
        node = {"id": "x", "proto": "tcp", "remote_host": "192.0.2.1",
                "remote_port": 1194, "config_text": "proto tcp\n"}
        with mock.patch.object(manager.socket, "create_connection",
                               side_effect=OSError("refused")):
            ok, lat, msg = manager.port_prescreen(node)
        self.assertFalse(ok); self.assertIn("快筛", msg)

    def test_udp_skips_prescreen(self):
        node = {"id": "x", "proto": "udp", "remote_host": "192.0.2.1",
                "remote_port": 1194}
        self.assertTrue(manager.port_prescreen(node)[0])

    def test_worker_count_caps_on_low_memory(self):
        with mock.patch.object(manager, "_mem_available_mb", return_value=150):
            self.assertEqual(3, manager.probe_worker_count(8))
        with mock.patch.object(manager, "_mem_available_mb", return_value=600):
            self.assertEqual(8, manager.probe_worker_count(8))

    def test_prescreen_batch_parallel(self):
        nodes = [{"id": str(i), "proto": "tcp", "remote_host": "192.0.2.1",
                  "remote_port": 1194} for i in range(20)]
        def slow(*a, **k):
            time.sleep(0.2); raise OSError("x")
        start = time.time()
        with mock.patch.object(manager.socket, "create_connection", side_effect=slow):
            out = manager.prescreen_batch(nodes)
        self.assertEqual(20, len(out))
        self.assertLess(time.time() - start, 1.0)  # 并行而非串行 4 秒

if __name__ == "__main__":
    unittest.main()
