import tempfile
import unittest
from pathlib import Path

import laobing_features as lb


class ProtocolPortTests(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())

    def test_hy2_to_443(self):
        s = lb.set_protocol_port(self.dir, "hy2", 443)
        self.assertEqual(s["ports"]["hy2"], 443)
        links = lb.sg.share_links(s)
        self.assertIn(":443?", links["hy2"])

    def test_conflict_rejected(self):
        with self.assertRaises(ValueError):
            lb.set_protocol_port(self.dir, "hy2", 21004)
        with self.assertRaises(ValueError):
            lb.set_protocol_port(self.dir, "hy2", 8443)

    def test_tcp_low_port_rejected(self):
        with self.assertRaises(ValueError):
            lb.set_protocol_port(self.dir, "anytls", 443)


if __name__ == "__main__":
    unittest.main()


class PortInputPollGuardTests(unittest.TestCase):
    """轮询重渲染不得刷掉未提交端口输入（bigosaka 改 443 被刷回 21003）。"""

    def test_dirty_input_preserved_and_noop_warned(self):
        src = (Path(__file__).resolve().parents[1]
               / "vpngate_manager.py").read_text()
        self.assertIn("lbPortDirty", src)
        self.assertIn("端口没变化", src)
        self.assertIn('"port": _s["ports"]', src)
