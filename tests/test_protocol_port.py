import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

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

    def test_port_change_opens_host_firewall(self):
        """改端口必须补开本机防火墙，否则 Oracle 本机 REJECT 兜底会拦新端口。"""
        calls = []

        def fake_run(cmd, **kw):
            calls.append(cmd)
            if cmd[:2] == ["ufw", "status"]:
                return subprocess.CompletedProcess(cmd, 0, stdout="Status: inactive")
            if cmd[:2] == ["iptables", "-C"]:
                return subprocess.CompletedProcess(cmd, 1)  # 规则不存在
            return subprocess.CompletedProcess(cmd, 0)

        with mock.patch.object(lb.subprocess, "run", fake_run), \
                mock.patch.dict("os.environ", {"LAOBING_NO_FIREWALL": ""}):
            lb.set_protocol_port(self.dir, "hy2", 443)
        inserts = [c for c in calls if c[:2] == ["iptables", "-I"]]
        self.assertEqual(len(inserts), 1)
        self.assertIn("udp", inserts[0])
        self.assertIn("443", inserts[0])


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
