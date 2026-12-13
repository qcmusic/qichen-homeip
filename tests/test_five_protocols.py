"""订阅五协议回归：SOCKS5 入站保留生成，但不进订阅/短链/Clash。"""
import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import laobing_singbox as sg

class FiveProtocolTests(unittest.TestCase):
    def test_socks_inbound_kept_not_in_subscription(self):
        s = sg.default_settings("203.0.113.10")
        cfg = sg.build_config(s)
        self.assertIn("in-socks", [i["tag"] for i in cfg["inbounds"]])
        links = sg.share_links(s)
        self.assertEqual(sorted(links), ["anytls","hy2","tuic","vless","vmess"])
        self.assertNotIn("socks://", "\n".join(links.values()))
        self.assertNotIn("socks5", sg.clash_yaml(s))
        self.assertNotIn("SOCKS5", sg.clash_yaml(s))
        home = [o for o in cfg["outbounds"] if o["tag"]=="home"][0]
        self.assertEqual((home["server"], home["server_port"]), ("127.0.0.1", 8500))

if __name__ == "__main__":
    unittest.main()
