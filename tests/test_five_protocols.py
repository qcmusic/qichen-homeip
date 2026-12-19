"""订阅五协议回归：SOCKS5 入站保留生成，但不进订阅/短链/Clash。"""
import base64
import json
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

    def test_subscription_names_are_unbranded_and_hy2_is_first(self):
        s = sg.default_settings("203.0.113.10")
        expected = [
            "Hysteria2-直连极速",
            "VLESS Reality-家宽",
            "VMess WS-家宽",
            "TUIC5-家宽",
            "AnyTLS-家宽",
        ]
        decoded = base64.b64decode(sg.subscription_base64(s)).decode()
        links = decoded.splitlines()
        self.assertTrue(links[0].startswith("hysteria2://"))
        self.assertTrue(links[1].startswith("vless://"))
        self.assertTrue(links[2].startswith("vmess://"))
        self.assertTrue(links[3].startswith("tuic://"))
        self.assertTrue(links[4].startswith("anytls://"))
        names = [
            links[0].rsplit("#", 1)[1],
            links[1].rsplit("#", 1)[1],
            json.loads(base64.b64decode(links[2][8:]))["ps"],
            links[3].rsplit("#", 1)[1],
            links[4].rsplit("#", 1)[1],
        ]
        self.assertEqual(expected, names)
        clash_proxies = sg.clash_yaml(s).split("proxy-groups:", 1)[0]
        names = [line.split(": ", 1)[1] for line in clash_proxies.splitlines()
                 if line.startswith("  - name: ")]
        self.assertEqual(expected, names)
        self.assertNotIn("启辰科技-", decoded)
        self.assertNotIn("云上老兵-", decoded)

if __name__ == "__main__":
    unittest.main()
