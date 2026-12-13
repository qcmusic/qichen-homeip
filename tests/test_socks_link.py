"""SOCKS5 订阅链接回归测试。

历史现象：其余五协议正常、唯 SOCKS5 延迟 -1。链接 userinfo 里的
凭据编码必须 URL-safe 且与 sing-box 入站账号密码严格一致，
否则客户端解析出的凭据对不上、节点在但连不上。
"""
import base64
import os
import unittest
import urllib.parse

os.environ["LAOBING_NO_SERVICE_RESTART"] = "1"

import laobing_singbox as sg


def v2rayn_parse_socks(link):
    """模拟 v2rayN SocksFmt.ResolveSocksNew：Uri 解析 + UrlDecode
    userinfo + Base64Decode（-_->+/、去空格、补填充）。"""
    u = urllib.parse.urlsplit(link)
    raw = urllib.parse.unquote(u.netloc.rsplit("@", 1)[0])
    if ":" in raw:
        user, pw = raw.split(":", 1)
    else:
        b64 = raw.replace("-", "+").replace("_", "/").replace(" ", "")
        b64 += "=" * (-len(b64) % 4)
        user, pw = base64.b64decode(b64).decode().split(":", 1)
    return user, pw, u.hostname, u.port


class SocksLinkTests(unittest.TestCase):
    def test_default_password_alnum(self):
        for _ in range(50):
            pw = sg.default_settings("h.example.com")["socks_password"]
            self.assertTrue(pw.isalnum(), pw)
            self.assertEqual(len(pw), 24)

    def test_link_roundtrip_and_config_match(self):
        for pw in ("abc-DEF_123", "x" * 24, "p@ss:w/rd+=", "中文密码"):
            s = sg.default_settings("bigtokyo.example.com")
            s["socks_username"] = "laobing"
            s["socks_password"] = pw
            link = sg.share_links(s)["socks"]
            # 明文 user:pass：旧版 v2rayN 按冒号拆分也能拿到凭据
            # （base64 userinfo 旧版解析为空账号，真实延迟 -1）
            userinfo = link.split("://", 1)[1].rsplit("@", 1)[0]
            self.assertIn(":", userinfo)
            old_user, old_pw = (urllib.parse.unquote(x)
                                for x in userinfo.split(":", 1))
            self.assertEqual((old_user, old_pw), ("laobing", pw))
            user, got_pw, host, port = v2rayn_parse_socks(link)
            self.assertEqual((user, got_pw), ("laobing", pw))
            self.assertEqual((host, port), ("bigtokyo.example.com", 21006))
            cfg = sg.build_config(s)
            inbound = [i for i in cfg["inbounds"] if i["type"] == "socks"][0]
            self.assertEqual(inbound["listen_port"], 21006)
            self.assertEqual(inbound["users"],
                             [{"username": "laobing", "password": pw}])
            rule = [r for r in cfg["route"]["rules"]
                    if r["inbound"] == ["in-socks"]][0]
            self.assertEqual(rule["outbound"], s["exits"]["socks"])


if __name__ == "__main__":
    unittest.main()
