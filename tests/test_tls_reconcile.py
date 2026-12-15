"""TLS 证书对账回归测试：三档证书下订阅参数必须与服务端证书自洽。

历史 bug：重装后 sing-box 未重启、服务端 presenting 旧自签证书，
订阅却按正规证书省略 insecure，Hy2/TUIC/AnyTLS 全 -1；
acme 跳过续期（rc=2）被误判失败还会自签覆盖好证书。
"""
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

os.environ["LAOBING_NO_SERVICE_RESTART"] = "1"

import laobing_features as lb
import laobing_singbox as sg


def _selfsigned(d: Path, san: str, cn="test.example.com"):
    cert, key = d / "panel-cert.pem", d / "panel-key.pem"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "ec",
         "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
         "-keyout", str(key), "-out", str(cert), "-days", "365",
         "-subj", f"/CN={cn}", "-addext", f"subjectAltName={san}"],
        capture_output=True, check=True)
    return cert, key


class TlsReconcileTests(unittest.TestCase):
    def _run(self, mode, host, san):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            _selfsigned(d, san)
            (d / "cert_status.json").write_text(json.dumps(
                {"mode": mode, "host": host, "expires": "", "note": ""}))
            s = sg.default_settings(host)
            lb.save_settings(d, s)
            cfg = json.loads((d / "sing-box.json").read_text())
            saved = json.loads((d / "laobing_settings.json").read_text())
            return s, sg.share_links(s), cfg, saved

    def test_selfsigned_uses_pin_and_insecure(self):
        s, links, cfg, saved = self._run(
            "selfsigned", "test.example.com", "DNS:test.example.com")
        self.assertTrue(s["tls_insecure"])
        self.assertEqual(len(s["tls_pin_sha256"]), 64)
        self.assertIn("insecure=0&pinSHA256=" + s["tls_pin_sha256"],
                      links["hy2"])
        self.assertIn("allow_insecure=1", links["tuic"])
        self.assertIn("insecure=1", links["anytls"])
        # 配置证书路径与设置落盘一致（不再半截状态）
        hy2 = [i for i in cfg["inbounds"] if i["type"] == "hysteria2"][0]
        self.assertEqual(hy2["tls"]["certificate_path"],
                         saved["cert_path"])
        self.assertTrue(saved["cert_path"].endswith("panel-cert.pem"))

    def test_proper_mode_but_cert_mismatch_downgrades(self):
        # cert_status 说 domain，证书 SAN 却是别的域名：必须降级
        # insecure+pin，绝不省略 insecure 对着错证书校验。
        s, links, _, _ = self._run(
            "domain", "bigtokyo.example.com", "DNS:other.example.com")
        self.assertTrue(s["tls_insecure"])
        self.assertEqual(len(s["tls_pin_sha256"]), 64)
        self.assertIn("pinSHA256=", links["hy2"])
        self.assertIn("allow_insecure=1", links["tuic"])

    def _rebind(self, d, mode, host, san):
        """模拟重跑安装器：换证书 + 写 cert_status，再 load/save 对账。"""
        _selfsigned(d, san)
        (d / "cert_status.json").write_text(json.dumps(
            {"mode": mode, "host": host, "expires": "", "note": ""}))
        s = lb.load_settings(d)
        lb.save_settings(d, s)
        return s

    def test_rebind_ip_to_domain_updates_tls_host(self):
        # 悉尼机实测 bug：IP 证书首装后绑域名重装，证书换了域名证书，
        # tls_host/tls_sni 却停在 IP，订阅校验失败。
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            s = self._rebind(d, "ip", "1.2.3.4", "IP:1.2.3.4")
            self.assertEqual(s["tls_host"], "1.2.3.4")
            self.assertFalse(s["tls_insecure"])
            s = self._rebind(d, "domain", "sydney.example.com",
                             "DNS:sydney.example.com")
            self.assertEqual(s["tls_host"], "sydney.example.com")
            self.assertEqual(s["tls_sni"], "sydney.example.com")
            self.assertFalse(s["tls_insecure"])
            links = sg.share_links(s)
            self.assertIn("@sydney.example.com:", links["hy2"])
            self.assertIn("sni=sydney.example.com", links["hy2"])
            self.assertIn("@sydney.example.com:", links["tuic"])
            self.assertIn("@sydney.example.com:", links["anytls"])
            saved = json.loads((d / "laobing_settings.json").read_text())
            self.assertEqual(saved["tls_host"], "sydney.example.com")

    def test_rebind_domain_change_and_back_to_ip(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            s = self._rebind(d, "domain", "old.example.com",
                             "DNS:old.example.com")
            self.assertEqual(s["tls_host"], "old.example.com")
            s = self._rebind(d, "domain", "new.example.com",
                             "DNS:new.example.com")
            self.assertEqual(s["tls_host"], "new.example.com")
            self.assertEqual(s["tls_sni"], "new.example.com")
            s = self._rebind(d, "ip", "5.6.7.8", "IP:5.6.7.8")
            self.assertEqual(s["tls_host"], "5.6.7.8")
            self.assertEqual(s["tls_sni"], "5.6.7.8")
            self.assertFalse(s["tls_insecure"])

    def test_manual_external_cert_not_overwritten(self):
        # 人工指向面板外的正规证书仍不覆盖（中转机场景）。
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            ext = d / "manual-cert.pem"
            ext_key = d / "manual-key.pem"
            subprocess.run(
                ["openssl", "req", "-x509", "-newkey", "ec",
                 "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                 "-keyout", str(ext_key), "-out", str(ext), "-days", "365",
                 "-subj", "/CN=manual.example.com",
                 "-addext", "subjectAltName=DNS:manual.example.com"],
                capture_output=True, check=True)
            s = self._rebind(d, "ip", "1.2.3.4", "IP:1.2.3.4")
            s.update({"tls_cert_path": str(ext),
                      "tls_key_path": str(ext_key),
                      "tls_host": "manual.example.com",
                      "tls_sni": "manual.example.com",
                      "tls_insecure": False})
            lb.save_settings(d, s)
            s = self._rebind(d, "domain", "other.example.com",
                             "DNS:other.example.com")
            self.assertEqual(s["tls_host"], "manual.example.com")
            self.assertEqual(s["tls_sni"], "manual.example.com")

    def test_cert_covers_host(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            cert, _ = _selfsigned(d, "DNS:test.example.com,IP:1.2.3.4")
            self.assertTrue(lb._cert_covers_host(cert, "test.example.com"))
            self.assertTrue(lb._cert_covers_host(cert, "1.2.3.4"))
            self.assertFalse(lb._cert_covers_host(cert, "nope.example.com"))


if __name__ == "__main__":
    unittest.main()
