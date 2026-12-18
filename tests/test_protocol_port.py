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
