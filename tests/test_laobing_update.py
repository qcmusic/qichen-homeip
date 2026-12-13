import io
import json
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import laobing_update as upd

SHA = "a" * 40


def fake_tarball() -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name in upd.REQUIRED:
            data = b"# new\n" if name.endswith(".py") else b"2.1.10\n"
            info = tarfile.TarInfo(f"laobing-homeip-{SHA}/{name}")
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


class CheckMainTests(unittest.TestCase):
    def test_no_release_needed_and_unknown_current(self):
        payload = json.dumps({"sha": SHA, "commit": {
            "message": "fix things\n\nbody",
            "committer": {"date": "2026-12-13T00:00:00Z"}}}).encode()
        with tempfile.TemporaryDirectory() as td, \
                mock.patch.object(upd, "_get", return_value=payload):
            result = upd.check_main(Path(td), "2.1.10")
        self.assertTrue(result["update_available"])
        self.assertEqual("fix things", result["latest_message"])

    def test_up_to_date(self):
        payload = json.dumps({"sha": SHA, "commit": {"message": "x"}}).encode()
        with tempfile.TemporaryDirectory() as td:
            Path(td, "laobing_build.json").write_text(json.dumps({"commit": SHA}))
            with mock.patch.object(upd, "_get", return_value=payload):
                result = upd.check_main(Path(td), "2.1.10")
        self.assertFalse(result["update_available"])


class ApplyTests(unittest.TestCase):
    def test_apply_replaces_code_keeps_data(self):
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            app, data = home / "app", home / "data"
            app.mkdir(); data.mkdir()
            (app / "vpngate_manager.py").write_text("# old\n")
            (data / "ui_auth.json").write_text('{"keep": true}')
            with mock.patch.object(upd, "_get", return_value=fake_tarball()), \
                    mock.patch.object(upd, "_restart"), \
                    mock.patch.object(upd, "_healthy", return_value=True):
                upd.apply_update(app, data, SHA)
            self.assertEqual("# new\n", (app / "vpngate_manager.py").read_text())
            self.assertEqual('{"keep": true}', (data / "ui_auth.json").read_text())
            self.assertEqual(SHA, json.loads((data / "laobing_build.json").read_text())["commit"])
            self.assertTrue(any(p.name.startswith("app.bak-") for p in home.iterdir()))

    def test_rollback_on_unhealthy(self):
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            app, data = home / "app", home / "data"
            app.mkdir(); data.mkdir()
            (app / "vpngate_manager.py").write_text("# old\n")
            with mock.patch.object(upd, "_get", return_value=fake_tarball()), \
                    mock.patch.object(upd, "_restart"), \
                    mock.patch.object(upd, "_healthy", return_value=False):
                with self.assertRaises(RuntimeError):
                    upd.apply_update(app, data, SHA)
            self.assertEqual("# old\n", (app / "vpngate_manager.py").read_text())


if __name__ == "__main__":
    unittest.main()
