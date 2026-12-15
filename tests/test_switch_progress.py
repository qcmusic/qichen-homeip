import pathlib
import unittest

SRC = (pathlib.Path(__file__).resolve().parent.parent / "vpngate_manager.py").read_text(encoding="utf-8")


class SwitchProgressTests(unittest.TestCase):
    def test_steps_defined(self):
        self.assertIn('SWITCH_STEPS = ["连接隧道", "等待握手", "配置路由", "测速", "出口验证", "完成"]', SRC)

    def test_connect_reports_each_stage(self):
        for stage in range(6):
            self.assertIn(f"set_switch_progress({stage},", SRC)
        self.assertIn('set_switch_progress(switch_stage, "failed"', SRC)

    def test_popup_ui_present(self):
        for token in ("lb_switch_pop", "lbRenderSwitchPop", "LB_SWITCH_STEPS", "lbSwitchDismiss"):
            self.assertIn(token, SRC)

    def test_failure_no_alert(self):
        self.assertNotIn('alert("连接失败', SRC)


if __name__ == "__main__":
    unittest.main()
