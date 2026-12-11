import copy
import datetime as dt
import io
import json
from pathlib import Path
import re
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import monitor as m
import console_preview


SGR = re.compile(r"\x1b\[[0-9;]*m")
NOW = dt.datetime(2026, 12, 5, tzinfo=dt.timezone.utc)


def snapshot(state="running_ready"):
    return {"interval_seconds": 60, "stale_after_seconds": 150, "sources": {
        "nginx_demo": {"status": "ok", "last_success": NOW.isoformat(), "data": {
            "availability": "collected", "services": [{"service": "nginx", "running": 1,
            "expected": 1, "state": state}]}}}}


class ColorTests(unittest.TestCase):
    def test_service_colors_and_precise_health_words(self):
        for state, code in (("running_ready", "32"), ("running_healthy", "32"),
                            ("running_no_healthcheck", "32"), ("stopped", "90"),
                            ("not_created", "90"), ("running_not_ready", "93"),
                            ("unhealthy", "93"), ("degraded", "93"), ("starting", "93"),
                            ("unknown_health", "93"), ("future_state", "93")):
            with self.subTest(state=state):
                text = m.render(snapshot(state), now=NOW, color=True)
                line = next(x for x in text.splitlines() if "nginx 1/1" in x)
                self.assertTrue(line.startswith("\033[" + code + "mo\033[0m"))
                self.assertIn(state, line)
                if state == "running_no_healthcheck":
                    self.assertIn("health UNKNOWN", line)

    def test_failed_stale_and_never_succeeded_do_not_reuse_green_or_gray(self):
        for state in ("running_ready", "stopped"):
            for mode in ("stale", "error", "never"):
                with self.subTest(state=state, mode=mode):
                    data = snapshot(state)
                    record = data["sources"]["nginx_demo"]
                    now = NOW
                    if mode == "stale":
                        now += dt.timedelta(seconds=151)
                    elif mode == "error":
                        record.update(status="error", reason="source_timeout")
                    else:
                        record["last_success"] = None
                    text = m.render(data, now=now, color=True)
                    self.assertNotIn("\033[32m", text)
                    self.assertNotIn("\033[90m", text)
                    self.assertIn("current state UNKNOWN", text)
                    self.assertIn("CACHED " + state, text)

    def test_plain_and_color_share_words_and_never_mutate_data(self):
        data = snapshot()
        before = copy.deepcopy(data)
        plain = m.render(data, now=NOW)
        colored = m.render(data, now=NOW, color=True)
        self.assertEqual(plain, SGR.sub("", colored))
        self.assertNotIn("\033", plain)
        self.assertEqual(before, data)
        self.assertNotIn("\\u001b", json.dumps(data))
        self.assertTrue(all(ord(c) < 128 for c in plain))

    def test_unknown_desired_and_guest_health_are_explicit(self):
        data = snapshot()
        data["sources"]["nginx_demo"]["data"]["services"][0]["expected"] = None
        text = m.render(data, now=NOW, color=True)
        line = next(x for x in text.splitlines() if "nginx 1/?" in x)
        self.assertTrue(line.startswith("\033[93m"))
        self.assertIn("desired UNKNOWN", line)
        data["sources"] = {"pve": {"status": "ok", "last_success": NOW.isoformat(), "data": {
            "node": "pve", "memory": {"used": 1, "total": 2}, "rootfs": {"used": 1, "total": 2},
            "guests": [{"type": "lxc", "id": 102, "name": "demo", "status": "running"},
                       {"type": "qemu", "id": 100, "name": "off", "status": "stopped"}]}}}
        text = m.render(data, now=NOW, color=True)
        running = next(x for x in text.splitlines() if "102 demo" in x)
        stopped = next(x for x in text.splitlines() if "100 off" in x)
        self.assertTrue(running.startswith("\033[32m"))
        self.assertIn("health UNKNOWN", running)
        self.assertTrue(stopped.startswith("\033[90m"))

    def test_safe_crop_and_untrusted_controls(self):
        text = m.display_line("bad\033[31m\x9b2J" + "x" * 90, 45, "green", True)
        self.assertEqual(len(SGR.sub("", text)), 45)
        self.assertEqual(SGR.findall(text), ["\033[32m", "\033[0m"])
        self.assertNotIn("\x9b", text)
        for width in (1, 2, 45, 80):
            text = m.render(snapshot(), width=width, now=NOW, color=True)
            self.assertTrue(all(len(SGR.sub("", line)) <= width for line in text.splitlines()))

    def test_auto_no_color_and_explicit_override(self):
        class TTY(io.StringIO):
            def isatty(self):
                return True
        tty = TTY()
        self.assertTrue(m.color_enabled("auto", tty, {"TERM": "linux"}))
        for env in ({"TERM": "dumb"}, {"TERM": "linux", "NO_COLOR": ""}, {}):
            self.assertFalse(m.color_enabled("auto", tty, env))
        self.assertFalse(m.color_enabled("auto", io.StringIO(), {"TERM": "linux"}))
        self.assertFalse(m.color_enabled("never", tty, {"TERM": "linux"}))
        self.assertTrue(m.color_enabled("always", io.StringIO(), {"NO_COLOR": "1"}))

    def test_console_preserves_color_and_plain_login_instructions(self):
        text = console_preview.frame(snapshot(), 80, 25, color=True)
        self.assertIn("\033[93mo\033[0m", text)  # Test snapshot is old: cached, not healthy.
        self.assertEqual(len(text.splitlines()), 25)
        self.assertTrue(all(len(SGR.sub("", line)) <= 80 for line in text.splitlines()))
        self.assertIn("NO SHELL / NO LOGIN", text)
        self.assertIn("Ctrl+Alt+F1", text)
        self.assertIn("running alone != healthy", text)
        self.assertNotIn("\033", console_preview.frame(snapshot(), 80, 25))


if __name__ == "__main__":
    unittest.main()
