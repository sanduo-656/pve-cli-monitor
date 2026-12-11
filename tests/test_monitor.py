import asyncio
import datetime as dt
import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import AsyncMock, patch

import monitor as m


class StateTests(unittest.TestCase):
    def test_replica_health_stopped_missing_and_unknown_expected(self):
        instances = [
            {"service": "web", "status": "running", "health": "healthy"},
            {"service": "web", "status": "exited", "health": "healthy"},
            {"service": "bad", "status": "running", "health": "unhealthy"},
            {"service": "boot", "status": "running", "health": "starting"},
            {"service": "plain", "status": "running", "health": None},
            {"service": "off", "status": "exited", "health": "unhealthy"},
            {"service": "extra", "status": "running", "health": "healthy"}]
        states = {x["service"]: x for x in m.service_states(
            instances, {"web": 2, "bad": 1, "boot": 1, "plain": 1, "off": 1, "missing": 1})}
        self.assertEqual(states["web"]["state"], "degraded")
        self.assertEqual(states["web"]["running"], 1)
        self.assertEqual(states["web"]["expected"], 2)
        self.assertEqual(states["bad"]["state"], "running")
        self.assertEqual(states["boot"]["state"], "running")
        self.assertEqual(states["plain"]["state"], "running")
        self.assertEqual(states["off"]["state"], "stopped")
        self.assertEqual(states["missing"]["state"], "not_created")
        self.assertIsNone(states["extra"]["expected"])

    def test_stale_cached_failure_never_looks_current(self):
        stamp = "2026-12-04T16:00:00+00:00"
        snapshot = {"interval_seconds": 30, "stale_after_seconds": 75, "sources": {
            "compose": {"status": "error", "last_success": stamp, "reason": "source_timeout",
                        "data": {"availability": "collected", "services": []}}}}
        text = m.render(snapshot, now=dt.datetime.fromisoformat(stamp) + dt.timedelta(seconds=90))
        self.assertIn("STALE", text)
        self.assertIn("CACHED DATA ONLY", text)
        self.assertIn("current state UNKNOWN", text)
        self.assertIn("source_timeout", text)

    def test_config_rejects_fast_poll_secrets_in_project_and_windows_claims(self):
        for config in ({"interval_seconds": 1}, {"timeout_seconds": 60},
                       {"timeout_seconds": float("nan")}, {"stale_after_seconds": 5},
                       {"windows_ue": {"enabled": True}},
                       {"compose": [{"id": "x", "guest_id": 101, "transport": "pct",
                                     "project": "x; id", "expected_services": {"web": 1}}]}):
            with self.assertRaises(ValueError):
                m.validate(config)

    def test_small_screen_and_terminal_controls(self):
        self.assertNotIn("\033", m.clean("name\033]52;c;bad\007"))
        self.assertNotIn("\x9b", m.clean("name\x9b2J"))
        result = m.render({"interval_seconds": 60, "sources": {}}, width=20, height=2)
        self.assertIn("Terminal too small", result)
        self.assertLessEqual(len(result), 20)

    def test_atomic_file_permission_and_json(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "state.json"
            m.atomic_write(path, {"ok": True})
            self.assertEqual(json.loads(path.read_text()), {"ok": True})
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)


class AsyncTests(unittest.IsolatedAsyncioTestCase):
    async def test_independent_timeout_recovery_and_cached_success(self):
        with tempfile.TemporaryDirectory() as root:
            c = m.Collector({"pve": False, "timeout_seconds": 0.08}, Path(root) / "s.json")
            c.sources.update({x: {"attempts": 0, "last_success": None, "data": None} for x in ("slow", "fast")})
            c.probes = {"slow": AsyncMock(side_effect=lambda deadline: None),
                        "fast": AsyncMock(return_value={"value": 1})}
            async def slow(deadline):
                await asyncio.sleep(10)
            c.probes["slow"] = slow
            tasks = [asyncio.create_task(c.collect_once(x)) for x in ("slow", "fast")]
            await asyncio.sleep(0.02)
            self.assertEqual(c.sources["fast"]["status"], "ok")
            await asyncio.gather(*tasks)
            self.assertEqual(c.sources["slow"]["reason"], "source_timeout")
            success = c.sources["fast"]["last_success"]
            c.probes["fast"] = AsyncMock(side_effect=m.ProbeError("command_unavailable"))
            await c.collect_once("fast")
            self.assertEqual(c.sources["fast"]["data"], {"value": 1})
            self.assertEqual(c.sources["fast"]["last_success"], success)
            self.assertEqual(c.sources["fast"]["status"], "error")
            c.probes["fast"] = AsyncMock(return_value={"value": 2})
            await c.collect_once("fast")
            self.assertEqual(c.sources["fast"]["data"], {"value": 2})
            self.assertIsNone(c.sources["fast"]["reason"])

    async def test_period_loop_no_render_trigger_and_no_overlap(self):
        with tempfile.TemporaryDirectory() as root:
            for interval in (30, 60):
                c = m.Collector({"interval_seconds": interval}, Path(root) / "s.json")
                active, peak, calls = 0, 0, 0
                async def probe(deadline):
                    nonlocal active, peak, calls
                    active += 1
                    peak = max(active, peak)
                    calls += 1
                    active -= 1
                    return {"value": calls}
                c.probes["pve"] = probe
                with patch.object(m.asyncio, "sleep", new_callable=AsyncMock) as sleep:
                    await c.source_loop("pve", 3)
                    self.assertEqual(sleep.await_count, 2)
                    self.assertTrue(all(interval - 1 < call.args[0] <= interval for call in sleep.await_args_list))
                self.assertEqual((calls, peak), (3, 1))
                # A redraw only consumes a snapshot and cannot call a probe.
                for _ in range(10):
                    m.render({"interval_seconds": interval, "sources": {}})
                self.assertEqual(calls, 3)

    async def test_command_timeout_reaps_process(self):
        before = time.monotonic()
        with self.assertRaises(TimeoutError):
            await m.command(["/bin/sleep", "5"], time.monotonic() + 0.05)
        self.assertLess(time.monotonic() - before, 1)

    async def test_guest_stopped_does_not_query_docker(self):
        item = {"guest_id": 101, "transport": "pct", "project": "test", "expected_services": {"web": 1}}
        with patch.object(m, "command", new=AsyncMock(return_value="status: stopped\n")), \
                patch.object(m, "guest_command", new_callable=AsyncMock) as guest:
            data = await m.compose_probe(item, time.monotonic() + 5)
            self.assertEqual(data["availability"], "guest_stopped")
            guest.assert_not_awaited()

    async def test_docker_probe_preserves_stopped_and_missing_services(self):
        item = {"guest_id": 101, "transport": "pct", "project": "test", "expected_services": {"web": 2, "missing": 1}}
        outputs = ["a" * 12 + "\n" + "b" * 12 + "\n",
                   '{"service":"web","status":"running","health":"healthy"}\n'
                   '{"service":"web","status":"exited","health":null}\n']
        with patch.object(m, "command", new=AsyncMock(return_value="status: running\n")), \
                patch.object(m, "guest_command", new=AsyncMock(side_effect=outputs)) as guest:
            data = await m.compose_probe(item, time.monotonic() + 5)
            self.assertEqual(data["services"][1]["running"], 1)
            self.assertEqual(data["services"][0]["state"], "not_created")
            self.assertNotIn(".Config.Env", guest.await_args_list[1].args[1][3])
            self.assertNotIn(".State.Health", guest.await_args_list[1].args[1][3])

    async def test_qga_incomplete_result_is_failure(self):
        with patch.object(m, "command", new=AsyncMock(return_value='{"pid":123}')):
            with self.assertRaises(m.ProbeError):
                await m.guest_command({"guest_id": 100, "transport": "qm"}, ["docker", "ps"], time.monotonic()+5)

    async def test_pve_cache_semantics_filter_cluster_and_templates(self):
        status = {"cpu": 0.2, "memory": {"used": 1, "total": 2}, "rootfs": {"used": 1, "total": 4}}
        guests = [{"vmid": 100, "name": "local", "type": "qemu", "status": "running", "node": "pve"},
                  {"vmid": 101, "type": "lxc", "status": "stopped", "node": "pve", "template": 1},
                  {"vmid": 102, "type": "qemu", "status": "running", "node": "other"}]
        with patch.object(m.socket, "gethostname", return_value="pve"), \
                patch.object(m, "command", new=AsyncMock(side_effect=[json.dumps(status), json.dumps(guests)])):
            data = await m.pve_probe(time.monotonic()+5)
            self.assertEqual([g["id"] for g in data["guests"]], [100])
            self.assertIn("cache", data["guest_status_semantics"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
