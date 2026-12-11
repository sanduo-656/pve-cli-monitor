import copy
import datetime as dt
import json
from pathlib import Path
import re
import sys
import tempfile
import unittest
from unittest.mock import AsyncMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import monitor as m
import console_preview

NOW = dt.datetime(2026, 12, 5, 9, tzinfo=dt.timezone.utc)
SGR = re.compile(r'\x1b\[[0-9;]*m')


def fixture(lxc=True):
    guests = [{'id': 100, 'name': 'Debian', 'type': 'qemu', 'status': 'running'}]
    if lxc:
        guests.append({'id': 102, 'name': 'monitor-demo', 'type': 'lxc', 'status': 'running'})
    host = {'node': 'pve', 'cpu_fraction': .125, 'boot_time_utc': '2026-10-29T15:54:08+00:00',
            'memory': {'used': 1, 'total': 4}, 'rootfs': {'used': 2, 'total': 4}, 'guests': guests}
    def source(data):
        return {'status': 'ok', 'last_success': NOW.isoformat(), 'data': data}
    snap = {'interval_seconds': 60, 'stale_after_seconds': 150, 'sources': {'pve': source(host)},
            'source_bindings': {'app': {'guest_id': 100, 'guest_type': 'qemu', 'kind': 'compose'}}}
    snap['sources']['app'] = source({'guest_id': 100, 'availability': 'collected', 'project': 'web-stack',
        'services': [{'service': 'web', 'running': 1, 'expected': 1, 'state': 'running'}]})
    if lxc:
        snap['source_bindings']['demo'] = {'guest_id': 102, 'guest_type': 'lxc', 'kind': 'linux_service'}
        snap['sources']['demo'] = source({'guest_id': 102, 'availability': 'collected',
            'services': [{'service': 'nginx', 'running': 1, 'expected': 1, 'state': 'running_ready'}]})
    return snap


class DashboardTests(unittest.TestCase):
    def test_host_summary_boot_and_resources(self):
        text = m.render_dashboard(fixture(), 100, 30, now=NOW)
        self.assertIn('PVE pve | running | poll 60s', text)
        boot = dt.datetime.fromisoformat('2026-10-29T15:54:08+00:00').astimezone().strftime('%Y-%m-%d %H:%M:%S %z')
        self.assertIn('Last boot: ' + boot, text)
        self.assertIn('CPU(PVE sample) 12.5%', text)
        self.assertIn('RAM 25.0%', text)
        self.assertIn('System disk / 50.0%', text)

    def test_vm_compose_left_lxc_services_right_and_indented(self):
        text = m.render_dashboard(fixture(), 100, 30, now=NOW)
        lines = text.splitlines()
        headers = next(x for x in lines if 'VM 1/1' in x)
        self.assertIn('LXC 1/1', headers)
        compose = next(x for x in lines if 'Compose: web-stack' in x)
        self.assertIn('Compose:', compose.split(' | ')[0])
        web = next(x for x in lines if 'web 1/1' in x)
        nginx = next(x for x in lines if 'nginx 1/1' in x)
        self.assertTrue(web.startswith('o     web'))
        self.assertIn('nginx', nginx.split(' | ')[1])
        self.assertIn('health UNKNOWN', text)

    def test_no_lxc_hides_column_and_uses_full_width(self):
        snap = fixture(False)
        snap['sources']['pve']['data']['guests'][0]['name'] = 'vm-' + 'x' * 65
        text = m.render_dashboard(snap, 100, 30, now=NOW)
        self.assertNotIn('LXC', text)
        row = next(x for x in text.splitlines() if '100 vm-' in x)
        self.assertGreater(len(row), 60)
        self.assertNotIn(' | ', row)

    def test_binding_type_mismatch_never_attaches_to_other_kind(self):
        snap = fixture()
        snap['source_bindings']['app']['guest_type'] = 'lxc'
        text = m.render_dashboard(snap, 100, 30, now=NOW)
        self.assertIn('app: ok / unassigned', text)
        self.assertNotIn('Compose: web-stack', text)

    def test_stale_and_failed_data_explicit_yellow(self):
        snap = fixture()
        text = m.render_dashboard(snap, 100, 30, now=NOW+dt.timedelta(seconds=151), color=True)
        self.assertIn('STALE / UNKNOWN', text)
        self.assertIn('CACHED DATA ONLY', text)
        self.assertIn('CACHED running_ready', text)
        self.assertNotIn('\033[32m', text)
        snap['sources']['app'].update(status='error', reason='source_timeout')
        self.assertIn('source_timeout', m.render_dashboard(snap, 100, 30, now=NOW))
        snap['sources'] = {}
        text = m.render_dashboard(snap, 100, 30, now=NOW)
        self.assertIn('Inventory UNKNOWN', text)
        self.assertNotIn('No configured VM', text)

    def test_three_colors_and_state_text_not_health_inference(self):
        snap = fixture()
        snap['sources']['pve']['data']['guests'][0]['status'] = 'stopped'
        snap['sources']['demo']['data']['services'][0]['state'] = 'running_not_ready'
        text = m.render_dashboard(snap, 100, 30, now=NOW, color=True)
        for code in ('32', '90', '93'):
            self.assertIn('\033[' + code + 'm', text)
        self.assertIn('running_not_ready', text)
        self.assertIn('health UNKNOWN', text)

    def test_small_stacked_and_overflow_width(self):
        for width, height in ((20, 5), (60, 30), (80, 9), (100, 20)):
            text = m.render_dashboard(fixture(), width, height, now=NOW, color=True)
            plain = SGR.sub('', text)
            self.assertLessEqual(len(plain.splitlines()), height)
            self.assertTrue(all(m.cell_width(line) <= width for line in plain.splitlines()))
        self.assertIn('Terminal too small', m.render_dashboard(fixture(), 20, 5, now=NOW))
        self.assertIn('rows omitted', m.render_dashboard(fixture(), 80, 9, now=NOW))
        self.assertIn('LXC 1/1', m.render_dashboard(fixture(), 60, 30, now=NOW))

    def test_wide_names_controls_and_render_does_not_change_snapshot(self):
        snap = fixture()
        snap['sources']['pve']['data']['guests'][0]['name'] = '测试' * 25 + '\033[2J'
        before = copy.deepcopy(snap)
        text = m.render_dashboard(snap, 100, 30, now=NOW, color=True)
        plain = SGR.sub('', text)
        self.assertTrue(all(m.cell_width(line) <= 100 for line in plain.splitlines()))
        self.assertNotIn('\033', plain)
        self.assertEqual(before, snap)

    def test_lower_reserved_area_is_explicit_and_full_width(self):
        snap = fixture()
        text = console_preview.frame(snap, 100, 35)
        lines = text.split('\n')
        boundary = next(i for i, line in enumerate(lines) if line.startswith('---'))
        self.assertEqual(len(lines[boundary]), 100)
        self.assertGreaterEqual(35-boundary, 10)
        self.assertIn('REAL LOWER LOGIN NOT IMPLEMENTED', text)
        self.assertIn('NO SHELL / NO LOGIN', text)


class CollectionMetadataTests(unittest.IsolatedAsyncioTestCase):
    async def test_boot_uses_kernel_timestamp_and_keeps_two_api_reads(self):
        status = {'cpu': 0, 'memory': {}, 'rootfs': {}, 'uptime': 999}
        with patch.object(m.socket, 'gethostname', return_value='pve'), \
             patch.object(m, 'command', new=AsyncMock(side_effect=[json.dumps(status), '[]'])) as command, \
             patch.object(m.Path, 'read_text', return_value='cpu 0 0 0\nbtime 1000\n'):
            result = await m.pve_probe(1)
        self.assertEqual(command.await_count, 2)
        self.assertEqual(result['boot_time_utc'], '1970-01-01T00:16:40+00:00')

    async def test_snapshot_binding_and_initial_upgrade_delay(self):
        with tempfile.TemporaryDirectory() as root:
            collector = m.Collector({'pve': False, 'linux_services': [{'id':'demo', 'transport':'pct',
                'guest_id':102, 'process':'nginx', 'http_port':8080, 'http_path':'/health', 'expected_body':'ok'}]},
                Path(root)/'state.json')
            collector.probes = {}
            with patch.object(m.asyncio, 'sleep', new_callable=AsyncMock) as sleep:
                await collector.run(1, initial_delay=17)
            sleep.assert_awaited_once_with(17)
            data = json.loads((Path(root)/'state.json').read_text())
            self.assertEqual(data['source_bindings']['demo']['guest_type'], 'lxc')
            self.assertEqual(data['interval_seconds'], 60)


if __name__ == '__main__':
    unittest.main()
