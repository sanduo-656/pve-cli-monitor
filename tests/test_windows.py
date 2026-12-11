import asyncio
import copy
import datetime as dt
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import AsyncMock, patch

import monitor as m
import standalone

ITEM = {'id': 'windows_demo', 'guest_id': 104,
        'game_process': 'pve-udp-demo',
        'services': [{'name': 'MazioServerHost', 'label': '播控代理'}],
        'processes': [{'name': 'server_host', 'label': '内部宿主'},
                      {'name': 'pve-udp-demo', 'label': 'UDP测试', 'udp_port': 49194}]}


def response(process='running', udp='bound', service='stopped'):
    return json.dumps({'schema': 1, 'query_duration_ms': 1, 'rows': [
        {'kind': 'service', 'name': 'MazioServerHost', 'state': service},
        {'kind': 'process', 'name': 'server_host', 'state': 'stopped', 'udp': 'not_configured'},
        {'kind': 'process', 'name': 'pve-udp-demo', 'state': process, 'udp': udp}]})


class WindowsTests(unittest.IsolatedAsyncioTestCase):
    def test_strict_config_and_fixed_read_only_script(self):
        m.validate({'windows_probes': [ITEM]})
        for change in ({'script': 'anything'}, {'guest_id': True}, {'id': 'pve'},
                       {'processes': [{'name': 'x; whoami'}]},
                       {'processes': [{'name': 'x.exe'}]}, {'processes': [{'name': '*'}]},
                       {'processes': [{'name': 'x', 'udp_port': True}]},
                       {'processes': [{'name': 'x', 'udp_port': 10, 'udp_address': 'localhost'}]},
                       {'game_process': 'server_host.exe'}, {'game_process': 'missing'},
                       {'processes': [{'name': 'pve-udp-demo'}, {'name': 'PVE-UDP-DEMO'}]}):
            with self.subTest(change=change), self.assertRaises((ValueError, TypeError)):
                m.validate({'windows_probes': [{**ITEM, **change}]})
        script = m.windows_script(ITEM)
        for forbidden in ('Get-Content', 'Get-Credential', 'CommandLine', 'GetOwner', 'identity.json',
                          'shim.token', 'Invoke-Expression', 'Start-Service', 'Stop-Service'):
            self.assertNotIn(forbidden, script)
        self.assertIn('OperationTimeoutSec 3', script)

    def test_independent_process_service_and_udp_states(self):
        for state, udp, expected in [('running', 'bound', 'running'), ('running', 'unbound', 'unknown'),
                           ('stopped', 'unbound', 'stopped'), ('stopped', 'bound', 'unknown'),
                           ('running', 'owner_mismatch', 'unknown'), ('unknown', 'unknown', 'unknown')]:
            result = m.windows_result(ITEM, response(state, udp))
            rows = result['services']
            self.assertEqual(rows[0]['state'], 'stopped')
            self.assertEqual(rows[1]['state'], 'stopped')
            self.assertEqual(rows[2]['state'], 'process_running' if state == 'running' else state)
            self.assertEqual(rows[3]['state'], 'udp_' + udp)
            self.assertEqual(result['business_health'], 'unknown')
            self.assertEqual(result['game_state'], expected)
        self.assertEqual(m.windows_result(ITEM, response(service='not_installed'))['services'][0]['state'], 'not_installed')
        ambiguous = {k: v for k, v in ITEM.items() if k != 'game_process'}
        self.assertEqual(m.windows_result(ambiguous, response())['game_state'], 'unknown')
        self.assertEqual(m.windows_result({**ITEM, 'game_process': 'server_host'}, response())['game_state'], 'stopped')
        single = {'guest_id': 104, 'processes': [{'name': 'game'}]}
        self.assertEqual(m.windows_result(single, json.dumps({'schema': 1, 'rows': [
            {'kind': 'process', 'name': 'game', 'state': 'running'}]}))['game_state'], 'running')

    async def test_agent_failure_is_unknown_base_source_survives(self):
        with tempfile.TemporaryDirectory() as root:
            c = m.Collector({'windows_probes': [ITEM]}, Path(root) / 's.json')
            with patch.object(m, 'command', new=AsyncMock(side_effect=['status: running', m.ProbeError('failed')])):
                await c.collect_once(ITEM['id'])
            self.assertEqual(c.sources[ITEM['id']]['status'], 'error')
            self.assertIsNone(c.sources[ITEM['id']]['data'])
            self.assertIn('agent_unavailable', c.sources[ITEM['id']]['reason'])
            self.assertIn('pve', c.probes)

    async def test_async_query_success_and_ownership_binding(self):
        pending = {}
        results = ['status: running', '{"pid":123}', json.dumps({'exited': 1, 'exitcode': 0, 'out-data': response()})]
        with patch.object(m, 'command', new=AsyncMock(side_effect=results)) as command:
            result = await m.windows_probe(ITEM, time.monotonic() + 5, pending)
        self.assertFalse(pending)
        self.assertEqual(result['services'][-1]['state'], 'udp_bound')
        self.assertIn('--synchronous', command.await_args_list[1].args[0])

    async def test_timeout_retains_one_query_across_restart(self):
        with tempfile.TemporaryDirectory() as root:
            target = Path(root) / 's.json'
            c = m.Collector({'windows_probes': [ITEM]}, target)
            async def fake(argv, deadline):
                if argv[1] == 'status': return 'status: running'
                if argv[2] == 'exec': return '{"pid":123}'
                raise TimeoutError()
            with patch.object(m, 'command', side_effect=fake): await c.collect_once(ITEM['id'])
            self.assertEqual(c.sources[ITEM['id']]['reason'], 'source_timeout')
            c = m.Collector({'windows_probes': [ITEM]}, target)
            with patch.object(m, 'command', new=AsyncMock(side_effect=['status: running',
                    json.dumps({'exited': 1, 'exitcode': 0, 'out-data': response()})])) as cmd:
                await c.collect_once(ITEM['id'])
            self.assertEqual(cmd.await_count, 2)  # resumed; no duplicate guest-exec
            c.save()
            snap = json.loads(target.read_text())
            self.assertEqual(snap['source_bindings'][ITEM['id']]['kind'], 'windows')

    async def test_stopped_guest_never_executes_and_bad_reply_never_says_stopped(self):
        with patch.object(m, 'command', new=AsyncMock(return_value='status: stopped')) as cmd:
            self.assertEqual((await m.windows_probe(ITEM, time.monotonic()+2, {}))['availability'], 'guest_stopped')
            self.assertEqual(cmd.await_count, 1)
        for raw in ('{}', '[]', '{"schema":1,"rows":[null]}'):
            with self.assertRaises(m.ProbeError): m.windows_result(ITEM, raw)

    async def test_slow_startup_accepts_recent_reads_but_unaged_results_are_unknown(self):
        import datetime as dt
        now = dt.datetime.now(dt.timezone.utc)
        for recent in (True, False):
            pending = {'pid': 123, 'guest_id': 104, 'started_at': (now-dt.timedelta(seconds=120)).isoformat(),
                       'last_running_at': (now-dt.timedelta(seconds=2 if recent else 120)).isoformat()}
            replies = ['status: running', json.dumps({'exited': 1, 'exitcode': 0, 'out-data': response()})]
            with patch.object(m, 'command', new=AsyncMock(side_effect=replies)):
                if recent:
                    self.assertEqual((await m.windows_probe(ITEM, time.monotonic()+5, pending))['agent_state'], 'responding')
                else:
                    with self.assertRaisesRegex(m.ProbeError, 'result_age_unconfirmed'):
                        await m.windows_probe(ITEM, time.monotonic()+5, pending)
            self.assertFalse(pending)

    def test_windows_two_rows_and_failed_cache_unknown_in_both_languages(self):
        from test_dashboard import fixture, NOW
        snap = fixture(False)
        snap['sources']['pve']['data']['guests'][0]['id'] = 104
        snap['sources'].pop('app')
        snap['source_bindings'] = {'windows_demo': {'guest_id': 104, 'guest_type': 'qemu', 'kind': 'windows'}}
        snap['sources']['windows_demo'] = {'status': 'ok', 'last_success': NOW.isoformat(), 'data': m.windows_result(ITEM, response())}
        for process, udp, expected in [('running', 'bound', 'running'), ('running', 'unbound', 'unknown'),
                                        ('stopped', 'unbound', 'stopped')]:
            snap['sources']['windows_demo']['data'] = m.windows_result(ITEM, response(process, udp))
            before = copy.deepcopy(snap)
            for lang in ('zh', 'en'):
                text = (standalone.compact_dashboard(snap, 91, 28, False, NOW, 0) if lang == 'zh'
                        else m.render_dashboard(snap, 100, 30, NOW))
                label = '游戏服务' if lang == 'zh' else 'Game service'
                state = {'running': '运行', 'stopped': '停止', 'unknown': '未知'}[expected] if lang == 'zh' else expected
                game_rows = [line for line in text.splitlines() if label in line]
                self.assertEqual(len(game_rows), 1)
                self.assertIn(state, game_rows[0])
                for word in ('播控代理', '内部宿主', '49194', 'QGA', 'Agent', 'UDP', 'PID', '蓝屏'):
                    self.assertNotIn(word, text)
            self.assertEqual(before, snap)
        snap['sources']['windows_demo'].update(status='error', data=m.windows_result(ITEM, response()))
        text = standalone.compact_dashboard(snap, 91, 28, False, NOW, 0)
        self.assertIn('未知', next(x for x in text.splitlines() if '游戏服务' in x))
        snap['sources']['windows_demo']['status'] = 'ok'
        import datetime as dt
        snap['sources']['windows_demo']['last_success'] = (NOW-dt.timedelta(seconds=151)).isoformat()
        text = standalone.compact_dashboard(snap, 91, 28, False, NOW, 0)
        self.assertIn('未知', next(x for x in text.splitlines() if '游戏服务' in x))
        snap['sources']['windows_demo']['last_success'] = NOW.isoformat()
        for status, current, game in [('stopped', True, '停止'), ('paused', True, '未知'), ('running', False, '未知')]:
            snap['sources']['pve']['data']['guests'][0]['status'] = status
            snap['sources']['pve']['status'] = 'ok' if current else 'error'
            text = standalone.compact_dashboard(snap, 91, 28, False, NOW, 0)
            self.assertIn(game, next(x for x in text.splitlines() if '游戏服务' in x))


if __name__ == '__main__': unittest.main()
