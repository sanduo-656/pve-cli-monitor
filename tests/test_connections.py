import asyncio
import copy
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

import monitor as m
import standalone

ITEM = {'id': 'tcp_frontend', 'protocol': 'tcp', 'host': '127.0.0.1', 'port': 18080,
        'guest_id': 103, 'guest_type': 'qemu', 'connect_timeout_seconds': .1}


class ConnectionTests(unittest.IsolatedAsyncioTestCase):
    async def test_real_handshake_no_payload_and_refused_after_close(self):
        received = []
        async def accept(reader, writer):
            received.append(await reader.read())
            writer.close()
        server = await asyncio.start_server(accept, '127.0.0.1', 0)
        item = {**ITEM, 'port': server.sockets[0].getsockname()[1]}
        result = await m.connection_probe(item, time.monotonic() + 2)
        await asyncio.sleep(.02)
        self.assertEqual(result['services'][0]['state'], 'tcp_connected')
        self.assertEqual(result['business_health'], 'unknown')
        self.assertFalse(result['udp_tested'])
        self.assertEqual(received, [b''])
        server.close()
        await server.wait_closed()
        result = await m.connection_probe(item, time.monotonic() + 2)
        self.assertEqual(result['services'][0]['state'], 'tcp_unreachable')
        self.assertEqual(result['detail'], 'connection_refused')

    async def test_timeout_is_unreachable_not_game_failure(self):
        async def blocked(*args):
            await asyncio.sleep(10)
        with patch.object(m.asyncio, 'open_connection', side_effect=blocked):
            result = await m.connection_probe(ITEM, time.monotonic() + 2)
        self.assertEqual(result['detail'], 'connect_timeout')
        self.assertEqual(result['business_health'], 'unknown')

    async def test_source_deadline_is_respected(self):
        with self.assertRaises(TimeoutError):
            await m.connection_probe(ITEM, time.monotonic() - 1)

    async def test_typed_binding_persisted_without_windows_claim(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'snapshot.json'
            collector = m.Collector({'pve': False, 'connection_probes': [ITEM]}, path)
            collector.save()
            snap = json.loads(path.read_text())
        self.assertEqual(snap['source_bindings']['tcp_frontend'],
                         {'guest_id': 103, 'guest_type': 'qemu', 'kind': 'tcp_connection'})
        self.assertEqual(snap['sources']['windows_ue']['status'], 'unavailable')


class ConnectionConfigTests(unittest.TestCase):
    def test_udp_game_dns_urls_bad_ports_and_timeouts_rejected(self):
        for key, value in [('protocol', 'udp'), ('protocol', 'game'), ('host', 'localhost'),
                           ('host', 'https://user:password@host'), ('port', True), ('port', 0),
                           ('guest_type', 'docker'), ('guest_id', True),
                           ('connect_timeout_seconds', float('nan')), ('connect_timeout_seconds', 9)]:
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                m.validate({'connection_probes': [{**ITEM, key: value}]})

    def test_id_collision_with_existing_sources_rejected(self):
        with self.assertRaises(ValueError):
            m.validate({'connection_probes': [{**ITEM, 'id': 'pve'}]})
        with self.assertRaises(ValueError):
            m.validate({'connection_probes': [ITEM, ITEM]})

    def test_chinese_connection_status_keeps_business_unknown_and_stale_yellow(self):
        from test_dashboard import fixture, NOW
        snap = fixture(False)
        snap['sources']['pve']['data']['guests'][0]['id'] = 103
        snap['source_bindings'] = {'tcp_frontend': {'guest_id': 103, 'guest_type': 'qemu', 'kind': 'tcp_connection'}}
        snap['sources'].pop('app')
        snap['sources']['tcp_frontend'] = {'status': 'ok', 'last_success': NOW.isoformat(),
            'data': {'guest_id': 103, 'protocol': 'tcp', 'services': [{'service': 'tcp_frontend', 'running': 1,
                       'expected': 1, 'state': 'tcp_connected'}]}}
        original = copy.deepcopy(snap)
        text = standalone.compact_dashboard(snap, 100, 35, True, now=NOW, page=0)
        self.assertIn('TCP可连接', text)
        self.assertIn('业务健康未知', text)
        self.assertEqual(snap, original)
        self.assertIn('business health UNKNOWN; UDP not tested', m.render(snap, 120, 35, now=NOW))
        snap['sources']['tcp_frontend']['status'] = 'error'
        text = standalone.compact_dashboard(snap, 100, 35, True, now=NOW, page=0)
        self.assertIn('过期 / 未知', text)
        self.assertNotIn('TCP可连接', text)


if __name__ == '__main__':
    unittest.main()
