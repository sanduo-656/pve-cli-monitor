#!/usr/bin/env python3
"""Persistent, single-instance 60-second collector; no terminal or login access."""
import argparse
import asyncio
import fcntl
import json
import os
from pathlib import Path
import signal
import socket
import sys
import time

import monitor

STATE = Path('/var/lib/pve-cli-monitor')
CONFIG = Path('/etc/pve-cli-monitor-standalone/collector.json')


def read_config(path):
    config = monitor.validate(json.loads(Path(path).read_text(encoding='utf-8')))
    if config['interval_seconds'] != 60:
        raise ValueError('persistent_collector_requires_60_seconds')
    return config


def legacy_collectors(proc=Path('/proc')):
    """Refuse overlap with the previous monitor.py collect command, not arbitrary Python."""
    found = []
    for entry in proc.iterdir():
        if not entry.name.isdecimal():
            continue
        try:
            argv = (entry / 'cmdline').read_bytes().split(b'\0')
        except (FileNotFoundError, ProcessLookupError, PermissionError):
            continue
        if any(Path(os.fsdecode(arg)).name == 'monitor.py' and argv[i + 1:i + 2] == [b'collect']
               for i, arg in enumerate(argv)):
            found.append(int(entry.name))
    return found


def notify_ready():
    address = os.environ.get('NOTIFY_SOCKET')
    if address:
        if address.startswith('@'):
            address = '\0' + address[1:]
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as channel:
            channel.connect(address)
            channel.sendall(b'READY=1\nSTATUS=60-second startup hold; cache may be unknown or stale')


def invalidate_cache(path):
    """A previous boot's recent cache must not look like a current success."""
    try:
        raw = Path(path).read_bytes()
        if len(raw) > 1024 * 1024:
            return
        previous = json.loads(raw)
        if not isinstance(previous.get('sources'), dict):
            return
        for record in previous['sources'].values():
            if isinstance(record, dict) and record.get('status') != 'unavailable':
                record.update(status='unknown', reason='collector_restart_waiting_first_poll')
        previous['written_at'] = monitor.utc_now()
        monitor.atomic_write(path, previous)
    except (OSError, ValueError, AttributeError):
        pass  # Missing/invalid data already renders UNKNOWN; no probes here.


async def batches(collector, state_path, stop, *, wait=None, clock=None):
    """A full startup hold protects cadence even after crashes/clock changes/reboots.

    Scheduling uses monotonic time, never a persisted wall clock. Missed periods
    are skipped. The on-disk state is diagnostic, not authority for faster probes.
    """
    clock = clock or time.monotonic
    async def sleep_until(seconds):
        try:
            await asyncio.wait_for(stop.wait(), timeout=seconds)
            return True
        except TimeoutError:
            return False
    wait = wait or sleep_until
    interval = collector.config['interval_seconds']
    state = {'schema': 1, 'pid': os.getpid(), 'interval_seconds': interval,
             'started_at': monitor.utc_now(), 'phase': 'startup_hold',
             'startup_hold_seconds': interval, 'batches': 0}
    monitor.atomic_write(state_path, state)
    invalidate_cache(collector.path)
    notify_ready()
    if await wait(interval):
        return
    collector.save()  # The first attempt after a restart is explicitly UNKNOWN.
    while not stop.is_set():
        started = clock()
        state.update(phase='collecting', last_batch_started_at=monitor.utc_now())
        monitor.atomic_write(state_path, state)
        await asyncio.gather(*(collector.collect_once(name) for name in collector.probes))
        state.update(phase='waiting', batches=state['batches'] + 1,
                     last_batch_completed_at=monitor.utc_now())
        monitor.atomic_write(state_path, state)
        # Never issue catch-up bursts when a batch exceeds its interval.
        elapsed = clock() - started
        if await wait(interval if elapsed >= interval else max(0, interval - elapsed)):
            return


async def run(config, directory):
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop.set)
    collector = monitor.Collector(config, directory / 'snapshot.json')
    await batches(collector, directory / 'collector-state.json', stop)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', type=Path, default=CONFIG)
    parser.add_argument('--state-directory', type=Path, default=STATE)
    parser.add_argument('--check-config', action='store_true')
    args = parser.parse_args()
    try:
        config = read_config(args.config)
        if args.check_config:
            print('configuration_valid_interval_60')
            return
        if os.geteuid() != 0:
            raise RuntimeError('root_required_for_local_pve_read_probes')
        args.state_directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        if args.state_directory.is_symlink():
            raise RuntimeError('state_directory_must_not_be_symlink')
        with open(args.state_directory / 'collector.lock', 'a') as lock:
            os.chmod(lock.name, 0o600)
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if legacy_collectors():
                raise RuntimeError('legacy_collector_still_running')
            asyncio.run(run(config, args.state_directory))
    except (OSError, ValueError, KeyError, TypeError, RuntimeError):
        # Never log configuration values, guest output, environment, or credentials.
        print('collector_start_or_storage_error; check config, lock, legacy process and permissions', file=sys.stderr)
        raise SystemExit(1)


if __name__ == '__main__':
    main()
