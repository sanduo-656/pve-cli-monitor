#!/usr/bin/env python3
"""Read-only PVE monitor prototype. Python 3.11+, no third-party packages."""
import argparse
import asyncio
import base64
import contextlib
import datetime as dt
import json
import ipaddress
import math
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import sys
import tempfile
import time
import unicodedata


def utc_now():
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="milliseconds")


def clean(value):
    # Keep terminal controls, including C1/OSC/CSI, out of guest-controlled names.
    return "".join(c if not unicodedata.category(c).startswith("C") else "?"
                   for c in str(value))[:180]


def validate(config):
    interval = config.get("interval_seconds", 60)
    timeout = config.get("timeout_seconds", 8)
    stale = config.get("stale_after_seconds", interval * 2.5)
    if type(interval) is not int or interval not in (30, 60):
        raise ValueError("interval_seconds must be 30 or 60")
    if type(timeout) not in (int, float) or not math.isfinite(timeout) or not 0 < timeout < interval:
        raise ValueError("timeout_seconds must be positive and shorter than interval")
    if type(stale) not in (int, float) or not math.isfinite(stale) or stale < interval:
        raise ValueError("stale_after_seconds must be at least interval_seconds")
    if config.get("windows_ue", {}).get("enabled", False):
        raise ValueError("Windows UE adapter is not implemented; keep enabled=false")
    ids = {"pve", "pve_network", "windows_ue"}
    for item in config.get("compose", []):
        if not re.fullmatch(r"[a-z][a-z0-9_]{0,47}", item["id"]) or item["id"] in ids:
            raise ValueError("compose id must be unique and use a-z, 0-9, underscore")
        ids.add(item["id"])
        if item["transport"] not in ("pct", "qm"):
            raise ValueError("transport must be pct or qm")
        if type(item["guest_id"]) is not int or not 100 <= item["guest_id"] <= 999999999:
            raise ValueError("invalid guest_id")
        if not re.fullmatch(r"[a-z0-9][a-z0-9_-]*", item["project"]):
            raise ValueError("invalid compose project")
        if not item.get("expected_services"):
            raise ValueError("expected_services must declare service replica counts")
        for name, count in item["expected_services"].items():
            if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]*", name) or type(count) is not int or count < 1:
                raise ValueError("invalid service name or replica count")
    for item in config.get("linux_services", []):
        if not re.fullmatch(r"[a-z][a-z0-9_]{0,47}", item["id"]) or item["id"] in ids:
            raise ValueError("linux service id must be unique and use a-z, 0-9, underscore")
        ids.add(item["id"])
        if item["transport"] not in ("pct", "qm"):
            raise ValueError("transport must be pct or qm")
        if type(item["guest_id"]) is not int or not 100 <= item["guest_id"] <= 999999999:
            raise ValueError("invalid guest_id")
        if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,64}", item["process"]):
            raise ValueError("invalid process name")
        if type(item["http_port"]) is not int or not 1 <= item["http_port"] <= 65535:
            raise ValueError("invalid loopback HTTP port")
        if not re.fullmatch(r"/[a-zA-Z0-9/_.-]*", item["http_path"]):
            raise ValueError("invalid HTTP path")
        if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,80}", item["expected_body"]):
            raise ValueError("expected_body must be a short non-sensitive readiness marker")
    for item in config.get("connection_probes", []):
        if not re.fullmatch(r"[a-z][a-z0-9_]{0,47}", item["id"]) or item["id"] in ids:
            raise ValueError("connection probe id must be unique")
        ids.add(item["id"])
        if item.get("protocol") != "tcp":
            raise ValueError("only TCP connect is implemented; UDP needs an application response adapter")
        ipaddress.ip_address(item["host"])  # Literal IPs avoid unbounded DNS or credential-bearing URLs.
        if type(item["port"]) is not int or not 1 <= item["port"] <= 65535:
            raise ValueError("invalid TCP port")
        connect_timeout = item.get("connect_timeout_seconds", 2)
        if (type(connect_timeout) not in (int, float) or not math.isfinite(connect_timeout)
                or not 0 < connect_timeout < timeout):
            raise ValueError("TCP connect timeout must be positive and shorter than source timeout")
        if (type(item.get("guest_id")) is not int or not 100 <= item["guest_id"] <= 999999999
                or item.get("guest_type") not in ("qemu", "lxc")):
            raise ValueError("TCP probe requires an explicit typed guest binding")
    windows_vms = set()
    windows = config.get('windows_probes', [])
    if not isinstance(windows, list) or len(windows) > 8:
        raise ValueError('windows_probes must be a list of at most eight VMs')
    for item in windows:
        if (not isinstance(item, dict) or set(item) - {'id', 'guest_id', 'processes', 'services', 'game_process'}
                or not re.fullmatch(r'[a-z][a-z0-9_]{0,47}', item.get('id', '')) or item['id'] in ids):
            raise ValueError('invalid or duplicate Windows probe id/options')
        ids.add(item['id'])
        vmid = item.get('guest_id')
        if type(vmid) is not int or not 100 <= vmid <= 999999999 or vmid in windows_vms:
            raise ValueError('Windows probes require one explicit unique QEMU VM per source')
        windows_vms.add(vmid)
        if any(not isinstance(item.get(k, []), list) for k in ('processes', 'services')):
            raise ValueError('Windows checks must be lists')
        checks = item.get('processes', []) + item.get('services', [])
        if not checks or len(checks) > 8:
            raise ValueError('declare one to eight exact Windows process/service checks')
        for kind in ('processes', 'services'):
            if not isinstance(item.get(kind, []), list):
                raise ValueError('Windows checks must be lists')
            for check in item.get(kind, []):
                allowed = {'name', 'label'} | ({'udp_port', 'udp_address'} if kind == 'processes' else set())
                if (not isinstance(check, dict) or set(check) - allowed
                        or not re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}', check.get('name', ''))
                        or check.get('name', '').lower().endswith('.exe')
                        or not isinstance(check.get('label', ''), str) or len(check.get('label', '')) > 64
                        or any(unicodedata.category(c).startswith('C') for c in check.get('label', ''))):
                    raise ValueError('use exact short service/process names without .exe, scripts or paths')
                if 'udp_address' in check and 'udp_port' not in check:
                    raise ValueError('UDP address requires an explicit port')
                if 'udp_port' in check:
                    if type(check['udp_port']) is not int or not 1 <= check['udp_port'] <= 65535:
                        raise ValueError('invalid Windows UDP port')
                    ipaddress.ip_address(check.get('udp_address', '127.0.0.1'))
        for kind in ('processes', 'services'):
            names = [x['name'].casefold() for x in item.get(kind, [])]
            if len(names) != len(set(names)):
                raise ValueError('duplicate Windows check name')
        if 'game_process' in item and (not isinstance(item['game_process'], str)
                or item['game_process'] not in [x['name'] for x in item.get('processes', [])]):
            raise ValueError('game_process must select one configured exact process name')
    return {**config, "interval_seconds": interval, "timeout_seconds": timeout,
            "stale_after_seconds": stale}


class ProbeError(Exception):
    """Safe, bounded diagnostic code, never raw command output."""


async def command(argv, deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError()
    try:
        proc = await asyncio.create_subprocess_exec(
            *argv, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
            start_new_session=True, env={**os.environ, "LC_ALL": "C"})
    except FileNotFoundError as exc:
        raise ProbeError("command_unavailable") from exc
    try:
        out, _ = await asyncio.wait_for(proc.communicate(), remaining)
    except BaseException:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(proc.pid, signal.SIGKILL)
        await proc.wait()
        raise
    if proc.returncode:
        raise ProbeError("command_exit_" + str(proc.returncode))
    if len(out) > 1024 * 1024:
        raise ProbeError("response_too_large")
    return out.decode("utf-8", "replace")


def lan_addresses(interfaces):
    """Only explicitly allowed LAN IPv4; normalize and deduplicate all interfaces."""
    addresses = set()
    for interface in interfaces:
        for item in interface.get('addr_info', interface.get('ip-addresses', [])):
            raw = item.get('local', item.get('ip-address', ''))
            try:
                address = ipaddress.ip_address(raw)
                if address.version == 4 and address in ipaddress.ip_network('192.168.0.0/16'):
                    addresses.add(address)
            except ValueError:
                pass
    return [str(address) for address in sorted(addresses)]


async def network_probe(deadline):
    """Independent optional source: never delays publication of basic PVE state."""
    semaphore = asyncio.Semaphore(4)
    async def query(argv):
        try:
            async with semaphore:
                local_deadline = min(deadline, time.monotonic() + 2)
                raw = json.loads(await asyncio.wait_for(command(argv, local_deadline),
                                                       max(.001, local_deadline - time.monotonic())))
                if isinstance(raw, dict):
                    raw = raw.get('result', [])
                if not isinstance(raw, list):
                    raise ValueError('invalid interfaces')
                return {'addresses': lan_addresses(raw), 'sampled_at': utc_now(), 'status': 'ok'}
        except (TimeoutError, ProbeError, OSError, ValueError, KeyError, TypeError, AttributeError):
            return {'addresses': [], 'sampled_at': None, 'status': 'unknown'}
    host_task = asyncio.create_task(query(['ip', '-j', '-4', 'address', 'show']))
    try:
        guests = json.loads(await command(['pvesh', 'get', '/cluster/resources', '--type', 'vm',
                                          '--output-format', 'json'], deadline))
        guests = [g for g in guests if g.get('node') == socket.gethostname()
                  and g.get('type') == 'qemu' and not g.get('template', 0) and g.get('status') == 'running']
        results = await asyncio.gather(*(query(['qm', 'guest', 'cmd', str(g['vmid']),
                                               'network-get-interfaces']) for g in guests))
        return {'host': await host_task, 'guests': {str(g['vmid']): result for g, result in zip(guests, results)}}
    finally:
        if not host_task.done():
            host_task.cancel()
        await asyncio.gather(host_task, return_exceptions=True)


def visible_addresses(snapshot, now, guest_id=None):
    source = snapshot.get('sources', {}).get('pve_network', {})
    if not source_current(source, snapshot, now):
        return []
    data = source.get('data') or {}
    record = data.get('host', {}) if guest_id is None else data.get('guests', {}).get(str(guest_id), {})
    try:
        age = (now - dt.datetime.fromisoformat(record['sampled_at'])).total_seconds()
        if record.get('status') != 'ok' or not 0 <= age <= snapshot.get('stale_after_seconds', 150):
            return []
        # Defense in depth: older/untrusted snapshots cannot disclose other networks.
        return lan_addresses([{'addr_info': [{'local': x} for x in record.get('addresses', [])]}])
    except (KeyError, TypeError, ValueError):
        return []


async def pve_probe(deadline):
    node = socket.gethostname()
    status = json.loads(await command(["pvesh", "get", "/nodes/" + node + "/status",
                                       "--output-format", "json"], deadline))
    guests = json.loads(await command(["pvesh", "get", "/cluster/resources", "--type", "vm",
                                       "--output-format", "json"], deadline))
    # This design targets one node; never count unrelated cluster nodes or templates.
    guests = [{"id": g["vmid"], "name": clean(g.get("name", "")), "type": g["type"],
               "status": clean(g["status"])} for g in guests
              if g.get("node") == node and not g.get("template", 0)]
    try:
        boot_time = dt.datetime.fromtimestamp(int(next(
            line.split()[1] for line in Path('/proc/stat').read_text().splitlines()
            if line.startswith('btime '))), dt.timezone.utc).isoformat()
    except (OSError, StopIteration, ValueError, IndexError, OverflowError):
        boot_time = None
    return {"node": clean(node), "cpu_fraction": status.get("cpu"),
            "host_state": "running", "boot_time_utc": boot_time,
            "boot_time_source": "Linux /proc/stat btime; not wall clock minus sampled uptime",
            "cpu_semantics": "latest PVE statistics sample, not a redraw measurement",
            "guest_status_semantics": "PVE cluster/resources cache; independent guest probes may be newer",
            "memory": {k: status["memory"].get(k) for k in ("used", "total", "available")},
            "rootfs": {k: status["rootfs"].get(k) for k in ("used", "total", "avail")},
            "uptime_seconds": status.get("uptime"), "guests": guests}


async def guest_command(item, argv, deadline):
    vmid = str(item["guest_id"])
    if item["transport"] == "pct":
        return await command(["pct", "exec", vmid, "--keep-env", "0", "--", *argv], deadline)
    remaining = max(1, math.floor(deadline - time.monotonic()))
    result = json.loads(await command(["qm", "guest", "exec", vmid, "--timeout", str(remaining),
                                       "--synchronous", "1", "--", *argv], deadline))
    if result.get("exitcode") != 0:
        raise ProbeError("guest_exec_failed_or_incomplete")
    return result.get("out-data", "")


def compose_display_state(service):
    # Old persisted snapshots used health-derived states. Wait for a new sample
    # rather than interpreting those as current container runtime evidence.
    state = service['state']
    return state if state in ('running', 'stopped', 'unknown', 'degraded', 'not_created') else 'unknown'


def service_states(instances, expected):
    result = []
    names = sorted(set(expected) | {x.get("service") for x in instances if x.get("service")})
    for name in names:
        members = [x for x in instances if x.get("service") == name]
        running = sum(x.get("status") == "running" for x in members)
        desired = expected.get(name)  # Undeclared services have an unknown desired count.
        if not members:
            state = "not_created"
        elif any(x.get("status") not in ("running", "created", "exited", "dead") for x in members):
            state = "unknown"
        elif not running:
            state = "stopped"
        elif running < len(members) or (desired is not None and running < desired):
            state = "degraded"
        else:
            state = "running"
        result.append({"service": clean(name), "running": running, "expected": desired,
                       "instances": len(members), "state": state})
    return result


async def compose_probe(item, deadline):
    kind, vmid = item["transport"], str(item["guest_id"])
    status = await command([kind, "status", vmid], deadline)
    if status.strip() == "status: stopped":
        return {"availability": "guest_stopped", "services": [], "guest_id": item["guest_id"]}
    if status.strip() != "status: running":
        raise ProbeError("guest_state_unknown")
    ids = (await guest_command(item, ["docker", "ps", "-aq", "--filter",
                                     "label=com.docker.compose.project=" + item["project"]], deadline)).split()
    if not all(re.fullmatch(r"[0-9a-f]{12,64}", cid) for cid in ids):
        raise ProbeError("invalid_container_ids")
    # Deliberately omit env, command, full labels, health logs, and error strings.
    template = ('{"service":{{json (index .Config.Labels "com.docker.compose.service")}},'
                '"status":{{json .State.Status}}}')
    raw = await guest_command(item, ["docker", "inspect", "--format", template, *ids], deadline) if ids else ""
    instances = [json.loads(line) for line in raw.splitlines() if line.strip()]
    return {"availability": "collected", "guest_id": item["guest_id"], "project": item["project"],
            "probe_semantics": "container running state only; business health not tested",
            "business_health": "unknown",
            "services": service_states(instances, item["expected_services"])}


async def linux_service_probe(item, deadline):
    status = (await command([item["transport"], "status", str(item["guest_id"])], deadline)).strip()
    if status == "status: stopped":
        return {"availability": "guest_stopped", "services": [], "guest_id": item["guest_id"]}
    if status != "status: running":
        raise ProbeError("guest_state_unknown")
    # Only two allowlisted words leave the guest; never return a page body or process arguments.
    # Values are shell positional arguments, never interpolated into this fixed script.
    script = ('if pidof "$1" >/dev/null 2>&1; then '
              'printf "running\\n"; '
              'body=$(wget -q -T 2 -O - "$2" 2>/dev/null) && [ "$body" = "$3" ] '
              '&& printf "ready\\n" || printf "not_ready\\n"; '
              'else printf "stopped\\nnot_checked\\n"; fi')
    url = "http://127.0.0.1:" + str(item["http_port"]) + item["http_path"]
    raw = await guest_command(item, ["sh", "-c", script, "monitor-service",
                                     item["process"], url, item["expected_body"]], deadline)
    fields = raw.splitlines()
    if fields not in (["running", "ready"], ["running", "not_ready"], ["stopped", "not_checked"]):
        raise ProbeError("invalid_service_probe_response")
    running = fields[0] == "running"
    state = "running_ready" if fields[1] == "ready" else ("running_not_ready" if running else "stopped")
    return {"availability": "collected", "guest_id": item["guest_id"],
            "probe_semantics": "process name plus exact loopback HTTP readiness marker; not Docker Compose",
            "services": [{"service": item["process"], "running": int(running), "expected": 1,
                          "instances": int(running), "state": state,
                          "process_state": fields[0], "http_state": fields[1]}]}


async def connection_probe(item, deadline):
    """One TCP handshake from the PVE host. No payload, UDP or business-health claim."""
    writer = None
    state, detail = "tcp_unreachable", "connection_failed"
    remaining = min(item.get("connect_timeout_seconds", 2), deadline - time.monotonic())
    if remaining <= 0:
        raise TimeoutError()
    try:
        _, writer = await asyncio.wait_for(asyncio.open_connection(item["host"], item["port"]), remaining)
        state, detail = "tcp_connected", "handshake_only"
    except ConnectionRefusedError:
        detail = "connection_refused"
    except TimeoutError:
        detail = "connect_timeout"
    except OSError:
        detail = "network_error"
    finally:
        if writer is not None:
            writer.close()
            with contextlib.suppress(OSError, TimeoutError):
                await asyncio.wait_for(writer.wait_closed(), max(.01, deadline - time.monotonic()))
    return {"availability": "collected", "guest_id": item["guest_id"],
            "protocol": "tcp", "probe_location": "pve_host", "host": item["host"], "port": item["port"],
            "detail": detail, "business_health": "unknown", "udp_tested": False,
            "probe_semantics": "TCP handshake only; configured guest association is not discovered ownership",
            "services": [{"service": item["id"], "running": int(state == "tcp_connected"),
                          "expected": 1, "instances": 1, "state": state}]}


def windows_script(item):
    """Fixed read-only script; config is data, never PowerShell source or a path."""
    payload = base64.b64encode(json.dumps(item, ensure_ascii=True).encode()).decode()
    return r'''$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue';
$watch=[Diagnostics.Stopwatch]::StartNew();
$c=ConvertFrom-Json ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('__CONFIG__')));
$rows=@();
foreach($s in $c.services){
 $state='unknown';$v=$null;
 try { $v=Get-Service -Name $s.name -ErrorAction Stop;
  $state=$v.Status.ToString().ToLowerInvariant().Replace('pending',' pending');
 } catch {if($_.FullyQualifiedErrorId -like 'NoServiceFoundForGivenName,*'){$state='not_installed'}
 } finally {if($null -ne $v){$v.Dispose()}}
 $rows+=@{kind='service';name=$s.name;state=$state};
}
foreach($p in $c.processes){
 $state='unknown';$ids=@();$udp='not_configured';
 try {$ps=@([Diagnostics.Process]::GetProcessesByName($p.name));$ids=@($ps|ForEach-Object{$_.Id});
  if($ids.Count -gt 0){$state='running'}else{$state='stopped'}
 }catch{$state='unknown'}
 if($null -ne $p.udp_port){
  $udp='unknown';$addr='127.0.0.1';if($p.udp_address){$addr=$p.udp_address}
  try {$ep=@(Get-CimInstance -Namespace root/StandardCimv2 -ClassName MSFT_NetUDPEndpoint -Filter ('LocalPort='+[int]$p.udp_port) -OperationTimeoutSec 3 -ErrorAction Stop|Where-Object{$_.LocalAddress -eq $addr});
   if($ep.Count -eq 0){$udp='unbound'}elseif($state -eq 'unknown'){$udp='unknown'}
   elseif(@($ep|Where-Object{$ids -contains [int]$_.OwningProcess}).Count -eq $ep.Count){$udp='bound'}else{$udp='owner_mismatch'}
  }catch{$udp='unknown'}
 }
 $rows+=@{kind='process';name=$p.name;state=$state;udp=$udp};
}
@{schema=1;rows=@($rows);query_duration_ms=[int][Math]::Ceiling($watch.Elapsed.TotalMilliseconds)}|ConvertTo-Json -Depth 4 -Compress;
'''.replace('__CONFIG__', payload)


def windows_result(item, raw):
    value = json.loads(raw.lstrip('\ufeff'))
    expected = [('service', x) for x in item.get('services', [])] + [('process', x) for x in item.get('processes', [])]
    if not isinstance(value, dict) or value.get('schema') != 1 or not isinstance(value.get('rows'), list) or len(value['rows']) != len(expected):
        raise ProbeError('invalid_windows_response')
    services = []
    processes = item.get('processes', [])
    selected = item.get('game_process') or (processes[0]['name'] if len(processes) == 1 else None)
    game_state = 'unknown'
    for row, (kind, check) in zip(value['rows'], expected):
        if not isinstance(row, dict) or row.get('kind') != kind or row.get('name') != check['name']:
            raise ProbeError('invalid_windows_response')
        state = row.get('state')
        allowed = ('running', 'stopped', 'unknown', 'not_installed', 'paused', 'start pending', 'stop pending', 'continue pending', 'pause pending') if kind == 'service' else ('running', 'stopped', 'unknown')
        if state not in allowed:
            raise ProbeError('invalid_windows_state')
        # Even successful SCM/process existence says nothing about game readiness.
        label = clean(check.get('label') or check['name'])
        normalized = ('service_running' if kind == 'service' else 'process_running') if state == 'running' else state
        services.append({'service': label, 'running': int(state == 'running'), 'expected': 1,
                         'instances': int(state == 'running'), 'state': normalized, 'kind': kind, 'name': check['name']})
        if 'udp_port' in check:
            udp = row.get('udp')
            if udp not in ('bound', 'unbound', 'unknown', 'owner_mismatch'):
                raise ProbeError('invalid_windows_udp_state')
            services.append({'service': 'UDP '+str(check['udp_port']), 'running': int(udp == 'bound'),
                             'expected': 1, 'instances': int(udp == 'bound'), 'state': 'udp_'+udp,
                             'kind': 'udp_binding', 'name': check['name'], 'address': check.get('udp_address', '127.0.0.1')})
        if kind == 'process' and check['name'] == selected:
            if 'udp_port' not in check:
                game_state = state
            elif (state, row.get('udp')) == ('running', 'bound'):
                game_state = 'running'
            elif (state, row.get('udp')) == ('stopped', 'unbound'):
                game_state = 'stopped'
    return {'availability': 'collected', 'guest_id': item['guest_id'], 'agent_state': 'responding',
            'business_health': 'unknown', 'probe_semantics': 'exact SCM/process names and local UDP PID ownership only; no payload or BSOD detection',
            'services': services, 'game_state': game_state}


async def windows_probe(item, deadline, pending, save_pending=lambda: None):
    """One tracked QGA child per VM; a host timeout never means the process stopped."""
    vmid = str(item['guest_id'])
    state = (await command(['qm', 'status', vmid], deadline)).strip()
    if state == 'status: stopped':
        pending.clear(); save_pending()
        return {'availability': 'guest_stopped', 'guest_id': item['guest_id'], 'services': [],
                'business_health': 'unknown', 'game_state': 'stopped'}
    if state != 'status: running':
        raise ProbeError('windows_guest_state_unknown')
    if not pending:
        encoded = base64.b64encode(windows_script(item).encode('utf-16le')).decode()
        try:
            result = json.loads(await command(['qm', 'guest', 'exec', vmid, '--synchronous', '0', '--',
                r'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe', '-NoLogo', '-NoProfile',
                '-NonInteractive', '-EncodedCommand', encoded], deadline))
        except ProbeError as exc:
            raise ProbeError('windows_agent_unavailable_or_exec_denied') from exc
        if type(result.get('pid')) is not int or result['pid'] <= 0:
            raise ProbeError('windows_agent_exec_unavailable')
        pending.update(pid=result['pid'], started_at=utc_now(), guest_id=item['guest_id'])
        save_pending()  # Preserve the QGA-owned handle across collector restarts.
    while True:
        try:
            result = json.loads(await command(['qm', 'guest', 'exec-status', vmid, str(pending['pid'])], deadline))
        except ProbeError as exc:
            # A restarted Agent can lose an old execution handle. Do not resubmit
            # in the same poll, and keep the handle while the Agent is unreachable.
            try:
                await command(['qm', 'guest', 'cmd', vmid, 'ping'], deadline)
            except ProbeError:
                pass
            else:
                pending.clear(); save_pending()
            raise ProbeError('windows_agent_or_query_handle_unavailable') from exc
        if result.get('exited'):
            # Slow PowerShell startup need not make newly read metadata stale.
            # A host observation of "still running" bounds completion age without
            # trusting the guest clock; add the guest's measured read duration.
            observed = pending.get('last_running_at', pending['started_at'])
            upper_age = max(0, (dt.datetime.now(dt.timezone.utc) - dt.datetime.fromisoformat(observed)).total_seconds())
            pending.clear(); save_pending()
            if result.get('exitcode') != 0 or result.get('out-truncated') or len(result.get('out-data', '')) > 16384:
                raise ProbeError('windows_query_failed')
            raw = json.loads(result.get('out-data', '').lstrip('\ufeff'))
            duration = raw.get('query_duration_ms') if isinstance(raw, dict) else None
            if type(duration) is not int or not 0 <= duration < 60000 or upper_age + duration / 1000 > 60:
                raise ProbeError('windows_result_age_unconfirmed_retry_next_poll')
            return windows_result(item, result.get('out-data', ''))
        pending['last_running_at'] = utc_now()
        await asyncio.sleep(min(1, max(.01, deadline - time.monotonic())))


def atomic_write(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".monitor-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(value, stream, ensure_ascii=True)
            stream.write("\n")
        os.replace(tmp, path)
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp)


class Collector:
    def __init__(self, config, path, event_log=None):
        self.config = validate(config)
        self.path, self.event_log = path, event_log
        self.sources = {}
        self.probes = {}
        if config.get("pve", True):
            self.probes["pve"] = pve_probe
            self.probes["pve_network"] = network_probe
        for item in config.get("compose", []):
            self.probes[item["id"]] = lambda deadline, item=item: compose_probe(item, deadline)
        for item in config.get("linux_services", []):
            self.probes[item["id"]] = lambda deadline, item=item: linux_service_probe(item, deadline)
        for item in config.get("connection_probes", []):
            self.probes[item["id"]] = lambda deadline, item=item: connection_probe(item, deadline)
        old_sources = {}
        try:
            if Path(path).stat().st_size <= 1024 * 1024:
                old_sources = json.loads(Path(path).read_text()).get('sources', {})
        except (OSError, ValueError, AttributeError):
            pass
        pending_queries = {}
        for item in config.get('windows_probes', []):
            pending = old_sources.get(item['id'], {}).get('pending_query', {})
            if (not isinstance(pending, dict) or set(pending) - {'pid', 'started_at', 'guest_id', 'last_running_at'}
                    or not {'pid', 'started_at', 'guest_id'} <= set(pending)
                    or type(pending.get('pid')) is not int or pending['pid'] <= 0
                    or pending.get('guest_id') != item['guest_id']):
                pending = {}
            try:
                if pending:
                    for key in ('started_at', 'last_running_at'):
                        if key in pending and dt.datetime.fromisoformat(pending[key]).tzinfo is None:
                            pending = {}
            except (ValueError, TypeError):
                pending = {}
            pending_queries[item['id']] = pending
            self.probes[item['id']] = lambda deadline, item=item, pending=pending: windows_probe(item, deadline, pending, self.save)
        for source in self.probes:
            self.sources[source] = {"status": "unknown", "last_attempt": None,
                                    "last_success": None, "data": None, "attempts": 0}
        for source, pending in pending_queries.items():
            self.sources[source]['pending_query'] = pending
        if not config.get('windows_probes'):
            self.sources["windows_ue"] = {"status": "unavailable", "last_attempt": None,
                                      "last_success": None, "data": None,
                                      "reason": "windows_probes_not_configured"}

    def save(self):
        bindings = {item['id']: {'guest_id': item['guest_id'],
                    'guest_type': 'lxc' if item['transport'] == 'pct' else 'qemu',
                    'kind': kind}
                    for key, kind in (('compose', 'compose'), ('linux_services', 'linux_service'))
                    for item in self.config.get(key, [])}
        bindings.update({item['id']: {'guest_id': item['guest_id'], 'guest_type': item['guest_type'],
                                     'kind': 'tcp_connection'}
                         for item in self.config.get('connection_probes', [])})
        bindings.update({item['id']: {'guest_id': item['guest_id'], 'guest_type': 'qemu', 'kind': 'windows'}
                         for item in self.config.get('windows_probes', [])})
        atomic_write(self.path, {"schema": 1, "written_at": utc_now(),
                                "interval_seconds": self.config["interval_seconds"],
                                "stale_after_seconds": self.config["stale_after_seconds"],
                                "sources": self.sources, "source_bindings": bindings})

    async def collect_once(self, source):
        record = self.sources[source]
        start = time.monotonic()
        record["last_attempt"] = utc_now()
        record["attempts"] += 1
        try:
            data = await asyncio.wait_for(self.probes[source](start + self.config["timeout_seconds"]),
                                          self.config["timeout_seconds"])
            record.update(status="ok", data=data, last_success=utc_now(), reason=None)
        except TimeoutError:
            record.update(status="error", reason="source_timeout")
        except ProbeError as exc:
            record.update(status="error", reason=str(exc))
        except (ValueError, KeyError, TypeError):
            record.update(status="error", reason="invalid_source_response")
        except OSError:
            record.update(status="error", reason="source_io_error")
        record["duration_ms"] = round((time.monotonic() - start) * 1000)
        self.save()
        if self.event_log:
            with open(self.event_log, "a", encoding="utf-8") as stream:
                os.chmod(self.event_log, 0o600)
                stream.write(json.dumps({"source": source, "attempt": record["attempts"],
                                         "started_at": record["last_attempt"],
                                         "duration_ms": record["duration_ms"], "status": record["status"],
                                         "reason": record.get("reason")}) + "\n")

    async def source_loop(self, source, count):
        rounds = 0
        while count == 0 or rounds < count:
            started = time.monotonic()
            await self.collect_once(source)
            rounds += 1
            if count and rounds == count:
                return
            # Each source has exactly one loop; render calls never enter this loop.
            await asyncio.sleep(max(0, self.config["interval_seconds"] - (time.monotonic() - started)))

    async def run(self, count=0, initial_delay=0):
        if initial_delay:
            await asyncio.sleep(initial_delay)  # Preserve the next due time during a controlled upgrade.
        self.save()
        await asyncio.gather(*(self.source_loop(name, count) for name in self.probes))


def record_age(record, now):
    stamp = record.get("last_success")
    return max(0, (now - dt.datetime.fromisoformat(stamp)).total_seconds()) if stamp else None


def gib(value):
    return "?" if value is None else f"{value / 1024**3:.2f}GiB"


STATUS_COLORS = {"green": "32", "gray": "90", "yellow": "93"}


def color_enabled(mode="auto", stream=None, environ=None):
    """Choose presentation only; snapshots and events never contain ANSI styling."""
    if mode != "auto":
        return mode == "always"
    stream = sys.stdout if stream is None else stream
    environ = os.environ if environ is None else environ
    return (stream.isatty() and "NO_COLOR" not in environ
            and environ.get("TERM", "dumb") != "dumb")


def status_tone(state, current=True):
    if not current:
        return "yellow"
    if state in ("stopped", "not_created", "guest_stopped", "not_installed", "udp_unbound"):
        return "gray"
    if state in ("ok", "running", "running_ready", "running_healthy", "running_no_healthcheck", "tcp_connected",
                 "process_running", "service_running", "udp_bound"):
        return "green"
    return "yellow"


def cell_width(text):
    return sum(0 if unicodedata.combining(c) else 2 if unicodedata.east_asian_width(c) in ('W', 'F') else 1
               for c in text)


def clip_cells(text, width):
    result, cells = [], 0
    for char in text:
        size = cell_width(char)
        if cells + size > width:
            break
        result.append(char)
        cells += size
    return ''.join(result)


def display_line(text, width, tone=None, color=False):
    # Clip sanitized plain text BEFORE adding our fixed SGR sequences. ASCII 'o'
    # works with Linux console fonts without depending on a Unicode circle glyph.
    text = clean(text)
    plain = clip_cells(("o " if tone else "") + text, max(1, width))
    if color and tone:
        return "\033[" + STATUS_COLORS[tone] + "m" + plain[0] + "\033[0m" + plain[1:]
    return plain


def source_current(source, snapshot, now):
    age = record_age(source, now)
    return source.get('status') == 'ok' and age is not None and age <= snapshot.get('stale_after_seconds', 150)


def windows_game_state(guest, records, current, snapshot, now):
    """Presentation state cannot promote cached evidence or an ambiguous binding."""
    if not current or guest.get('status') not in ('running', 'stopped'):
        return 'unknown'
    if guest['status'] == 'stopped':
        return 'stopped'
    windows = [record for _, record, binding in records if binding.get('kind') == 'windows']
    if len(windows) != 1 or not source_current(windows[0], snapshot, now):
        return 'unknown'
    state = (windows[0].get('data') or {}).get('game_state')
    return state if state in ('running', 'stopped') else 'unknown'


def resource_text(label, values):
    used, total = values.get('used'), values.get('total')
    percent = '?' if used is None or not total else f'{used / total * 100:.1f}%'
    return f'{label} {percent} {gib(used)}/{gib(total)}'


def render_dashboard(snapshot, width=100, height=20, now=None, color=False, translate=None):
    """Host summary and typed guest columns. Rendering never runs a probe."""
    now = now or dt.datetime.now(dt.timezone.utc)
    def line(text, width, tone=None, color=False):
        return display_line(translate(text) if translate else text, width, tone, color)
    if width < 45 or height < 8:
        return line('Terminal too small: need 45 columns, 8 monitor rows', width, 'yellow', color)
    sources = snapshot.get('sources', {})
    host = sources.get('pve', {})
    data = host.get('data') or {}
    current = source_current(host, snapshot, now)
    age = record_age(host, now)
    freshness = 'never succeeded' if age is None else f'age {age:.0f}s'
    state = 'running' if current else ('STALE / UNKNOWN' if age is not None else 'UNKNOWN')
    header = [line(f"PVE {data.get('node', '?')} | {state} | poll {snapshot.get('interval_seconds', 60)}s | {freshness}",
                           width, 'green' if current else 'yellow', color)]
    boot = data.get('boot_time_utc')
    if boot:
        try:
            boot = dt.datetime.fromisoformat(boot).astimezone().strftime('%Y-%m-%d %H:%M:%S %z')
        except (ValueError, TypeError):
            boot = 'UNKNOWN'
    uptime = data.get('uptime_seconds')
    up = '' if not isinstance(uptime, (int, float)) else f' | Uptime(sample) {int(uptime)//86400}d {int(uptime)%86400//3600}h {int(uptime)%3600//60}m'
    header.append(line('Last boot: ' + (boot or 'UNKNOWN (not yet collected)') + up, width,
                               'yellow' if not boot or boot == 'UNKNOWN' else None, color))
    cpu = data.get('cpu_fraction')
    header.append(line(('CACHED ' if not current else '') +
                  'CPU(PVE sample) ' + ('?' if cpu is None else f'{cpu*100:.1f}%') +
                  ' | ' + resource_text('RAM', data.get('memory', {})), width))
    header.append(line(resource_text('System disk /', data.get('rootfs', {})) +
                  (' | CACHED DATA ONLY - current state UNKNOWN' if not current else ''), width))
    warnings = []
    if not current:
        warnings.append(('CACHED DATA ONLY - current state UNKNOWN; ' + str(host.get('reason') or 'pve unavailable'), 'yellow'))
    guests = data.get('guests', [])
    bindings = snapshot.get('source_bindings', {})
    assigned = {}
    for name, record in sources.items():
        if name in ('pve', 'pve_network'):
            continue
        service_data = record.get('data') or {}
        binding = bindings.get(name, {})
        guest_id = binding.get('guest_id', service_data.get('guest_id'))
        candidates = [g for g in guests if g['id'] == guest_id and
                      (not binding.get('guest_type') or g['type'] == binding['guest_type'])]
        if len(candidates) == 1:
            assigned.setdefault((candidates[0]['type'], guest_id), []).append((name, record, binding))
        else:
            # No guessing that a Compose container is a PVE LXC or inventing a VM.
            reason = record.get('reason') or service_data.get('availability', 'UNKNOWN')
            if reason == 'no_windows_test_guest_adapter_not_implemented':
                continue
            else:
                warnings.append((f"{name}: {record.get('status', 'unknown')} / unassigned; " + str(reason), 'yellow'))

    def column(kind, label):
        members = sorted((g for g in guests if g['type'] == kind), key=lambda g: g['id'])
        running = sum(g['status'] == 'running' for g in members)
        rows = [(f"{label} {running}/{len(members)} running (PVE cache)" + (' CACHED' if not current else ''), None)]
        if not members:
            rows.append((('No configured ' + label) if current else 'Inventory UNKNOWN',
                         'gray' if current else 'yellow'))
        for guest in members:
            records = assigned.get((kind, guest['id']), [])
            if any(binding.get('kind') == 'windows' for _, _, binding in records):
                vm_state = guest['status'] if current and guest['status'] in ('running', 'stopped') else 'unknown'
                game_state = windows_game_state(guest, records, current, snapshot, now)
                rows.append((f"{guest['id']} {guest['name']}  {vm_state}", status_tone(vm_state)))
                rows.append((f"  Game service  {game_state}", status_tone(game_state)))
                continue
            prefix = 'CACHED ' if not current else ''
            rows.append((f"{guest['id']} {guest['name']}", status_tone(guest['status'], current)))
            rows.append((f"  {prefix}{guest['status']}" + (' | health UNKNOWN' if guest['status']=='running' else ''), None))
            if not assigned.get((kind, guest['id'])):
                rows.append(('  Services: not configured', 'yellow'))
            for name, record, binding in assigned.get((kind, guest['id']), []):
                service_data = record.get('data') or {}
                fresh = source_current(record, snapshot, now)
                cached = '' if fresh else 'CACHED '
                category = ('TCP connect only' if binding.get('kind') == 'tcp_connection' else
                            'Compose' if binding.get('kind') == 'compose' or 'project' in service_data else 'Service')
                rows.append((f"  {category}: {service_data.get('project', name)}", None))
                if category == 'Compose':
                    rows.append(('    container running state only', None))
                if binding.get('kind') == 'tcp_connection':
                    rows.append(('    business health UNKNOWN; UDP not tested', 'yellow'))
                for service in service_data.get('services', []):
                    state = compose_display_state(service) if category == 'Compose' else service['state']
                    count = f"{service['running']}/{service['expected'] if service['expected'] is not None else '?'}"
                    rows.append((f"    {service['service']} {count}", status_tone(state, fresh and service['expected'] is not None)))
                    rows.append((f"      {cached}{state}", None))
                    if category != 'Compose' and service['state'] in ('running', 'running_no_healthcheck', 'unknown_health'):
                        rows.append(('      health UNKNOWN', 'yellow'))
                if not fresh or not service_data.get('services'):
                    rows.append(('    ' + str(record.get('reason') or service_data.get('availability', 'UNKNOWN')) +
                                 (' / current UNKNOWN' if not fresh else ''), 'yellow' if not fresh else 'gray'))
                service_age = record_age(record, now)
                rows.append(('    ' + ('never succeeded' if service_age is None else f'age {service_age:.0f}s') +
                             (' / STALE or failed' if not fresh else ''), None))
        return rows

    left, right = column('qemu', 'VM'), column('lxc', 'LXC')
    has_lxc = any(g['type'] == 'lxc' for g in guests)
    if has_lxc and width < 76:
        # Stack rather than cut names and states to an unreadable half-width.
        rows = left + [('', None)] + right
        body = [line(t, width, tone, color) for t, tone in rows]
    elif has_lxc:
        left_width = (width - 3) // 2
        right_width = width - 3 - left_width
        body = []
        for index in range(max(len(left), len(right))):
            a, at = left[index] if index < len(left) else ('', None)
            b, bt = right[index] if index < len(right) else ('', None)
            plain_a = line(a, left_width, at)
            body.append(line(a, left_width, at, color) + ' ' * (left_width-cell_width(plain_a)) + ' | ' +
                        line(b, right_width, bt, color))
    else:
        body = [line(t, width, tone, color) for t, tone in left]
    warning_lines = [line(t, width, tone, color) for t, tone in warnings]
    available = height - len(header)
    # Keep a final problem summary and an explicit omission row when overflowing.
    footer = warning_lines[:1]
    if len(body) + len(footer) > available:
        count = max(0, available - len(footer) - 1)
        omitted = len(body) - count
        body = body[:count] + [line(f'... {omitted} guest/service rows omitted; enlarge monitor area', width, 'yellow', color)]
    return '\n'.join((header + body + footer)[:height])


def render(snapshot, width=100, height=20, now=None, color=False):
    now = now or dt.datetime.now(dt.timezone.utc)
    lines = [("PVE CLI Monitor | ADMIN PROTOTYPE | poll " + str(snapshot["interval_seconds"]) + "s", None)]
    def add(text, tone=None):
        lines.append((text, tone))
    for name, source in snapshot.get("sources", {}).items():
        age = record_age(source, now)
        stale = age is not None and age > snapshot["stale_after_seconds"]
        current = source["status"] == "ok" and not stale and age is not None
        freshness = "never succeeded" if age is None else f"age {age:.0f}s | last success {source['last_success']}"
        add(f"{name}: {source['status']} {'STALE ' if stale else ''}{freshness}",
            status_tone(source["status"], current))
        if source.get("reason"):
            add("  reason: " + clean(source["reason"]))
        data = source.get("data")
        if not data:
            continue
        if not current:
            add("  CACHED DATA ONLY - current state UNKNOWN", "yellow")
        if name == "pve":
            cpu = data.get("cpu_fraction")
            add(f"  {data['node']} CPU(PVE sample) {'?' if cpu is None else f'{cpu*100:.1f}%'} "
                         f"RAM {gib(data['memory']['used'])}/{gib(data['memory']['total'])} "
                         f"rootfs {gib(data['rootfs']['used'])}/{gib(data['rootfs']['total'])}")
            for kind, label in (("qemu", "VM"), ("lxc", "LXC")):
                guests = [g for g in data["guests"] if g["type"] == kind]
                add(f"  {label}(PVE cache): {sum(g['status']=='running' for g in guests)}/{len(guests)} running")
                for g in guests:
                    note = " | health UNKNOWN" if g["status"] == "running" else ""
                    prefix = "CACHED " if not current else ""
                    add(f"  {g['id']} {g['name']} {prefix}{g['status']}{note}",
                        status_tone(g["status"], current))
        else:
            availability = data.get("availability", "unknown")
            add("  " + clean(availability), None if availability == "collected" else status_tone(availability, current))
            if data.get("protocol") == "tcp":
                add("  TCP connect only; business health UNKNOWN; UDP not tested", "yellow")
            if 'project' in data:
                add("  Container running state only; business health not tested", None)
            for s in data.get("services", []):
                state = compose_display_state(s) if 'project' in data else s["state"]
                note = " | health UNKNOWN" if 'project' not in data and state in ("running", "running_no_healthcheck") else ""
                if s["expected"] is None:
                    note += " | desired UNKNOWN"
                prefix = "CACHED " if not current else ""
                add(f"  {s['service']} {s['running']}/{s['expected'] if s['expected'] is not None else '?'} "
                    f"{prefix}{state}{note}", status_tone(state, current and s["expected"] is not None))
    if width < 45 or height < 5:
        lines = [("Terminal too small (need 45 columns, 5 rows)", None)]
    elif len(lines) > height:
        lines = lines[:height - 1] + [("... more sources omitted; enlarge monitor pane", "yellow")]
    return "\n".join(display_line(text, width, tone, color) for text, tone in lines[:max(1, height)])


def view(path, once=False, color="auto", layout="dashboard"):
    while True:
        size = shutil.get_terminal_size((100, 20))
        try:
            snapshot = json.loads(Path(path).read_text(encoding="utf-8"))
            renderer = render_dashboard if layout == 'dashboard' else render
            text = renderer(snapshot, size.columns, max(1, size.lines - 1), color=color_enabled(color))
        except (OSError, ValueError, KeyError, TypeError):
            text = display_line("Snapshot unavailable or invalid; current state UNKNOWN",
                                size.columns, "yellow", color_enabled(color))
        if sys.stdout.isatty() and not once:
            sys.stdout.write("\033[H\033[2J")
        print(text, flush=True)
        if once:
            return
        time.sleep(1)  # Disk/cache redraw only. Never starts a probe.


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="mode", required=True)
    collect = sub.add_parser("collect")
    collect.add_argument("--config", default="config.example.json")
    collect.add_argument("--snapshot", required=True)
    collect.add_argument("--event-log")
    collect.add_argument("--count", type=int, default=0, help="0=continuous; otherwise samples per source")
    collect.add_argument("--initial-delay", type=float, default=0, help="0..60s; preserve due time during upgrade")
    display = sub.add_parser("view")
    display.add_argument("--snapshot", required=True)
    display.add_argument("--once", action="store_true")
    display.add_argument("--color", choices=("auto", "always", "never"), default="auto")
    display.add_argument("--layout", choices=("dashboard", "detail"), default="dashboard")
    args = parser.parse_args()
    if args.mode == "collect":
        if args.count < 0:
            parser.error("count must be nonnegative")
        if not math.isfinite(args.initial_delay) or not 0 <= args.initial_delay <= 60:
            parser.error("initial-delay must be 0..60 seconds")
        try:
            config = validate(json.loads(Path(args.config).read_text(encoding="utf-8")))
        except (OSError, ValueError, KeyError, TypeError) as exc:
            parser.error("invalid configuration: " + type(exc).__name__)
        asyncio.run(Collector(config, args.snapshot, args.event_log).run(args.count, args.initial_delay))
    else:
        view(args.snapshot, args.once, args.color, args.layout)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
