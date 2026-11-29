"""Read-only Linux sampler, executed through SSH without installation."""

import ipaddress
import json
import os
import re
import shutil
import subprocess
import time
from pathlib import Path


def read_cpu():
    with Path('/proc/stat').open() as source:
        fields = [int(value) for value in source.readline().split()[1:9]]
    return sum(fields), fields[3] + fields[4]


def metrics():
    total, idle = read_cpu()
    time.sleep(0.2)
    end_total, end_idle = read_cpu()
    delta = end_total - total
    memory = dict(re.findall(r'^(MemTotal|MemAvailable):\s+(\d+)', Path('/proc/meminfo').read_text(), re.M))
    disk = shutil.disk_usage('/')
    return {
        'cpu_percent': round(100 * (1 - (end_idle - idle) / delta), 1) if delta > 0 else None,
        'memory_percent': round(100 * (1 - int(memory['MemAvailable']) / int(memory['MemTotal'])), 1)
        if {'MemTotal', 'MemAvailable'} <= memory.keys() else None,
        'disk_percent': round(100 * disk.used / disk.total, 1),
        'uptime_seconds': int(float(Path('/proc/uptime').read_text().split()[0])),
    }


def command(argv):
    try:
        result = subprocess.run(argv, capture_output=True, text=True, errors='replace', timeout=5,
                                env={**os.environ, 'LC_ALL': 'C'})
        if result.returncode == 0:
            return result.stdout
    except (OSError, subprocess.TimeoutExpired):
        pass
    return None


def firewall_status():
    ufw = command(['ufw', 'status'])
    if ufw and ufw.startswith('Status: active'):
        return 'UFW active'
    nft = command(['nft', 'list', 'tables'])
    if nft and nft.strip():
        return 'nftables tables present'
    rules = command(['iptables', '-S'])
    if rules and any(line.startswith(('-A ', '-P INPUT DROP', '-P INPUT REJECT')) for line in rules.splitlines()):
        return 'iptables IPv4 rules present'
    if ufw and ufw.startswith('Status: inactive'):
        return 'UFW inactive; other filters not confirmed'
    return 'Unknown'


def parse_record(record):
    # Only known block records on an input interface, not arbitrary SRC/DPT messages.
    message = record.get('MESSAGE', '')
    if not isinstance(message, str) or not re.search(r'(?:^|\s)\[UFW BLOCK\]\s', message):
        return None
    fields = dict(re.findall(r'\b(IN|OUT|SRC|DPT|PROTO)=([^\s]*)', message))
    if not fields.get('IN') or fields.get('OUT') != '' or fields.get('PROTO') not in ('TCP', 'UDP'):
        return None
    try:
        source = ipaddress.ip_address(fields['SRC'])
        port = int(fields['DPT'])
        stamp = int(record['__REALTIME_TIMESTAMP']) / 1_000_000
    except (KeyError, TypeError, ValueError):
        return None
    if not source.is_global or source.is_multicast or not 1 <= port <= 65535:
        return None
    return [stamp, str(source), port]


def firewall_logs():
    data = command(['journalctl', '-k', '--since=-10min', '-n', '1000', '--no-pager', '-o', 'json'])
    observations = []
    for line in (data or '').splitlines():
        try:
            item = parse_record(json.loads(line))
        except (ValueError, AttributeError):
            continue
        if item:
            observations.append(item)
    return ('readable' if data is not None else 'unavailable'), observations


if __name__ == '__main__':
    status, records = firewall_logs()
    print(json.dumps({'metrics': metrics(), 'firewall': firewall_status(), 'log_status': status,
                      'observations': records}, allow_nan=False))
