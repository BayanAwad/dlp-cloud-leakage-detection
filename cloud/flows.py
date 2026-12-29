"""Network view of the test cloud: web access log -> one transfer record per request.

    .venv\\Scripts\\python cloud\\flows.py                 # summary of cloud/logs/access.log
    .venv\\Scripts\\python cloud\\flows.py --since <iso>   # only transfers after a time

Each line of cloud/logs/access.log (written by Apache, see apache/dlp-access.conf)
says which address talked to the cloud, what it asked for and how many bytes went
each way. Joined with the audit log by request id, a transfer also gets its user,
its file and the file's owner, so we know who sent what, how much, and where to.

    peer         the other end of the transfer (for a download: where the data went)
    zone         office / internet / host (direct access from the PC: setup, admin)
    kind         file-read, file-write, link-open, link-download, share, login, other
    bytes_out    bytes that left the cloud towards the peer
"""
import argparse
import ipaddress
import json
import re
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
ACCESS_LOG = HERE / 'logs' / 'access.log'
AUDIT_LOG = HERE / 'logs' / 'audit.log'

ZONES = [(ipaddress.ip_network('10.10.0.0/24'), 'office'),        # docker-compose.yml: the office network
         (ipaddress.ip_network('203.0.113.0/24'), 'internet')]    # the lab's stand-in for the internet
KNOWN_PEERS = {'10.10.0.10': 'office gateway', '203.0.113.21': 'partner',
               '203.0.113.22': 'outside receiver A', '203.0.113.23': 'outside receiver B'}

KINDS = [  # (kind, method, url pattern) - first match wins
    ('link-download', 'GET', re.compile(r'^/public\.php/(dav|webdav)/files/(?P<token>[^/]+)')),
    ('link-open', 'GET', re.compile(r'^/(index\.php/)?s/(?P<token>[^/]+)')),
    ('file-read', 'GET', re.compile(r'^/remote\.php/(dav|webdav)/files/')),
    ('file-write', 'PUT', re.compile(r'^/remote\.php/(dav|webdav)/files/')),
    ('share', 'POST', re.compile(r'^/ocs/v[12]\.php/apps/files_sharing/api/v1/shares')),
    ('login', None, re.compile(r'^/(index\.php/)?login')),
]
FILE_LINE = re.compile(r'^File with id "(?P<fid>\d+)" (accessed|written to): "/(?P<owner>[^/]+)/files/(?P<path>.+)"$')


def zone_of(addr):
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return 'unknown'
    return next((z for net, z in ZONES if ip in net), 'host')


def kind_of(method, url):
    for kind, m, rx in KINDS:
        hit = rx.match(url)
        if hit and (m is None or m == method):
            return kind, hit.groupdict().get('token')
    return 'other', None


def parse_access(line):
    """One access-log line -> transfer record (dict), or None for a blank line."""
    line = line.strip()
    if not line:
        return None
    e = json.loads(line)
    kind, token = kind_of(e['method'], e['url'])
    return {'time': datetime.strptime(e['time'], '%Y-%m-%dT%H:%M:%S%z'), 'req_id': None if e['req_id'] == '-' else e['req_id'],
            'peer': e['src'], 'peer_port': e.get('src_port'), 'zone': zone_of(e['src']), 'peer_name': KNOWN_PEERS.get(e['src'], ''),
            'method': e['method'], 'url': e['url'], 'status': e['status'], 'kind': kind, 'link_token': token,
            'bytes_out': e['bytes_out'], 'bytes_in': e['bytes_in'], 'duration_ms': e['duration_us'] / 1000,
            'user': None if e['user'] == '-' else e['user']}


def audit_files(path=AUDIT_LOG):
    """reqId -> (file id, owner, path) for requests that read or wrote a file (from the audit log)."""
    out = {}
    if not Path(path).exists():
        return out
    with open(path, encoding='utf-8') as f:
        for line in f:
            if not line.strip():
                continue
            e = json.loads(line)
            m = FILE_LINE.match(e['message'])
            if m:
                out[e['reqId']] = (int(m['fid']), m['owner'], m['path'])
    return out


def transfers(access=ACCESS_LOG, audit=AUDIT_LOG, since=None):
    """All transfers, each joined to the file and owner the audit log recorded for its request."""
    files = audit_files(audit)
    rows = []
    with open(access, encoding='utf-8') as f:
        for line in f:
            t = parse_access(line)
            if t is None or (since and t['time'] < since):
                continue
            fid, owner, path = files.get(t['req_id'], (None, None, None))
            rows.append({**t, 'file_id': fid, 'owner': owner, 'path': path})
    return rows


def summary(rows):
    import pandas as pd
    df = pd.DataFrame(rows)
    if df.empty:
        return df
    data = df[df.kind.isin(['file-read', 'link-download'])]
    return (data.groupby(['zone', 'peer', 'peer_name', 'kind'])
                .agg(transfers=('bytes_out', 'size'), bytes_out=('bytes_out', 'sum'), files=('file_id', 'nunique'))
                .reset_index().sort_values('bytes_out', ascending=False))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--since', help='ISO time, e.g. 2026-11-28T07:00:00+00:00')
    args = ap.parse_args()
    rows = transfers(since=datetime.fromisoformat(args.since) if args.since else None)
    print(f'{len(rows)} requests in {ACCESS_LOG}')
    print('\ndata that left the cloud, by destination:')
    print(summary(rows).to_string(index=False))


if __name__ == '__main__':
    main()
