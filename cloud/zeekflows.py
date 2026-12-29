"""Zeek flow records for the lab networks, linked to the web transfers.

    .venv\\Scripts\\python cloud\\zeekflows.py        # flows per network and destination

Zeek (docker-compose.yml: zeek-office, zeek-internet) writes conn.log under
cloud/logs/zeek/<network>/: one JSON record per TCP connection with both ends'
addresses and ports, duration, bytes and packets each way, and the connection's
end state. The access log records the client's address and port for each request,
so (client address, client port) links a connection to the requests it carried,
and through their request ids to the user and file in the audit log.
"""
import json
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
ZEEK_DIR = HERE / 'logs' / 'zeek'
NETWORKS = ('office', 'internet')


def parse_conn(line, network):
    """One conn.log line -> flow record, or None."""
    line = line.strip()
    if not line:
        return None
    c = json.loads(line)
    return {'uid': c['uid'], 'network': network,
            'start': datetime.fromtimestamp(c['ts'], timezone.utc),
            'client': c['id.orig_h'], 'client_port': c['id.orig_p'],
            'server': c['id.resp_h'], 'server_port': c['id.resp_p'],
            'proto': c.get('proto'), 'service': c.get('service'),
            'duration_s': c.get('duration') or 0.0,
            'bytes_to_server': c.get('orig_bytes') or 0, 'bytes_to_client': c.get('resp_bytes') or 0,
            'pkts_to_server': c.get('orig_pkts') or 0, 'pkts_to_client': c.get('resp_pkts') or 0,
            'state': c.get('conn_state')}


def flows(zeek_dir=ZEEK_DIR, since=None):
    rows = []
    for net in NETWORKS:
        # one folder per sensor start (start-<time>/conn.log), plus conn.log from before that layout
        for path in sorted((Path(zeek_dir) / net).glob('**/conn.log')):
            with open(path, encoding='utf-8') as f:
                for line in f:
                    r = parse_conn(line, net)
                    if r and (since is None or r['start'] >= since):
                        rows.append(r)
    return rows


def link(transfers, flow_rows):
    """Add the Zeek flow (uid, duration, bytes, packets) to each transfer that ran over a lab network.

    A connection is identified by its client address and port; a port can be reused
    later, so the flow that started last before the request is chosen.
    """
    by_end = {}
    for f in flow_rows:
        by_end.setdefault((f['client'], f['client_port']), []).append(f)
    out = []
    for t in transfers:
        cands = [f for f in by_end.get((t['peer'], t.get('peer_port')), []) if f['start'] <= t['time'] + _slack()]
        f = max(cands, key=lambda f: f['start']) if cands else None
        out.append({**t, 'flow_uid': f and f['uid'], 'flow_duration_s': f and f['duration_s'],
                    'flow_bytes_to_client': f and f['bytes_to_client'], 'flow_bytes_to_server': f and f['bytes_to_server'],
                    'flow_pkts_to_client': f and f['pkts_to_client'], 'flow_state': f and f['state']})
    return out


def _slack():
    from datetime import timedelta
    return timedelta(seconds=2)          # the access log stamps the request in whole seconds


def main():
    import pandas as pd
    df = pd.DataFrame(flows())
    if df.empty:
        print('no flows yet in', ZEEK_DIR)
        return
    print(f'{len(df)} connections seen by Zeek')
    print(df.groupby(['network', 'client']).agg(connections=('uid', 'size'), bytes_to_client=('bytes_to_client', 'sum'),
                                                  bytes_to_server=('bytes_to_server', 'sum'),
                                                  seconds=('duration_s', 'sum')).to_string())


if __name__ == '__main__':
    main()
