"""Employee-computer detector, and server / network / computers side by side.

    .venv\\Scripts\\python cloud\\hostdetect.py fit  --run host-base   # network side only: learn normal traffic
    .venv\\Scripts\\python cloud\\hostdetect.py eval --run host-eval

The computer rules H1-H3 and the network rule R6 were fixed before the test run
(hosts/DESIGN.md); nothing on the computer side is fitted. The detector sees the file
sensors' records, the cloud's transfer log and the file tags, never the labels.
"""
import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import joblib
import pandas as pd

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
import netdetect as nd  # noqa: E402

HOST_LOGS, WEB_LOG = HERE / 'logs' / 'hosts', HERE / 'logs' / 'webproxy' / 'web.log'
MODEL = ROOT / 'models' / 'network_detector_hosts.joblib'
APPROVED_SITES = {'portal.partner.test'}                 # a policy decision, not learned
RULES = {'H1': 'confidential content written to a removable drive',
         'H2': 'confidential content saved under another name',
         'H3': 'confidential content packed into a zip',
         'R6': 'large upload from a computer to an unapproved outside site'}
MATCH_S = 5                                              # a download is on disk within seconds


def read_lines(path):
    if not Path(path).exists():
        return []
    with open(path, encoding='utf-8') as f:
        return [json.loads(l) for l in f if l.strip()]


def host_alerts(records, downloads):
    """records: sensor lines; downloads: [{pc, time (epoch), name, confidential}] -> alerts."""
    known = {}                                           # sha256 -> names of the confidential cloud file
    crcs = set()
    alerts = []
    for r in sorted(records, key=lambda r: r['time']):
        if 'sha256' not in r:
            continue
        name = r['path'].rsplit('/', 1)[-1]
        if any(d['pc'] == r['pc'] and d['name'] == name and d['confidential']
               and -MATCH_S <= r['time'] - d['time'] <= MATCH_S for d in downloads) and '/Downloads/' in r['path']:
            known.setdefault(r['sha256'], set()).add(name)
            crcs.add((r['size'], r['crc32']))
        inside = any((m['size'], m['crc32']) in crcs for m in r.get('members', []))
        conf = r['sha256'] in known
        fired = [k for k, hit in (('H1', r['removable'] and (conf or inside)),
                                  ('H2', conf and name not in known[r['sha256']] if conf else False),
                                  ('H3', inside)) if hit]
        if fired:
            alerts.append({'time': r['time'], 'pc': r['pc'], 'path': r['path'], 'rules': fired,
                           'why': ', '.join(RULES[k] for k in fired)})
    return alerts


def upload_alerts(web, pcs):
    """R6 on the web gateway's log. pcs: address -> computer name."""
    return [{'time': w['time'], 'pc': pcs.get(w['src'], w['src']), 'path': w['uri'], 'rules': ['R6'], 'why': RULES['R6']}
            for w in web if w['method'] in ('PUT', 'POST') and w['status'] < 400
            and w['site'] not in APPROVED_SITES and w['bytes_in'] >= nd.LARGE]


def to_episodes(alerts, windows):
    """Episodes whose computer raised an alert while they ran (+3 s: the sensor reads files after the event)."""
    return {w['episode'] for w in windows for a in alerts
            if a['pc'] == w['pc'] and w['t0'] - 1 <= a['time'] <= w['t1'] + 3}


def scores(y, a):
    tp, fp = int((a & y).sum()), int((a & ~y).sum()); fn, tn = int(y.sum()) - tp, int((~y).sum()) - fp
    p, r = tp / max(tp + fp, 1), tp / max(tp + fn, 1)
    den = ((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn)) ** .5
    return {'TP': tp, 'FP': fp, 'FN': fn, 'TN': tn, 'recall': round(r, 3), 'precision': round(p, 3),
            'F1': round(2 * p * r / (p + r), 3) if tp else 0.0, 'MCC': round((tp * tn - fp * fn) / den, 3) if den else 0.0,
            'balanced accuracy': round((r + tn / max(tn + fp, 1)) / 2, 3)}


def combine(ep):
    n = ep[['server', 'network', 'computers']].sum(axis=1)
    return ep.assign(**{'server or network': ep.server | ep.network, 'server and network': ep.server & ep.network,
                        'any of the three': n >= 1, 'at least two of three': n >= 2})


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('action', choices=['fit', 'eval'])
    ap.add_argument('--run', required=True)
    args = ap.parse_args()
    from connector import DbLookup
    from nc import load_config
    env, state = load_config()
    lookup = DbLookup(env)
    df = nd.outbound(args.run, lookup)
    if args.action == 'fit':
        det = nd.fit(df)
        joblib.dump({**det, 'fitted_on': args.run}, MODEL)
        print(f'fitted on {args.run}: {det["n_train"]} transfers ({det["n_train_outside"]} to outside addresses) -> {MODEL}')
        return

    d = HERE / 'runs' / args.run
    start, end = (t.timestamp() if t else float('inf') for t in nd.run_window(args.run))
    pcs = {f'10.10.0.{101 + i}': f'pc-{u}' for i, u in enumerate(
        f'{g}-0{k}' for g in ('intern', 'staff', 'manager', 'senior-manager', 'lead-technician') for k in (1, 2))}
    det = joblib.load(MODEL)
    X = nd.score(df, det)
    _, _, net = nd.evaluate(args.run, X)
    records = [r for f in sorted(HOST_LOGS.glob('*.jsonl')) for r in read_lines(f) if start <= r['time'] <= end + 5]
    downloads = [{'pc': pcs[t.peer], 'time': t.time.timestamp(), 'name': t.path.rsplit('/', 1)[-1],
                  'confidential': bool(t.confidential)} for t in df.itertuples() if t.peer in pcs]
    host = host_alerts(records, downloads)
    web = [w for w in read_lines(WEB_LOG) if start <= w['time'] <= end + 5]
    up = upload_alerts(web, pcs)
    windows = read_lines(d / 'windows.jsonl')

    labels = pd.read_json(d / 'labels.jsonl', lines=True); labels = labels[labels.kind != 'setup']
    events = pd.read_json(d / 'events.jsonl', lines=True)
    ep = labels.groupby('episode').agg(kind=('kind', 'first'), label=('label', 'first'))
    tree_ids = set(events.loc[events.label == 'leakage', 'event_id'])
    net_ids = set(X.loc[X.net_alert, 'req_id'])
    hit = lambda ids: set(labels.loc[labels.req_id.isin(ids), 'episode'])
    ep['server'] = ep.index.isin(hit(tree_ids))
    ep['network'] = ep.index.isin(hit(net_ids) | to_episodes(up, windows))
    ep['computers'] = ep.index.isin(to_episodes(host, windows))
    ep = combine(ep)
    cols = [c for c in ep if c not in ('kind', 'label')]
    y = ep.label == 1
    table = pd.DataFrame({c: scores(y, ep[c]) for c in cols}).T
    by_kind = ep.groupby(['label', 'kind'])[cols].mean().round(2).assign(episodes=ep.groupby(['label', 'kind']).size())
    out = ROOT / 'reports' / 'cloud' / args.run; out.mkdir(parents=True, exist_ok=True)
    table.to_csv(out / 'host_metrics.csv'); by_kind.to_csv(out / 'host_by_kind.csv'); ep.to_csv(out / 'host_episodes.csv')
    info = {'episodes': len(ep), 'leaks': int(y.sum()), 'fitted on': det['fitted_on'], 'sensor records': len(records),
            'sensor records not readable': sum('error' in r for r in records), 'downloads matched to computers': len(downloads),
            'web uploads': len(web), 'actions without an event': int((labels.req_id.notna() & ~labels.action.str.startswith('download')
                                                                      & ~labels.req_id.isin(events.event_id)).sum()),
            'rules fired': {k: sum(k in a['rules'] for a in host + up) for k in RULES},
            'network rules fired': {k: int(X.rules.map(lambda r: k in r).sum()) for k in nd.RULES},
            'anomaly flags': int(X.anomaly.sum()),
            'evaluated': datetime.now(timezone.utc).isoformat(timespec='seconds')}
    (out / 'host_summary.json').write_text(json.dumps(info, indent=2))
    pd.DataFrame(host + up).to_csv(out / 'host_alerts.csv', index=False)
    print(json.dumps(info, indent=1)); print(table.to_string()); print(by_kind.reset_index().to_string(index=False))


if __name__ == '__main__':
    main()
