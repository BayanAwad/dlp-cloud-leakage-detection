"""Network-side leak detector: rules plus an anomaly model over outbound transfers.

    .venv\\Scripts\\python cloud\\netdetect.py fit  --run net-base   # learn normal traffic (no leaks in it)
    .venv\\Scripts\\python cloud\\netdetect.py eval --run net-eval   # score a labelled run; compare with the tree

Every request that sent file data out of the cloud (an employee reading a file, or
someone opening a public link) becomes one transfer with its destination, size,
file and owner (flows.py + zeekflows.py), plus the file's tags from the database.

Rules (each one sentence an analyst can check):
  R1  a confidential file went to an outside address that is not an approved partner
  R2  a large transfer (>= 500 KB) went to an outside address never seen in normal traffic
  R3  a file owner's data to outside addresses within one hour is far above their normal
  R4  a sensitive file went to an unapproved outside address at night
  R5  several files went to the same unapproved outside address within one hour
Anomaly model: an Isolation Forest fitted on the normal run's transfers only; a
transfer is flagged when it is more unusual than 99% of normal transfers.

The detector is fitted on a separate run with no leaks (`fit`), so nothing from
the evaluated run is used to set it up: the network counterpart of Rule A.
"""
import argparse
import json
import math
import sys
from datetime import datetime, timedelta
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
from flows import transfers  # noqa: E402
from zeekflows import flows, link  # noqa: E402

MODEL = ROOT / 'models' / 'network_detector.joblib'
APPROVED = {'203.0.113.21'}                      # the business partner: a policy decision, not learned
NIGHT = set(range(0, 6)) | set(range(19, 24))
LARGE = 500_000
SENS = {'low': 0, 'medium': 1, 'high': 2}
FEATURES = ['internet', 'approved', 'dest_seen', 'log_bytes', 'confidential', 'sensitivity',
            'hour_sin', 'hour_cos', 'log_owner_out_1h', 'dest_files_1h']
RULES = {'R1': 'confidential file to an unapproved outside address',
         'R2': 'large transfer to a never-seen outside address',
         'R3': "owner's outside volume in one hour far above normal",
         'R4': 'sensitive file to an unapproved outside address at night',
         'R5': 'several files to one unapproved outside address within an hour'}


# ---------------------------------------------------------------- data

def run_window(run):
    d = HERE / 'runs' / run
    start = datetime.fromisoformat(json.loads((d / 'meta.json').read_text())['started'])
    fin = d / 'finished'
    end = datetime.fromisoformat(fin.read_text().strip()) + timedelta(seconds=1) if fin.exists() else None
    return start, end


def outbound(run, lookup):
    """The run's data-out transfers with destination, size, file, owner, tags and Zeek flow."""
    start, end = run_window(run)
    rows = [t for t in link(transfers(since=start), flows(since=start)) if end is None or t['time'] <= end]
    df = pd.DataFrame(rows)
    df = df[df.kind.isin(['file-read', 'link-download']) & (df.status < 400) & df.file_id.notna()].copy()
    # only this run's own files (every file name starts with the run name): runs that follow each
    # other closely must never mix, or the evaluated run would leak into the fitted normal traffic
    df = df[df.path.fillna('').str.split('/').str[-1].str.startswith(f'{run}-')]
    df['file_id'] = df.file_id.astype(int)
    tags = {fid: lookup.tags(fid) for fid in df.file_id.unique()}
    df['confidential'] = df.file_id.map(lambda f: int('confidential' in tags[f]))
    df['sensitivity'] = df.file_id.map(
        lambda f: next((SENS[t.split('-', 1)[1]] for t in tags[f] if t.startswith('sensitivity-')), 0))
    df['local_time'] = [t.to_pydatetime().astimezone() for t in df.time]   # the PC's clock, as for the tree
    return df.sort_values('time').reset_index(drop=True)


def add_features(df, seen_dests):
    df = df.copy()
    df['internet'] = (df.zone == 'internet').astype(int)
    df['approved'] = df.peer.isin(APPROVED).astype(int)
    df['dest_seen'] = (df.peer.isin(seen_dests) | (df.internet == 0)).astype(int)
    df['log_bytes'] = np.log10(df.bytes_out.clip(lower=1))
    hour = df.local_time.map(lambda t: t.hour)
    df['hour'] = hour
    df['night'] = hour.isin(NIGHT).astype(int)
    df['hour_sin'], df['hour_cos'] = np.sin(2 * math.pi * hour / 24), np.cos(2 * math.pi * hour / 24)
    owner_out, dest_files = [], []
    for i, r in df.iterrows():
        win = df[(df.time > r.time - timedelta(hours=1)) & (df.time <= r.time)]
        out = win[(win.owner == r.owner) & (win.internet == 1)]
        owner_out.append(out.bytes_out.sum() if r.internet else 0)
        dest_files.append(win[win.peer == r.peer].file_id.nunique() if r.internet else 0)
    df['owner_out_1h'], df['dest_files_1h'] = owner_out, dest_files
    df['log_owner_out_1h'] = np.log10(df.owner_out_1h.clip(lower=1))
    return df


# ---------------------------------------------------------------- detector

def fit(base):
    """Learn normal traffic from a run without leaks."""
    from sklearn.ensemble import IsolationForest
    seen = set(base.loc[base.zone == 'internet', 'peer'])
    X = add_features(base, seen)
    out = X[X.internet == 1]
    owner_norm = out.groupby('owner').owner_out_1h.max().to_dict()      # most each owner sent out in an hour
    forest = IsolationForest(n_estimators=300, random_state=42).fit(X[FEATURES])
    cut = float(np.quantile(forest.score_samples(X[FEATURES]), 0.01))   # flag what is rarer than 99% of normal
    return {'seen_dests': seen, 'owner_norm': owner_norm, 'forest': forest, 'cut': cut,
            'n_train': len(X), 'n_train_outside': len(out)}


def rules(r, det):
    fired = []
    outside_unapproved = r.internet and not r.approved
    if outside_unapproved and r.confidential:
        fired.append('R1')
    if r.internet and not r.dest_seen and r.bytes_out >= LARGE:
        fired.append('R2')
    if r.internet and r.owner_out_1h > max(3 * det['owner_norm'].get(r.owner, 0), 2_000_000):
        fired.append('R3')
    if outside_unapproved and r.sensitivity >= 1 and r.night:
        fired.append('R4')
    if outside_unapproved and r.dest_files_1h >= 2:
        fired.append('R5')
    return fired


def score(df, det):
    X = add_features(df, det['seen_dests'])
    X['anomaly_score'] = det['forest'].score_samples(X[FEATURES])
    X['anomaly'] = X.anomaly_score < det['cut']
    X['rules'] = [rules(r, det) for r in X.itertuples()]
    X['net_alert'] = X.anomaly | X.rules.map(bool)
    X['why'] = [', '.join([RULES[k] for k in rs] + (['unusual transfer (anomaly model)'] if a else []))
                for rs, a in zip(X.rules, X.anomaly)]
    return X


# ---------------------------------------------------------------- evaluation

def evaluate(run, X):
    d = HERE / 'runs' / run
    labels = pd.read_json(d / 'labels.jsonl', lines=True)
    labels = labels[labels.kind != 'setup']
    events = pd.read_json(d / 'events.jsonl', lines=True)
    tree = labels.merge(events[['event_id', 'label']].rename(columns={'label': 'tree'}),
                        left_on='req_id', right_on='event_id', how='left')
    tree_ep = tree.assign(a=tree.tree == 'leakage').groupby('episode').a.any()
    net = labels.merge(X[['req_id', 'net_alert', 'why', 'peer', 'bytes_out']], on='req_id', how='left')
    net_ep = net.assign(a=net.net_alert.fillna(False).astype(bool)).groupby('episode').a.any()
    ep = labels.groupby('episode').agg(kind=('kind', 'first'), label=('label', 'first'))
    ep['tree'], ep['network'] = tree_ep.reindex(ep.index, fill_value=False), net_ep.reindex(ep.index, fill_value=False)
    ep['combined'] = ep.tree | ep.network         # either one alerts: catch as much as possible
    ep['both agree'] = ep.tree & ep.network       # both alert: fewer, surer alerts

    def m(col):
        a, y = ep[col], ep.label == 1
        tp, fp = int((a & y).sum()), int((a & ~y).sum())
        return {'leak episodes caught': f'{tp}/{int(y.sum())}', 'recall': round(tp / max(int(y.sum()), 1), 3),
                'precision': round(tp / max(tp + fp, 1), 3),
                'normal episodes alerted': f'{fp}/{int((~y).sum())}'}

    summary = {c: m(c) for c in ('tree', 'network', 'combined', 'both agree')}
    by_kind = ep.groupby(['label', 'kind'])[['tree', 'network', 'combined', 'both agree']].mean().round(2)
    by_kind['episodes'] = ep.groupby(['label', 'kind']).size()
    return summary, by_kind.reset_index().sort_values(['label', 'kind'], ascending=[False, True]), net


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('action', choices=['fit', 'eval'])
    ap.add_argument('--run', required=True)
    args = ap.parse_args()
    from connector import DbLookup
    from nc import load_config
    lookup = DbLookup(load_config()[0])
    df = outbound(args.run, lookup)
    if args.action == 'fit':
        det = fit(df)
        MODEL.parent.mkdir(exist_ok=True)
        joblib.dump({**det, 'fitted_on': args.run}, MODEL)
        print(f'fitted on {args.run}: {det["n_train"]} transfers ({det["n_train_outside"]} to outside addresses); '
              f'known outside addresses {sorted(det["seen_dests"])} -> {MODEL}')
        return
    det = joblib.load(MODEL)
    X = score(df, det)
    summary, by_kind, net = evaluate(args.run, X)
    out = ROOT / 'reports' / 'cloud' / args.run
    out.mkdir(parents=True, exist_ok=True)
    summary['setup'] = {'fitted on': det['fitted_on'], 'transfers scored': len(X),
                        'to outside addresses': int(X.internet.sum()), 'network alerts': int(X.net_alert.sum()),
                        'rules fired': {k: int(X.rules.map(lambda r: k in r).sum()) for k in RULES},
                        'anomaly flags': int(X.anomaly.sum())}
    (out / 'network_summary.json').write_text(json.dumps(summary, indent=2))
    by_kind.to_csv(out / 'network_by_kind.csv', index=False)
    cols = ['time', 'peer', 'peer_name', 'zone', 'kind', 'owner', 'path', 'bytes_out', 'confidential', 'sensitivity',
            'hour', 'owner_out_1h', 'dest_files_1h', 'flow_duration_s', 'anomaly_score', 'net_alert', 'why', 'req_id']
    X[cols].to_csv(out / 'network_transfers.csv', index=False)
    print(json.dumps(summary, indent=2))
    print(by_kind.to_string(index=False))


if __name__ == '__main__':
    main()
