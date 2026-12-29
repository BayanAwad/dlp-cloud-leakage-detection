"""Join a run's true labels to the connector's scored events and report results.

    .venv\\Scripts\\python cloud\\evaluate.py --run smoke

Writes reports/cloud/<run>/: summary.json, by_kind.csv, attributes.csv,
leak_shares_by_hour_destination.csv.
"""
import argparse
import json
import sys
from pathlib import Path

import pandas as pd

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))
from src.evaluate import ARTICLE  # noqa: E402

TEST_SET = {'recall': 0.8272, 'precision': 0.5065, 'alert_rate': 0.508}   # final tree, locked Kaggle test set


def load(path):
    return pd.read_json(path, lines=True) if path.exists() and path.stat().st_size else pd.DataFrame()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--run', required=True)
    args = ap.parse_args()
    run_dir = HERE / 'runs' / args.run
    out = ROOT / 'reports' / 'cloud' / args.run
    out.mkdir(parents=True, exist_ok=True)

    labels = load(run_dir / 'labels.jsonl')
    labels = labels[labels.kind != 'setup']
    # outside downloads of public links are network-side steps; the tree scores employee actions only
    labels = labels[~labels.action.str.startswith('download')]
    events = load(run_dir / 'events.jsonl')
    df = labels.merge(events, left_on='req_id', right_on='event_id', how='left', suffixes=('', '_ev'))
    missing = df.event_id.isna()
    scored = df[~missing & (df.label_ev != 'review')]
    alert = scored.label_ev == 'leakage'
    leak = scored.label == 1
    tp, fp, fn = int((alert & leak).sum()), int((alert & ~leak).sum()), int((~alert & leak).sum())

    summary = {
        'run': args.run,
        'actions labelled': int(len(df)),
        'actions without an event (not in the log)': int(missing.sum()),
        'sent to review': int((df.label_ev == 'review').sum()),
        'scored actions': int(len(scored)), 'true leak actions scored': int(leak.sum()),
        'recall': round(tp / max(tp + fn, 1), 4), 'precision': round(tp / max(tp + fp, 1), 4),
        'alert rate': round(float(alert.mean()), 4) if len(scored) else None,
        'TP': tp, 'FP': fp, 'FN': fn, 'TN': int((~alert & ~leak).sum()),
        'event lag s (median / p95)': [round(float(events.lag_s.median()), 1), round(float(events.lag_s.quantile(.95)), 1)]
        if len(events) else None,
        'scoring ms (median)': round(float(events.score_ms.median()), 2) if len(events) else None,
        'compare: Kaggle test set (final tree)': TEST_SET,
        'compare: article (reported)': ARTICLE,
    }
    by_kind = (scored.assign(alert=alert).groupby(['kind', 'label'])
               .agg(actions=('alert', 'size'), alerted=('alert', 'sum'))
               .assign(alert_rate=lambda d: (d.alerted / d.actions).round(3)).reset_index()
               .sort_values(['label', 'kind'], ascending=[False, True]))
    attrs = ['authority', 'through_pwd', 'through_pin', 'through_mfa', 'operation', 'data_modification',
             'confidential_data_access', 'confidential_file_transfer', 'external_destination',
             'data_sensitivity', 'hour']
    attributes = pd.DataFrame([{'attribute': a, 'filled': f'{df[a].notna().mean():.1%}' if a in df else 'n/a',
                                'values seen': ', '.join(map(str, sorted(df[a].dropna().unique())))[:80] if a in df else ''}
                               for a in attrs])

    # episode level: a leak episode counts as caught if any of its actions raised an alert
    ep = scored.assign(alert=alert).groupby(['episode', 'kind', 'label']).alert.any().reset_index()
    summary['episodes: leak episodes caught'] = round(float(ep[ep.label == 1].alert.mean()), 4)
    summary['episodes: normal episodes with an alert'] = round(float(ep[ep.label == 0].alert.mean()), 4)
    # the exfiltration step alone (shares), and how leak shares fare by hour and destination
    sh = scored[scored.action.str.startswith('share')].assign(alert=alert)
    s_tp = int((sh.alert & (sh.label == 1)).sum())
    summary['shares only: recall'] = round(s_tp / max(int((sh.label == 1).sum()), 1), 4)
    summary['shares only: precision'] = round(s_tp / max(int(sh.alert.sum()), 1), 4)
    leak_shares = (sh[sh.label == 1].assign(when=lambda d: d.hour.between(9, 17).map({True: 'office hours', False: 'night'}))
                   .groupby(['when', 'external_destination']).alert.agg(actions='size', caught='mean').round(3).reset_index())
    leak_shares.to_csv(out / 'leak_shares_by_hour_destination.csv', index=False)

    (out / 'summary.json').write_text(json.dumps(summary, indent=2))
    by_kind.to_csv(out / 'by_kind.csv', index=False)
    attributes.to_csv(out / 'attributes.csv', index=False)
    print(json.dumps(summary, indent=2))
    print('\nAlert rate by kind of action (label 1 = leak):')
    print(by_kind.to_string(index=False))
    print('\nLeak shares caught, by hour and destination:')
    print(leak_shares.to_string(index=False))
    print('\nAttributes recovered from the cloud logs:')
    print(attributes.to_string(index=False))


if __name__ == '__main__':
    main()
