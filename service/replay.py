"""Replay the held-out test events as a JSON stream through the scoring API
and measure end-to-end latency.

    .venv\\Scripts\\python -m service.replay                         # in-process API
    .venv\\Scripts\\python -m service.replay --url http://127.0.0.1:8000   # running server
"""
import argparse
import json
import time

import numpy as np
import pandas as pd

from src import data
from src.score import FIELDS

OUT = data.ROOT / 'reports' / 'service' / 'replay_log.jsonl'


def test_events():
    """The same locked test split as training (same seed), as API events."""
    df = data.load()
    _, X_te, _, y_te = data.split(df)
    events = []
    for idx, row in X_te.iterrows():
        e = {'event_id': f"evt-{int(df.at[idx, 'id']):06d}"}
        for field, col in FIELDS.items():
            v = row[col]
            e[field] = None if pd.isna(v) else (int(v) if isinstance(v, float) else v)
        events.append((e, int(y_te[idx]), df.at[idx, 'date']))
    return events


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--url', help='scoring API base URL (default: in-process TestClient)')
    ap.add_argument('--limit', type=int, default=None)
    args = ap.parse_args()

    if args.url:
        import httpx
        client = httpx.Client(base_url=args.url, timeout=10)
    else:
        from fastapi.testclient import TestClient
        from service.api import app
        client = TestClient(app)

    events = test_events()[:args.limit]
    OUT.parent.mkdir(parents=True, exist_ok=True)
    rows = []
    with open(OUT, 'w', encoding='utf-8') as f:
        for e, y, date in events:
            t0 = time.perf_counter()
            r = client.post('/score', json=e).json()
            ms = (time.perf_counter() - t0) * 1000
            rec = {**e, 'date': None if pd.isna(date) else date, 'true_label': y, **r,
                   'e2e_latency_ms': round(ms, 3)}
            f.write(json.dumps(rec) + '\n')
            rows.append(rec)

    log = pd.DataFrame(rows)
    scored = log[log.label != 'review']
    flagged = scored.label == 'leakage'
    tp = (flagged & (scored.true_label == 1)).sum()
    print(f'Replayed {len(log)} events -> {OUT}')
    print(log.label.value_counts().to_string())
    print(f'Scored events: recall {tp / (scored.true_label == 1).sum():.3f}, '
          f'precision {tp / flagged.sum():.3f}, alert rate {flagged.mean():.3f}')
    print(f'Review (incomplete events): {(log.label == "review").mean():.1%}, '
          f'of which leakage {log[log.label == "review"].true_label.mean():.1%}')
    lat = log.e2e_latency_ms
    print(f'End-to-end latency: p50 {np.percentile(lat, 50):.2f} ms, '
          f'p95 {np.percentile(lat, 95):.2f} ms, max {lat.max():.2f} ms')


if __name__ == '__main__':
    main()
