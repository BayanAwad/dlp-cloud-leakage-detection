"""Network detector: features and rules on hand-made transfers (no Docker needed)."""
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'cloud'))
from netdetect import add_features, fit, rules, score  # noqa: E402

T0 = datetime(2026, 11, 28, 11, 0, tzinfo=timezone.utc)
PARTNER, NEW, OFFICE = '203.0.113.21', '203.0.113.23', '10.10.0.10'


def tr(minute, peer, owner, fid, size, conf=0, sens=0, hour=11):
    t = T0 + timedelta(minutes=minute)
    return {'time': t, 'local_time': t.replace(hour=hour), 'peer': peer, 'owner': owner, 'file_id': fid,
            'bytes_out': size, 'confidential': conf, 'sensitivity': sens,
            'zone': 'office' if peer == OFFICE else 'internet'}


def base():
    rows = [tr(i, OFFICE, f'u{i % 3}', 100 + i, 30_000 + 1000 * i) for i in range(30)]
    rows += [tr(40 + i, PARTNER, f'u{i % 3}', 200 + i, 900_000, sens=1) for i in range(6)]
    return pd.DataFrame(rows)


def test_features_windows_and_seen():
    df = pd.DataFrame([tr(0, NEW, 'a', 1, 600_000), tr(10, NEW, 'a', 2, 400_000), tr(90, NEW, 'a', 3, 100)])
    X = add_features(df, seen_dests={PARTNER})
    assert list(X.dest_seen) == [0, 0, 0] and list(X.internet) == [1, 1, 1]
    assert list(X.owner_out_1h) == [600_000, 1_000_000, 100]       # the third is outside the one-hour window
    assert list(X.dest_files_1h) == [1, 2, 1]


def test_rules():
    det = fit(base())
    leak = add_features(pd.DataFrame([tr(0, NEW, 'u0', 9, 1_500_000, conf=1, sens=2, hour=2)]), det['seen_dests'])
    assert rules(next(leak.itertuples()), det) == ['R1', 'R2', 'R4']
    to_partner = add_features(pd.DataFrame([tr(0, PARTNER, 'u0', 9, 1_500_000, conf=1, sens=2, hour=2)]),
                              det['seen_dests'])
    assert rules(next(to_partner.itertuples()), det) == []           # approved partner, address already known
    office = add_features(pd.DataFrame([tr(0, OFFICE, 'u0', 9, 1_500_000, conf=1, sens=2)]), det['seen_dests'])
    assert rules(next(office.itertuples()), det) == []               # inside the company: left to the tree


def test_fit_uses_only_the_normal_run():
    det = fit(base())
    assert det['seen_dests'] == {PARTNER} and det['n_train'] == 36
    X = score(pd.DataFrame([tr(0, NEW, 'u1', 9, 1_800_000, conf=1, sens=2, hour=3)]), det)
    assert bool(X.net_alert.iloc[0]) and 'confidential file' in X.why.iloc[0]
