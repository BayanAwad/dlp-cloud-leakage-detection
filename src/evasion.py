"""Evasion test (Algorithm 2, step 20).

Take the true-leakage test events, let an attacker change attributes they
control to whichever allowed value lowers the risk score most, re-score at θ*,
and report how much recall drops. Nothing is fitted here; the test set is only scored.
"""
from itertools import product

import numpy as np
import pandas as pd

from .data import ED, HOUR

# what an insider can cheaply change about how they exfiltrate data:
# how they log in, which operation they use, and when they act
CHEAP = ['Through_pwd', 'Through_pin', 'Through_MFA', 'File Operation', HOUR]
# the destination can also be changed (e.g. stage files on an internal share
# first), but that changes the leak itself, so it is reported separately
CONTROLLABLE = CHEAP + [ED]

WORKING_HOURS = list(range(9, 18))          # 09:00-17:59, as in the hour analysis

# the attacker strategies named in the seminar (slide 12): column -> allowed values
SCENARIOS = {
    'act in working hours (09-17)': {HOUR: WORKING_HOURS},
    'send to an internal destination': {ED: ['internal']},
    'working hours + internal destination': {HOUR: WORKING_HOURS, ED: ['internal']},
}


def attribute_domain(X, col):
    return list(range(24)) if col == HOUR else sorted(X[col].dropna().unique())


def min_score(pipe, X, changes):
    """Per event, the lowest score reachable by setting each column in
    `changes` to any of its allowed values (all combinations are tried).
    Leaving the event unchanged is always an option for the attacker."""
    cols = list(changes)
    best = pipe.predict_proba(X)[:, 1]
    for values in product(*(changes[c] for c in cols)):
        Xm = X.copy()
        for c, v in zip(cols, values):
            Xm[c] = v
        best = np.minimum(best, pipe.predict_proba(Xm)[:, 1])
    return best


def evasion_test(pipe, theta, X_te, y_te, cols):
    X_leak = X_te.loc[np.asarray(y_te) == 1, cols]
    base = pipe.predict_proba(X_leak)[:, 1]
    caught = base >= theta
    r0 = caught.mean()

    def row(attack, s):
        r = (s >= theta).mean()
        return {'attack': attack, 'recall before': r0, 'recall after': r, 'recall drop': r0 - r,
                'caught events evaded': ((s < theta) & caught).sum() / caught.sum()}

    rows, single = [], {}
    for col in CONTROLLABLE:
        single[col] = min_score(pipe, X_leak, {col: attribute_domain(X_te, col)})
        rows.append(row(f'change {col}', single[col]))
    rows.append(row('best single change (login, operation, hour)',
                    np.min([single[c] for c in CHEAP], axis=0)))
    rows.append(row('best single change (any, incl. destination)',
                    np.min([single[c] for c in CONTROLLABLE], axis=0)))
    for name, changes in SCENARIOS.items():
        rows.append(row(f'scenario: {name}', min_score(pipe, X_leak, changes)))
    return pd.DataFrame(rows).round(4)
