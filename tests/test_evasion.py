import numpy as np
import pytest

from src import data
from src.data import ALL, ED, HOUR
from src.evasion import SCENARIOS, evasion_test, min_score
from src.pipeline import make_pipe
from sklearn.tree import DecisionTreeClassifier

from test_no_leakage import synthetic


@pytest.fixture(scope='module')
def fitted():
    X_tr, X_te, y_tr, y_te = data.split(synthetic(n=1500))
    pipe = make_pipe(DecisionTreeClassifier(max_depth=4, random_state=42)).fit(X_tr[ALL], y_tr)
    return pipe, X_te, y_te


def test_attacks_never_raise_recall(fitted):
    pipe, X_te, y_te = fitted
    ev = evasion_test(pipe, 0.5, X_te, y_te, ALL)
    assert (ev['recall after'] <= ev['recall before'] + 1e-12).all()
    assert set(f'scenario: {s}' for s in SCENARIOS) <= set(ev.attack)


def test_min_score_keeps_unchanged_option(fitted):
    pipe, X_te, _ = fitted
    X = X_te[ALL]
    base = pipe.predict_proba(X)[:, 1]
    assert (min_score(pipe, X, {HOUR: [12]}) <= base + 1e-12).all()


def test_combined_scenario_sets_both_attributes(fitted):
    # the synthetic risk rises with external destinations and night hours,
    # so forcing internal + working hours must not leave a higher score than internal alone
    pipe, X_te, _ = fitted
    X = X_te[ALL]
    both = min_score(pipe, X, SCENARIOS['working hours + internal destination'])
    internal_only = min_score(pipe, X, {ED: ['internal']})
    assert np.mean(both) <= np.mean(internal_only) + 1e-12
