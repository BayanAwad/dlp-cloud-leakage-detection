"""Guards the project's signature claim (Rule A): no transformer, resampler,
model or threshold ever sees test or validation data while fitting."""
import numpy as np
import pandas as pd
import pytest
from sklearn.base import BaseEstimator, TransformerMixin
from sklearn.model_selection import cross_validate
from sklearn.pipeline import Pipeline

from src import data, train
from src.data import ALL, ED, FEATURES9, HOUR, LABEL
from src.pipeline import BALANCERS, balanced_tree_pipe, make_prep, make_sampler, tree_pipe

SENTINEL = 'TEST_ONLY'


def synthetic(n=600, seed=0):
    rng = np.random.default_rng(seed)
    df = pd.DataFrame({
        'Authority': rng.choice(['staff', 'manager', 'senior manager', 'intern', 'lead technician'], n),
        **{c: rng.choice([0.0, 1.0], n) for c in FEATURES9[1:7]},
        ED: rng.choice(['internal', 'external'], n),
        'File Operation': rng.choice(['move', 'read', 'delete', 'write'], n),
        'Data Sensitivity Level': rng.choice(['low', 'medium', 'high'], n),
        HOUR: rng.integers(0, 24, n).astype(float),
    })
    risk = (df['Confidential File Transfer'] + (df[ED] == 'external') + (df[HOUR] < 8)) / 3
    df[LABEL] = (rng.random(n) < 0.15 + 0.6 * risk).astype(int)
    df.loc[rng.choice(n, n // 50, replace=False), 'Through_MFA'] = np.nan    # ~2% missing
    return df


class FitRecorder(BaseEstimator, TransformerMixin):
    """Passthrough step that remembers which rows it was fitted on."""

    def fit(self, X, y=None):
        self.fit_index_ = set(X.index)
        return self

    def transform(self, X):
        return X


def onehot_categories(pipe):
    prep = pipe.named_steps['prep']
    enc = prep.named_transformers_['cat'].named_steps['onehot']
    return {str(v) for cats in enc.categories_ for v in cats}


def test_split_is_disjoint_stratified_and_20_percent():
    df = synthetic()
    X_tr, X_te, y_tr, y_te = data.split(df)
    assert set(X_tr.index).isdisjoint(X_te.index)
    assert len(X_te) == pytest.approx(0.2 * len(df), abs=1)
    assert y_te.mean() == pytest.approx(y_tr.mean(), abs=0.02)


def test_preprocessing_is_refit_on_training_folds_only():
    df = synthetic()
    X_tr, _, y_tr, _ = data.split(df)
    cv = data.make_cv()
    pipe = Pipeline([('spy', FitRecorder()), ('prep', make_prep(ALL)),
                     ('model', tree_pipe(ALL).named_steps['tree'])])
    out = cross_validate(pipe, X_tr[ALL], y_tr, cv=cv, return_estimator=True, return_indices=True)
    for est, tr_idx, va_idx in zip(out['estimator'], out['indices']['train'], out['indices']['test']):
        seen = est.named_steps['spy'].fit_index_
        assert seen == set(X_tr.index[tr_idx])
        assert seen.isdisjoint(X_tr.index[va_idx])


@pytest.mark.parametrize('name', [n for n in BALANCERS if make_sampler(n) is not None])
def test_resamplers_run_on_training_folds_only(name):
    df = synthetic()
    X_tr, _, y_tr, _ = data.split(df)
    params = {'criterion': 'entropy', 'max_depth': 5, 'min_samples_leaf': 5, 'random_state': 42}
    pipe = balanced_tree_pipe(name, params)
    pipe.steps.insert(0, ('spy', FitRecorder()))
    out = cross_validate(pipe, X_tr[ALL], y_tr, cv=data.make_cv(), return_estimator=True,
                         return_indices=True)
    for est, tr_idx, va_idx in zip(out['estimator'], out['indices']['train'], out['indices']['test']):
        assert est.named_steps['spy'].fit_index_.isdisjoint(X_tr.index[va_idx])
        # imblearn skips the sampler at predict time: one score per real validation event
        assert len(est.predict_proba(X_tr[ALL].iloc[va_idx])) == len(va_idx)


def test_training_code_never_learns_test_only_values():
    """Plant values that exist only in the test split; nothing fitted by the
    real training functions may know them."""
    df = synthetic()
    X_tr, X_te, y_tr, _ = data.split(df)
    X_te = X_te.copy()
    X_te['Authority'] = SENTINEL
    X_te[HOUR] = 99.0
    cv = data.make_cv()

    _, best = train.tune_models(X_tr, y_tr, cv)
    for g in best.values():
        pipe = g.best_estimator_
        assert SENTINEL not in onehot_categories(pipe)
        hour_imputer = pipe.named_steps['prep'].named_transformers_['num']
        assert hour_imputer.statistics_[0] == X_tr[HOUR].median()
    # the fitted models still score test-only values (unknown category ignored)
    assert len(best['Decision Tree'].best_estimator_.predict_proba(X_te[ALL])) == len(X_te)


def test_threshold_uses_out_of_fold_training_scores_only():
    import inspect
    src = inspect.getsource(train.main)
    oof_line = next(l for l in src.splitlines() if 'cross_val_predict(' in l)
    assert 'X_tr' in oof_line and 'X_te' not in oof_line
    # theta is chosen before the test set is first scored
    assert src.index('theta = ') < src.index('predict_proba(X_te')
