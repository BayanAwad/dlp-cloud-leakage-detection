"""Algorithm 1 - COMPUTE-CEILING.

Descriptive only: the ceiling is never used to choose a model or threshold,
so computing it on the whole dataset does not leak test data into training.
"""
import numpy as np
import pandas as pd


def combination_table(df, cols, label):
    """Per distinct attribute vector v: n_v, m_v and leakage rate, ranked (L).
    Missing values are treated as their own category."""
    key = df[cols].astype(str).fillna('nan').agg('|'.join, axis=1)   # fillna: pandas 3 keeps NaN
    tab = pd.crosstab(key, df[label]).reindex(columns=[0, 1], fill_value=0)
    out = pd.DataFrame({'n': tab.sum(axis=1), 'leak': tab[1]})
    out['leak_rate'] = out.leak / out.n
    return out.sort_values(['leak_rate', 'n'], ascending=[False, False])


def ceiling_report(df, cols, label, name):
    tab = combination_table(df, cols, label)
    n = len(df)
    majority = df[label].value_counts(normalize=True).max()
    acc_star = np.maximum(tab.leak, tab.n - tab.leak).sum() / n        # Bayes-optimal accuracy
    mixed = tab[(tab.leak > 0) & (tab.leak < tab.n)].n.sum() / n      # events with both labels
    return {'attributes': name, 'combinations': len(tab), 'majority': round(majority, 4),
            'ceiling Acc*': round(acc_star, 4), 'mixed share c': round(mixed, 4)}


def ceiling_pr_curve(df, cols, label):
    """Best achievable precision-recall curve: flag combinations in order of
    their leakage rate (the ranked list L)."""
    tab = combination_table(df, cols, label)
    tp = tab.leak.cumsum().to_numpy()
    flagged = tab.n.cumsum().to_numpy()
    return tp / tab.leak.sum(), tp / flagged          # recall, precision
