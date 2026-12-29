"""Threshold selection from out-of-fold training scores only (never the test set)."""
import pandas as pd
from sklearn.metrics import precision_recall_curve


def threshold_table(y_tr, oof):
    prec, rec, thr = precision_recall_curve(y_tr, oof)
    prec, rec = prec[:-1], rec[:-1]
    return pd.DataFrame({'threshold': thr, 'precision': prec, 'recall': rec,
                         'f1': 2 * prec * rec / (prec + rec + 1e-12),
                         'alert_rate': [(oof >= t).mean() for t in thr]})


def most_precise_at_recall(tab, r_star):
    """Highest-precision row whose recall is at least r_star."""
    cand = tab[tab.recall >= r_star]
    return cand.loc[cand.precision.idxmax()]


def max_f1(tab):
    return tab.loc[tab.f1.idxmax()]


def operating_points(tab, targets=(0.5, 0.6, 0.7, 0.8, 0.9)):
    """Alerts per 1,000 events at different recall targets."""
    ops = []
    for target in targets:
        rr = most_precise_at_recall(tab, target)
        ops.append({'recall target': target, 'threshold': round(rr.threshold, 3),
                    'precision': round(rr.precision, 3), 'recall': round(rr.recall, 3),
                    'alerts per 1,000 events': int(round(rr.alert_rate * 1000)),
                    'true leaks per 1,000 alerts': int(round(rr.precision * 1000))})
    return pd.DataFrame(ops)
