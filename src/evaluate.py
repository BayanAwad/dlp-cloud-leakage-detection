"""Metrics, always reported next to the majority baseline and the reference tree."""
import numpy as np
from sklearn.metrics import (accuracy_score, average_precision_score, balanced_accuracy_score,
                             f1_score, matthews_corrcoef, precision_score, recall_score,
                             roc_auc_score)
from sklearn.model_selection import cross_validate

SCORING = {'ap': 'average_precision', 'f1': 'f1', 'recall': 'recall',
           'precision': 'precision', 'acc': 'accuracy', 'bacc': 'balanced_accuracy'}

# Harahap & Hasibuan (2025), as reported in the article
ARTICLE = {'accuracy': 0.708, 'recall': 0.315}


def cv_row(name, model, X, y, cv):
    s = cross_validate(model, X, y, cv=cv, scoring=SCORING, n_jobs=-1)
    return {'model': name, **{m: round(s[f'test_{m}'].mean(), 4) for m in SCORING},
            'f1_std': round(s['test_f1'].std(), 4)}


def report(name, y_true, score, t):
    pred = (score >= t).astype(int)
    return {'model': name, 'PR-AUC': average_precision_score(y_true, score),
            'ROC-AUC': roc_auc_score(y_true, score) if np.std(score) > 0 else 0.5,
            'F1': f1_score(y_true, pred), 'Recall': recall_score(y_true, pred),
            'Precision': precision_score(y_true, pred, zero_division=0),
            'Accuracy': accuracy_score(y_true, pred), 'MCC': matthews_corrcoef(y_true, pred),
            'Alert rate': pred.mean(), 'Balanced acc': balanced_accuracy_score(y_true, pred)}
