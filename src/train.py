"""Algorithm 2 - TRAIN-AND-EVALUATE (leakage-safe). CLI entry point.

    python -m src.train

Ported from the Junior Project notebook (leakage_detection_combined.ipynb);
writes the same tables to reports/metrics/, figures to reports/figures/ and
the final pipeline + threshold to models/final_tree.joblib.
"""
import json
import sys
import warnings

import joblib
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import imblearn
import sklearn
import xgboost
from sklearn.metrics import ConfusionMatrixDisplay, PrecisionRecallDisplay, confusion_matrix, \
    precision_score, recall_score
from sklearn.model_selection import GridSearchCV, cross_val_predict, cross_validate

from sklearn.tree import plot_tree

from . import data
from .ceiling import ceiling_pr_curve, ceiling_report
from .data import ALL, ED, FEATURES9, HOUR, LABEL, RANDOM_SEED
from .evaluate import ARTICLE, SCORING, cv_row, report
from .evasion import evasion_test
from .explain import TreeRules, perm_importance
from .pipeline import (BALANCERS, REFERENCE_PARAMS, TREE_GRID_9, balanced_tree_pipe,
                       make_pipe, model_searches, tree_pipe)
from .threshold import max_f1, most_precise_at_recall, operating_points, threshold_table

R_STAR = 0.80           # target leakage recall


def save(df, name, **kw):
    df.to_csv(data.METRICS / name, **kw)
    return df


def hour_figure(df):
    rate = df.groupby(HOUR)[LABEL].mean()
    ax = rate.plot(kind='bar', figsize=(10, 3), color='#4C72B0')
    ax.axhline(df[LABEL].mean(), color='grey', ls='--', lw=1, label='overall rate')
    ax.set_title('Leakage rate by hour of day'); ax.set_ylabel('share labelled leakage'); ax.legend()
    plt.savefig(data.FIGURES / 'leakage_by_hour.png', dpi=150, bbox_inches='tight'); plt.close()


def tune_models(X_tr, y_tr, cv):
    pos_w = (y_tr == 0).sum() / (y_tr == 1).sum()
    rows, best = [], {}
    for name, (model, grid) in model_searches(pos_w).items():
        g = GridSearchCV(make_pipe(model), grid, cv=cv, scoring=SCORING, refit='ap', n_jobs=-1)
        g.fit(X_tr[ALL], y_tr)                     # preprocessing refit per fold, training rows only
        i, r = g.best_index_, g.cv_results_
        rows.append({'model': name, **{m: round(r[f'mean_test_{m}'][i], 4) for m in SCORING},
                     'params': {k.replace('model__', ''): v for k, v in g.best_params_.items()}})
        best[name] = g
    return pd.DataFrame(rows), best


def compare_balancers(X_tr, y_tr, cv, tree_params):
    rows = []
    for name in BALANCERS:
        s = cross_validate(balanced_tree_pipe(name, tree_params), X_tr[ALL], y_tr,
                           cv=cv, scoring=SCORING, n_jobs=-1)   # resampled per training fold
        rows.append({'balancer': name, **{m: round(s[f'test_{m}'].mean(), 4) for m in SCORING}})
    return pd.DataFrame(rows)


def ceiling_figure(df, y_te, s_final, s_ref):
    """Test PR curves against the best achievable PR curve (ceiling, whole dataset)."""
    fig, ax = plt.subplots(figsize=(6.5, 4.5))
    for cols, name, ls in [(FEATURES9, 'Ceiling, nine attributes', ':'),
                           (FEATURES9 + [ED], 'Ceiling, + External Destination', '--')]:
        rec, prec = ceiling_pr_curve(df, cols, LABEL)
        ax.plot(rec, prec, ls, color='grey', label=name)
    PrecisionRecallDisplay.from_predictions(y_te, s_final, ax=ax, name='Final tree (test)')
    PrecisionRecallDisplay.from_predictions(y_te, s_ref, ax=ax, name='Reference tree (test)')
    ax.axhline(np.mean(y_te), color='lightgrey', lw=1, label='Majority / prevalence')
    ax.set_title('Precision-recall vs the attribute ceiling'); ax.legend(fontsize=8)
    plt.savefig(data.FIGURES / 'pr_vs_ceiling.png', dpi=150, bbox_inches='tight'); plt.close()


def threshold_figure(tab, theta):
    fig, ax = plt.subplots(figsize=(7, 3.8))
    ax.plot(tab.threshold, tab.recall, label='recall (leakage)')
    ax.plot(tab.threshold, tab.precision, label='precision')
    ax.plot(tab.threshold, tab.alert_rate, label='alert rate')
    ax.axvline(theta, color='red', ls='--', lw=1, label=f'θ* = {theta:.3f}')
    ax.axhline(R_STAR, color='grey', ls=':', lw=1)
    ax.set_xlabel('threshold θ'); ax.set_title('Threshold sweep (out-of-fold training scores)')
    ax.legend(fontsize=8)
    plt.savefig(data.FIGURES / 'threshold_sweep.png', dpi=150, bbox_inches='tight'); plt.close()


def tree_figure(final):
    fig, ax = plt.subplots(figsize=(18, 7))
    plot_tree(final.named_steps['model'], max_depth=3, ax=ax, filled=True, fontsize=7,
              feature_names=list(final.named_steps['prep'].get_feature_names_out()),
              class_names=['normal', 'leakage'], impurity=False, proportion=True)
    ax.set_title('Final tree, top 4 levels (of depth 10)')
    plt.savefig(data.FIGURES / 'final_tree_top.png', dpi=130, bbox_inches='tight'); plt.close()


def main():
    warnings.filterwarnings('ignore')
    for d in (data.METRICS, data.FIGURES, data.MODELS):
        d.mkdir(parents=True, exist_ok=True)

    df = data.load()
    print(data.audit(df), '\n')
    hour_figure(df)

    # Rule B - ceiling first (descriptive, never used for selection)
    ceil = save(pd.DataFrame([ceiling_report(df, FEATURES9, LABEL, 'Nine attributes (article)'),
                              ceiling_report(df, FEATURES9 + [ED], LABEL, '+ External Destination')]),
                'ceiling.csv', index=False)
    print(ceil.to_string(index=False), '\n')

    # Rule A - split before fitting anything; X_te / y_te stay locked until the final evaluation
    X_tr, X_te, y_tr, y_te = data.split(df)
    cv = data.make_cv()
    print('Train:', X_tr.shape, ' Test:', X_te.shape, '(test set locked)')

    baseline = tree_pipe(FEATURES9, **REFERENCE_PARAMS)
    ref_cv = save(pd.DataFrame([cv_row('Reference tree (entropy, depth 3)', baseline,
                                       X_tr[FEATURES9], y_tr, cv)]), 'reference_cv.csv', index=False)
    print(ref_cv.to_string(index=False), '\n')

    gs9 = GridSearchCV(tree_pipe(FEATURES9), TREE_GRID_9, cv=cv, scoring=SCORING, refit='ap', n_jobs=-1)
    gs9.fit(X_tr[FEATURES9], y_tr)
    best9 = {k.replace('tree__', ''): v for k, v in gs9.best_params_.items()}
    print('Best tree, nine attributes:', best9)

    feature_sets = {'Nine attributes': FEATURES9, '+ External Destination': FEATURES9 + [ED],
                    '+ hour': FEATURES9 + [HOUR], '+ External Destination + hour': ALL}
    attr = save(pd.DataFrame([cv_row(n, tree_pipe(c, **best9), X_tr[c], y_tr, cv)
                              for n, c in feature_sets.items()]), 'attribute_experiments.csv', index=False)
    print(attr.to_string(index=False), '\n')

    models_cmp, best = tune_models(X_tr, y_tr, cv)
    save(models_cmp, 'model_comparison.csv', index=False)
    print(models_cmp.to_string(index=False), '\n')

    tree_params = {k.replace('model__', ''): v for k, v in best['Decision Tree'].best_params_.items()}
    tree_params['random_state'] = RANDOM_SEED
    bal = save(compare_balancers(X_tr, y_tr, cv, tree_params), 'imbalance_strategies.csv', index=False)
    print(bal.to_string(index=False), '\n')

    # threshold from out-of-fold training scores only
    final = best['Decision Tree'].best_estimator_          # refit on all training rows
    oof = cross_val_predict(final, X_tr[ALL], y_tr, cv=cv, method='predict_proba', n_jobs=-1)[:, 1]
    tab = threshold_table(y_tr, oof)
    theta = float(most_precise_at_recall(tab, R_STAR).threshold)
    print(pd.DataFrame([max_f1(tab), most_precise_at_recall(tab, R_STAR)],
                       index=['Maximum F1', f'Most precise with recall >= {R_STAR}']).round(4))
    print('chosen theta* =', round(theta, 4), '\n')
    save(operating_points(tab), 'operating_points.csv', index=False)
    threshold_figure(tab, theta)

    # FIRST and ONLY use of the test set
    ref = baseline.fit(X_tr[FEATURES9], y_tr)
    s_final = final.predict_proba(X_te[ALL])[:, 1]
    s_ref = ref.predict_proba(X_te[FEATURES9])[:, 1]
    test = save(pd.DataFrame([report('Majority (always normal)', y_te, np.zeros(len(y_te)), 0.5),
                              report('Reference tree (article)', y_te, s_ref, 0.5),
                              report(f'Final tree (θ*={theta:.3f})', y_te, s_final, theta)]).round(4),
                'test_results.csv', index=False)
    cm = confusion_matrix(y_te, (s_final >= theta).astype(int))
    print(test.to_string(index=False))
    print(f"Ceiling Acc*: {ceil['ceiling Acc*'].iloc[0]} (nine attributes), "
          f"{ceil['ceiling Acc*'].iloc[1]} (+ External Destination) | "
          f"article: acc {ARTICLE['accuracy']}, recall {ARTICLE['recall']}")
    print('Final tree confusion matrix [[TN FP] [FN TP]]:\n', cm, '\n')
    ceiling_figure(df, y_te, s_final, s_ref)
    tree_figure(final)

    fig, axes = plt.subplots(1, 2, figsize=(11, 4.2))
    ConfusionMatrixDisplay(cm, display_labels=['Normal', 'Leakage']).plot(ax=axes[0], colorbar=False)
    axes[0].set_title(f'Final tree, θ* = {theta:.3f}')
    PrecisionRecallDisplay.from_predictions(y_te, s_final, ax=axes[1], name='Final tree')
    PrecisionRecallDisplay.from_predictions(y_te, s_ref, ax=axes[1], name='Reference tree')
    axes[1].scatter([recall_score(y_te, s_final >= theta)], [precision_score(y_te, s_final >= theta)],
                    color='red', zorder=5, label='chosen threshold')
    axes[1].legend(); axes[1].set_title('Precision-recall, test set')
    plt.tight_layout(); plt.savefig(data.FIGURES / 'test_evaluation.png', dpi=150, bbox_inches='tight')
    plt.close()

    # explainability
    rules, summary = TreeRules(final).top_rules(final, X_tr[ALL], y_tr, theta)
    save(rules, 'top_rules.csv', index=False)
    print(f"Leaves: {summary['leaves']} | alerting at θ*: {summary['alert_leaves']} | "
          f"top 5 rules cover {summary['top_k_coverage']} of training leakage")
    imp = save(perm_importance(final, X_te, y_te, ALL), 'permutation_importance.csv')
    imp['mean'].iloc[::-1].plot(kind='barh', xerr=imp['std'].iloc[::-1], figsize=(7, 4), color='#4C72B0')
    plt.title('Permutation importance (drop in PR-AUC, test set)'); plt.xlabel('drop in PR-AUC')
    plt.savefig(data.FIGURES / 'permutation_importance.png', dpi=150, bbox_inches='tight'); plt.close()

    ev = save(evasion_test(final, theta, X_te, y_te, ALL), 'evasion.csv', index=False)
    print('\nEvasion test (true leakage events re-scored after attacker-controlled changes):')
    print(ev.to_string(index=False), '\n')

    joblib.dump({'model': final, 'threshold': theta, 'features': ALL}, data.MODELS / 'final_tree.joblib')
    run = {'python': sys.version.split()[0], 'sklearn': sklearn.__version__,
           'imblearn': imblearn.__version__, 'xgboost': xgboost.__version__,
           'random_state': RANDOM_SEED, 'test_size': data.TEST_SIZE, 'features': ALL,
           'tree_params': {k: (v if v is not None else 'None') for k, v in tree_params.items()},
           'threshold': theta, 'recall_target': R_STAR}
    (data.METRICS / 'run_info.json').write_text(json.dumps(run, indent=2), encoding='utf-8')
    print('Saved reports/metrics, reports/figures and models/final_tree.joblib')


if __name__ == '__main__':
    main()
