"""IF-THEN rules from the final tree (every root-to-leaf path) and permutation importance."""
import numpy as np
import pandas as pd
from sklearn.inspection import permutation_importance

from .data import HOUR, RANDOM_SEED


class TreeRules:
    """Readable root-to-leaf paths of a fitted Pipeline(prep, model=DecisionTree)."""

    def __init__(self, pipe):
        self.prep, self.tree = pipe.named_steps['prep'], pipe.named_steps['model']
        self.names = self.prep.get_feature_names_out()
        enc = self.prep.named_transformers_['cat'].named_steps['onehot']
        cat_cols = self.prep.transformers_[0][2]
        self.cats = {col: [str(v) for v in vals] for col, vals in zip(cat_cols, enc.categories_)}
        self.t = self.tree.tree_
        self.paths = {}
        self._walk(0, [])

    def _split(self, i):
        nm = self.names[self.t.feature[i]]
        if nm == HOUR:
            return HOUR, None
        col = max((c for c in self.cats if nm.startswith(c + '_')), key=len)
        return col, nm[len(col) + 1:]

    def _walk(self, node, conds):
        t = self.t
        if t.children_left[node] == -1:
            self.paths[node] = conds
            return
        col, val = self._split(node)
        if col == HOUR:
            self._walk(t.children_left[node], conds + [(HOUR, '≤', t.threshold[node])])
            self._walk(t.children_right[node], conds + [(HOUR, '>', t.threshold[node])])
        else:
            self._walk(t.children_left[node], conds + [(col, '≠', val)])
            self._walk(t.children_right[node], conds + [(col, '=', val)])

    @staticmethod
    def _pretty(v):
        return {'1.0': '1', '0.0': '0'}.get(v, v)

    def readable(self, leaf):
        eq, excl, order, lo, hi = {}, {}, [], None, None
        for c, op, v in self.paths[leaf]:
            if c == HOUR:
                if op == '≤':
                    hi = v if hi is None else min(hi, v)
                else:
                    lo = v if lo is None else max(lo, v)
                continue
            if c not in order:
                order.append(c)
            if op == '=':
                eq[c] = v
            else:
                excl.setdefault(c, set()).add(v)
        parts = []
        for c in order:
            if c in eq:
                parts.append(f'{c} = {self._pretty(eq[c])}')
            else:
                left = [self._pretty(o) for o in self.cats[c] if o not in excl[c] and o != 'nan']
                parts.append(f'{c} = {left[0]}' if len(left) == 1 else f"{c} in {{{', '.join(left)}}}")
        if lo is not None or hi is not None:
            a = 0 if lo is None else int(np.floor(lo)) + 1
            b = 23 if hi is None else int(np.floor(hi))
            parts.append(f'hour {a:02d}:00-{b:02d}:59')
        return ' AND '.join(parts)

    def leaf_stats(self, pipe, X_tr, y_tr):
        """Training events, leakage rate and score per leaf."""
        s_tr = pipe.predict_proba(X_tr)[:, 1]
        leaf = self.tree.apply(self.prep.transform(X_tr))
        st = (pd.DataFrame({'leaf': leaf, 'y': np.asarray(y_tr), 's': s_tr}).groupby('leaf')
                .agg(n=('y', 'size'), leak_rate=('y', 'mean'), score=('s', 'first')))
        st['caught'] = (st.n * st.leak_rate).round().astype(int)
        return st

    def top_rules(self, pipe, X_tr, y_tr, theta, k=5):
        st = self.leaf_stats(pipe, X_tr, y_tr)
        alerts = st[st.score >= theta].sort_values('caught', ascending=False)
        rules = [{'rule': i, 'IF': self.readable(lf), 'events': int(row.n),
                  'leakage rate': round(row.leak_rate, 2), 'caught': int(row.caught)}
                 for i, (lf, row) in enumerate(alerts.head(k).iterrows(), 1)]
        summary = {'leaves': len(st), 'alert_leaves': len(alerts),
                   'top_k_coverage': round(alerts.head(k).caught.sum() / np.sum(y_tr), 3)}
        return pd.DataFrame(rules), summary


def perm_importance(pipe, X, y, cols):
    pi = permutation_importance(pipe, X[cols], y, scoring='average_precision',
                                n_repeats=10, random_state=RANDOM_SEED, n_jobs=-1)
    return pd.DataFrame({'mean': pi.importances_mean, 'std': pi.importances_std},
                        index=cols).sort_values('mean', ascending=False)
