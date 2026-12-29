"""Algorithm 3 - SCORE-EVENT (online): feature mapper + scorer.

An event that cannot be mapped completely to the model's attributes is
returned as "review" with no score: the scorer never guesses.
"""
import json
import time
from datetime import datetime, timezone

import joblib
import pandas as pd

from .data import ALL, HOUR, MODELS
from .explain import TreeRules

# JSON field -> model attribute
FIELDS = {'authority': 'Authority', 'through_pwd': 'Through_pwd', 'through_pin': 'Through_pin',
          'through_mfa': 'Through_MFA', 'data_modification': 'Data Modification',
          'confidential_data_access': 'Confidential Data Access',
          'confidential_file_transfer': 'Confidential File Transfer',
          'external_destination': 'External Destination', 'operation': 'File Operation',
          'data_sensitivity': 'Data Sensitivity Level', 'hour': HOUR}
CATEGORICAL = {'Authority', 'External Destination', 'File Operation', 'Data Sensitivity Level'}


class Scorer:
    def __init__(self, path=MODELS / 'final_tree.joblib', log_path=None, alert_path=None):
        bundle = joblib.load(path)
        self.pipe, self.theta = bundle['model'], bundle['threshold']
        assert bundle['features'] == ALL, 'model was trained on a different attribute set'
        self.rules = TreeRules(self.pipe)
        # allowed values = categories the encoder learned on the training data
        self.allowed = {col: {v for v in cats if v != 'nan'} for col, cats in self.rules.cats.items()}
        self.log_path, self.alert_path = log_path, alert_path

    def map_features(self, event):
        """Event -> one-row frame of model attributes, or None if incomplete/unmappable."""
        row = {}
        for field, col in FIELDS.items():
            v = event.get(field)
            if v is None or isinstance(v, bool):
                return None
            if col == HOUR:
                if not isinstance(v, (int, float)) or not 0 <= v <= 23:
                    return None
                row[col] = float(v)
            elif col in CATEGORICAL:
                v = str(v).strip().lower()
                if v not in self.allowed[col]:
                    return None
                row[col] = v
            else:                                    # binary flags: 0/1, stored as 0.0/1.0 in training
                if not isinstance(v, (int, float)) or v not in (0, 1):
                    return None
                row[col] = float(v)
        return pd.DataFrame([row], columns=ALL)

    def score(self, event):
        t0 = time.perf_counter()
        x = self.map_features(event)
        if x is None:
            out = {'risk_score': None, 'label': 'review', 'rule': None}
        else:
            s = float(self.pipe.predict_proba(x)[0, 1])
            if s >= self.theta:
                leaf = self.rules.tree.apply(self.rules.prep.transform(x))[0]
                out = {'risk_score': s, 'label': 'leakage', 'rule': self.rules.readable(leaf)}
            else:
                out = {'risk_score': s, 'label': 'normal', 'rule': None}
        latency_ms = (time.perf_counter() - t0) * 1000
        self._log(event, out, latency_ms)
        return out

    def _log(self, event, out, latency_ms):
        rec = {'ts': datetime.now(timezone.utc).isoformat(), 'event_id': event.get('event_id'),
               **out, 'latency_ms': round(latency_ms, 3)}
        if self.log_path:
            with open(self.log_path, 'a', encoding='utf-8') as f:
                f.write(json.dumps(rec) + '\n')
        if self.alert_path and out['label'] in ('leakage', 'review'):   # SIEM-style sink
            with open(self.alert_path, 'a', encoding='utf-8') as f:
                f.write(json.dumps(rec) + '\n')
