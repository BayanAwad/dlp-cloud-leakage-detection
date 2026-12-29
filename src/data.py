"""Loading, schema, audit and the leakage-safe train/test split."""
from pathlib import Path

import pandas as pd
from sklearn.model_selection import StratifiedKFold, train_test_split

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / 'data' / 'raw' / 'Data_Leakage_Detection.csv'
METRICS = ROOT / 'reports' / 'metrics'
FIGURES = ROOT / 'reports' / 'figures'
MODELS = ROOT / 'models'

RANDOM_SEED = 42
TEST_SIZE = 0.2

# The Kaggle file already uses these headers; they are kept as-is so results
# stay comparable with the Junior Project notebook. Canonical names from
# the dataset schema are listed for reference only.
LABEL = 'Abnormality'                       # 1 = leakage (positive class)
FEATURES9 = ['Authority', 'Through_pwd', 'Through_pin', 'Through_MFA',
             'Data Modification', 'Confidential Data Access',
             'Confidential File Transfer', 'File Operation', 'Data Sensitivity Level']
ED, HOUR = 'External Destination', 'hour'
ALL = FEATURES9 + [ED, HOUR]                # id, date, user, pc are never used as features
CANONICAL = {'Data Modification': 'Data_Modification',
             'Confidential Data Access': 'Confidential_Data_Access',
             'Confidential File Transfer': 'Confidential_File_Transfer',
             'File Operation': 'Operation',
             'Data Sensitivity Level': 'Data_Sensitivity',
             'External Destination': 'External_Destination',
             'Abnormality': 'Label'}
EXPECTED_COLUMNS = ['id', 'date', 'user', 'pc', *FEATURES9[:7], ED,
                    'File Operation', 'Data Sensitivity Level', LABEL]


def add_hour(df):
    """Hour of day from 'date'. Two text formats; the day/month order of the
    second is ambiguous, but the hour is not, so only the hour is used."""
    s = df['date'].astype('string')
    dt = pd.to_datetime(s, format='%m/%d/%Y %H:%M', errors='coerce').fillna(
         pd.to_datetime(s, format='%m-%d-%y %H:%M', errors='coerce'))
    df[HOUR] = dt.dt.hour
    return df


def load(path=DATA):
    df = pd.read_csv(path)
    missing = set(EXPECTED_COLUMNS) - set(df.columns)
    if missing:
        raise ValueError(f'CSV is missing expected columns: {sorted(missing)}')
    return add_hour(df)


def audit(df):
    """Printable data audit: missing values, value counts, label balance."""
    lines = [f'shape: {df.shape}', '', 'Missing values:', df.isna().sum().to_string(), '']
    for col in FEATURES9 + [ED]:
        lines.append(f'{col:28s} -> {df[col].value_counts(dropna=False).to_dict()}')
    lines += ['', 'Label:', df[LABEL].value_counts().to_string(),
              df[LABEL].value_counts(normalize=True).round(3).to_string(),
              '', f'Unparsed dates (hour missing): {df[HOUR].isna().sum()}']
    return '\n'.join(lines)


def split(df):
    """Stratified 80/20 split. Called before anything is fitted."""
    X, y = df[ALL], df[LABEL]
    return train_test_split(X, y, test_size=TEST_SIZE, stratify=y, random_state=RANDOM_SEED)


def make_cv():
    return StratifiedKFold(n_splits=5, shuffle=True, random_state=RANDOM_SEED)
