"""Encoders, balancers and the model factory.

Every data-dependent step lives inside a Pipeline, so it is refit on each
training fold only (Rule A).
"""
from imblearn.over_sampling import SMOTEN, SMOTENC, RandomOverSampler
from imblearn.pipeline import Pipeline as ImbPipeline
from imblearn.under_sampling import EditedNearestNeighbours, RandomUnderSampler
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import MaxAbsScaler, OneHotEncoder
from sklearn.tree import DecisionTreeClassifier
from xgboost import XGBClassifier

from .data import ALL, HOUR, RANDOM_SEED


def make_prep(cols):
    """Categorical attributes: impute + one-hot; hour: impute, kept numeric."""
    cat = [c for c in cols if c != HOUR]
    steps = [('cat', Pipeline([('impute', SimpleImputer(strategy='most_frequent')),
                               ('onehot', OneHotEncoder(handle_unknown='ignore'))]), cat)]
    if HOUR in cols:
        steps.append(('num', SimpleImputer(strategy='median'), [HOUR]))
    return ColumnTransformer(steps, verbose_feature_names_out=False)


def tree_pipe(cols, **params):
    return Pipeline([('prep', make_prep(cols)),
                     ('tree', DecisionTreeClassifier(random_state=RANDOM_SEED, **params))])


def make_pipe(model, cols=ALL):
    return Pipeline([('prep', make_prep(cols)), ('model', model)])


REFERENCE_PARAMS = {'criterion': 'entropy', 'max_depth': 3}       # Harahap & Hasibuan (2025)

TREE_GRID_9 = {'tree__criterion': ['gini', 'entropy'],
               'tree__max_depth': [3, 5, 7, 10, None],
               'tree__min_samples_leaf': [1, 20, 50, 100],
               'tree__class_weight': [None, 'balanced']}


def model_searches(pos_weight):
    """Model family -> (estimator, grid), compared under identical CV conditions."""
    return {
        'Decision Tree': (DecisionTreeClassifier(class_weight='balanced', random_state=RANDOM_SEED),
            {'model__criterion': ['gini', 'entropy'], 'model__max_depth': [7, 10, None],
             'model__min_samples_leaf': [1, 20, 50]}),
        'Random Forest': (RandomForestClassifier(n_estimators=200, class_weight='balanced',
                                                 random_state=RANDOM_SEED, n_jobs=1),
            {'model__max_depth': [10, None], 'model__min_samples_leaf': [1, 20]}),
        'XGBoost': (XGBClassifier(n_estimators=300, scale_pos_weight=pos_weight,
                                  eval_metric='logloss', random_state=RANDOM_SEED, n_jobs=1),
            {'model__max_depth': [3, 6], 'model__learning_rate': [0.05, 0.1]}),
    }


BALANCERS = ['class_weight = balanced', 'SMOTEN', 'Random oversampling', 'Random undersampling',
             'SMOTENC', 'SMOTE+ENN']


def make_sampler(name, cols=ALL):
    """Resampler run before encoding (None = no resampling). SMOTEN treats every
    attribute as categorical; SMOTENC interpolates only `hour` and draws the
    categorical attributes from neighbours, so no impossible values like
    Through_pin = 0.37 are created."""
    cat = [c for c in cols if c != HOUR]
    return {'SMOTEN': SMOTEN(random_state=RANDOM_SEED),
            'SMOTENC': SMOTENC(categorical_features=cat, random_state=RANDOM_SEED),
            'SMOTE+ENN': SMOTENC(categorical_features=cat, random_state=RANDOM_SEED),
            'Random oversampling': RandomOverSampler(random_state=RANDOM_SEED),
            'Random undersampling': RandomUnderSampler(random_state=RANDOM_SEED)}.get(name)


def balanced_tree_pipe(name, tree_params, cols=ALL):
    # resamplers need complete rows, so imputation comes first
    steps = [('impute', SimpleImputer(strategy='most_frequent').set_output(transform='pandas'))]
    sampler = make_sampler(name, cols)
    if sampler is not None:
        steps.append(('sampler', sampler))   # imblearn applies it on training folds only, never at predict time
    steps.append(('prep', make_prep(cols)))
    if name == 'SMOTE+ENN':
        # ENN only removes rows, so it can run on the one-hot encoding; scaling
        # keeps hour (0-23) from dominating the distance and does not change tree splits
        steps += [('scale', MaxAbsScaler()), ('enn', EditedNearestNeighbours(sampling_strategy='all'))]
    cw = 'balanced' if name == 'class_weight = balanced' else None
    steps.append(('tree', DecisionTreeClassifier(class_weight=cw, **tree_params)))
    return ImbPipeline(steps)
