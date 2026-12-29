"""The ported src/ code must reproduce the Junior Project notebook exactly.
Run `python -m src.train` first; skipped if its outputs are missing.
Rows and columns added since the port (new balancers, balanced accuracy) are
ignored; every number the notebook produced must be unchanged."""
import json

import pandas as pd
import pytest

from src.data import METRICS, ROOT

REFERENCE = ROOT / 'reports' / 'notebook_reference'
TABLES = sorted(p.name for p in REFERENCE.glob('*.csv'))


@pytest.mark.parametrize('name', TABLES)
def test_table_matches_notebook(name):
    out = METRICS / name
    if not out.exists():
        pytest.skip('run `python -m src.train` first')
    ref, ours = pd.read_csv(REFERENCE / name), pd.read_csv(out)
    key = ref.columns[0]
    ours = ours[ours[key].isin(ref[key])][list(ref.columns)].reset_index(drop=True)
    pd.testing.assert_frame_equal(ours, ref)


def test_run_record_matches_notebook():
    out = METRICS / 'run_info.json'
    if not out.exists():
        pytest.skip('run `python -m src.train` first')
    ours, ref = (json.loads(p.read_text(encoding='utf-8')) for p in (out, REFERENCE / 'run_info.json'))
    for d in (ours, ref):
        d.pop('python')
    assert ours == ref
