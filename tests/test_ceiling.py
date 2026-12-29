import numpy as np
import pandas as pd
import pytest

from src.ceiling import ceiling_pr_curve, ceiling_report, combination_table


def toy():
    # A=0: 3 rows, 1 leak (mixed); A=1: 2 rows, both leak (pure); A=nan: 1 normal (own category)
    return pd.DataFrame({'A': [0, 0, 0, 1, 1, np.nan], 'y': [1, 0, 0, 1, 1, 0]})


def test_ceiling_values():
    r = ceiling_report(toy(), ['A'], 'y', 'toy')
    assert r['combinations'] == 3
    assert r['ceiling Acc*'] == pytest.approx(round(5 / 6, 4))    # 2 + 2 + 1 correct
    assert r['mixed share c'] == pytest.approx(0.5)               # only the A=0 rows
    assert r['majority'] == pytest.approx(0.5)


def test_combinations_ranked_by_leak_rate():
    tab = combination_table(toy(), ['A'], 'y')
    assert list(tab.leak_rate) == sorted(tab.leak_rate, reverse=True)


def test_ceiling_pr_curve_ends_at_full_recall():
    recall, precision = ceiling_pr_curve(toy(), ['A'], 'y')
    assert recall[-1] == 1.0 and precision[0] == 1.0
    assert precision[-1] == pytest.approx(3 / 6)                  # flag everything = prevalence
