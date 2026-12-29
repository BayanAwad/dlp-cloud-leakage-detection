"""Scoring API contract. Needs models/final_tree.joblib."""
import pytest

from src.data import MODELS

if not (MODELS / 'final_tree.joblib').exists():
    pytest.skip('run `python -m src.train` first', allow_module_level=True)

from fastapi.testclient import TestClient  # noqa: E402

from service.api import app, scorer  # noqa: E402

client = TestClient(app)
scorer.log_path = scorer.alert_path = None      # keep test events out of the service logs

RISKY = {'event_id': 'evt-risky', 'authority': 'intern', 'through_pwd': 0, 'through_pin': 1,
         'through_mfa': 0, 'operation': 'move', 'data_modification': 0,
         'confidential_data_access': 1, 'confidential_file_transfer': 1,
         'external_destination': 'external', 'data_sensitivity': 'high', 'hour': 2}
SAFE = {**RISKY, 'event_id': 'evt-safe', 'confidential_data_access': 0,
        'confidential_file_transfer': 0, 'external_destination': 'internal', 'hour': 11}


def post(event):
    r = client.post('/score', json=event)
    assert r.status_code == 200
    return r.json()


def test_health():
    assert client.get('/health').json()['status'] == 'ok'


@pytest.mark.parametrize('event', [RISKY, SAFE])
def test_complete_event_is_scored(event):
    out = post(event)
    assert 0 <= out['risk_score'] <= 1
    assert out['label'] == ('leakage' if out['risk_score'] >= scorer.theta else 'normal')
    assert (out['rule'] is not None) == (out['label'] == 'leakage')


def test_score_matches_the_model():
    x = scorer.map_features(RISKY)
    assert post(RISKY)['risk_score'] == pytest.approx(scorer.pipe.predict_proba(x)[0, 1])


def test_contrasting_events_rank_as_expected():
    assert post(RISKY)['risk_score'] > post(SAFE)['risk_score']


@pytest.mark.parametrize('change', [
    {'hour': None},                       # missing field
    {'authority': 'ceo'},                 # unknown category
    {'through_pin': 0.5},                 # impossible binary value
    {'through_mfa': 'yes'},
    {'hour': 25},
])
def test_unmappable_event_goes_to_review(change):
    out = post({**RISKY, **change})
    assert out == {'risk_score': None, 'label': 'review', 'rule': None}


def test_missing_field_entirely_goes_to_review():
    event = {k: v for k, v in RISKY.items() if k != 'operation'}
    assert post(event)['label'] == 'review'
