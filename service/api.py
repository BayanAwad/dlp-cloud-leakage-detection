"""FastAPI scoring service.

    .venv\\Scripts\\python -m uvicorn service.api:app --port 8000
"""
from typing import Optional, Union

from fastapi import FastAPI
from pydantic import BaseModel, ConfigDict

from src.data import ROOT
from src.score import Scorer

SERVICE_DIR = ROOT / 'reports' / 'service'
SERVICE_DIR.mkdir(parents=True, exist_ok=True)

Value = Optional[Union[int, float, str]]


class Event(BaseModel):
    """Every attribute is optional and loosely typed on purpose: a missing or
    unmappable value must come back as label="review", not as a 422 error."""
    model_config = ConfigDict(extra='ignore')
    event_id: Optional[str] = None
    authority: Value = None
    through_pwd: Value = None
    through_pin: Value = None
    through_mfa: Value = None
    data_modification: Value = None
    confidential_data_access: Value = None
    confidential_file_transfer: Value = None
    external_destination: Value = None
    operation: Value = None
    data_sensitivity: Value = None
    hour: Value = None


class ScoreResponse(BaseModel):
    risk_score: Optional[float]
    label: str              # leakage | normal | review
    rule: Optional[str]


app = FastAPI(title='Cloud data-leakage scoring')
scorer = Scorer(log_path=SERVICE_DIR / 'score_log.jsonl', alert_path=SERVICE_DIR / 'alerts.jsonl')


@app.get('/health')
def health():
    return {'status': 'ok', 'threshold': scorer.theta}


@app.post('/score', response_model=ScoreResponse)
def score(event: Event):
    return scorer.score(event.model_dump())
