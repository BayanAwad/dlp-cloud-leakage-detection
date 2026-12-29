"""Streamlit alert dashboard over the replayed event stream.

    .venv\\Scripts\\python -m service.replay
    .venv\\Scripts\\python -m streamlit run service/dashboard.py
"""
import sys
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd
import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from src.data import ROOT  # noqa: E402

SERVICE = ROOT / 'reports' / 'service'
LOG, VERDICTS = SERVICE / 'replay_log.jsonl', SERVICE / 'verdicts.csv'

st.set_page_config(page_title='Leakage alerts', layout='wide')
st.title('Cloud data-leakage alerts')

if not LOG.exists():
    st.warning('No replay log yet. Run `python -m service.replay` first.')
    st.stop()

log = pd.read_json(LOG, lines=True)
alerts = log[log.label == 'leakage']
review = log[log.label == 'review']

c = st.columns(5)
c[0].metric('Events', f'{len(log):,}')
c[1].metric('Alert rate (scored events)', f'{(log[log.label != "review"].label == "leakage").mean():.1%}')
c[2].metric('Sent to review', f'{len(review):,}')
c[3].metric('p50 latency', f'{log.e2e_latency_ms.median():.1f} ms')
c[4].metric('p95 latency', f'{log.e2e_latency_ms.quantile(0.95):.1f} ms')

left, right = st.columns(2)
with left:
    st.subheader('Risk score distribution')
    bins = pd.cut(log.risk_score.dropna(), bins=[i / 20 for i in range(21)], include_lowest=True)
    hist = (log.dropna(subset=['risk_score']).assign(bin=bins.astype(str))
            .groupby(['bin', 'true_label']).size().unstack(fill_value=0)
            .rename(columns={0: 'normal (true)', 1: 'leakage (true)'}))
    st.bar_chart(hist)
with right:
    st.subheader('Alert rate by hour of day')
    st.bar_chart(log.dropna(subset=['hour']).groupby('hour').label.apply(lambda s: (s == 'leakage').mean()))
    st.caption('The dataset has no reliable calendar (mixed day/month formats), so alert volume is shown '
               'by hour of day and along the replayed stream instead of per day.')

st.subheader('Alert rate along the stream (per 500 events)')
st.line_chart(log.assign(batch=log.index // 500).groupby('batch').label
              .apply(lambda s: (s == 'leakage').mean()).rename('alert rate'))

st.subheader('Latest alerts and the rule that fired')
st.dataframe(alerts[['event_id', 'risk_score', 'rule', 'authority', 'operation', 'hour', 'true_label']]
             .tail(200).iloc[::-1], use_container_width=True, hide_index=True)

st.subheader('Analyst verdict')
with st.form('verdict'):
    eid = st.selectbox('Alert', alerts.event_id.iloc[::-1])
    verdict = st.radio('Verdict', ['leakage', 'normal'], horizontal=True)
    note = st.text_input('Note (optional)')
    if st.form_submit_button('Save verdict'):
        row = pd.DataFrame([{'event_id': eid, 'verdict': verdict, 'note': note,
                             'saved_at': datetime.now(timezone.utc).isoformat()}])
        row.to_csv(VERDICTS, mode='a', header=not VERDICTS.exists(), index=False)
        st.success(f'Saved: {eid} -> {verdict}. Stored in reports/service/verdicts.csv for retraining.')
if VERDICTS.exists():
    st.dataframe(pd.read_csv(VERDICTS).tail(20), use_container_width=True, hide_index=True)
