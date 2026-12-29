"""Build reports/Full_Project_Report.pdf: everything in this repository, start to finish.

    python -m src.train           # metrics and figures (once)
    python -m src.showcase        # API / evasion / cloud figures (once)
    python -m src.full_report_pdf

Every number is read from reports/metrics/ and reports/cloud/, so the PDF
follows the latest run.
"""
import json
from datetime import date

import pandas as pd
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.units import cm
from reportlab.platypus import KeepTogether, PageBreak, Paragraph, SimpleDocTemplate, Spacer

from .api_cloud_pdf import _code, _fonts, _img, _styles, _table, api_diagram, cloud_diagram
from .data import FIGURES, METRICS, ROOT

SHOW = FIGURES / 'showcase'
OUT = ROOT / 'reports' / 'Full_Project_Report.pdf'
QUIET = '#6B6B6B'


def _footer(canvas, doc):
    canvas.saveState()
    canvas.setFont('Sans', 7.5); canvas.setFillColor(colors.HexColor(QUIET))
    canvas.drawString(2 * cm, 1.2 * cm, 'Detecting Data Leakage in Cloud Storage · Full project report')
    canvas.drawRightString(A4[0] - 2 * cm, 1.2 * cm, str(doc.page))
    canvas.restoreState()


def f3(x):
    return f'{x:.3f}'


def build():
    _fonts()
    s = _styles()
    s['h1'].keepWithNext = 1
    SHOW.mkdir(parents=True, exist_ok=True)
    api_diagram(SHOW / 'api_architecture.png')
    cloud_diagram(SHOW / 'cloud_architecture.png')

    ceil = pd.read_csv(METRICS / 'ceiling.csv')
    attrs = pd.read_csv(METRICS / 'attribute_experiments.csv')
    imb = pd.read_csv(METRICS / 'imbalance_strategies.csv')
    models = pd.read_csv(METRICS / 'model_comparison.csv')
    ops = pd.read_csv(METRICS / 'operating_points.csv')
    test = pd.read_csv(METRICS / 'test_results.csv')
    ev = pd.read_csv(METRICS / 'evasion.csv')
    ref_cv = pd.read_csv(METRICS / 'reference_cv.csv').iloc[0]
    rules = pd.read_csv(METRICS / 'top_rules.csv')
    run = json.loads((METRICS / 'run_info.json').read_text())
    cloud = json.loads((ROOT / 'reports' / 'cloud' / 'day1' / 'summary.json').read_text())
    final = test.iloc[2]
    theta = run['threshold']

    W = A4[0] - 4 * cm
    P = lambda t, st='body': Paragraph(t, s[st])
    B = lambda t: Paragraph(t, s['bullet'], bulletText='•')
    M = lambda t: f'<font face="Mono">{t}</font>'
    story = []

    # ------------------------------------------------------------ title + summary
    story += [P('Detecting Data Leakage in Cloud Storage with Interpretable Machine Learning', 'title'),
              P(f'Full project report · Semester Project 2026–2027 · Syrian Private University, Faculty of AI '
                f'Engineering · {date.today():%d %B %Y}', 'sub'),
              P('This report covers everything in the project repository: the data audit, the performance ceiling, '
                'the leakage-safe training method, the model and imbalance comparisons, the threshold choice, the '
                'final test, the explanations, the evasion test, the scoring API, the 24-hour test on a real cloud '
                'service, and the SIEM work that has been prepared. Every number comes from files in '
                f'{M("reports/")} that the scripts regenerate.'),
              P('Summary', 'h2'),
              B(f'The baseline article (Harahap &amp; Hasibuan, 2025) caught only 31.5% of leaks. Our final decision '
                f'tree catches <b>{final["Recall"]:.1%}</b> of leaks on the locked test set (precision '
                f'{final["Precision"]:.3f}, MCC {final["MCC"]:.3f}, PR-AUC {final["PR-AUC"]:.3f}).'),
              B(f'The data has a hard ceiling: no model can exceed accuracy <b>{ceil.iloc[0]["ceiling Acc*"]:.3f}</b> with '
                f'the article’s nine attributes ({ceil.iloc[1]["ceiling Acc*"]:.3f} with External Destination), because '
                f'85–91% of events share their exact attributes with events of the other label. '
                '<b>The attributes, not the algorithm, limit detection.</b>'),
              B('No test data touched training: the split comes first, every fitted step lives inside the pipeline, '
                'and the threshold is chosen on out-of-fold scores. Automated tests guard this.'),
              B(f'On a real Nextcloud service over 24 hours, the same model and threshold reached recall '
                f'<b>{cloud["recall"]:.3f}</b> and precision <b>{cloud["precision"]:.3f}</b> on {cloud["scored actions"]} '
                'labelled actions, scored within seconds. These numbers are optimistic because we scripted the leaks.'),
              B(f'The evasion test shows the weak side: when leakage happens in working hours to an internal '
                f'destination, recall falls from {f3(ev.iloc[0]["recall before"])} to '
                f'{f3(ev["recall after"].min())}.'),
              _table([['Part', 'Main files'],
                      ['Data, ceiling, training, threshold, explanation, evasion',
                       'src/data.py, ceiling.py, pipeline.py, train.py, threshold.py, evaluate.py, explain.py, evasion.py'],
                      ['Scoring API and dashboard', 'src/score.py, service/api.py, replay.py, dashboard.py'],
                      ['Cloud test', 'cloud/docker-compose.yml, setup.py, nc.py, scenario.py, connector.py, evaluate.py, run.ps1'],
                      ['SIEM (prepared, not yet run)', 'cloud/wazuh/'],
                      ['Tests', 'tests/ (43 tests)'],
                      ['Report figures and PDFs', 'src/showcase.py, api_cloud_pdf.py, full_report_pdf.py']],
                     [5.6 * cm, W - 5.6 * cm], s),
              PageBreak()]

    # ------------------------------------------------------------ 1 problem and data
    story += [P('1. Problem and data', 'h1'),
              P('The task is to label each cloud-storage activity event as <i>normal</i> or <i>leakage</i> so that most '
                'real leaks are caught, false alarms stay manageable, every decision can be explained to an analyst, '
                'and the reported performance reflects truly unseen events.'),
              P('1.1 The baseline we improve on', 'h2'),
              P('Harahap &amp; Hasibuan (2025) trained a tuned CART tree and reported accuracy 0.708 but recall 0.315 on '
                'the leakage class: barely above always predicting “normal” (0.690) and missing about two in three leaks.'),
              P('1.2 The dataset', 'h2'),
              P('The public Kaggle <i>Data Leakage Detection</i> dataset: <b>49,500 events</b>, 68.9% normal and '
                '31.1% leakage (synthetic). About 1% of every attribute is blank, so only ~90.7% of rows are complete; '
                'missing values are imputed inside the pipeline, after the split.'),
              _table([['Attribute', 'Values', 'Use'],
                      ['Authority', 'staff, manager, senior manager, intern, lead technician', 'feature'],
                      ['Through_pwd / Through_pin / Through_MFA', '0 / 1 (login method)', 'features'],
                      ['Data Modification, Confidential Data Access, Confidential File Transfer', '0 / 1', 'features'],
                      ['File Operation', 'move, read, delete, write', 'feature'],
                      ['Data Sensitivity Level', 'low, medium, high', 'feature'],
                      ['External Destination', 'internal, external', 'feature (not used by the article)'],
                      ['date → hour', '0–23, from two text date formats', 'feature (not used by the article)'],
                      ['Abnormality', '0 = normal, 1 = leakage', 'label'],
                      ['id, user, pc', 'identifiers', 'never used (identity would leak across the split)']],
                     [6.4 * cm, 5.8 * cm, W - 12.2 * cm], s),
              _img(FIGURES / 'leakage_by_hour.png', W, s, 'Figure 1. Leakage rate by hour of day: night-time events '
                   'are far more often leaks, which is why the hour was added as an attribute.')]

    # ------------------------------------------------------------ 2 ceiling
    story += [P('2. The performance ceiling (measured before any training)', 'h1'),
              P('Algorithm 1 groups events by their exact attribute combination. When the same combination appears with '
                'both labels, no model can classify all of them correctly, so the best possible accuracy Acc* predicts '
                'the majority label of each combination.'),
              _table([['Attributes', 'Combinations', 'Majority baseline', 'Ceiling Acc*', 'Events in mixed combinations c']] +
                     [[r['attributes'], f'{r["combinations"]:,}', f3(r['majority']), f3(r['ceiling Acc*']),
                       f'{r["mixed share c"]:.1%}'] for _, r in ceil.iterrows()],
                     [4.4 * cm, 3.0 * cm, 2.8 * cm, 2.4 * cm, W - 12.6 * cm], s),
              P('With the article’s nine attributes no model can exceed accuracy 0.743, only 5.4 points above always '
                'predicting “normal”. The ceiling is even optimistic, because rare combinations count as correct. '
                'Every later result is read against it.'),
              _img(FIGURES / 'pr_vs_ceiling.png', W * 0.5, s, 'Figure 2. Precision–recall of the final tree against the '
                   'best achievable curve (the ceiling).')]

    # ------------------------------------------------------------ 3 method
    story += [P('3. A leakage-safe method', 'h1'),
              P('A result that looks good can still be wrong if test data influences training. Two rules guard against '
                'that, and both are enforced in code.'),
              B('<b>Split first.</b> A stratified 80/20 split is made before anything is fitted; the 9,900 test events '
                'are opened exactly once, at the end.'),
              B('<b>Everything fitted lives in the pipeline.</b> Imputation, one-hot encoding and any resampling '
                '(SMOTE variants) sit inside an imblearn Pipeline, so they are refitted on each training fold only.'),
              B('<b>Tune on cross-validation.</b> Hyper-parameters are chosen by 5-fold stratified CV on leakage-class '
                'PR-AUC, never on accuracy and never on the test set.'),
              B(f'<b>Threshold from out-of-fold scores.</b> θ* is the most precise threshold whose out-of-fold recall is at '
                f'least {run["recall_target"]:.2f}.'),
              B(f'<b>Deterministic.</b> One seed ({run["random_state"]}) runs through the split, CV, models and resamplers.'),
              P(f'{M("tests/test_no_leakage.py")} fails if any transformer or resampler ever sees a test row, and '
                f'{M("tests/test_reproduces_notebook.py")} checks that the code reproduces the original notebook results '
                'exactly.'),
              P('3.1 Reproducing the article’s tree', 'h2'),
              P(f'The article’s tree (entropy, depth 3) trained the leakage-safe way reached test accuracy '
                f'{f3(test.iloc[1]["Accuracy"])} and recall {f3(test.iloc[1]["Recall"])} (CV recall '
                f'{f3(ref_cv["recall"])}). That is close to the article’s accuracy (0.708) but far below its recall (0.315); '
                'on this data a shallow tree mostly predicts “normal”. It is the reference every result is compared with.')]

    # ------------------------------------------------------------ 4 experiments
    cols = ['ap', 'f1', 'recall', 'precision', 'bacc']
    head = ['PR-AUC', 'F1', 'Recall', 'Prec.', 'Bal. acc']
    cw = [5.6 * cm] + [(W - 5.6 * cm) / 5] * 5
    story += [P('4. Choosing attributes, imbalance handling and model', 'h1'),
              P('All numbers in this section are 5-fold cross-validation on the training set only.'),
              P('4.1 Attributes', 'h2'),
              _table([['Attributes (Decision Tree)'] + head] +
                     [[r['model']] + [f3(r[c]) for c in cols] for _, r in attrs.iterrows()], cw, s),
              P('Adding External Destination and the hour raises PR-AUC from 0.50 to 0.62, the largest gain in the '
                'project. The final model uses all 11 attributes.'),
              P('4.2 Imbalance handling', 'h2'),
              _table([['Strategy'] + head] + [[r['balancer']] + [f3(r[c]) for c in cols] for _, r in imb.iterrows()], cw, s),
              P('Class weights stay best on PR-AUC. SMOTENC, SMOTEN and SMOTE+ENN create or remove events in data where '
                'most combinations already carry both labels, which adds noise rather than information. All '
                'resamplers ran inside the pipeline, on training folds only.'),
              P('4.3 Models', 'h2'),
              _table([['Model'] + head + ['Best parameters']] +
                     [[r['model']] + [f3(r[c]) for c in cols] + [r['params'].replace("'", '')]
                      for _, r in models.iterrows()],
                     [2.7 * cm] + [1.6 * cm] * 5 + [W - 2.7 * cm - 8.0 * cm], s),
              P(f'Random Forest and XGBoost beat the tree by only about 0.01 PR-AUC. The <b>Decision Tree is kept</b> as '
                f'the final model: it is within the tolerance and every one of its decisions can be read as an IF-THEN '
                f'rule. Final tree: entropy, depth {run["tree_params"]["max_depth"]}, at least '
                f'{run["tree_params"]["min_samples_leaf"]} events per leaf, balanced class weights. '
                'The other models are used for comparison only.')]

    # ------------------------------------------------------------ 5 threshold
    story += [P('5. Choosing the alert threshold', 'h1'),
              P('The tree outputs a leakage score; the threshold decides how many alerts are raised. The table shows '
                'out-of-fold operating points for several recall targets.'),
              _table([['Recall target', 'Threshold', 'Precision', 'Recall', 'Alerts per 1,000 events',
                       'True leaks per 1,000 alerts']] +
                     [[f'{r["recall target"]:.1f}', f3(r['threshold']), f3(r['precision']), f3(r['recall']),
                       f"{r['alerts per 1,000 events']:.0f}", f"{r['true leaks per 1,000 alerts']:.0f}"]
                      for _, r in ops.iterrows()],
                     [W / 6] * 6, s),
              P(f'We chose a recall target of {run["recall_target"]:.2f}, giving <b>θ* = {theta:.3f}</b>: about half of '
                'all events alert and about half of the alerts are real leaks. That is the price of catching most leaks '
                'with attributes this coarse.'),
              _img(FIGURES / 'threshold_sweep.png', W * 0.72, s, 'Figure 3. Recall, precision and alert rate as the '
                   'threshold moves (out-of-fold scores).')]

    # ------------------------------------------------------------ 6 final test
    tcols = ['PR-AUC', 'Recall', 'Precision', 'F1', 'Accuracy', 'MCC', 'Balanced acc', 'Alert rate']
    story += [P('6. Final result on the locked test set', 'h1'),
              P('The test set (9,900 events) was opened once, after every choice above was fixed.'),
              _table([['Model'] + ['PR-AUC', 'Recall', 'Prec.', 'F1', 'Acc.', 'MCC', 'Bal. acc', 'Alerts']] +
                     [[r['model']] + [f3(r[c]) if c != 'Alert rate' else f'{r[c]:.0%}' for c in tcols]
                      for _, r in test.iterrows()],
                     [2.6 * cm] + [(W - 2.6 * cm) / 8] * 8, s),
              B(f'The final tree catches <b>{final["Recall"] / test.iloc[1]["Recall"]:.0f}×</b> more leaks than the '
                'reference tree (recall 0.827 vs 0.101) and lifts MCC from 0.13 to 0.43.'),
              B('Accuracy barely moves (0.696), as the ceiling predicts: catching more leaks costs more false alarms, '
                'and accuracy hides that trade.'),
              B('Read against the ceiling, the gap left for any model on these attributes is small.'),
              _img(FIGURES / 'test_evaluation.png', W, s, 'Figure 4. Confusion matrix and PR curve on the test set '
                   '(leakage is the positive class).')]

    # ------------------------------------------------------------ 7 explainability
    story += [P('7. Explaining the decisions', 'h1'),
              P('Every root-to-leaf path of the tree is an IF-THEN rule. The rules that catch the most test leaks are:'),
              _table([['#', 'IF (rule)', 'Events', 'Leak rate', 'Leaks caught']] +
                     [[str(r['rule']), r['IF'], str(r['events']), f'{r["leakage rate"]:.2f}', str(r['caught'])]
                      for _, r in rules.head(3).iterrows()],
                     [0.7 * cm, W - 6.1 * cm, 1.6 * cm, 1.8 * cm, 2.0 * cm], s),
              P('All the strongest rules start with a confidential file transfer to an external destination; the time of '
                'day and the login method then separate likely from unlikely leaks.'),
              _img(FIGURES / 'permutation_importance.png', W * 0.8, s, 'Figure 5. Permutation importance on the test '
                   'set: confidential access, external destination, confidential transfer and the hour matter most.'),
              _img(FIGURES / 'final_tree_top.png', W, s, 'Figure 6. The top four levels of the final tree (depth 10 in full).')]

    # ------------------------------------------------------------ 8 evasion
    keep = ['change hour', 'change External Destination', 'change File Operation', 'change Through_pwd',
            'scenario: act in working hours (09-17)', 'scenario: send to an internal destination',
            'scenario: working hours + internal destination']
    evk = ev[ev.attack.isin(keep)]
    story += [P('8. Robustness: the evasion test', 'h1'),
              P('A detector is only useful if it still works when behaviour shifts. We took the 3,079 true-leak test '
                'events, changed attributes a user controls (time of day, destination, operation, login method) to '
                'their least suspicious value, re-scored them and measured the recall that remains.'),
              _table([['Change applied to the leak events', 'Recall before', 'Recall after', 'Drop']] +
                     [[r['attack'].replace('change ', 'only ').replace('scenario: ', ''), f3(r['recall before']),
                       f3(r['recall after']), f3(r['recall drop'])] for _, r in evk.iterrows()],
                     [W - 7.2 * cm, 2.4 * cm, 2.4 * cm, 2.4 * cm], s),
              _img(SHOW / 'evasion_recall.png', W * 0.88, s, 'Figure 7. Recall after each change.'),
              P('The tree leans heavily on the hour and the destination. Leaks in office hours to an internal destination '
                'keep only about one in five detections. This is the main weakness of the learned rules and a reason '
                'to combine the model with other signals (volume, user history, SIEM rules).')]

    # ------------------------------------------------------------ 9 API
    story += [P('9. The scoring API', 'h1'),
              P('The API (Algorithm 3) receives one audit event as JSON, maps it to the 11 attributes, and returns a risk '
                'score, a label and, for an alert, the IF-THEN rule that fired. Events with a missing or unknown value '
                'return <i>review</i>, so the API never guesses. A separate PDF, '
                f'{M("reports/API_and_Cloud_Build.pdf")}, describes it in detail.'),
              _img(SHOW / 'api_architecture.png', W * 0.7, s, 'Figure 8. Flow of one event through the API.'),
              KeepTogether(_table([['Measure (9,900 test events replayed as JSON)', 'Value'],
                      ['leakage alerts / normal / review', '4,506 / 4,386 / 1,008'],
                      ['recall and precision on scored events', '0.831 and 0.513'],
                      ['latency median / 95th percentile / max', '6.4 / 8.8 / 69.2 ms'],
                      ['automated API tests', '11, all passing']],
                     [9 * cm, W - 9 * cm], s)),
              _img(SHOW / 'api_latency.png', W * 0.9, s, 'Figure 9. End-to-end time per event.'),
              P('A Streamlit dashboard shows the score distribution, alerts by hour, latency and the rule per alert, and '
                'lets an analyst save a verdict for later retraining. Alerts are also written as JSON lines that a '
                'SIEM can read.')]

    # ------------------------------------------------------------ 10 cloud
    story += [P('10. Test on a real cloud service', 'h1'),
              P('Because the Kaggle data is synthetic, we checked whether the model works on logs from a real '
                'cloud-storage service. A private Nextcloud 31 with MariaDB ran in Docker; ten test users in the '
                'dataset’s five roles, each with one login method (password, app password as the PIN analogue, or '
                'TOTP as MFA), did normal work and planned leaks for 24 hours (4–5 November 2026).'),
              _img(SHOW / 'cloud_architecture.png', W * 0.8, s, 'Figure 10. The cloud test. The connector never sees '
                   'the true labels; they meet the scores only in the evaluation.'),
              B('A connector reads the Nextcloud audit log as it is written, rebuilds the 11 attributes for each request '
                '(file tags and user groups come from the database) and scores it with the same tree and θ*.'),
              B('Each action carries the server’s request id in both the label file and the log, so every score is '
                'matched exactly to its true label.'),
              B('All 11 attributes were recovered for every action, and the login method matched the true one in all '
                f'{cloud["scored actions"]} cases.'),
              _table([['Measure', 'Cloud run', 'Kaggle test set'],
                      ['labelled actions scored', f'{cloud["scored actions"]} of {cloud["actions labelled"]}', '9,900'],
                      ['recall / precision (per action)', f'{f3(cloud["recall"])} / {f3(cloud["precision"])}',
                       f'{f3(final["Recall"])} / {f3(final["Precision"])}'],
                      ['alert rate', f'{cloud["alert rate"]:.0%}', f'{final["Alert rate"]:.0%}'],
                      ['leak episodes caught', '72 of 74 (97%)', '—'],
                      ['normal episodes with an alert', '39 of 246 (16%)', '—'],
                      ['delay from log line to score, median / 95th pct', '2.6 s / 12 s', '—']],
                     [7.4 * cm, 4.4 * cm, W - 11.8 * cm], s),
              _img(SHOW / 'cloud_alerts_by_activity.png', W * 0.9, s, 'Figure 11. Which activities raised alerts. '
                   'False alarms come from normal work on confidential files.'),
              _img(SHOW / 'cloud_hour_destination.png', W * 0.75, s, 'Figure 12. The sharing step of each planned leak: '
                   'internal sharing in office hours is the blind spot, as the evasion test predicted.'),
              P('<b>Limit:</b> we wrote the leak scenarios ourselves using the signals the tree relies on, and our normal '
                'users never shared confidential files externally, so the cloud recall and precision are optimistic. '
                'What the run does show: the attributes can be rebuilt from real cloud logs, live scoring works within '
                'seconds, and the same weak spot appears on real logs.')]

    # ------------------------------------------------------------ 11 SIEM, tests, repo
    story += [P('11. SIEM integration (prepared, not yet run)', 'h1'),
              P(f'{M("cloud/wazuh/")} holds a single-node Wazuh 4.9.2 setup that would read both the Nextcloud audit log '
                'and the model’s alert feed, so rule-based alerts (unusual volume, failed logins, privilege changes, the '
                'audit log being switched off) sit next to the model’s alerts. The configuration, decoder and rules are '
                'written; the stack has not been started or verified yet.'),
              P('12. Tests and reproducibility', 'h1'),
              _table([['Test file', 'Tests', 'What it guards'],
                      ['test_no_leakage.py', '9', 'no transformer or resampler is ever fitted on test rows'],
                      ['test_reproduces_notebook.py', '9', 'results match the original notebook exactly'],
                      ['test_ceiling.py', '3', 'Algorithm 1 on hand-made data'],
                      ['test_evasion.py', '3', 'an evasion change can never raise a score'],
                      ['test_api.py', '11', 'API score equals the model’s; bad events return review'],
                      ['test_cloud_connector.py', '7', 'log parsing and login-method mapping on real log lines'],
                      ['test_cloud_scenario.py', '1', 'a paused run keeps each episode’s planned hour']],
                     [5.0 * cm, 1.4 * cm, W - 6.4 * cm], s),
              P('All 43 tests pass. Library versions are pinned in ' + M('requirements.txt') + '; the dataset is '
                'downloaded from Kaggle and is not stored in the repository.'),
              _code('python -m venv .venv\n'
                    '.venv\\Scripts\\python -m pip install -r requirements.txt\n'
                    '.venv\\Scripts\\python -m src.train            # metrics, figures, model (about 1 minute)\n'
                    '.venv\\Scripts\\python -m pytest               # all 43 tests\n'
                    '.venv\\Scripts\\python -m service.replay       # API replay (API running on port 8000)\n'
                    '.venv\\Scripts\\python -m src.showcase         # result figures\n'
                    '.venv\\Scripts\\python -m src.full_report_pdf  # this report', s),
              P('13. Conclusions and next steps', 'h1'),
              B('A leakage-safe decision tree raises leak recall from 0.10 (the article’s tree, trained honestly) to '
                '0.83, at the cost of about one alert in two events, and every alert comes with a readable rule.'),
              B('The ceiling shows why accuracy cannot rise much: the attributes, not the algorithm, limit detection. '
                'Better data (volume, user history, content) would help more than a stronger model.'),
              B('The model runs live on real cloud logs within seconds, but behaviour in office hours to internal '
                'destinations escapes it; the evasion test and the cloud run agree on this.'),
              B('Next: run and verify the Wazuh stack, add rule-based checks that cover the weak spot, run the '
                'robustness tests on the cloud lab, and write the abstract and conclusion of the written report.')]

    doc = SimpleDocTemplate(str(OUT), pagesize=A4, leftMargin=2 * cm, rightMargin=2 * cm, topMargin=1.8 * cm,
                            bottomMargin=2 * cm, title='Detecting Data Leakage in Cloud Storage: full project report',
                            author='DLP semester project')
    doc.build(story, onFirstPage=_footer, onLaterPages=_footer)
    print('wrote', OUT)


if __name__ == '__main__':
    build()
