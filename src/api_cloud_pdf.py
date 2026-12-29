"""Build reports/API_and_Cloud_Build.pdf: how the scoring API and the cloud test were built.

    python -m src.showcase        # result figures (once)
    python -m src.api_cloud_pdf   # architecture diagrams + the PDF

Only the API and the cloud test are covered; the model itself is described
elsewhere in the report.
"""
import json
import os
from datetime import date

import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch
from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import cm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (Image, KeepTogether, PageBreak, Paragraph, Preformatted, SimpleDocTemplate,
                                Spacer, Table, TableStyle)

from .data import FIGURES, ROOT

SHOW = FIGURES / 'showcase'
OUT = ROOT / 'reports' / 'API_and_Cloud_Build.pdf'
INK, QUIET, EDGE, ACCENT, TINT = '#1F1F1F', '#6B6B6B', '#9A9A92', '#2F6FDE', '#E8F0FC'

# ---------------------------------------------------------------- diagrams

def box_height(lines):
    return 0.6 + 0.28 * len(lines)


def _box(ax, x, y, w, name, lines=(), accent=False, dashed=False):
    """A box whose height fits its name plus its lines; (x, y) is the bottom-left corner."""
    h = box_height(lines)
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle='round,pad=0,rounding_size=0.12',
                                fc=TINT if accent else 'white', ec=ACCENT if accent else EDGE,
                                lw=1.8 if accent else 1.1, ls='--' if dashed else '-'))
    ax.text(x + w / 2, y + h - 0.3, name, ha='center', va='center', fontsize=10.5, fontweight='bold', color=INK)
    for i, line in enumerate(lines):
        ax.text(x + w / 2, y + h - 0.6 - 0.27 * i, line, ha='center', va='center', fontsize=8.8,
                color=INK if accent else QUIET)
    return y + h


def _arrow(ax, pts, label=None, at=None, ha='center'):
    for a, b in zip(pts[:-1], pts[1:]):
        last = b == pts[-1]
        ax.add_patch(FancyArrowPatch(a, b, arrowstyle='-|>' if last else '-', mutation_scale=11,
                                     color=EDGE, lw=1.1, shrinkA=0, shrinkB=0))
    if label:
        ax.text(*at, label, fontsize=8.5, color=QUIET, ha=ha, va='center')


def _canvas(w, h, title):
    fig, ax = plt.subplots(figsize=(w, h))
    ax.set_xlim(0, w); ax.set_ylim(0, h); ax.axis('off')
    ax.text(0.15, h - 0.3, title, fontsize=12.5, fontweight='bold', color=INK, va='center')
    return fig, ax


def api_diagram(path):
    fig, ax = _canvas(10, 8.0, 'Every event ends as an alert with its rule, a logged normal, or a review item')
    top_event = _box(ax, 3.4, 6.5, 3.2, 'Audit event (JSON)', ['one per file action'])
    top_mapper = _box(ax, 2.9, 5.0, 4.2, 'Feature mapper', ['11 attributes, each checked against',
                                                           'the values seen in training'])
    mid = 5.0 + box_height(['', '']) / 2
    top_review = _box(ax, 0.3, 3.2, 3.0, 'review', ['missing or unknown value:', 'no score, analyst checks'])
    top_scorer = _box(ax, 6.0, 3.45, 3.7, 'Final tree + θ* = 0.416', ['risk score = P(leakage)'])
    top_normal = _box(ax, 3.55, 1.6, 2.9, 'normal', ['score below 0.416:', 'logged only'])
    _box(ax, 6.75, 1.6, 2.95, 'leakage alert', ['score 0.416 or more', '+ the IF-THEN rule that fired'], accent=True)
    top_out = _box(ax, 0.3, 0.1, 9.4, 'Logs, SIEM-style alert feed and Streamlit dashboard',
                   ['analyst verdicts are saved for later retraining'])
    _arrow(ax, [(5.0, 6.5), (5.0, top_mapper)])
    _arrow(ax, [(2.9, mid), (1.8, mid), (1.8, top_review)], 'incomplete', (1.92, 4.85), 'left')
    _arrow(ax, [(7.1, mid), (7.85, mid), (7.85, top_scorer)], 'complete', (7.97, 4.85), 'left')
    _arrow(ax, [(7.85, 3.45), (7.85, 3.1), (5.0, 3.1), (5.0, top_normal)])
    _arrow(ax, [(7.85, 3.1), (8.22, 3.1), (8.22, top_normal)])
    _arrow(ax, [(1.8, 3.2), (1.8, top_out)])
    _arrow(ax, [(5.0, 1.6), (5.0, top_out)])
    _arrow(ax, [(8.22, 1.6), (8.22, top_out)])
    fig.savefig(path, dpi=200, bbox_inches='tight', facecolor='white'); plt.close(fig)


def cloud_diagram(path):
    fig, ax = _canvas(10, 7.0, 'True labels and live scores meet only at the evaluation step')
    L, LW, R, RW = 0.3, 4.0, 5.4, 4.3
    _box(ax, L, 5.6, LW, '10 test users', ['5 roles, 3 login methods'])
    top_sc = _box(ax, L, 4.2, LW, 'Scenario runner (scenario.py)', ['320 episodes over 24 hours, 74 leaks'])
    _box(ax, R, 4.2, RW, 'Nextcloud 31 + MariaDB (Docker)', ['writes the audit log; holds tags and groups'])
    top_co = _box(ax, R, 2.8, RW, 'Connector (connector.py)', ['rebuilds the 11 attributes per request'])
    top_lb = _box(ax, L, 1.2, LW, 'labels.jsonl', ['true label + request id;', 'never read by the connector'])
    top_so = _box(ax, R, 1.45, RW, 'Final tree + θ* scorer', ['risk score, label and rule within seconds'])
    top_ev = _box(ax, L, 0.0, R + RW - L, 'evaluate.py joins labels and scored events by request id',
                  ['recall 0.921, precision 0.796; 72 of 74 leak episodes caught'], accent=True)
    mid = 4.2 + box_height(['']) / 2
    _arrow(ax, [(L + LW / 2, 5.6), (L + LW / 2, top_sc)])
    _arrow(ax, [(L + LW, mid), (R, mid)], 'file actions', ((L + LW + R) / 2, mid + 0.22))
    _arrow(ax, [(L + LW / 2, 4.2), (L + LW / 2, top_lb)], 'records each action', (L + LW / 2 + 0.15, 3.3), 'left')
    _arrow(ax, [(R + RW / 2, 4.2), (R + RW / 2, top_co)])
    _arrow(ax, [(R + RW / 2, 2.8), (R + RW / 2, top_so)])
    _arrow(ax, [(L + LW / 2, 1.2), (L + LW / 2, top_ev)])
    _arrow(ax, [(R + RW / 2, 1.45), (R + RW / 2, top_ev)])
    fig.savefig(path, dpi=200, bbox_inches='tight', facecolor='white'); plt.close(fig)


# ---------------------------------------------------------------- pdf

def _fonts():
    ttf = os.path.join(os.path.dirname(matplotlib.__file__), 'mpl-data', 'fonts', 'ttf')
    for name, f in [('Sans', 'DejaVuSans.ttf'), ('Sans-Bold', 'DejaVuSans-Bold.ttf'),
                    ('Sans-Italic', 'DejaVuSans-Oblique.ttf'), ('Mono', 'DejaVuSansMono.ttf')]:
        pdfmetrics.registerFont(TTFont(name, os.path.join(ttf, f)))
    # lets <b> and <i> in paragraphs pick the bold and italic faces
    pdfmetrics.registerFontFamily('Sans', normal='Sans', bold='Sans-Bold', italic='Sans-Italic',
                                  boldItalic='Sans-Bold')


def _styles():
    s = {}
    s['title'] = ParagraphStyle('title', fontName='Sans-Bold', fontSize=21, leading=26, textColor=INK, spaceAfter=6)
    s['sub'] = ParagraphStyle('sub', fontName='Sans', fontSize=10.5, leading=15, textColor=QUIET, spaceAfter=14)
    s['h1'] = ParagraphStyle('h1', fontName='Sans-Bold', fontSize=15, leading=19, textColor=INK, spaceBefore=6, spaceAfter=8)
    s['h2'] = ParagraphStyle('h2', fontName='Sans-Bold', fontSize=11.5, leading=15, textColor=INK, spaceBefore=10, spaceAfter=4,
                             keepWithNext=1)
    s['body'] = ParagraphStyle('body', fontName='Sans', fontSize=9.6, leading=14, textColor=INK, spaceAfter=6, alignment=TA_LEFT)
    s['bullet'] = ParagraphStyle('bullet', parent=s['body'], leftIndent=12, bulletIndent=2, spaceAfter=3)
    s['cell'] = ParagraphStyle('cell', fontName='Sans', fontSize=8.6, leading=11.5, textColor=INK)
    s['cellb'] = ParagraphStyle('cellb', parent=s['cell'], fontName='Sans-Bold')
    s['code'] = ParagraphStyle('code', fontName='Mono', fontSize=8, leading=10.5, textColor=INK,
                               backColor='#F4F4F1', borderPadding=6, leftIndent=6, rightIndent=6, spaceBefore=4, spaceAfter=10)
    s['cap'] = ParagraphStyle('cap', fontName='Sans', fontSize=8.2, leading=11, textColor=QUIET, spaceAfter=10)
    return s


def _table(rows, widths, s, head=True):
    data = [[Paragraph(str(c), s['cellb'] if (head and i == 0) else s['cell']) for c in r] for i, r in enumerate(rows)]
    t = Table(data, colWidths=widths, repeatRows=1 if head else 0)
    style = [('VALIGN', (0, 0), (-1, -1), 'TOP'), ('LINEBELOW', (0, 0), (-1, -1), 0.4, colors.HexColor('#DDDDD6')),
             ('TOPPADDING', (0, 0), (-1, -1), 4), ('BOTTOMPADDING', (0, 0), (-1, -1), 4)]
    if head:
        style += [('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#F1F1EC')),
                  ('LINEBELOW', (0, 0), (-1, 0), 0.8, colors.HexColor('#B9B9B0'))]
    t.setStyle(TableStyle(style))
    t.spaceAfter = 10
    return t


def _code(text, s):
    return KeepTogether([Preformatted(text, s['code'])])


def _img(path, width, s, caption=None):
    from PIL import Image as PILImage
    w, h = PILImage.open(path).size
    parts = [Image(str(path), width=width, height=width * h / w)]
    if caption:
        parts.append(Paragraph(caption, s['cap']))
    return KeepTogether(parts)


def _footer(canvas, doc):
    canvas.saveState()
    canvas.setFont('Sans', 7.5); canvas.setFillColor(colors.HexColor(QUIET))
    canvas.drawString(2 * cm, 1.2 * cm, 'Detecting Data Leakage in Cloud Storage · How the API and the cloud test were built')
    canvas.drawRightString(A4[0] - 2 * cm, 1.2 * cm, str(doc.page))
    canvas.restoreState()


def build():
    _fonts()
    s = _styles()
    SHOW.mkdir(parents=True, exist_ok=True)
    api_diagram(SHOW / 'api_architecture.png')
    cloud_diagram(SHOW / 'cloud_architecture.png')
    summary = json.loads((ROOT / 'reports' / 'cloud' / 'day1' / 'summary.json').read_text())
    W = A4[0] - 4 * cm
    P = lambda t, st='body': Paragraph(t, s[st])
    B = lambda t: Paragraph(t, s['bullet'], bulletText='•')
    story = []

    # ---- title
    story += [P('How we built the scoring API and the cloud test', 'title'),
              P(f'Detecting Data Leakage in Cloud Storage with Interpretable Machine Learning · '
                f'Syrian Private University, Faculty of AI Engineering · {date.today():%d %B %Y}', 'sub'),
              P('This document covers two pieces of the project only: the <b>scoring API</b>, which turns one '
                'cloud-storage event into a risk score, a decision and an explanation; and the <b>cloud test</b>, '
                'which ran that API against the audit logs of a real cloud-storage service for 24 hours. Both use '
                'the same saved model: the final decision tree and its alert threshold θ* = 0.416, stored in '
                '<font face="Mono">models/final_tree.joblib</font>.'),
              _table([['Piece', 'What it does', 'Main files'],
                      ['Scoring API', 'scores one event; returns risk score, label and IF-THEN rule',
                       'src/score.py, service/api.py, service/replay.py, service/dashboard.py'],
                      ['Cloud test', 'runs a private Nextcloud, plays labelled activity, rebuilds model events '
                       'from its audit log, scores them live and evaluates them',
                       'cloud/docker-compose.yml, setup.py, nc.py, scenario.py, connector.py, evaluate.py, run.ps1']],
                     [2.6 * cm, 6.3 * cm, W - 8.9 * cm], s),
              Spacer(1, 10)]

    # ---- Part A
    story += [P('Part A — The scoring API', 'h1'),
              P('The API implements Algorithm 3 (SCORE-EVENT) from the project design. It receives one audit '
                'event as JSON, maps it to the 11 attributes the tree was trained on, and returns one of three '
                'decisions.'),
              _img(SHOW / 'api_architecture.png', W * 0.76, s, 'Figure A1. Flow of one event through the API.'),
              P('A1. Components', 'h2'),
              _table([['File', 'Role'],
                      ['src/score.py', '<b>Scorer</b>: loads the saved pipeline and θ*; <b>map_features</b> checks '
                       'each field; for an alert, the tree’s decision path is turned into a readable rule'],
                      ['service/api.py', 'FastAPI app with <font face="Mono">POST /score</font> and '
                       '<font face="Mono">GET /health</font>; a Pydantic schema validates the request'],
                      ['service/replay.py', 'streams the 9,900 held-out test events through the API as JSON and '
                       'times each request end to end'],
                      ['service/dashboard.py', 'Streamlit view for an analyst: score distribution, alert rate by hour, '
                       'latency, the rule per alert, and a verdict form']],
                     [4.2 * cm, W - 4.2 * cm], s),
              P('A2. Request and response', 'h2'),
              _code('POST /score\n'
                           '{ "event_id": "evt-000123", "authority": "intern",\n'
                           '  "through_pwd": 0, "through_pin": 1, "through_mfa": 0,\n'
                           '  "operation": "move", "data_modification": 0,\n'
                           '  "confidential_data_access": 1, "confidential_file_transfer": 1,\n'
                           '  "external_destination": "external", "data_sensitivity": "high", "hour": 2 }\n\n'
                           'response\n'
                           '{ "risk_score": 0.78, "label": "leakage",\n'
                           '  "rule": "Confidential File Transfer = 1 AND External Destination = external AND ..." }',
                           s),
              _table([['Label', 'When', 'Score', 'Rule'],
                      ['leakage', 'score ≥ 0.416', 'P(leakage) from the tree', 'the root-to-leaf path as IF-THEN'],
                      ['normal', 'score < 0.416', 'P(leakage)', 'none'],
                      ['review', 'a field is missing, or a value the tree never saw in training', 'none', 'none']],
                     [2.0 * cm, 5.6 * cm, 3.8 * cm, W - 11.4 * cm], s),
              P('A3. Design decisions', 'h2'),
              B('<b>Never guess.</b> Every field is optional and loosely typed in the schema on purpose, so a bad '
                'event comes back as <i>review</i> instead of an error, and the analyst sees it.'),
              B('<b>Explain every alert.</b> The rule is read from the exact tree path the event followed, so the '
                'explanation can never disagree with the score.'),
              B('<b>One model, everywhere.</b> The API, the replay and the cloud connector all load the same saved '
                'pipeline and θ*, so their scores match the offline test results.'),
              B('<b>SIEM-ready.</b> Every decision is logged; alerts and review items are also written as JSON lines '
                'to an alert feed that a SIEM such as Wazuh or Splunk can ingest.'),
              P('A4. How it was checked', 'h2'),
              P('Eleven automated tests (<font face="Mono">tests/test_api.py</font>) check the contract: the API '
                'score equals the model’s own <font face="Mono">predict_proba</font>; risky and safe events rank '
                'as expected; and a missing field, an unknown category, an impossible 0/1 value, a wrong type or an '
                'hour of 25 all return <i>review</i>. The replay then sent all 9,900 test events through the API.'),
              _img(SHOW / 'api_latency.png', W, s, 'Figure A2. End-to-end time per event in the replay.'),
              _img(SHOW / 'api_decisions.png', W, s, 'Figure A3. API decisions on the replayed test events.'),
              _table([['Replay measure', 'Value'],
                      ['events replayed', '9,900'], ['leakage alerts / normal / review', '4,506 / 4,386 / 1,008'],
                      ['recall and precision on scored events', '0.831 and 0.513'],
                      ['latency median / 95th percentile / max', '6.4 / 8.8 / 69.2 ms']],
                     [7 * cm, W - 7 * cm], s),
              P('A5. How to run it', 'h2'),
              _code('.venv\\Scripts\\python -m uvicorn service.api:app --port 8000     # the API\n'
                    '.venv\\Scripts\\python -m service.replay                          # replay the test events\n'
                    '.venv\\Scripts\\python -m streamlit run service/dashboard.py      # the dashboard', s),
              PageBreak()]

    # ---- Part B
    story += [P('Part B — The cloud test', 'h1'),
              P('The Kaggle data is synthetic, so we checked whether the same API works on logs produced by a real '
                'cloud-storage service. We ran a private Nextcloud instance for 24 hours, played labelled activity '
                'through ten test users, and scored every logged action live.'),
              _img(SHOW / 'cloud_architecture.png', W, s, 'Figure B1. The cloud test. The connector sees only what '
                   'a real deployment would see; the true labels meet the scores for the first time in evaluate.py.'),
              P('B1. Environment', 'h2'),
              B('WSL and Docker Desktop on Windows; everything runs at <font face="Mono">localhost</font>, so no '
                'cloud account, card or internet access is needed during a run.'),
              B('<font face="Mono">cloud/docker-compose.yml</font>: Nextcloud 31 (Apache) with a MariaDB 11.4 '
                'database. The database port is bound to 127.0.0.1 only, for the connector’s lookups.'),
              B('<font face="Mono">cloud/setup.py</font>: turns on the <i>admin_audit</i> app (JSON lines, ISO time), '
                'removes the sample files new users get (they flood the log), creates five groups matching the '
                'dataset’s Authority levels, ten users, four file tags, and each user’s login method. '
                'Passwords, app passwords and TOTP secrets are generated into git-ignored files.'),
              P('B2. What the audit log records', 'h2'),
              P('A probe, where one user performed each kind of action once, showed what the log can and cannot '
                'provide. Two findings shaped the design: <b>tagging a file is not logged</b>, so the connector reads '
                'tags from the database; and <b>every audit line carries the request id</b> that Nextcloud also '
                'returns in the <font face="Mono">X-Request-Id</font> response header, so each scripted action can '
                'be matched exactly to its true label.'),
              _table([['Model attribute', 'Rebuilt from'],
                      ['Authority', 'the user’s Nextcloud group'],
                      ['Through_pwd / Through_pin / Through_MFA', 'the login lines of the request (below)'],
                      ['File Operation', 'accessed → read, written → write, renamed → move, '
                       'deleted → delete, shared → move'],
                      ['Data Modification', '1 for write and delete'],
                      ['Confidential Data Access', 'the file carries the <i>confidential</i> tag'],
                      ['Confidential File Transfer', 'a confidential file is shared'],
                      ['External Destination', 'public link, email or federated share → external; '
                       'share with a user or group → internal'],
                      ['Data Sensitivity Level', 'the sensitivity-low/medium/high tag (untagged → low)'],
                      ['hour', 'the log entry’s time, in local time']],
                     [5.2 * cm, W - 5.2 * cm], s),
              P('B3. Telling the login methods apart', 'h2'),
              P('The log only says “Login successful”, so the method is inferred from the pattern of lines '
                'in the request. A client keeps a session cookie after its first login, so later requests carry no '
                'login lines; the connector therefore remembers each client’s method by user and user agent.'),
              _table([['Login', 'Trace in the audit log', 'Model flag'],
                      ['password', 'one login attempt and a success in the same request', 'Through_pwd'],
                      ['app password (PIN analogue)', 'two login attempts and a success', 'Through_pin'],
                      ['browser login + TOTP code', 'a “Successful two factor attempt” line; later requests '
                       'reuse that session', 'Through_MFA']],
                     [4.2 * cm, W - 7.2 * cm, 3.0 * cm], s),
              P('B4. The scripts', 'h2'),
              _table([['Script', 'How it works'],
                      ['nc.py', 'acts as one test user in that user’s login mode (WebDAV with a password or an '
                       'app password, or a scripted browser login with a TOTP code); every action returns the '
                       'server’s request id'],
                      ['scenario.py', 'gives each user two confidential and three ordinary files, then plays 320 '
                       'episodes at planned times of day (normal work mostly 09:00–17:59) and writes each '
                       'action’s true label with its request id. Ctrl+C pauses; --resume continues and moves '
                       'missed episodes to the same hour on a later day'],
                      ['connector.py', 'tails the audit log, groups lines by request id, waits 2 s for a request to '
                       'finish, picks its main action, looks up tags and groups, rebuilds the event and scores it with '
                       'the API’s Scorer. Restart-safe: it never scores a request twice'],
                      ['evaluate.py', 'joins labels to scored events by request id; reports per action, per episode, '
                       'for the sharing step alone, and by hour and destination'],
                      ['run.ps1', 'checks Docker and Nextcloud, then opens the scenario and the connector in two '
                       'windows; -Check only checks, -Resume continues a paused run']],
                     [2.6 * cm, W - 2.6 * cm], s),
              P('B5. Problems met and fixed', 'h2'),
              B('<b>Request ids:</b> Nextcloud ignores a client-chosen id but returns its own in the response header, '
                'which the scenario records instead.'),
              B('<b>Missing login lines:</b> reused sessions produced events with no login method; fixed by tracking '
                'each client’s session method.'),
              B('<b>TOTP rate limit:</b> fast repeated two-factor logins were blocked by Nextcloud’s brute-force '
                'protection (HTTP 429); the client waits for the next 30-second code and retries.'),
              B('<b>Windows PowerShell 5.1:</b> Docker’s normal status output was treated as an error by the '
                'launcher; exit codes are now checked directly.'),
              P('Eight automated tests guard this part: seven for the log parsing and login mapping, using real '
                'Nextcloud log lines, and one that a paused run keeps each episode’s planned hour.'),
              P('B6. Results of the 24-hour run (4–5 November 2026)', 'h2'),
              _table([['Measure', 'Cloud run', 'Kaggle test set'],
                      ['labelled actions found in the log and scored', f"{summary['scored actions']} of "
                       f"{summary['actions labelled']}", '—'],
                      ['recall / precision (per action)', f"{summary['recall']:.3f} / {summary['precision']:.3f}",
                       '0.827 / 0.507'],
                      ['leak episodes caught', '72 of 74 (97%)', '—'],
                      ['normal episodes with an alert', '39 of 246 (16%)', '—'],
                      ['events sent to review', str(summary['sent to review']), '10.2% (replay)'],
                      ['lag from log line to score, median / 95th percentile', '2.6 s / 12 s', '—']],
                     [7.4 * cm, 4.2 * cm, W - 11.6 * cm], s),
              _img(SHOW / 'cloud_vs_kaggle.png', W * 0.82, s, 'Figure B2. The same tree and threshold on the Kaggle '
                   'test set and on the cloud run.'),
              _img(SHOW / 'cloud_alerts_by_activity.png', W, s, 'Figure B3. Where the alerts come from in the cloud run.'),
              _img(SHOW / 'cloud_hour_destination.png', W * 0.86, s, 'Figure B4. The sharing step of each planned '
                   'leak, by destination and time of day.'),
              _img(SHOW / 'cloud_lag.png', W, s, 'Figure B5. Delay from the audit-log line to the scored event.'),
              P('B7. What the cloud test shows, and its limits', 'h2'),
              B('All 11 attributes could be rebuilt from a real cloud log for every action, and the login method was '
                'identified correctly in all 433 cases.'),
              B('The API scores live, within seconds of the event, with the same model as the offline evaluation.'),
              B('False alarms come almost entirely from normal reads or internal shares of confidential files.'),
              B('Sharing a confidential file with an internal accomplice during office hours was caught in only 46% '
                'of cases.'),
              B('<b>Limit:</b> we wrote the leak scenarios ourselves, using the signals the tree relies on, and our '
                'normal users never shared confidential files externally. The cloud recall and precision are '
                'therefore optimistic and should not be read as real-world performance.'),
              P('B8. How to run it', 'h2'),
              _code('cd cloud; docker compose up -d; cd ..\n'
                    '.venv\\Scripts\\python cloud\\setup.py\n'
                    'powershell -ExecutionPolicy Bypass -File cloud\\run.ps1            # start the 24-hour run\n'
                    'powershell -ExecutionPolicy Bypass -File cloud\\run.ps1 -Resume    # continue after a pause\n'
                    '.venv\\Scripts\\python cloud\\evaluate.py --run day1               # after it finishes', s)]

    doc = SimpleDocTemplate(str(OUT), pagesize=A4, leftMargin=2 * cm, rightMargin=2 * cm, topMargin=1.8 * cm,
                            bottomMargin=2 * cm, title='How we built the scoring API and the cloud test',
                            author='DLP semester project')
    doc.build(story, onFirstPage=_footer, onLaterPages=_footer)
    print('wrote', OUT)


if __name__ == '__main__':
    build()
