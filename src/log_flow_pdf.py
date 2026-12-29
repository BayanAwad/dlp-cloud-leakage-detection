"""Build reports/Log_to_Alert_Process.pdf: how a cloud log line becomes a leak alert, visually.

    python -m src.log_flow_pdf

Uses real requests from the day1 cloud run (cloud/logs/audit.log, cloud/runs/day1/),
the same Connector and Scorer code as the live run, and the saved final tree.
"""
import json
import sys
from datetime import datetime

import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.units import cm
from reportlab.platypus import KeepTogether, PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from .api_cloud_pdf import _code, _fonts, _img, _styles, _table
from .data import FIGURES, HOUR, ROOT

CLOUD = ROOT / 'cloud'
OUT = ROOT / 'reports' / 'Log_to_Alert_Process.pdf'
FIG = FIGURES / 'log_flow'
THETA = 0.416
INK, QUIET, EDGE, ACCENT, TINT = '#1F1F1F', '#6B6B6B', '#9A9A92', '#2F6FDE', '#E8F0FC'
RED, RED_T, GREEN, GREEN_T, GREY_T = '#C8372D', '#FBE9E7', '#2E8540', '#E7F4EA', '#F4F4F1'


# ---------------------------------------------------------------- data from the real run

def load_cases():
    sys.path.insert(0, str(CLOUD))
    from connector import Connector, read_entries
    from demo import CASES, SnapshotLookup, load
    from .score import Scorer

    labels = {l['req_id']: l for l in load(CLOUD / 'runs' / 'day1' / 'labels.jsonl')}
    events = load(CLOUD / 'runs' / 'day1' / 'events.jsonl')
    missed = next(e['event_id'] for e in events
                  if e['event_id'] in labels and labels[e['event_id']]['kind'] == 'leak-internal-stage'
                  and e['_action'].startswith('share') and e['label'] == 'normal' and 9 <= e['hour'] <= 17)
    ids = [r or missed for _, r in CASES]
    lines, order = {}, []
    with open(CLOUD / 'logs' / 'audit.log', encoding='utf-8') as f:
        for e in read_entries(f):
            if e['reqId'] not in lines:
                order.append(e['reqId'])
            lines.setdefault(e['reqId'], []).append(e)
    conn, scorer = Connector(SnapshotLookup(events)), Scorer()
    for r in order[:min(order.index(i) for i in ids)]:
        conn.event(r, lines[r])
    cases = []
    for (title, _), rid in zip(CASES, ids):
        ev = conn.event(rid, lines[rid])
        model_in = {k: v for k, v in ev.items() if not k.startswith('_')}
        out = scorer.score(model_in)
        x = scorer.map_features(model_in)
        cases.append({'title': title.split(' - ', 1)[1], 'id': rid, 'lines': lines[rid], 'event': ev,
                      'out': out, 'x': x, 'truth': labels[rid]['label'], 'path': tree_path(scorer, x)})
    return cases, scorer


def tree_path(scorer, x):
    """The questions the tree asked this event, in order, with the answers."""
    r = scorer.rules
    xt = r.prep.transform(x)
    nodes = r.tree.decision_path(xt).indices
    t = r.t
    steps = []
    for node, nxt in zip(nodes[:-1], nodes[1:]):
        col, val = r._split(node)
        right = nxt == t.children_right[node]
        if col == HOUR:
            steps.append((f'Is the hour {int(t.threshold[node]) + 1}:00 or later?', right))
            continue
        v = r._pretty(val)
        if v == '0':                                  # ask 0/1 facts the positive way: "... = 1?"
            v, right = '1', not right
        q = f'Is {col} missing?' if v == 'nan' else f'Is {col} = {v}?'
        steps.append((q, right))
    leaf = nodes[-1]
    counts = t.value[leaf][0]
    return steps, float(counts[1] / counts.sum())


# ---------------------------------------------------------------- drawing helpers

def box(ax, x, y, w, h, title, lines=(), fc='white', ec=EDGE, lw=1.1, mono=False, tsize=10.5, lsize=8.6,
        tcolor=INK, dashed=False):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle='round,pad=0,rounding_size=0.12', fc=fc, ec=ec, lw=lw,
                                ls='--' if dashed else '-'))
    top = y + h - 0.28
    if title:
        ax.text(x + w / 2, top, title, ha='center', va='center', fontsize=tsize, fontweight='bold', color=tcolor)
        top -= 0.34
    for i, line in enumerate(lines):
        ax.text(x + w / 2, top - 0.27 * i, line, ha='center', va='center', fontsize=lsize, color=QUIET,
                family='monospace' if mono else None)


def arrow(ax, a, b, label=None, color=EDGE, lw=1.3, side='right'):
    ax.add_patch(FancyArrowPatch(a, b, arrowstyle='-|>', mutation_scale=13, color=color, lw=lw, shrinkA=0, shrinkB=0))
    if label:
        mx, my = (a[0] + b[0]) / 2, (a[1] + b[1]) / 2
        ax.text(mx + (0.12 if side == 'right' else -0.12), my, label, fontsize=8.3, color=QUIET,
                ha='left' if side == 'right' else 'right', va='center')


def canvas(w, h):
    fig, ax = plt.subplots(figsize=(w, h))
    ax.set_xlim(0, w); ax.set_ylim(0, h); ax.axis('off')
    return fig, ax


def save(fig, name):
    FIG.mkdir(parents=True, exist_ok=True)
    fig.savefig(FIG / name, dpi=200, bbox_inches='tight', facecolor='white')
    plt.close(fig)
    return FIG / name


# ---------------------------------------------------------------- figures

def storage_figure():
    fig, ax = canvas(10, 6.2)
    # Docker area
    ax.add_patch(FancyBboxPatch((0.2, 2.6), 3.9, 3.4, boxstyle='round,pad=0,rounding_size=0.15', fc=GREY_T, ec=EDGE,
                                lw=1, ls='--'))
    ax.text(0.4, 5.75, 'Inside Docker (the cloud)', fontsize=10, fontweight='bold', color=QUIET)
    box(ax, 0.45, 4.1, 3.4, 1.3, 'Nextcloud', ['the cloud storage service;', 'writes one line per action'])
    box(ax, 0.45, 2.85, 3.4, 0.95, 'MariaDB database', ['file tags and user groups'])
    # PC area
    ax.add_patch(FancyBboxPatch((5.4, 0.15), 4.4, 5.85, boxstyle='round,pad=0,rounding_size=0.15', fc='white', ec=EDGE,
                                lw=1, ls='--'))
    ax.text(5.6, 5.75, 'On your PC (the project folder)', fontsize=10, fontweight='bold', color=QUIET)
    box(ax, 5.65, 4.1, 3.9, 1.3, 'cloud/logs/audit.log', ['the audit log: JSON lines,', 'grows while the cloud runs'],
        fc=TINT, ec=ACCENT, lw=1.6)
    box(ax, 5.65, 2.55, 3.9, 1.1, 'connector.py + score.py', ['reads new lines every 0.5 s,', 'scores each action'])
    box(ax, 5.65, 0.4, 1.85, 1.55, 'events.jsonl', ['every decision', '(cloud/runs/day1)'], lsize=8)
    box(ax, 7.7, 0.4, 1.85, 1.55, 'dlp_alerts.jsonl', ['alerts only,', 'for a SIEM', '(cloud/logs)'], lsize=8)
    # links
    ax.add_patch(FancyArrowPatch((3.85, 4.75), (5.65, 4.75), arrowstyle='<|-|>', mutation_scale=13, color=ACCENT,
                                 lw=1.8))
    ax.text(4.75, 5.0, 'shared folder', ha='center', fontsize=8.5, color=ACCENT, fontweight='bold')
    ax.text(4.75, 4.55, 'same file,\nno copying', ha='center', fontsize=7.8, color=QUIET, va='top')
    arrow(ax, (7.6, 4.1), (7.6, 3.65), 'reads', side='right')
    arrow(ax, (5.65, 3.1), (3.85, 3.3))
    ax.text(4.75, 2.95, 'looks up tags\nand roles', ha='center', fontsize=7.8, color=QUIET, va='top')
    arrow(ax, (6.57, 2.55), (6.57, 1.95)); arrow(ax, (8.62, 2.55), (8.62, 1.95))
    ax.text(0.2, 1.8, 'Inside the container the log is at\n/var/log/nextcloud/audit.log.\n'
                      'docker-compose.yml links that folder\nto cloud/logs on the PC, so both\nsee the same file.',
            fontsize=8.5, color=QUIET, va='top')
    return save(fig, 'storage.png')


def pipeline_figure(c):
    ev = c['event']
    fig, ax = canvas(10, 9.2)
    steps = [('1  Nextcloud writes the log', 'setup.py turns the audit log on', 'JSON line (text)',
              ['{"reqId":"cAI0AB...","time":"...17:49:22",', ' "user":"manager-01","message":"The file', ' ... has been shared via link ..."}']),
             ('2  The connector reads new lines', 'connector.py, every 0.5 s', 'Python dict per line',
              ["{'reqId': 'cAI0AB...', 'user': 'manager-01',", " 'message': 'The file ... shared via link'}"]),
             ('3  Lines grouped into one action', 'by request id; done after 2 s quiet', 'list of lines',
              ["cAI0AB... -> [ 1 line: share via link ]"]),
             ('4  The 11 facts are built', 'patterns + database look-ups', 'Python dict (11 facts)',
              [f"{{'authority': '{ev['authority']}', 'through_mfa': {ev['through_mfa']},",
               f" 'confidential_file_transfer': {ev['confidential_file_transfer']},",
               f" 'external_destination': '{ev['external_destination']}', 'hour': {ev['hour']}, ...}}"]),
             ('5  The model scores it', 'score.py: one-row table in memory', 'pandas DataFrame (1 row)',
              ['Authority  Through_MFA  ...  hour', f"{ev['authority']:<10} 1.0          ...  {ev['hour']}.0"]),
             ('6  The result is saved', 'connector.py appends one line', 'JSON line (text)',
              [f"{{'risk_score': {c['out']['risk_score']:.2f}, 'label': 'leakage',", " 'rule': 'Confidential File Transfer = 1 AND ...'}"])]
    h, gap, top = 1.15, 0.33, 9.0
    for i, (name, how, fmt, data) in enumerate(steps):
        y = top - (i + 1) * h - i * gap
        last = i == len(steps) - 1
        box(ax, 0.1, y, 3.6, h, name, [how], fc=RED_T if last else (TINT if i == 0 else 'white'),
            ec=RED if last else (ACCENT if i == 0 else EDGE), lw=1.5 if last or i == 0 else 1.1, tsize=9.8, lsize=8.2)
        ax.add_patch(FancyBboxPatch((4.0, y), 5.9, h, boxstyle='round,pad=0,rounding_size=0.1', fc=GREY_T, ec='none'))
        ax.text(4.15, y + h - 0.2, fmt, fontsize=8.5, fontweight='bold', color=ACCENT, va='center')
        for k, line in enumerate(data):
            ax.text(4.15, y + h - 0.48 - 0.24 * k, line, fontsize=7.4, family='monospace', color=INK, va='center')
        ax.plot([3.7, 4.0], [y + h / 2, y + h / 2], color=EDGE, lw=0.8, ls=':')
        if not last:
            arrow(ax, (1.9, y), (1.9, y - gap))
    ax.text(0.1, top + 0.05, 'What happens', fontsize=10, fontweight='bold', color=QUIET)
    ax.text(4.0, top + 0.05, 'What the data looks like at that moment (real request, Case 1)', fontsize=10,
            fontweight='bold', color=QUIET)
    return save(fig, 'pipeline.png')


def path_figure(c, name):
    steps, leaf_rate = c['path']
    leak = c['out']['label'] == 'leakage'
    n = len(steps)
    h, gap = 0.55, 0.22
    H = n * (h + gap) + 1.6
    fig, ax = canvas(7.6, H)
    y = H - 0.2
    for q, yes in steps:
        y -= h
        box(ax, 0.3, y, 4.9, h, None, (), fc='white')
        ax.text(0.45, y + h / 2, q, fontsize=9, color=INK, va='center')
        ax.add_patch(FancyBboxPatch((5.4, y + 0.08), 0.9, h - 0.16, boxstyle='round,pad=0,rounding_size=0.08',
                                    fc=GREEN_T if yes else GREY_T, ec='none'))
        ax.text(5.85, y + h / 2, 'yes' if yes else 'no', fontsize=9, fontweight='bold', ha='center', va='center',
                color=GREEN if yes else QUIET)
        arrow(ax, (2.75, y), (2.75, y - gap))
        y -= gap
    y -= 1.05
    fc, ec, col = (RED_T, RED, RED) if leak else (GREEN_T, GREEN, GREEN)
    box(ax, 0.3, y, 6.0, 1.05, f'risk {c["out"]["risk_score"]:.2f}  ->  ' + ('LEAK ALERT' if leak else 'normal, no alert'),
        [f'alert threshold {THETA:.2f}'], fc=fc, ec=ec, lw=1.6, tcolor=col)
    return save(fig, name)


# ---------------------------------------------------------------- pdf

def raw_lines(entries):
    import textwrap
    out = []
    for e in entries:
        out += [f'reqId   : {e["reqId"]}', f'time    : {e["time"]}', f'user    : {e["user"]}']
        out += textwrap.wrap(e['message'], 78, initial_indent='message : ', subsequent_indent=' ' * 10)
    return '\n'.join(out)


def _footer(canvas_, doc):
    canvas_.saveState()
    canvas_.setFont('Sans', 7.5); canvas_.setFillColor(colors.HexColor(QUIET))
    canvas_.drawString(2 * cm, 1.2 * cm, 'Detecting Data Leakage in Cloud Storage · From cloud log to leak alert')
    canvas_.drawRightString(A4[0] - 2 * cm, 1.2 * cm, str(doc.page))
    canvas_.restoreState()


def _answer_box(rows, s, W):
    data = [[Paragraph(f'<b>{q}</b>', s['cell']), Paragraph(a, s['cell'])] for q, a in rows]
    t = Table(data, colWidths=[4.2 * cm, W - 4.2 * cm])
    t.setStyle(TableStyle([('BACKGROUND', (0, 0), (-1, -1), colors.HexColor(TINT)),
                           ('LINEBELOW', (0, 0), (-1, -2), 0.5, colors.white),
                           ('VALIGN', (0, 0), (-1, -1), 'TOP'),
                           ('TOPPADDING', (0, 0), (-1, -1), 6), ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
                           ('LEFTPADDING', (0, 0), (-1, -1), 8)]))
    t.spaceAfter = 12
    return t


def facts_table(c, s, W):
    ev = c['event']
    names = [('authority', 'Role', 'user group in the database'), ('through_pwd', 'Password login', 'login lines'),
             ('through_pin', 'PIN login (app password)', 'login lines'), ('through_mfa', 'MFA login', 'login lines'),
             ('operation', 'Operation', 'the action in the log line'),
             ('data_modification', 'Changed the data', 'the action (write or delete)'),
             ('confidential_data_access', 'Confidential file', 'file tag in the database'),
             ('confidential_file_transfer', 'Confidential file sent', 'tag + a share in the log'),
             ('external_destination', 'Destination', 'link = external, user/group = internal'),
             ('data_sensitivity', 'Sensitivity', 'file tag in the database'), ('hour', 'Hour', 'log timestamp')]
    rows = [['Fact the model reads', 'Value', 'Where it came from']]
    for k, n, src in names:
        v = ev[k]
        v = f'{v}:00' if k == 'hour' else ('yes' if v == 1 else 'no') if v in (0, 1) else v
        rows.append([n, f'<b>{v}</b>', src])
    return _table(rows, [5.0 * cm, 3.0 * cm, W - 8.0 * cm], s)


def build():
    _fonts()
    s = _styles()
    s['h1'].keepWithNext = 1
    cases, scorer = load_cases()
    c1, c2, c3 = cases
    W = A4[0] - 4 * cm
    P = lambda t, st='body': Paragraph(t, s[st])
    B = lambda t: Paragraph(t, s['bullet'], bulletText='•')
    M = lambda t: f'<font face="Mono">{t}</font>'
    theta = scorer.theta

    f_store, f_pipe = storage_figure(), pipeline_figure(c1)
    f_p1, f_p3 = path_figure(c1, 'path_case1.png'), path_figure(c3, 'path_case3.png')

    story = [P('From cloud log to leak alert', 'title'),
             P('How the project turns a cloud-storage log into a decision the analyst can read · Detecting Data '
               f'Leakage in Cloud Storage with Interpretable Machine Learning · {datetime.now():%d %B %Y}', 'sub'),
             P('Every example in this document is a real request from the 24-hour Nextcloud test run (4–5 November '
               '2026), processed by the same code that ran live.'),
             P('The short answers', 'h2'),
             _answer_box([('Where are the logs?', 'In one file, <b>cloud/logs/audit.log</b>. Nextcloud writes it inside '
                           'Docker, and the same folder is shared with the PC.'),
                          ('Are they moved or copied?', '<b>No.</b> The connector reads the file directly while the '
                           'cloud writes to it, a few seconds behind.'),
                          ('Are they turned into a CSV?', '<b>No.</b> Each log line is JSON text. The connector turns '
                           'each action into a small dictionary of 11 facts, and the scorer makes that a one-row table '
                           'in memory for the model. No file is written in between. The only CSV is the Kaggle '
                           'dataset the model was <i>trained</i> on.'),
                          ('Where do results go?', f'Every decision is added to {M("cloud/runs/day1/events.jsonl")}; '
                           f'alerts also go to {M("cloud/logs/dlp_alerts.jsonl")} for a SIEM.')], s, W),
             P('1. Where the logs are stored', 'h1'),
             _img(f_store, W, s, 'Figure 1. The log lives in one shared folder. Nextcloud writes it, the connector reads '
                  'it, and the results are written next to it.'),
             PageBreak(),
             P('2. The six steps, with the data at each step', 'h1'),
             P('The left column is what happens; the right column is what the data looks like at that moment, for the '
               'leak in Case 1 (a manager sharing a confidential file by public link at 20:49).'),
             _img(f_pipe, W, s, 'Figure 2. From a text line in the log to a saved decision. The data stays JSON text or '
                  'a Python object the whole way; nothing is converted to CSV.'),
             PageBreak(),
             P('3. Step 4 up close: turning log lines into the 11 facts', 'h1'),
             P('The log line only says <i>who</i> did <i>what</i> to <i>which file</i> and <i>when</i>. The connector '
               'adds what the log does not hold (the file’s tags and the user’s role) from the cloud’s database.'),
             P('Case 1 – the raw log line', 'h2'),
             _code(raw_lines(c1['lines']), s),
             P('The log stores time in UTC: 17:49 UTC is 20:49 local time, so the hour fact is 20.', 'cap'),
             P('Case 1 – the 11 facts built from it', 'h2'),
             facts_table(c1, s, W),
             P('How the login method is found', 'h2'),
             _table([['What the log shows', 'Login method'],
                     ['one “Login attempt” + “Login successful”', 'password'],
                     ['two “Login attempt” lines + “Login successful”', 'PIN (app password)'],
                     ['“Successful two factor attempt”', 'MFA'],
                     ['no login lines (the user is already logged in)', 'the method of that user’s earlier login']],
                    [W * 0.62, W * 0.38], s),
             P(f'Case 1 has no login lines because the manager had already logged in with MFA earlier; the connector '
               f'remembered it. Case 2 shows a full login: two attempts and a success, so PIN.'),
             PageBreak(),
             P('4. Step 5 up close: how the model decides', 'h1'),
             P('The model is a decision tree. It asks the event a series of yes/no questions, each one chosen during '
               'training, until it reaches an end point. Each end point holds a risk score learned from the '
               f'training leaks that reached it; at {theta:.2f} or more the event raises an alert. The path it took is the rule shown to the '
               'analyst, so every alert explains itself.'),
             P('Case 1 – a leak, caught', 'h2'),
             _img(f_p1, W * 0.7, s, f'Figure 3. The questions the tree asked Case 1, in order. Final risk '
                  f'{c1["out"]["risk_score"]:.2f}: leak alert.'),
             P('The rule the analyst sees:', 'body'),
             _code('IF ' + c1['out']['rule'].replace(' AND ', '\n   AND '), s),
             KeepTogether([
                 P('Case 3 – a leak the model misses', 'h2'),
                 P('A lead technician shared a confidential file with a colleague (an internal share) at noon. The tree '
                   'learned that confidential files going to internal destinations during office hours are usually '
                   'normal work, so this one gets a low score.'),
                 _img(f_p3, W * 0.7, s, f'Figure 4. The path of Case 3. Final risk {c3["out"]["risk_score"]:.2f}: no '
                      'alert, although it was a planned leak.')]),
             P('5. Three real cases side by side', 'h1'),
             _table([['', 'Case 1', 'Case 2', 'Case 3'],
                     ['What happened', c1['title'], c2['title'], c3['title']],
                     ['Confidential / destination / hour',
                      *[f'{"yes" if c["event"]["confidential_data_access"] else "no"} / '
                        f'{c["event"]["external_destination"]} / {c["event"]["hour"]}:00' for c in cases]],
                     ['Risk score', *[f'{c["out"]["risk_score"]:.2f}' for c in cases]],
                     ['Decision', *[('<font color="#C8372D"><b>LEAK ALERT</b></font>' if c['out']['label'] == 'leakage'
                                     else 'normal') for c in cases]],
                     ['Really a leak?', *['yes' if c['truth'] else 'no' for c in cases]],
                     ['Result', *[('<font color="#2E8540"><b>correct</b></font>' if (c['truth'] == 1) ==
                                   (c['out']['label'] == 'leakage') else '<font color="#C8372D"><b>missed</b></font>')
                                  for c in cases]]],
                    [4.0 * cm] + [(W - 4.0 * cm) / 3] * 3, s),
             P('Over the whole 24-hour run, 72 of 74 planned leaks raised an alert and about 8 in 10 alerts were real '
               'leaks. Case 3 is the known weak spot: internal sharing of confidential files during office hours.'),
             P('6. The scripts involved', 'h1'),
             _table([['Script', 'Part it plays'],
                     ['cloud/docker-compose.yml', 'runs Nextcloud and MariaDB; shares the log folder with the PC'],
                     ['cloud/setup.py', 'turns the audit log on (JSON lines, ISO time), creates users, roles and tags'],
                     ['cloud/connector.py', 'reads the log live, groups lines by request id, builds the 11 facts, '
                      'looks up tags and roles, saves every decision and alert'],
                     ['src/score.py', 'checks each fact (anything missing goes to review), makes the one-row table, '
                      'asks the tree for the score and turns the path into the rule'],
                     ['models/final_tree.joblib', 'the trained decision tree and its threshold 0.416'],
                     ['cloud/evaluate.py', 'after the run, matches decisions to the true labels by request id'],
                     ['cloud/demo.py', 'shows Cases 1–3 step by step in the terminal']],
                    [4.6 * cm, W - 4.6 * cm], s),
             _code('.venv\\Scripts\\python cloud\\demo.py          # the live terminal demo of these three cases\n'
                   '.venv\\Scripts\\python -m src.log_flow_pdf    # rebuild this PDF', s)]

    doc = SimpleDocTemplate(str(OUT), pagesize=A4, leftMargin=2 * cm, rightMargin=2 * cm, topMargin=1.8 * cm,
                            bottomMargin=2 * cm, title='From cloud log to leak alert', author='DLP semester project')
    doc.build(story, onFirstPage=_footer, onLaterPages=_footer)
    print('wrote', OUT)


if __name__ == '__main__':
    build()
