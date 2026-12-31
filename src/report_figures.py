"""Figures of the extended written report (evasion, service, cloud lab, network view, computers).

    .venv\\Scripts\\python -m src.report_figures      # -> reports/figures/report/

Charts are drawn from reports/metrics, reports/service and reports/cloud; the
diagrams describe cloud/docker-compose.yml and one real leak of the short-eval run.
"""
import json

import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import pandas as pd
from matplotlib.patches import FancyBboxPatch, Polygon, Rectangle
from matplotlib.ticker import PercentFormatter

from .data import FIGURES, METRICS, ROOT

OUT = FIGURES / 'report'
NAVY, LIGHT, ORANGE, GREY = '#1F3864', '#9DB7DD', '#D9703A', '#5F6368'
FILL = {'blue': ('#DAE8FC', '#6C8EBF'), 'green': ('#D5E8D4', '#82B366'), 'yellow': ('#FFF2CC', '#D6B656'),
        'red': ('#F8CECC', '#B85450'), 'grey': ('#F5F5F5', '#7F7F7F'), 'white': ('#FFFFFF', '#7F7F7F')}
plt.rcParams.update({'font.family': ['Arial', 'DejaVu Sans'], 'font.size': 8.5, 'axes.spines.top': False,
                     'axes.spines.right': False})


def canvas(w, h, xmax, ymax):
    fig = plt.figure(figsize=(w, h))
    ax = fig.add_axes([0, 0, 1, 1])
    ax.set_xlim(0, xmax); ax.set_ylim(0, ymax); ax.axis('off')
    return fig, ax


def box(ax, x, y, w, h, title, sub='', color='white', dashed=False, fs=8):
    f, e = FILL[color]
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle='round,pad=0,rounding_size=0.7', fc=f, ec=e, lw=1,
                                ls='--' if dashed else '-', zorder=3))
    n = sub.count('\n') + 1 if sub else 0
    ax.text(x + w / 2, y + h / 2 + n * 1.05, title, ha='center', va='center', weight='bold', fontsize=fs, zorder=4)
    if sub:
        ax.text(x + w / 2, y + h / 2 - 1.35, sub, ha='center', va='center', fontsize=fs - 1, zorder=4, linespacing=1.25)


def arrow(ax, a, b, both=False, dashed=False, color='#222222'):
    ax.annotate('', xy=b, xytext=a, zorder=2,
                arrowprops=dict(arrowstyle='<|-|>' if both else '-|>', lw=1, color=color,
                                ls='--' if dashed else '-', shrinkA=0, shrinkB=0, mutation_scale=9))


def label(ax, x, y, t, fs=7, bg='white', **k):
    ax.text(x, y, t, ha='center', va='center', fontsize=fs, zorder=6, bbox=dict(fc=bg, ec='none', pad=0.8), **k)


def save(fig, name):
    fig.savefig(OUT / f'{name}.png', dpi=220, facecolor='white')
    plt.close(fig)


# ------------------------------------------------------------------ diagrams
def topology():
    fig, ax = canvas(7.3, 5.5, 110, 83)
    line = dict(color='#222222', lw=1, zorder=2)
    ax.add_patch(Rectangle((25, 1.5), 84, 80, fc='none', ec='#7F7F7F', ls=':', lw=1.1))
    ax.text(26, 79.3, 'Cloud laboratory (containers)', fontsize=7.5, style='italic', color=GREY, va='center')
    ax.add_patch(Rectangle((27, 52), 55, 24, fc='#EEF4FC', ec='#6C8EBF', lw=.8, zorder=0))
    ax.text(28, 73.6, 'office network 10.10.0.0/24', fontsize=7.8, weight='bold', color=NAVY, va='center')
    ax.add_patch(Rectangle((27, 11), 55, 38, fc='#FDF3F2', ec='#B85450', lw=.8, zorder=0))
    ax.text(28, 46.6, '“internet” network 203.0.113.0/24', fontsize=7.8, weight='bold', color='#8A2E2A', va='center')

    for y, n, sub in ((66.5, 'Employee 1', 'own login'), (56, 'Employee 2', 'own login'), (45.5, 'Employees 3–10', 'own logins')):
        box(ax, 1, y, 16, 7, n, sub, 'blue', fs=7.4)
        ax.plot([17, 21], [y + 3.5, y + 3.5], **line)
    ax.plot([21, 21], [49, 70], **line)
    box(ax, 1, 21, 16, 13, 'Outside\nreceivers', '', 'red')
    box(ax, 1, 3, 16, 11, 'Analysis', 'connector and\ndetectors', 'yellow')
    box(ax, 32, 54, 16, 11, 'gw-office', '10.10.0.10\nnginx', 'blue')
    for y, n, ip in ((35, 'gw-partner', '203.0.113.21'), (24.5, 'gw-ext-a', '203.0.113.22'),
                     (14, 'gw-ext-b', '203.0.113.23')):
        box(ax, 32, y, 16, 8, n, ip, 'red')
    box(ax, 90, 24, 17, 47, '', '', 'green')
    ax.text(98.5, 53, 'Nextcloud 31', ha='center', weight='bold', fontsize=8.6, zorder=5)
    ax.text(98.5, 46, 'Apache + PHP\nfiles, shares,\nlogins, audit log', ha='center', va='center', fontsize=7.2, zorder=5)
    label(ax, 98.5, 59.5, '10.10.0.2', bg=FILL['green'][0])
    label(ax, 98.5, 28.5, '203.0.113.2', bg=FILL['green'][0])
    box(ax, 90, 4, 17, 11, 'MariaDB 11.4', 'users, groups,\nfile tags', 'green')
    arrow(ax, (98.5, 24), (98.5, 15), both=True)
    label(ax, 98.5, 19.5, 'default network', 6.4)

    arrow(ax, (21, 59.5), (32, 59.5), both=True)
    label(ax, 24.3, 61.8, '8081', 6.8)
    arrow(ax, (48, 59.5), (90, 59.5), both=True)
    label(ax, 56.5, 57, 'HTTP, port 80', 6.6, '#EEF4FC')
    ax.plot([17, 21], [27.5, 27.5], **line)
    ax.plot([21, 21], [18, 39], **line)
    ax.plot([59, 59], [18, 39], **line)
    for y, p in ((39, 8091), (28.5, 8092), (18, 8093)):
        ax.plot([48, 59], [y, y], **line)
        arrow(ax, (21, y), (32, y))
        label(ax, 24.3, y + 2.3, str(p), 6.8)
    arrow(ax, (59, 28.5), (90, 28.5), both=True)
    label(ax, 74, 26, 'HTTP, port 80', 6.6, '#FDF3F2')

    box(ax, 63, 65.5, 17, 8.5, 'zeek-office', 'traffic sensor', 'yellow')
    ax.plot([71.5, 71.5], [65.5, 59.5], ls='--', color='#A07C10', lw=1.1, zorder=2)
    box(ax, 63, 37, 17, 8.5, 'zeek-internet', 'traffic sensor', 'yellow')
    ax.plot([71.5, 71.5], [37, 28.5], ls='--', color='#A07C10', lw=1.1, zorder=2)
    arrow(ax, (90, 6.8), (17, 6.8))
    label(ax, 53, 6.8, 'log files (shared folder) and database lookups (port 3307)', 6.8)
    save(fig, 'topology')


def sequence(name, actors, steps, h):
    """actors: (title, subtitle, colour); steps: (from, to, text[, reply]); from == to draws a record box."""
    n, height = len(actors), h * 15
    fig, ax = canvas(7.3, h, 110, height)
    top = height - 9
    xs = [9 + i * (92 / (n - 1)) for i in range(n)]
    for x, (t, s, c) in zip(xs, actors):
        box(ax, x - 8.6, top, 17.2, 8, t, s, c, fs=7.6)
        ax.plot([x, x], [1, top], color='#9A9A9A', lw=.8, ls=(0, (3, 3)), zorder=1)
    y = top - 5
    for i, st in enumerate(steps, 1):
        a, b, t = st[:3]
        if a == b:
            box(ax, xs[a] - 14, y - 3.6, 28, 5.6, t, '', 'yellow', fs=6.7)
            label(ax, xs[a] - 16, y - .8, str(i), 7, weight='bold', color='#9B1B30')
            y -= 9
        else:
            arrow(ax, (xs[a], y), (xs[b], y), dashed=len(st) > 3)
            label(ax, (xs[a] + xs[b]) / 2, y + 1.9, f'{i}  {t}', 6.7)
            y -= 6.6
    save(fig, name)


def flow_office():
    sequence('flow_office',
             [('Employee', 'intern-02', 'blue'), ('gw-office', '10.10.0.10', 'blue'),
              ('zeek-office', 'passive sensor', 'yellow'), ('Nextcloud', '10.10.0.2', 'green'),
              ('MariaDB', 'default network', 'green')],
             [(0, 1, 'request file, port 8081'),
              (1, 3, 'same request, now from 10.10.0.10:45904'),
              (3, 4, 'user, rights, file'), (4, 3, 'allowed', 1),
              (3, 1, 'file content: 937,760 bytes', 1), (1, 0, 'file content', 1),
              (3, 3, 'audit log + access log\nsame request id'),
              (2, 2, 'sensor log: one record,\n937,760 bytes, 0.047 s')], 4.6)


def flow_outside():
    sequence('flow_outside',
             [('Employee', 'manager-02', 'blue'), ('gw-office', '10.10.0.10', 'blue'),
              ('Nextcloud', 'both networks', 'green'), ('gw-ext-a', '203.0.113.22', 'red'),
              ('Outside receiver', 'no account', 'red')],
             [(0, 1, 'create public link'), (1, 2, 'same request'), (2, 1, 'link with token', 1), (1, 0, 'link', 1),
              (0, 4, 'the link is passed on outside the cloud (no log sees this step)', 1),
              (4, 3, 'open link, 8092'), (3, 2, 'same request'), (2, 3, 'redirect to the file', 1),
              (4, 3, 'follow redirect'), (3, 2, 'request the file'),
              (2, 3, 'file: 937,701 bytes', 1), (3, 4, 'file', 1),
              (2, 2, 'audit log + access log: from\n203.0.113.22; sensor: same bytes')], 6.8)


def evidence():
    fig, ax = canvas(7.3, 4.4, 110, 66)
    for y, t, s, c in ((54, 'Audit log', 'who did what to which file', 'blue'),
                       (39, 'Database', 'user groups, file tags', 'blue'),
                       (20, 'Access log', 'address, bytes, request id', 'red'),
                       (5, 'Connection log', 'one record per connection', 'red')):
        box(ax, 1, y, 24, 10, t, s, c)
    box(ax, 33, 46, 19, 11, 'Connector', '11 attributes\nper request', 'grey')
    box(ax, 33, 12, 19, 11, 'Join the logs', 'one record per\nfile transfer', 'grey')
    box(ax, 60, 46, 19, 11, 'Decision tree', 'θ* = 0.416, trained\non Kaggle only', 'green')
    box(ax, 60, 12, 19, 11, 'Network detector', '5 rules + Isolation\nForest', 'green')
    box(ax, 87, 29, 21, 12, 'Compare per\nepisode', '', 'yellow')
    box(ax, 87, 4, 21, 11, 'True labels', 'used only here', 'white', dashed=True)
    arrow(ax, (25, 59), (33, 53.5)); arrow(ax, (25, 45), (33, 50))
    arrow(ax, (25, 25), (33, 19.5)); arrow(ax, (25, 10), (33, 15.5))
    arrow(ax, (25, 41), (39, 23)); label(ax, 35.5, 32.5, 'file, owner, tags', 6.8)
    arrow(ax, (52, 51.5), (60, 51.5)); arrow(ax, (52, 17.5), (60, 17.5))
    arrow(ax, (79, 51.5), (91, 41)); arrow(ax, (79, 17.5), (91, 29)); arrow(ax, (99, 15), (99, 29), dashed=True)
    save(fig, 'evidence')


# ------------------------------------------------------------------ flowcharts of the procedures
def node(ax, x, y, text, kind='step', color='blue', w=30, h=6.4, fs=7.4):
    """Flowchart symbol centred on (x, y): start (rounded), io (slanted), step (box), test (diamond)."""
    f, e = FILL[color]
    if kind == 'start':
        p = FancyBboxPatch((x - w / 2, y - h / 2), w, h, boxstyle=f'round,pad=0,rounding_size={h / 2}', fc=f, ec=e, lw=1, zorder=3)
    elif kind == 'step':
        p = Rectangle((x - w / 2, y - h / 2), w, h, fc=f, ec=e, lw=1, zorder=3)
    elif kind == 'io':
        p = Polygon([(x - w / 2 + 2, y + h / 2), (x + w / 2 + 2, y + h / 2), (x + w / 2 - 2, y - h / 2), (x - w / 2 - 2, y - h / 2)],
                    fc=f, ec=e, lw=1, zorder=3)
    else:
        p = Polygon([(x, y + h / 2), (x + w / 2, y), (x, y - h / 2), (x - w / 2, y)], fc=f, ec=e, lw=1, zorder=3)
    ax.add_patch(p)
    ax.text(x, y, text, ha='center', va='center', fontsize=fs, zorder=4, linespacing=1.2,
            weight='bold' if kind == 'start' else 'normal')


def path(ax, pts, text='', at=None):
    """Connector through the given points with an arrow at the end."""
    ax.plot(*zip(*pts[:-1]), color='#222222', lw=1, zorder=2)
    arrow(ax, pts[-2], pts[-1])
    if text:
        label(ax, *at, text, 7)


def solution():
    fig, ax = canvas(7.3, 5.3, 110, 80)
    for y, h, t, c in ((62, 17, '1. Training (offline, dataset only)', '#F7F9FC'), (1, 58, '2. Detection (cloud laboratory)', '#FBFBFB')):
        ax.add_patch(Rectangle((1, y), 108, h, fc=c, ec='#9A9A9A', ls='--', lw=.8, zorder=0))
        ax.text(2.5, y + h - 2.4, t, fontsize=8, weight='bold', va='center', color=NAVY)
    for i, (t, s, c) in enumerate((('Dataset', '49,500 events', 'grey'), ('Ceiling and split', 'test set locked', 'red'),
                                   ('Leakage-safe training', 'cross-validation only', 'blue'), ('Final tree + θ*', 'tested once', 'green'))):
        box(ax, 3 + i * 27, 64, 22, 9.5, t, s, c)
        if i: arrow(ax, (3 + i * 27 - 5, 68.7), (3 + i * 27, 68.7))
    rows = ((42, 'Cloud server', 'audit log', 'Connector', '11 attributes per action', 'Decision tree', 'what the user does'),
            (24, 'Network sensors', 'traffic and access logs', 'Join the logs', 'one record per transfer', 'Network detector', 'what leaves, and to whom'),
            (6, 'Computer sensors', 'file records', 'Follow the file', 'by its fingerprint', 'Computer detector', 'USB, renamed, zipped'))
    for y, a, b, c, d, e, f in rows:
        box(ax, 3, y, 21, 11, a, b, 'yellow'); box(ax, 30, y, 21, 11, c, d, 'grey'); box(ax, 57, y, 21, 11, e, f, 'green')
        arrow(ax, (24, y + 5.5), (30, y + 5.5)); arrow(ax, (51, y + 5.5), (57, y + 5.5))
    path(ax, [(95, 64), (95, 60.4), (67.5, 60.4), (67.5, 53)])
    box(ax, 86, 23, 21, 13, 'Combine', 'at least two of\nthree agree', 'blue')
    box(ax, 86, 5, 21, 11, 'Alert + reason', 'to the analyst', 'red')
    path(ax, [(78, 47.5), (96.5, 47.5), (96.5, 36)]); arrow(ax, (78, 29.5), (86, 29.5))
    path(ax, [(78, 11.5), (82, 11.5), (82, 26), (86, 26)]); arrow(ax, (96.5, 23), (96.5, 16))
    save(fig, 'solution')


def flow_ceiling():
    fig, ax = canvas(7.3, 4.7, 110, 71)
    L, R = 28, 82
    node(ax, L, 67, 'Start', 'start', 'grey', 18, 5)
    node(ax, L, 58.5, 'Labelled dataset, n events', 'io', 'grey', 36)
    node(ax, L, 49.5, 'Group the events by their exact\nattribute combination v', color='blue', w=40, h=7.4)
    node(ax, L, 39.5, 'Take the next combination v', color='blue', w=40)
    node(ax, L, 29.5, 'Count its events $n_v$ and its\nleakage events $m_v$', color='blue', w=40, h=7.4)
    node(ax, L, 18.5, 'Add the larger of $m_v$ and $n_v - m_v$\nto the correct decisions', color='blue', w=40, h=7.4)
    node(ax, L, 6.5, 'Both labels\npresent?', 'test', 'yellow', 30, 11)
    node(ax, R, 6.5, 'Add $n_v$ to the\nconflicting events', color='blue', w=30, h=7.4)
    node(ax, R, 21.5, 'More\ncombinations?', 'test', 'yellow', 30, 11)
    node(ax, R, 36, 'Ceiling Acc* = correct decisions / n\nShare c = conflicting events / n', color='green', w=42, h=7.4)
    node(ax, R, 47, 'Rank the combinations by\nleakage rate $m_v / n_v$', color='green', w=42, h=7.4)
    node(ax, R, 57.5, 'Acc*, c and best possible PR curve', 'io', 'grey', 42)
    node(ax, R, 67, 'End', 'start', 'grey', 18, 5)
    for a, b in ((64.5, 61.7), (55.3, 53.2), (45.8, 42.7), (36.3, 33.2), (25.8, 22.2), (14.8, 12)):
        arrow(ax, (L, a), (L, b))
    arrow(ax, (43, 6.5), (67, 6.5)); label(ax, 52, 6.5, 'Yes')
    path(ax, [(L + 7.5, 9.2), (L + 24, 9.2), (L + 24, 21.5), (67, 21.5)], 'No', (L + 24, 15.5))
    arrow(ax, (R, 10.2), (R, 16))
    path(ax, [(R + 15, 21.5), (107.5, 21.5), (107.5, 36), (R + 21, 36)], 'No', (107, 28.5))
    path(ax, [(R, 27), (R, 29.5), (56, 29.5), (56, 39.5), (48, 39.5)], 'Yes', (68, 29.5))
    arrow(ax, (R, 39.7), (R, 43.3)); arrow(ax, (R, 50.7), (R, 54.3)); arrow(ax, (R, 60.7), (R, 64.5))
    save(fig, 'flow_ceiling')


def flow_connector():
    fig, ax = canvas(7.3, 4.9, 110, 74)
    L, R = 30, 82
    node(ax, L, 70, 'Start', 'start', 'grey', 18, 5)
    node(ax, L, 61, 'Read new lines of the audit log', 'io', 'yellow', 40)
    node(ax, L, 51.5, 'Collect the lines with the same request id', color='yellow', w=44)
    node(ax, L, 40, 'Two seconds without\na new line?', 'test', 'yellow', 38, 12)
    node(ax, L, 26, 'Action of an\nemployee?', 'test', 'yellow', 32, 11)
    node(ax, L, 11, 'Leave it to the network detector', color='grey', w=40)
    node(ax, R, 61, 'Keep the most important action:\nshare, delete, move, write, read', color='blue', w=44, h=7.6)
    node(ax, R, 50.5, 'Read the login method from the login\nlines of the session', color='blue', w=44, h=7.6)
    node(ax, R, 40, 'Look up the role of the user and the\ntags of the file in the database', color='blue', w=44, h=7.6)
    node(ax, R, 29.5, 'Set destination, sensitivity and hour', color='blue', w=44)
    node(ax, R, 20, 'Event with eleven attributes', 'io', 'green', 40)
    node(ax, R, 10, 'Online scoring (separate flowchart)', 'start', 'green', 44, 6)
    arrow(ax, (L, 67.5), (L, 64.2)); arrow(ax, (L, 57.8), (L, 54.7)); arrow(ax, (L, 48.3), (L, 46))
    arrow(ax, (L, 34), (L, 31.5)); label(ax, L + 4, 33, 'Yes')
    path(ax, [(L - 19, 40), (3.5, 40), (3.5, 61), (L - 21.5, 61)], 'No', (3.5, 50))
    arrow(ax, (L, 20.5), (L, 14.2)); label(ax, L, 17.6, 'No')
    path(ax, [(L + 16, 26), (55.5, 26), (55.5, 61), (60, 61)], 'Yes', (55.5, 40))
    for a, b in ((57.2, 54.3), (46.7, 43.8), (36.2, 32.7), (26.3, 23.2), (16.8, 13)):
        arrow(ax, (R, a), (R, b))
    save(fig, 'flow_connector')


def flow_network():
    fig, ax = canvas(7.3, 5.2, 110, 78)
    A, B, C = 20, 62, 95
    ax.add_patch(Rectangle((1.5, 9), 37, 67, fc='#F4F8FE', ec='#6C8EBF', ls='--', lw=.8, zorder=0))
    ax.text(A, 73.3, 'Fitting (before the test)', ha='center', va='center', fontsize=7.8, weight='bold', color=NAVY)
    node(ax, A, 65, 'Separate run without leaks', 'io', 'grey', 29)
    node(ax, A, 53, 'Store the known addresses', color='blue', w=32)
    node(ax, A, 41, 'Store the normal hourly\nvolume of each owner', color='blue', w=32, h=8)
    node(ax, A, 28.5, 'Fit the Isolation Forest on\nthe normal transfers', color='blue', w=32, h=8)
    node(ax, A, 15.5, 'Set the cut-off: rarer than\n99% of normal transfers', color='blue', w=32, h=8)
    for a, b in ((61.8, 56.2), (49.8, 45), (37, 32.5), (24.5, 19.5)): arrow(ax, (A, a), (A, b))
    node(ax, B, 74, 'Start', 'start', 'grey', 18, 5)
    node(ax, B, 65, 'Next file transfer or web upload', 'io', 'yellow', 36)
    node(ax, B, 55, 'Look up file, owner and tags', color='yellow', w=36)
    node(ax, B, 45, 'Calculate size, receiver, time and\nvolume of the last hour', color='yellow', w=40, h=7.6)
    node(ax, B, 32.5, 'Does a rule\nR1 to R6 fire?', 'test', 'yellow', 32, 11)
    node(ax, B, 18, 'Rarer than the\ncut-off?', 'test', 'yellow', 32, 11)
    node(ax, B, 4.5, 'No alert', color='green', w=26, h=5.4)
    node(ax, C, 25.2, 'Alert with the\nrules that fired', color='red', w=24, h=8)
    for a, b in ((71.5, 68.2), (61.8, 58.2), (51.8, 48.8), (41.2, 38), (27, 23.5), (12.5, 7.2)): arrow(ax, (B, a), (B, b))
    label(ax, B, 25.4, 'No'); label(ax, B, 10, 'No')
    path(ax, [(B + 16, 32.5), (C, 32.5), (C, 29.2)], 'Yes', (84.5, 32.5))
    path(ax, [(B + 16, 18), (C, 18), (C, 21.2)], 'Yes', (84.5, 18))
    path(ax, [(C + 12, 25.2), (108.5, 25.2), (108.5, 65), (B + 20, 65)], 'next', (95, 65))
    path(ax, [(B + 13, 4.5), (108.5, 4.5), (108.5, 25.2)])
    path(ax, [(A + 16, 15.5), (42, 15.5), (42, 18), (B - 16, 18)])
    path(ax, [(A + 16, 41), (42, 41), (42, 32.5), (B - 16, 32.5)])
    save(fig, 'flow_network')


def flow_computers():
    fig, ax = canvas(7.3, 5.4, 110, 81)
    L, R = 29, 84
    node(ax, L, 77.5, 'Start', 'start', 'grey', 18, 5)
    node(ax, L, 68.5, 'Next file record of a computer sensor', 'io', 'yellow', 42)
    node(ax, L, 55, 'New download of a\nconfidential cloud file?', 'test', 'yellow', 42, 13)
    node(ax, R, 55, 'Remember its fingerprint\nand its name', color='blue', w=36, h=8)
    node(ax, L, 38, 'Known fingerprint, directly\nor inside a zip file?', 'test', 'yellow', 46, 13)
    node(ax, L, 22.5, 'Check rules H1 to H3:\nUSB drive, other name, zip file', color='blue', w=40, h=8)
    node(ax, L, 8, 'Does a rule fire?', 'test', 'yellow', 36, 10)
    node(ax, R, 8, 'Alert with computer, file and rule', color='red', w=38, h=7)
    node(ax, R, 38, 'No alert', color='green', w=24)
    arrow(ax, (L, 75), (L, 71.7)); arrow(ax, (L, 65.3), (L, 61.5)); arrow(ax, (L, 48.5), (L, 44.5)); label(ax, L, 46.7, 'No')
    arrow(ax, (L + 21, 55), (R - 18, 55)); label(ax, 58, 55, 'Yes')
    path(ax, [(R, 51), (R, 46.7), (L + 14, 46.7), (L + 14, 40.9)])
    arrow(ax, (L, 31.5), (L, 26.5)); label(ax, L, 29.2, 'Yes'); arrow(ax, (L, 18.5), (L, 13))
    arrow(ax, (L + 23, 38), (R - 12, 38)); label(ax, 61, 38, 'No')
    arrow(ax, (L + 18, 8), (R - 19, 8)); label(ax, 56, 8, 'Yes')
    path(ax, [(L + 9, 10.5), (61, 10.5), (61, 30), (R, 30), (R, 34.8)], 'No', (61, 21))
    path(ax, [(R + 12, 38), (107, 38), (107, 68.5), (L + 23, 68.5)], 'next record', (92, 68.5))
    path(ax, [(R + 19, 8), (107, 8), (107, 38)])
    save(fig, 'flow_computers')


# ------------------------------------------------------------------ charts
def evasion():
    ev = pd.read_csv(METRICS / 'evasion.csv')
    names = {'change Through_MFA': 'MFA flag', 'change Through_pin': 'PIN flag', 'change Through_pwd': 'Password flag',
             'change File Operation': 'File operation', 'change External Destination': 'Destination (either value)',
             'change hour': 'Hour of day', 'scenario: send to an internal destination': 'Scenario: internal destination',
             'scenario: act in working hours (09-17)': 'Scenario: working hours',
             'scenario: working hours + internal destination': 'Scenario: working hours + internal'}
    ev = ev[ev.attack.isin(names)].set_index('attack').loc[list(names)][::-1]
    fig, ax = plt.subplots(figsize=(7.2, 3.3), layout='constrained')
    v, base = ev['recall after'], ev['recall before'].iloc[0]
    ax.barh([names[a] for a in ev.index], v, color=[NAVY if x < .3 else LIGHT for x in v], height=.68)
    for i, x in enumerate(v):
        ax.text(x - .012, i, f'{x:.3f}', va='center', ha='right', fontsize=8, color='white' if x < .3 else 'black')
    ax.axvline(base, color=ORANGE, ls='--', lw=1.1)
    ax.text(base + .008, 0, f'no change:\n{base:.3f}', color=ORANGE, fontsize=8, va='center')
    ax.set_xlim(0, 1)
    ax.set_xlabel('Recall on the 3,079 leakage events of the test set')
    save(fig, 'evasion')


def latency():
    r = pd.read_json(ROOT / 'reports/service/replay_log.jsonl', lines=True).e2e_latency_ms
    fig, ax = plt.subplots(figsize=(7.2, 2.6), layout='constrained')
    ax.hist(r.clip(upper=15), bins=60, color=LIGHT)
    top = ax.get_ylim()[1] * 1.12
    ax.set_ylim(0, top)
    for q, t, c in ((r.median(), 'median', NAVY), (r.quantile(.95), '95th percentile', ORANGE)):
        ax.axvline(q, color=c, ls='--', lw=1.1)
        ax.text(q + .12, top * .94, f'{t} {q:.1f} ms', color=c, fontsize=8)
    ax.set_xlabel('End-to-end time per event in ms (values above 15 are shown at 15)')
    ax.set_ylabel('Events')
    save(fig, 'latency')


KINDS = {'leak-night-bulk': 'Leak: two files at night, public links', 'leak-night-link': 'Leak: public link at night',
         'leak-office-link': 'Leak: public link in office hours', 'leak-internal-stage': 'Leak: share with an accomplice',
         'read-confidential': 'Normal: read a confidential file', 'share-confidential': 'Normal: share confidential internally',
         'rename-doc': 'Normal: rename a file', 'share-doc': 'Normal: share an ordinary file',
         'link-public-doc': 'Normal: public link, ordinary file', 'read-doc': 'Normal: read an ordinary file',
         'edit-doc': 'Normal: edit a file', 'new-doc': 'Normal: upload a file', 'temp-file': 'Normal: upload and delete'}


def day1():
    d = pd.read_csv(ROOT / 'reports/cloud/day1/by_kind.csv').set_index('kind').loc[list(KINDS)][::-1]
    fig, ax = plt.subplots(figsize=(7.2, 3.9), layout='constrained')
    ax.barh([KINDS[k] for k in d.index], d.alerted / d.actions, color=[NAVY if l else ORANGE for l in d.label], height=.68)
    for i, (a, n) in enumerate(zip(d.alerted, d.actions)):
        ax.text(a / n + .01, i, f'{a}/{n}', va='center', fontsize=8)
    ax.set_xlim(0, 1.1); ax.set_xticks([0, .25, .5, .75, 1])
    ax.xaxis.set_major_formatter(PercentFormatter(1))
    ax.set_xlabel('Share of actions that raised an alert')
    save(fig, 'day1')


def network():
    fig, axes = plt.subplots(1, 2, figsize=(7.2, 2.9), layout='constrained', sharey=True)
    keys = [('tree', 'Tree\nalone'), ('network', 'Network\nalone'), ('combined', 'Either\nalerts'), ('both agree', 'Both\nagree')]
    for ax, run, t in zip(axes, ('net-eval', 'short-eval'), ('Quick test (100 episodes)', 'Live test (60 episodes)')):
        s = json.loads((ROOT / f'reports/cloud/{run}/network_summary.json').read_text())
        for j, (col, c, lab) in enumerate((('leak episodes caught', NAVY, 'leaks caught'),
                                           ('normal episodes alerted', ORANGE, 'normal episodes alerted'))):
            for i, (k, _) in enumerate(keys):
                a, n = map(int, s[k][col].split('/'))
                x = i + (j - .5) * .38
                ax.bar(x, a / n, .36, color=c, label=lab if i == 0 else None)
                ax.text(x, a / n + .015, f'{a}/{n}', ha='center', fontsize=7)
        ax.set_xticks(range(4), [n for _, n in keys])
        ax.set_title(t, fontsize=9, weight='bold')
        ax.set_ylim(0, 1.1); ax.set_yticks([0, .25, .5, .75, 1])
        ax.yaxis.set_major_formatter(PercentFormatter(1))
    h, l = axes[0].get_legend_handles_labels()
    fig.legend(h, l, loc='outside lower center', ncols=2, frameon=False, fontsize=8)
    save(fig, 'network')


def hosts():
    """The part added for the employee computers (cloud/docker-compose.hosts.yml)."""
    fig, ax = canvas(7.3, 4.3, 110, 64.5)
    ax.add_patch(Rectangle((1, 21), 58, 41.5, fc='#EEF4FC', ec='#6C8EBF', lw=.8, zorder=0))
    ax.text(2.2, 60, 'office network 10.10.0.0/24', fontsize=7.8, weight='bold', color=NAVY, va='center')
    ax.add_patch(Rectangle((76, 21), 33, 41.5, fc='#FDF3F2', ec='#B85450', lw=.8, zorder=0))
    ax.text(77.2, 60, '“internet” 203.0.113.0/24', fontsize=7.8, weight='bold', color='#8A2E2A', va='center')
    box(ax, 4, 36.5, 30, 20.5, '', '', 'blue')
    ax.text(19, 54.4, 'Employee computer 1', ha='center', va='center', weight='bold', fontsize=8, zorder=5)
    label(ax, 19, 51.3, '10.10.0.101', bg=FILL['blue'][0])
    for x, n, sub, c in ((5.2, 'Work', 'folders', 'white'), (14.7, 'USB', 'folder', 'white'), (24.2, 'Sensor', 'files', 'yellow')):
        box(ax, x, 38.3, 8.6, 9.6, n, sub, c, fs=7.2)
    box(ax, 4, 29.5, 30, 5.6, 'Employee computer 2', '10.10.0.102', 'blue', fs=7.2)
    box(ax, 4, 22.5, 30, 5.6, 'Employee computers 3 to 10', '10.10.0.103 to .110', 'blue', fs=7.2)
    for y in (50.5, 32.3, 25.3):
        ax.plot([34, 39], [y, y], color='#222222', lw=1, zorder=2)
        ax.plot([4, 2.4], [y - (7.4 if y > 50 else 0)] * 2, color='#222222', lw=1, ls='--', zorder=2)
    ax.plot([39, 39], [25.3, 50.5], color='#222222', lw=1, zorder=2)
    ax.plot([2.4, 2.4], [43.1, 8], color='#222222', lw=1, ls='--', zorder=2)
    box(ax, 60, 45, 15, 11, 'Nextcloud', 'cloud server', 'green')
    box(ax, 60, 26, 15, 11, 'web-proxy', '10.10.0.20\nnginx', 'blue')
    arrow(ax, (39, 50.5), (60, 50.5), both=True); label(ax, 49.5, 52.8, 'download, upload', 6.8, '#EEF4FC')
    arrow(ax, (39, 31.5), (60, 31.5)); label(ax, 49.5, 33.8, 'web upload', 6.8, '#EEF4FC')
    box(ax, 87, 40, 20, 10, 'Partner portal', '.41, approved', 'red', fs=7.6)
    box(ax, 87, 25, 20, 10, 'File-sharing site', '.42, not approved', 'red', fs=7.6)
    arrow(ax, (75, 34), (87, 43)); arrow(ax, (75, 30), (87, 30))
    box(ax, 6, 3, 26.3, 10, 'Computer detector', 'rules H1 to H3', 'green', fs=7.6)
    box(ax, 54, 3, 27, 10, 'Network detector', 'R1 to R5, forest, new rule R6', 'green', fs=7.6)
    arrow(ax, (2.4, 8), (6, 8), dashed=True); label(ax, 9, 17.6, 'file records', 6.8)
    arrow(ax, (67.5, 26), (67.5, 13), dashed=True); label(ax, 67.5, 17.6, 'web log', 6.8)
    save(fig, 'hosts')


def three_detectors(run, name):
    m = pd.read_csv(ROOT / f'reports/cloud/{run}/host_metrics.csv', index_col=0)
    keys = [('server', 'Server\n(tree)'), ('network', 'Network'), ('computers', 'Computers'),
            ('server and network', 'Server and\nnetwork'), ('at least two of three', 'At least two\nof three')]
    fig, ax = plt.subplots(figsize=(7.2, 2.9), layout='constrained')
    for j, (hit, miss, c, lab) in enumerate((('TP', 'FN', NAVY, 'leaks caught'),
                                             ('FP', 'TN', ORANGE, 'normal episodes alerted'))):
        for i, (k, _) in enumerate(keys):
            a, n = int(m.loc[k, hit]), int(m.loc[k, hit] + m.loc[k, miss])
            x = i + (j - .5) * .38
            ax.bar(x, a / n, .36, color=c, label=lab if i == 0 else None)
            ax.text(x, a / n + .015, f'{a}/{n}', ha='center', fontsize=7.5)
    ax.set_xticks(range(len(keys)), [n for _, n in keys])
    ax.set_ylim(0, 1.1); ax.set_yticks([0, .25, .5, .75, 1])
    ax.yaxis.set_major_formatter(PercentFormatter(1))
    h, l = ax.get_legend_handles_labels()
    fig.legend(h, l, loc='outside lower center', ncols=2, frameon=False, fontsize=8)
    save(fig, name)


def pilot():
    three_detectors('host-eval', 'pilot')


def longtest():
    three_detectors('long-eval', 'longtest')


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    for f in (topology, flow_office, flow_outside, evidence, evasion, latency, day1, network, hosts, pilot, longtest,
              solution, flow_ceiling, flow_connector, flow_network, flow_computers):
        f()
    print('wrote', OUT)


if __name__ == '__main__':
    main()
