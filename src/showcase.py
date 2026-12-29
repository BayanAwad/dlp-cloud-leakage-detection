"""Figures for the prototype API, the evasion test and the cloud test.

    python -m src.showcase

Reads results already on disk (no retraining) and writes PNGs to
reports/figures/showcase/:
    reports/service/replay_log.jsonl   (python -m service.replay)
    reports/metrics/evasion.csv        (python -m src.train)
    cloud/runs/<run>/labels.jsonl, events.jsonl   (the 24-hour cloud run)
"""
import argparse

import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

from .data import FIGURES, METRICS, ROOT

OUT = FIGURES / 'showcase'
GREY, DARK, ACCENT, INK, QUIET = '#C4C4BC', '#8E8E86', '#2F6FDE', '#1F1F1F', '#6B6B6B'
KAGGLE = {'recall': 0.8272, 'precision': 0.5065}           # final tree, locked Kaggle test set


def style(ax, title, subtitle=None):
    ax.set_title(title, loc='left', fontsize=13, fontweight='bold', color=INK, pad=22 if subtitle else 10)
    if subtitle:
        ax.text(0, 1.02, subtitle, transform=ax.transAxes, fontsize=9.5, color=QUIET)
    for s in ('top', 'right'):
        ax.spines[s].set_visible(False)
    ax.spines['left'].set_color(GREY); ax.spines['bottom'].set_color(GREY)
    ax.tick_params(colors=QUIET, labelsize=9)


def save(fig, name):
    fig.tight_layout()
    fig.savefig(OUT / name, dpi=160, bbox_inches='tight', facecolor='white')
    plt.close(fig)
    return name


def api_figures(made):
    log = pd.read_json(ROOT / 'reports' / 'service' / 'replay_log.jsonl', lines=True)
    lat = log.e2e_latency_ms
    p50, p95 = lat.median(), lat.quantile(0.95)
    fig, ax = plt.subplots(figsize=(8, 3.6))
    ax.hist(lat.clip(upper=20), bins=60, color=GREY)
    for v, name, c in [(p50, 'median', ACCENT), (p95, '95th percentile', DARK)]:
        ax.axvline(v, color=c, lw=1.5, ls='--')
        ax.text(v + 0.2, ax.get_ylim()[1] * 0.9, f'{name}\n{v:.1f} ms', color=c, fontsize=9, va='top')
    ax.set_xlabel('end-to-end time per event (ms; values over 20 shown at 20)', color=QUIET, fontsize=9)
    ax.set_ylabel('events', color=QUIET, fontsize=9)
    style(ax, f'The API scores an event in {p50:.1f} ms (median)',
          f'{len(log):,} held-out test events replayed as JSON through POST /score')
    made.append(save(fig, 'api_latency.png'))

    counts = log.groupby('label').true_label.agg(['size', 'sum']).reindex(['leakage', 'normal', 'review'])
    fig, ax = plt.subplots(figsize=(8, 3.2))
    y = np.arange(len(counts))
    ax.barh(y, counts['size'], color=GREY, label='true normal')
    ax.barh(y, counts['sum'], color=[ACCENT, DARK, DARK], label='true leak')
    for i, (n, k) in enumerate(zip(counts['size'], counts['sum'])):
        ax.text(n + 60, i, f'{n:,}  ({k / n:.0%} true leaks)', va='center', fontsize=9, color=INK)
    ax.set_yticks(y, ['leakage alert', 'normal', 'review (incomplete)'])
    ax.invert_yaxis(); ax.set_xlim(0, counts['size'].max() * 1.35)
    ax.set_xlabel('events', color=QUIET, fontsize=9)
    scored = log[log.label != 'review']
    rec = ((scored.label == 'leakage') & (scored.true_label == 1)).sum() / (scored.true_label == 1).sum()
    style(ax, f'Alerts catch {rec:.0%} of leaks; 1 alert in 2 is a real leak',
          'API decisions on the replayed test events; darker part = events that really were leaks')
    made.append(save(fig, 'api_decisions.png'))


def evasion_figure(made):
    ev = pd.read_csv(METRICS / 'evasion.csv')
    names = {'change Through_pwd': 'Login: password', 'change Through_pin': 'Login: PIN',
             'change Through_MFA': 'Login: MFA', 'change File Operation': 'File operation',
             'change hour': 'Hour of day', 'change External Destination': 'Destination (either value)',
             'best single change (login, operation, hour)': 'Best single: login, operation or hour',
             'best single change (any, incl. destination)': 'Best single: any, incl. destination',
             'scenario: act in working hours (09-17)': 'Scenario: working hours',
             'scenario: send to an internal destination': 'Scenario: internal destination',
             'scenario: working hours + internal destination': 'Scenario: working hours + internal'}
    ev = ev[ev.attack.isin(names)].assign(name=lambda d: d.attack.map(names))
    base = float(ev['recall before'].iloc[0])
    fig, ax = plt.subplots(figsize=(8, 5))
    y = np.arange(len(ev))
    worst = ev['recall after'].idxmin()
    ax.barh(y, ev['recall after'], color=[ACCENT if i == worst else GREY for i in ev.index])
    ax.axvline(base, color=DARK, ls='--', lw=1.2)
    ax.text(base + 0.01, len(ev) - 0.55, f'no attack: {base:.2f}', ha='left', fontsize=9, color=QUIET)
    for i, v in enumerate(ev['recall after']):
        ax.text(v + 0.01, i, f'{v:.2f}', va='center', fontsize=9, color=INK)
    ax.set_yticks(y, ev.name); ax.invert_yaxis(); ax.set_xlim(0, 1)
    ax.set_xlabel('recall on the 3,079 true-leak test events', color=QUIET, fontsize=9)
    style(ax, f'Working hours + internal destination cut recall from {base:.2f} to {ev["recall after"].min():.2f}',
          'Evasion test: true-leak events re-scored after attacker-controlled changes (final tree, threshold 0.416)')
    made.append(save(fig, 'evasion_recall.png'))


def cloud_figures(made, run):
    d = ROOT / 'cloud' / 'runs' / run
    L = pd.read_json(d / 'labels.jsonl', lines=True)
    E = pd.read_json(d / 'events.jsonl', lines=True)
    L = L[L.kind != 'setup']
    df = L.merge(E, left_on='req_id', right_on='event_id', suffixes=('', '_ev'))
    df['alert'] = df.label_ev == 'leakage'
    leak = df.label == 1
    tp = (df.alert & leak).sum()
    cloud = {'recall': tp / leak.sum(), 'precision': tp / df.alert.sum()}

    fig, ax = plt.subplots(figsize=(6.5, 3.6))
    x = np.arange(2); w = 0.36
    for k, (label, vals, c) in enumerate([('Kaggle test set (9,900 events)', KAGGLE, GREY),
                                          (f'Cloud run {run} ({len(df)} actions)', cloud, ACCENT)]):
        bars = ax.bar(x + (k - 0.5) * w, [vals['recall'], vals['precision']], w, color=c, label=label)
        for b in bars:
            ax.text(b.get_x() + b.get_width() / 2, b.get_height() + 0.02, f'{b.get_height():.2f}',
                    ha='center', fontsize=9, color=INK)
    ax.set_xticks(x, ['recall', 'precision']); ax.set_ylim(0, 1.1)
    ax.legend(frameon=False, fontsize=9, loc='upper right')
    style(ax, 'The model also works on real cloud logs',
          'Same final tree and threshold; cloud leaks were scripted by us, so its numbers are optimistic')
    made.append(save(fig, 'cloud_vs_kaggle.png'))

    nice = {'leak-night-bulk': 'Leak: night, several files + link', 'leak-night-link': 'Leak: night public link',
            'leak-office-link': 'Leak: office-hours public link', 'leak-internal-stage': 'Leak: share with accomplice',
            'read-confidential': 'Normal: read confidential file', 'share-confidential': 'Normal: share confidential internally',
            'rename-doc': 'Normal: rename a file', 'share-doc': 'Normal: share an ordinary file',
            'link-public-doc': 'Normal: public link, ordinary file', 'read-doc': 'Normal: read an ordinary file',
            'edit-doc': 'Normal: edit a file', 'new-doc': 'Normal: upload a new file',
            'temp-file': 'Normal: upload + delete scratch file'}
    by = df.groupby(['kind', 'label']).alert.mean().reset_index()
    by['name'] = by.kind.map(nice)
    by = pd.concat([by[by.label == 1].sort_values('alert', ascending=False),
                    by[by.label == 0].sort_values('alert', ascending=False)])
    fig, ax = plt.subplots(figsize=(8, 5.2))
    y = np.arange(len(by))
    colors = [DARK if l == 1 else (ACCENT if k in ('read-confidential', 'share-confidential') else GREY)
              for k, l in zip(by.kind, by.label)]
    ax.barh(y, by.alert, color=colors)
    for i, v in enumerate(by.alert):
        ax.text(v + 0.01, i, f'{v:.0%}', va='center', fontsize=9, color=INK)
    ax.set_yticks(y, by.name); ax.invert_yaxis(); ax.set_xlim(0, 1.1)
    ax.set_xlabel('share of actions that raised an alert', color=QUIET, fontsize=9)
    style(ax, 'False alarms come from confidential files, not from ordinary work',
          'Cloud run: dark = planned leaks, blue = normal work that still alerted, grey = other normal work')
    made.append(save(fig, 'cloud_alerts_by_activity.png'))

    sh = df[df.action.str.startswith('share') & leak].copy()
    sh['when'] = np.where(sh.hour.between(9, 17), 'office hours', 'night')
    g = sh.groupby(['external_destination', 'when']).alert.agg(['mean', 'size'])
    fig, ax = plt.subplots(figsize=(7, 3.6))
    order = [('external', 'night'), ('external', 'office hours'), ('internal', 'night'), ('internal', 'office hours')]
    vals = [g.loc[o, 'mean'] if o in g.index else 0 for o in order]
    ns = [int(g.loc[o, 'size']) if o in g.index else 0 for o in order]
    bars = ax.bar(range(4), vals, color=[GREY, GREY, GREY, ACCENT])
    for b, v, n in zip(bars, vals, ns):
        ax.text(b.get_x() + b.get_width() / 2, v + 0.02, f'{v:.0%}\n(n={n})', ha='center', fontsize=9, color=INK)
    ax.set_xticks(range(4), ['public link\nnight', 'public link\noffice hours', 'internal share\nnight',
                             'internal share\noffice hours'])
    ax.set_ylim(0, 1.2); ax.set_ylabel('leak shares caught', color=QUIET, fontsize=9)
    style(ax, 'Internal staging in office hours is the blind spot',
          'Cloud run: the sharing step of each planned leak, by destination and time of day')
    made.append(save(fig, 'cloud_hour_destination.png'))

    lag = E.lag_s
    fig, ax = plt.subplots(figsize=(8, 3.2))
    ax.hist(lag, bins=40, color=GREY)
    ax.axvline(lag.median(), color=ACCENT, ls='--', lw=1.5)
    ax.text(lag.median() + 0.3, ax.get_ylim()[1] * 0.9, f'median {lag.median():.1f} s', color=ACCENT, fontsize=9, va='top')
    ax.set_xlabel('seconds from the audit-log line to the scored event', color=QUIET, fontsize=9)
    ax.set_ylabel('events', color=QUIET, fontsize=9)
    style(ax, f'Cloud events were scored {lag.median():.1f} s after they happened (median)',
          f'Live connector, 24-hour run; includes its 2 s wait for each request to finish; '
          f'95th percentile {lag.quantile(0.95):.0f} s')
    made.append(save(fig, 'cloud_lag.png'))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--run', default='day1')
    args = ap.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    made = []
    api_figures(made)
    evasion_figure(made)
    cloud_figures(made, args.run)
    print('wrote', ', '.join(made), '->', OUT)


if __name__ == '__main__':
    main()
