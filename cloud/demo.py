"""Presentation demo: how the model turns a raw cloud log into a leak alert.

    .venv\\Scripts\\python cloud\\demo.py             # three real cases, press Enter between steps
    .venv\\Scripts\\python cloud\\demo.py --no-pause  # print everything at once
    .venv\\Scripts\\python cloud\\demo.py <reqId>     # any other request from the run

Runs offline (no Docker needed): the same Connector and Scorer code as the live
24-hour run, on real lines from cloud/logs/audit.log. File tags and user groups,
which the live connector reads from the Nextcloud database, come from the run's
saved snapshot. The true label is shown last, only to check the answer.
"""
import json
from datetime import datetime
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE))

from connector import Connector, read_entries  # noqa: E402
from src.score import Scorer  # noqa: E402

RUN = HERE / 'runs' / 'day1'
LOG = HERE / 'logs' / 'audit.log'
CASES = [('Case 1 - a leak: a manager shares a confidential file by public link at night', 'cAI0ABKIT3SFwZIeEoSu'),
         ('Case 2 - normal work: an employee opens an ordinary file at midday', 'Mj9zOLtAmJxRdJB5M7Lh'),
         ('Case 3 - a leak the model misses: a confidential file shared with a colleague at noon', None)]
NAMES = {'authority': 'Role', 'through_pwd': 'Logged in with password', 'through_pin': 'Logged in with PIN',
         'through_mfa': 'Logged in with MFA', 'operation': 'Operation', 'data_modification': 'Changed the data',
         'confidential_data_access': 'Confidential file', 'confidential_file_transfer': 'Confidential file sent',
         'external_destination': 'Destination', 'data_sensitivity': 'Sensitivity', 'hour': 'Hour'}

os.system('')                                   # turns on colours in the Windows console
BOLD, DIM, RED, GREEN, CYAN, END = '\033[1m', '\033[2m', '\033[91m', '\033[92m', '\033[96m', '\033[0m'
PAUSE = '--no-pause' not in sys.argv


def wait():
    if PAUSE:
        input(f'{DIM}   [Enter]{END}')


class SnapshotLookup:
    """Tags and groups as the Nextcloud database held them during the run."""

    def __init__(self, events):
        self.file_tags, self.user_groups = {}, {}
        for e in events:
            tags = (['confidential'] if e['confidential_data_access'] else []) + [f'sensitivity-{e["data_sensitivity"]}']
            self.file_tags[e['_file_id']] = tags
            self.user_groups[e['_user']] = [e['authority'].replace(' ', '-')]

    def tags(self, file_id):
        return self.file_tags.get(file_id, [])

    def groups(self, user):
        return self.user_groups.get(user, [])


def load(path):
    with open(path, encoding='utf-8') as f:
        return [json.loads(l) for l in f if l.strip()]


def yes_no(k, v):
    return ('yes' if v else 'no') if isinstance(v, int) and k != 'hour' else f'{v}:00' if k == 'hour' else v


def show(title, req_id, lines_by_req, conn, scorer, labels):
    print(f'\n{BOLD}{CYAN}{"=" * 78}\n {title}\n{"=" * 78}{END}')

    entries = lines_by_req[req_id]
    print(f'\n{BOLD}STEP 1  What the cloud wrote in its log{END}  {DIM}(cloud/logs/audit.log){END}')
    for e in entries:
        when = datetime.fromisoformat(e['time']).astimezone()
        msg = e['message'].replace(' with permissions', '\n' + ' ' * 13 + 'with permissions')
        print(f'   {DIM}{when:%H:%M:%S}{END}  {msg}')
    wait()

    ev = conn.event(req_id, entries)
    print(f'\n{BOLD}STEP 2  What the connector turns it into{END}  {DIM}(the 11 facts the model reads){END}')
    for k, name in NAMES.items():
        print(f'   {name:<26} {yes_no(k, ev[k])}')
    wait()

    out = scorer.score(ev)
    leak = out['label'] == 'leakage'
    colour = RED if leak else GREEN
    print(f'\n{BOLD}STEP 3  What the model decides{END}  {DIM}(alert if the risk is {scorer.theta:.2f} or more){END}')
    print(f'   Risk score   {BOLD}{out["risk_score"]:.2f}{END}')
    print(f'   Decision     {BOLD}{colour}{"LEAK ALERT" if leak else "normal, no alert"}{END}')
    if out['rule']:
        print('   Why          IF ' + out['rule'].replace(' AND ', '\n                AND '))
    wait()

    truth = labels[req_id]['label'] == 1
    right = truth == leak
    print(f'\n{BOLD}STEP 4  Was it right?{END}  {DIM}(the true answer, hidden from the model){END}')
    print(f'   Really a leak? {"yes" if truth else "no"}   ->   '
          f'{BOLD}{GREEN + "correct" if right else RED + "missed"}{END}')
    wait()


def main():
    args = [a for a in sys.argv[1:] if not a.startswith('--')]
    labels = {l['req_id']: l for l in load(RUN / 'labels.jsonl')}
    events = load(RUN / 'events.jsonl')
    missed = next(e['event_id'] for e in events
                  if e['event_id'] in labels and labels[e['event_id']]['kind'] == 'leak-internal-stage'
                  and e['_action'].startswith('share') and e['label'] == 'normal' and 9 <= e['hour'] <= 17)
    cases = [(t, r or missed) for t, r in CASES] if not args else [(f'Request {args[0]}', args[0])]

    # replay the log in order so the connector learns how each client logged in, as it does live
    lines_by_req, order = {}, []
    with open(LOG, encoding='utf-8') as f:
        for e in read_entries(f):
            if e['reqId'] not in lines_by_req:
                order.append(e['reqId'])
            lines_by_req.setdefault(e['reqId'], []).append(e)
    conn = Connector(SnapshotLookup(events))
    scorer = Scorer()
    first = min(order.index(r) for _, r in cases)
    for req_id in order[:first]:
        conn.event(req_id, lines_by_req[req_id])

    print(f'{BOLD}Data leakage detection - live demo on the real 24-hour cloud run{END}')
    print(f'{DIM}Same code and model as the live run: log -> connector -> decision tree -> alert{END}')
    for title, req_id in cases:
        show(title, req_id, lines_by_req, conn, scorer, labels)

    if not args:
        print(f'\n{BOLD}Over the whole 24-hour run:{END} 72 of 74 planned leaks raised an alert (97%), '
              f'8 in 10 alerts were real leaks;\nthe weak spot is Case 3: confidential files shared '
              f'inside the company during office hours.\n')


if __name__ == '__main__':
    main()
