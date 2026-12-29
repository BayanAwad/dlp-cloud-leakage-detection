"""Presentation demo: the network view - where a file went, how much was taken, and the two detectors together.

    .venv\\Scripts\\python cloud\\netdemo.py             # three real cases, press Enter between steps
    .venv\\Scripts\\python cloud\\netdemo.py --no-pause  # print everything at once

Runs offline (no Docker needed) on the short live run of 28 Nov 2026 (short-eval):
the real web access log, the real Zeek flow records, the tree's saved decisions
(events.jsonl) and the network detector's saved decisions (network_transfers.csv).
The true label is shown last, only to check the answer.
"""
import json
import os
import sys
from datetime import datetime
from pathlib import Path

import pandas as pd

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
from flows import ACCESS_LOG, KNOWN_PEERS  # noqa: E402
from zeekflows import ZEEK_DIR  # noqa: E402

RUN = 'short-eval'
CASES = [('Case 1 - a leak: a confidential file goes to a colleague, who links it to an outsider', 51),
         ('Case 2 - normal work: an employee opens a confidential file in the office', 42),
         ('Case 3 - a leak the network side misses: the file goes to the approved partner', 'ShqQxJmtS7JchansogBJ')]
ACTIONS = {'read': 'opened the file', 'share-user': 'shared it with a colleague', 'share-link': 'made a public link',
           'write': 'changed the file', 'upload': 'uploaded the file'}

os.system('')                                   # turns on colours in the Windows console
BOLD, DIM, RED, GREEN, CYAN, YEL, END = '\033[1m', '\033[2m', '\033[91m', '\033[92m', '\033[96m', '\033[93m', '\033[0m'
PAUSE = '--no-pause' not in sys.argv


def wait():
    if PAUSE:
        input(f'{DIM}   [Enter]{END}')


def load(path):
    with open(path, encoding='utf-8') as f:
        return [json.loads(l) for l in f if l.strip()]


def local(ts):
    return pd.Timestamp(ts).to_pydatetime().astimezone()


def kb(n):
    return f'{n / 1000:,.0f} KB' if n < 1_000_000 else f'{n / 1_000_000:.2f} MB'


def place(addr):
    name = KNOWN_PEERS.get(addr, 'unknown address')
    zone = 'office' if addr.startswith('10.10.') else 'internet' if addr.startswith('203.0.113.') else 'host'
    return f'{addr} ({name}, {zone})'


def access_line(req_id):
    with open(ACCESS_LOG, encoding='utf-8') as f:
        for line in f:
            if f'"req_id":"{req_id}"' in line:
                return json.loads(line)


def zeek_flow(addr, port, when):
    """The connection Zeek saw from (addr, port) that started last before the request."""
    best = None
    for path in ZEEK_DIR.glob('*/**/conn.log'):
        with open(path, encoding='utf-8') as f:
            for line in f:
                c = json.loads(line)
                if c['id.orig_h'] == addr and c['id.orig_p'] == port and c['ts'] <= when.timestamp() + 2:
                    if best is None or c['ts'] > best['ts']:
                        best = c
    return best


def yn(b):
    return f'{BOLD}{RED}ALERT{END}' if b else f'{GREEN}no alert{END}'


def show(title, episode, labels, tree, net):
    print(f'\n{BOLD}{CYAN}{"=" * 84}\n {title}\n{"=" * 84}{END}')
    acts = labels[labels.episode == episode].sort_values('done_at')

    print(f'\n{BOLD}STEP 1  What people did in the cloud{END}  {DIM}(audit log, scored by the decision tree){END}')
    for a in acts.itertuples():
        when = f'{local(a.done_at):%H:%M:%S}'
        if a.action.startswith('download:'):
            print(f'   {DIM}{when}{END}  someone outside opened the public link and downloaded the file')
            print(f'   {"":8}  {DIM}-> no cloud account, so there is no audit-log action for the tree to score{END}')
            continue
        t = tree.get(a.req_id)
        verdict = f'{RED}leak ({t["risk_score"]:.2f}){END}' if t and t['label'] == 'leakage' else \
            f'{GREEN}normal ({t["risk_score"]:.2f}){END}' if t else '-'
        print(f'   {DIM}{when}{END}  {a.user:<19} {ACTIONS.get(a.action, a.action):<28} tree: {verdict}')
    print(f'   {DIM}file: {acts.file.iloc[0]}{END}')
    wait()

    out = net[net.req_id.isin(acts.req_id)].sort_values('time')
    x = out[out.zone == 'internet'].iloc[-1] if (out.zone == 'internet').any() else out.iloc[-1]
    a = access_line(x.req_id)
    when = local(x.time)
    print(f'\n{BOLD}STEP 2  Where the data went{END}  {DIM}(web access log + Zeek flow sensor){END}')
    print(f'   {DIM}access.log{END}  {when:%H:%M:%S}  {a["method"]} {a["url"][:58]}{"..." if len(a["url"]) > 58 else ""}')
    print(f'               status {a["status"]}, {a["bytes_out"]:,} bytes sent, request id {a["req_id"]}')
    z = zeek_flow(a['src'], a['src_port'], when)
    if z:
        print(f'   {DIM}Zeek conn.log{END} {z["id.orig_h"]}:{z["id.orig_p"]} <-> {z["id.resp_h"]}:{z["id.resp_p"]}, '
              f'{z.get("duration", 0):.2f} s, {z.get("resp_bytes", 0):,} bytes in {z.get("resp_pkts", 0)} packets')
    print(f'\n   {BOLD}Destination{END}   {place(x.peer)}')
    print(f'   {BOLD}Amount{END}        {kb(x.bytes_out)}')
    print(f'   {BOLD}File{END}          {x.path.split("/")[-1]}  (owner {x.owner}, '
          f'{"confidential" if x.confidential else "not confidential"})')
    if x.zone == 'internet':
        print(f'   {BOLD}Same hour{END}     {kb(x.owner_out_1h)} of this owner\'s files went outside; '
              f'{int(x.dest_files_1h)} file(s) to this address')
    wait()

    alert = bool(out.net_alert.any())
    print(f'\n{BOLD}STEP 3  What the network detector decides{END}  {DIM}(5 rules + anomaly model, fitted on a leak-free run){END}')
    print(f'   Decision      {yn(alert)}')
    if alert:
        for w in out[out.net_alert].why.iloc[-1].split(', '):
            print(f'   {RED}*{END} {w}')
    elif x.zone == 'office':
        print(f'   {DIM}the data stayed on the office network: nothing left the company{END}')
    else:
        print(f'   {DIM}{x.peer} is the approved partner (a policy allow-list), and its address is known from normal traffic{END}')
    wait()

    tree_alert = any(tree.get(r, {}).get('label') == 'leakage' for r in acts.req_id)
    both = tree_alert and alert
    truth = acts.label.iloc[0] == 1
    print(f'\n{BOLD}STEP 4  Both together, and was it right?{END}  {DIM}(the true answer, hidden from both){END}')
    print(f'   Tree          {yn(tree_alert)}')
    print(f'   Network       {yn(alert)}')
    print(f'   Both agree    {yn(both)}   {DIM}(the sure alerts: an analyst looks at these first){END}')
    right = both == truth
    print(f'   Really a leak? {"yes" if truth else "no"}   ->   both agree is '
          f'{BOLD}{GREEN + "correct" if right else RED + "wrong"}{END}'
          + (f'  {YEL}(the tree alone still caught it){END}' if truth and not both and tree_alert else ''))
    wait()


def main():
    d = HERE / 'runs' / RUN
    labels = pd.DataFrame(load(d / 'labels.jsonl'))
    labels = labels[labels.kind != 'setup']
    tree = {e['event_id']: e for e in load(d / 'events.jsonl')}
    net = pd.read_csv(ROOT / 'reports' / 'cloud' / RUN / 'network_transfers.csv')
    summary = json.loads((ROOT / 'reports' / 'cloud' / RUN / 'network_summary.json').read_text())

    print(f'{BOLD}Data leakage detection - the network view, on the real short live run (28 Nov 2026){END}')
    print(f'{DIM}audit log -> tree      |      access log + Zeek flows -> destination, size, rules{END}')
    for title, ep in CASES:
        if isinstance(ep, str):
            ep = int(labels.loc[labels.req_id == ep, 'episode'].iloc[0])
        show(title, ep, labels, tree, net)

    print(f'\n{BOLD}Over the whole run (60 episodes, 19 leaks):{END}')
    for k, name in [('tree', 'Tree alone'), ('network', 'Network alone'), ('both agree', 'Both agree')]:
        s = summary[k]
        print(f'   {name:<14} leaks caught {s["leak episodes caught"]:>6}   normal episodes alerted '
              f'{s["normal episodes alerted"]:>6}   precision {s["precision"]:.2f}')
    print(f'{DIM}The tree knows who touched which file; the network side knows where it went and how much.\n'
          f'Together: 18 of 19 leaks, no false alarms. The miss went to the approved partner (Case 3).{END}\n')


if __name__ == '__main__':
    main()
