"""Connector: Nextcloud audit log -> the model's 11 attributes -> scoring.

    .venv\\Scripts\\python cloud\\connector.py --run smoke            # score a finished run
    .venv\\Scripts\\python cloud\\connector.py --run day1 --follow    # score live while a run is going

One HTTP request to Nextcloud writes several audit lines under one request id
(reqId). The connector groups them by reqId and turns each request that
touched a file into one event:

    login lines in the request   -> Through_pwd / Through_pin / Through_MFA
    the main file action         -> File Operation, Data Modification, External Destination
    the file's tags (database)   -> Confidential Data Access, Data Sensitivity Level
    the user's group (database)  -> Authority
    the entry time (local clock) -> hour

The connector never reads the scenario's labels: it sees only what a real
deployment would see.
"""
import argparse
import json
import re
import sys
import time
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
AUDIT_LOG = HERE / 'logs' / 'audit.log'
ALERT_FEED = HERE / 'logs' / 'dlp_alerts.jsonl'          # SIEM feed (Wazuh reads this in stage 3)
IDLE_S = 2.0                                              # a request is complete after this long without new lines

PATTERNS = [
    ('login_attempt', re.compile(r'^Login attempt: "(?P<user>.+)"$')),
    ('login_ok', re.compile(r'^Login successful: "(?P<user>.+)"$')),
    ('twofactor_ok', re.compile(r'^Successful two factor attempt by user (?P<user>\S+)')),
    ('read', re.compile(r'^File with id "(?P<fid>\d+)" accessed: "/(?P<user>[^/]+)/files/(?P<path>.+)"$')),
    ('write', re.compile(r'^File with id "(?P<fid>\d+)" written to: "/(?P<user>[^/]+)/files/(?P<path>.+)"$')),
    ('delete', re.compile(r'^File with id "(?P<fid>\d+)" deleted: "/(?P<user>[^/]+)/files/(?P<path>.+)"$')),
    ('move', re.compile(r'^File renamed with id "(?P<fid>\d+)" from "/(?P<user>[^/]+)/files/(?P<path>.+)" to ')),
    ('share', re.compile(r'^The file "/(?P<user>[^/]+)/files/(?P<path>.+)" with ID "(?P<fid>\d+)" has been '
                         r'shared (?P<how>via link|to the user|to the group|to the email|to the remote|to the federated)')),
]
ACTION_PRIORITY = ['share', 'delete', 'move', 'write', 'read']
PUBLIC_URL = re.compile(r'^/(index\.php/)?s/|^/public\.php/')
EXTERNAL_SHARES = {'via link', 'to the email', 'to the remote', 'to the federated'}
GROUP_TO_AUTHORITY = {'intern': 'intern', 'staff': 'staff', 'manager': 'manager',
                      'senior-manager': 'senior manager', 'lead-technician': 'lead technician'}
SENSITIVITY_TAGS = {'sensitivity-low': 'low', 'sensitivity-medium': 'medium', 'sensitivity-high': 'high'}


def parse_line(entry):
    """One audit entry -> (kind, fields) or None for lines the model does not use."""
    for kind, rx in PATTERNS:
        m = rx.match(entry['message'])
        if m:
            return kind, m.groupdict()
    return None


class Connector:
    def __init__(self, lookup, local_tz=None):
        self.lookup = lookup                  # .groups(user) -> [gid], .tags(file_id) -> [tag names]
        self.local_tz = local_tz or datetime.now().astimezone().tzinfo
        # (user, client user agent) -> 'pwd' | 'pin' | 'mfa': how that client's session logged in.
        # After its first login a client keeps a session cookie, so later requests carry no login lines.
        self.sessions = {}
        self.tag_cache = {}                   # file id -> last tags seen (a deleted file loses its tags)

    def login_method(self, key, parsed, url):
        attempts = sum(1 for k, f in parsed if k == 'login_attempt')
        if any(k == 'twofactor_ok' for k, f in parsed):
            self.sessions[key] = 'mfa'
        elif any(k == 'login_ok' for k, f in parsed):
            if url.startswith('/login'):
                self.sessions[key] = 'pwd'    # browser login; becomes 'mfa' if a 2FA success follows
            else:                             # an app password shows a second login attempt
                self.sessions[key] = 'pin' if attempts >= 2 else 'pwd'
        return self.sessions.get(key)

    def event(self, req_id, entries):
        """All audit lines of one request -> one model event, or None."""
        first = entries[0]
        if PUBLIC_URL.match(first['url']):    # an outsider opening a public link: no employee session,
            return None                       # so it is scored on the network side (flows.py), not by the tree
        parsed = [p for p in map(parse_line, entries) if p]
        actions = [(k, f) for k, f in parsed if k in ACTION_PRIORITY and f['path']]
        users = [f['user'] for k, f in parsed if 'user' in f] + [first['user']]
        method = self.login_method((users[0], first.get('userAgent', '')), parsed, first['url'])
        if not actions:
            return None
        kind, f = min(actions, key=lambda a: ACTION_PRIORITY.index(a[0]))
        user, fid = f['user'], int(f['fid'])

        tags = self.lookup.tags(fid)
        if tags or kind != 'delete':
            self.tag_cache[fid] = tags
        tags = tags or self.tag_cache.get(fid, [])
        confidential = int('confidential' in tags)
        sensitivity = next((v for t, v in SENSITIVITY_TAGS.items() if t in tags), 'low')
        groups = [g for g in self.lookup.groups(user) if g in GROUP_TO_AUTHORITY]
        when = datetime.fromisoformat(entries[0]['time']).astimezone(self.local_tz)
        external = kind == 'share' and f['how'] in EXTERNAL_SHARES
        return {
            'event_id': req_id,
            'authority': GROUP_TO_AUTHORITY[groups[0]] if groups else None,
            'through_pwd': None if method is None else int(method == 'pwd'),
            'through_pin': None if method is None else int(method == 'pin'),
            'through_mfa': None if method is None else int(method == 'mfa'),
            'data_modification': int(kind in ('write', 'delete')),
            'confidential_data_access': confidential,
            'confidential_file_transfer': int(confidential and kind == 'share'),
            'external_destination': 'external' if external else 'internal',
            'operation': 'move' if kind == 'share' else kind,     # a share moves data to someone else
            'data_sensitivity': sensitivity,
            'hour': when.hour,
            # context for the analyst and the evaluation (not model inputs)
            '_user': user, '_action': kind if kind != 'share' else f'share {f["how"]}', '_file_id': fid,
            '_path': f['path'], '_time': when.isoformat(),
        }


class DbLookup:
    """File tags and user groups from the Nextcloud database (local port 3307)."""

    def __init__(self, env):
        import pymysql
        self.db = pymysql.connect(host='127.0.0.1', port=3307, user='nextcloud', password=env['NC_ADMIN_PASSWORD'],
                                  database='nextcloud', autocommit=True)
        self._groups = {}

    def tags(self, file_id):
        with self.db.cursor() as c:
            c.execute('SELECT t.name FROM oc_systemtag_object_mapping m JOIN oc_systemtag t ON t.id = m.systemtagid '
                      "WHERE m.objecttype = 'files' AND m.objectid = %s", (str(file_id),))
            return sorted(r[0] for r in c.fetchall())

    def groups(self, user):
        if user not in self._groups:
            with self.db.cursor() as c:
                c.execute('SELECT gid FROM oc_group_user WHERE uid = %s', (user,))
                self._groups[user] = sorted(r[0] for r in c.fetchall())
        return self._groups[user]


def read_entries(f):
    for line in f:
        line = line.strip()
        if line:
            yield json.loads(line)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--run', required=True, help='run folder under cloud/runs (its meta.json gives the log offset)')
    ap.add_argument('--follow', action='store_true', help='keep reading the log as it grows (Ctrl-C to stop)')
    args = ap.parse_args()

    sys.path.insert(0, str(ROOT))
    from src.score import Scorer
    from nc import load_config
    env, _ = load_config()
    run_dir = HERE / 'runs' / args.run
    while not (run_dir / 'meta.json').exists():      # started together with the scenario: wait for it
        print('waiting for the run to start...'); time.sleep(5)
    meta = json.loads((run_dir / 'meta.json').read_text())
    scorer = Scorer()
    conn = Connector(DbLookup(env))
    # restart-safe: the log is replayed from the run's start (rebuilding login sessions),
    # and requests already scored before a pause are not written again
    events_path = run_dir / 'events.jsonl'
    already = {json.loads(l)['event_id'] for l in open(events_path, encoding='utf-8') if l.strip()} \
        if events_path.exists() else set()
    if already:
        print(f'resuming: {len(already)} events already scored')
    out = open(events_path, 'a', encoding='utf-8')
    feed = open(ALERT_FEED, 'a', encoding='utf-8')
    pending, last_seen, n_events = {}, {}, 0

    def flush(req_id):
        nonlocal n_events
        ev = conn.event(req_id, pending.pop(req_id))
        last_seen.pop(req_id, None)
        if ev is None or req_id in already:
            return
        model_in = {k: v for k, v in ev.items() if not k.startswith('_')}
        t0 = time.perf_counter()
        res = scorer.score(model_in)
        rec = {**ev, **res, 'score_ms': round((time.perf_counter() - t0) * 1000, 3),
               'lag_s': round((datetime.now().astimezone() - datetime.fromisoformat(ev['_time'])).total_seconds(), 1)}
        out.write(json.dumps(rec) + '\n'); out.flush()
        if res['label'] in ('leakage', 'review'):
            feed.write(json.dumps({'source': 'dlp-model', **rec}) + '\n'); feed.flush()
        n_events += 1

    last_report = time.monotonic()
    with open(AUDIT_LOG, encoding='utf-8') as f:
        f.seek(meta['audit_offset'])
        try:
            while True:
                for e in read_entries(f):
                    pending.setdefault(e['reqId'], []).append(e)
                    last_seen[e['reqId']] = time.monotonic()
                now = time.monotonic()
                for rid in [r for r, t in last_seen.items() if not args.follow or now - t >= IDLE_S]:
                    flush(rid)
                if not args.follow:
                    break
                if (run_dir / 'finished').exists() and not pending:
                    print('the run has finished')
                    break
                if now - last_report > 600:
                    print(f'  {datetime.now():%H:%M}  {len(already) + n_events} events scored so far')
                    last_report = now
                time.sleep(0.5)
        except KeyboardInterrupt:
            for rid in list(pending):
                flush(rid)
            print('paused. To continue: the same command again')
    out.close(); feed.close()
    print(f'{n_events} new events scored ({len(already) + n_events} in total) -> {events_path}')


if __name__ == '__main__':
    main()
