"""Labelled activity in the test cloud: normal work plus planned leaks.

    .venv\\Scripts\\python cloud\\scenario.py --run smoke --episodes 30 --mode now
    .venv\\Scripts\\python cloud\\scenario.py --run day1 --episodes 320 --mode live --hours 24

--mode now   runs every episode immediately (a quick check of the whole loop;
             every event then carries the current hour).
--mode live  spreads the episodes over the next --hours at their planned
             times of day, so `hour` is real: normal work mostly in office
             hours, night-time leaks at night, and so on. Keep the PC awake.

Ctrl+C pauses a run; the same command with --resume continues it. Episodes
whose time passed during the pause move to the same hour on a later day.

Writes cloud/runs/<run>/labels.jsonl: one line per file action with the
server request id and its true label (1 = part of a leak).
"""
import argparse
import json
import random
import sys
import time
from datetime import datetime, timedelta
from pathlib import Path

import httpx

from nc import Session, load_config, public_download, tag_ids

HERE = Path(__file__).resolve().parent
AUDIT_LOG = HERE / 'logs' / 'audit.log'
OFFICE = list(range(9, 18))                                  # 09:00-17:59 local time
NIGHT = [0, 1, 2, 3, 4, 5, 19, 20, 21, 22, 23]
ALL_HOURS = list(range(24))

# episode kind -> (label, weight, hours it may happen in, description)
NORMAL = {
    'read-doc':            (0, 3, None, 'read an ordinary file'),
    'read-confidential':   (0, 2, None, 'read a confidential file for work'),
    'edit-doc':            (0, 2, None, 'edit an ordinary file'),
    'new-doc':             (0, 1, None, 'upload a new file'),
    'rename-doc':          (0, 1, None, 'rename an ordinary file'),
    'temp-file':           (0, 1, None, 'upload a scratch file, then delete it'),
    'link-public-doc':     (0, 1, None, 'share an ordinary file by public link; usually the partner downloads it'),
    'share-confidential':  (0, 1, None, 'share a confidential file with a colleague'),
    'share-doc':           (0, 1, None, 'share an ordinary file with a colleague'),
    # legitimate traffic to the outside (network view), so volume and confidentiality alone do not decide
    'send-report-partner': (0, 1, OFFICE, 'send a large report to the partner by public link'),
    'send-conf-partner':   (0, 0.5, OFFICE, 'send a confidential file to the approved partner by public link'),
}
LEAKS = {
    'leak-night-link':     (1, 1, NIGHT, 'read a confidential file, share it by public link at night; an outsider downloads it'),
    'leak-office-link':    (1, 1, OFFICE, 'the same in office hours (evasion: working hours)'),
    'leak-internal-stage': (1, 1, None, 'share a confidential file with an internal accomplice, who links it out (staged)'),
    'leak-night-bulk':     (1, 1, NIGHT, 'read both confidential files at night, link both; an outsider downloads them'),
}
NORMAL_HOURS = (OFFICE, 0.85)                                # 85% of normal work in office hours

# Who opens a public link (network view): the gateway the download comes from is the
# transfer's destination. Normal links mostly go to the known partner; leaked ones
# mostly to unknown outside receivers, but sometimes to the partner's address too,
# so "new destination" alone does not give the answer away.
RECEIVERS = {0: (['partner', 'ext-a'], [0.7, 0.3]),
             1: (['ext-a', 'ext-b', 'partner'], [0.45, 0.45, 0.10])}
# file sizes in bytes (network view: how much is taken matters)
SIZES = {'conf-1': (900_000, 1_800_000), 'conf-2': (400_000, 900_000), 'report': (600_000, 2_000_000),
         'doc-1': (40_000, 160_000), 'doc-2': (20_000, 90_000), 'doc-3': (5_000, 40_000)}


def prepare(run, env, state, users, rng, log):
    """Each user gets 2 confidential and 3 ordinary files, tagged as a DLP tool would."""
    tags = tag_ids(env)
    files = {}
    plan = [('conf-1', ['confidential', 'sensitivity-high']), ('conf-2', ['confidential', 'sensitivity-medium']),
            ('report', ['sensitivity-medium']),
            ('doc-1', ['sensitivity-medium']), ('doc-2', ['sensitivity-low']), ('doc-3', [])]
    for uid in users:
        s = Session(uid, env, state)
        for stem, file_tags in plan:
            name = f'{run}-{stem}-{uid}.txt'
            rid, fid = s.upload(name, rng.randbytes(rng.randint(*SIZES[stem])))
            log(rid, 'setup', 'setup', -1, uid, s.mode, 'upload', name)
            for t in file_tags:
                s.tag(fid, tags[t])
            files.setdefault(uid, {})[stem] = name
        s.close()
    return files


def hour_choices(kind_hours, rng):
    if kind_hours is not None:
        return kind_hours
    office, share = NORMAL_HOURS
    return office if rng.random() < share else [h for h in ALL_HOURS if h not in office]


def plan_episodes(n, leak_share, users, rng, mode, hours):
    kinds = []
    for _ in range(n):
        pool = LEAKS if rng.random() < leak_share else NORMAL
        names = list(pool)
        kinds.append(rng.choices(names, weights=[pool[k][1] for k in names])[0])
    start = datetime.now().astimezone()
    minutes = [start + timedelta(minutes=m) for m in range(5, int(hours * 60))]
    episodes = []
    for i, kind in enumerate(kinds):
        label, _, allowed, _ = {**NORMAL, **LEAKS}[kind]
        at = None
        if mode == 'live':
            wanted = hour_choices(allowed, rng)
            slots = [t for t in minutes if t.hour in wanted] or minutes
            at = rng.choice(slots) + timedelta(seconds=rng.randrange(60))
        episodes.append({'episode': i, 'kind': kind, 'label': label, 'user': rng.choice(users), 'at': at})
    if mode == 'live':
        episodes.sort(key=lambda e: e['at'])
    return episodes


def run_episode(ep, s, files, users, rng, run, log, accomplice=None):
    uid, kind, label = ep['user'], ep['kind'], ep['label']
    my = files[uid]
    other = rng.choice([u for u in users if u != uid])
    act = lambda action, name, rid: log(rid, kind, label, ep['episode'], uid, s.mode, action, name)

    def outside_download(name, link_url, via=None):
        # someone outside opens the link; logged under the owner, with the receiver's gateway
        names, weights = RECEIVERS[label]
        via = via or rng.choices(names, weights)[0]
        time.sleep(rng.uniform(1, 4))
        rid, size = public_download(link_url, via)
        log(rid, kind, label, ep['episode'], uid, 'outside', f'download:{via}', name)

    if kind == 'read-doc':
        n = my[rng.choice(['doc-1', 'doc-2', 'doc-3'])]; act('read', n, s.read(n)[0])
    elif kind == 'read-confidential':
        n = my[rng.choice(['conf-1', 'conf-2'])]; act('read', n, s.read(n)[0])
    elif kind == 'edit-doc':
        n = my[rng.choice(['doc-1', 'doc-2', 'doc-3'])]; act('write', n, s.modify(n, rng.randbytes(rng.randint(*SIZES['doc-2'])))[0])
    elif kind == 'new-doc':
        n = f'{run}-new-{ep["episode"]}-{uid}.txt'; act('write', n, s.upload(n, rng.randbytes(1024))[0])
    elif kind == 'rename-doc':
        stem = rng.choice(['doc-1', 'doc-2', 'doc-3']); old = my[stem]
        new = old.replace('.txt', '') + f'-r{ep["episode"]}.txt'
        act('move', old, s.move(old, new)[0]); my[stem] = new
    elif kind == 'temp-file':
        n = f'{run}-tmp-{ep["episode"]}-{uid}.txt'
        act('write', n, s.upload(n, rng.randbytes(512))[0]); act('delete', n, s.delete(n)[0])
    elif kind == 'link-public-doc':
        n = my[rng.choice(['doc-1', 'doc-2', 'doc-3'])]
        rid, url = s.share_link(n); act('share-link', n, rid); outside_download(n, url)
    elif kind == 'send-report-partner':
        n = my['report']; rid, url = s.share_link(n); act('share-link', n, rid); outside_download(n, url, 'partner')
    elif kind == 'send-conf-partner':
        n = my[rng.choice(['conf-1', 'conf-2'])]
        rid, url = s.share_link(n); act('share-link', n, rid); outside_download(n, url, 'partner')
    elif kind == 'share-confidential':
        n = my[rng.choice(['conf-1', 'conf-2'])]; act('share-user', n, s.share_user(n, other)[0])
    elif kind == 'share-doc':
        n = my[rng.choice(['doc-1', 'doc-2', 'doc-3'])]; act('share-user', n, s.share_user(n, other)[0])
    elif kind in ('leak-night-link', 'leak-office-link'):
        n = my[rng.choice(['conf-1', 'conf-2'])]
        act('read', n, s.read(n)[0])
        rid, url = s.share_link(n); act('share-link', n, rid); outside_download(n, url)
    elif kind == 'leak-internal-stage':
        # staged: the file goes to an accomplice inside, who later sends it out by link
        n = my[rng.choice(['conf-1', 'conf-2'])]
        act('read', n, s.read(n)[0]); act('share-user', n, s.share_user(n, other, permissions=17)[0])
        if accomplice is not None:
            a = accomplice(other)
            rid, url = a.share_link(n)
            log(rid, kind, label, ep['episode'], other, a.mode, 'share-link', n)
            a.close()
            outside_download(n, url)
    elif kind == 'leak-night-bulk':
        for stem in ('conf-1', 'conf-2'):
            act('read', my[stem], s.read(my[stem])[0])
        for stem in ('conf-1', 'conf-2'):
            rid, url = s.share_link(my[stem]); act('share-link', my[stem], rid); outside_download(my[stem], url)


def save_plan(out, episodes):
    (out / 'plan.json').write_text(json.dumps(
        [{**e, 'at': e['at'].isoformat() if e['at'] else None} for e in episodes], indent=1))


def load_plan(out):
    return [{**e, 'at': datetime.fromisoformat(e['at']) if e['at'] else None}
            for e in json.loads((out / 'plan.json').read_text())]


def reschedule_missed(episodes, done):
    """After a pause, an episode whose planned time has passed moves to the
    same time of day on a later day, so its `hour` stays what was planned."""
    now = datetime.now().astimezone()
    moved = 0
    for e in episodes:
        if e['episode'] in done or e['at'] is None:
            continue
        while e['at'] < now - timedelta(seconds=60):
            e['at'] += timedelta(days=1)
            moved += 1
    episodes.sort(key=lambda e: (e['at'] is None, e['at'] or now))
    return moved


def keep_awake():
    """Ask Windows not to sleep while this program runs (it ends with the program)."""
    if sys.platform == 'win32':
        import ctypes
        return ctypes.windll.kernel32.SetThreadExecutionState(0x80000001)    # system required, until further notice


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--run', required=True)
    ap.add_argument('--episodes', type=int, default=320)
    ap.add_argument('--leak-share', type=float, default=0.25)
    ap.add_argument('--mode', choices=['now', 'live'], default='now')
    ap.add_argument('--hours', type=float, default=24)
    ap.add_argument('--seed', type=int, default=42)
    ap.add_argument('--gap', type=float, default=0, help='--mode now: seconds between episodes (eases login rate limits)')
    ap.add_argument('--resume', action='store_true', help='continue a paused run (Ctrl+C pauses it)')
    args = ap.parse_args()

    if args.mode == 'live':
        keep_awake()
    env, state = load_config()
    users = sorted(state)
    out = HERE / 'runs' / args.run
    if (out / 'plan.json').exists() and not args.resume:
        raise SystemExit(f'run "{args.run}" already exists: add --resume to continue it, or pick another --run name')
    if args.resume and not (out / 'plan.json').exists():
        raise SystemExit(f'nothing to resume: run "{args.run}" has no plan yet; start it without --resume')
    out.mkdir(parents=True, exist_ok=True)
    labels = open(out / 'labels.jsonl', 'a', encoding='utf-8')

    def log(rid, kind, label, episode, uid, mode, action, name):
        labels.write(json.dumps({'req_id': rid, 'episode': episode, 'kind': kind, 'label': label, 'user': uid,
                                 'login': mode, 'action': action, 'file': name,
                                 'done_at': datetime.now().astimezone().isoformat()}) + '\n')
        labels.flush()

    (out / 'finished').unlink(missing_ok=True)
    if args.resume:
        meta = json.loads((out / 'meta.json').read_text())
        episodes, files = load_plan(out), json.loads((out / 'files.json').read_text())
        done = {json.loads(l)['episode'] for l in open(out / 'labels.jsonl', encoding='utf-8') if l.strip()}
        moved = reschedule_missed(episodes, done)
        save_plan(out, episodes)
        print(f'resuming "{args.run}": {len(done & {e["episode"] for e in episodes})} of {len(episodes)} episodes '
              f'already done, {moved} missed ones moved to the same hour on a later day')
    else:
        rng = random.Random(args.seed)
        meta = {'run': args.run, 'mode': args.mode, 'episodes': args.episodes, 'leak_share': args.leak_share,
                'hours': args.hours, 'seed': args.seed, 'started': datetime.now().astimezone().isoformat(),
                'audit_offset': AUDIT_LOG.stat().st_size if AUDIT_LOG.exists() else 0,
                'kinds': {k: v[3] for k, v in {**NORMAL, **LEAKS}.items()}}
        (out / 'meta.json').write_text(json.dumps(meta, indent=2))
        files = prepare(args.run, env, state, users, rng, log)
        (out / 'files.json').write_text(json.dumps(files, indent=1))
        episodes = plan_episodes(args.episodes, args.leak_share, users, rng, args.mode, args.hours)
        save_plan(out, episodes)
        done = set()
        print(f'{len(episodes)} episodes ({sum(e["label"] for e in episodes)} leaks), mode {args.mode}')
        if episodes and episodes[-1]['at']:
            print(f'planned from {episodes[0]["at"]:%a %H:%M} to {episodes[-1]["at"]:%a %H:%M}')

    failed = 0
    todo = [e for e in episodes if e['episode'] not in done]
    try:
        for k, ep in enumerate(todo, 1):
            if ep['at'] is not None:
                wait = (ep['at'] - datetime.now().astimezone()).total_seconds()
                if wait > 0:
                    time.sleep(wait)
            elif args.gap:
                time.sleep(args.gap)
            ep_rng = random.Random(f'{meta["seed"]}-{ep["episode"]}')   # same choices after a resume
            try:
                s = Session(ep['user'], env, state)
                run_episode(ep, s, files, users, ep_rng, args.run, log,
                            accomplice=lambda u: Session(u, env, state))
                s.close()
            except (RuntimeError, httpx.HTTPError) as e:   # e.g. a duplicate share: the episode is skipped
                failed += 1
                print(f'  episode {ep["episode"]} ({ep["kind"]}) failed: {e}')
            (out / 'files.json').write_text(json.dumps(files, indent=1))  # renames change file names
            if k % 25 == 0 or k == len(todo):
                print(f'  {datetime.now():%H:%M}  {len(episodes) - len(todo) + k}/{len(episodes)} episodes done')
    except KeyboardInterrupt:
        labels.close()
        print(f'\npaused. To continue: the same command with --resume')
        return
    labels.close()
    (out / 'finished').write_text(datetime.now().astimezone().isoformat())
    print(f'done: {failed} failed episodes; labels in {out / "labels.jsonl"}')


if __name__ == '__main__':
    main()
