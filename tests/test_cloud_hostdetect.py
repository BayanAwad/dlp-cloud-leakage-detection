"""Employee-computer detector on hand-made records (no Docker needed)."""
import sys
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'cloud'))
from hostdetect import combine, host_alerts, scores, to_episodes, upload_alerts  # noqa: E402

DL = [{'pc': 'pc-a', 'time': 100.0, 'name': 'secret.txt', 'confidential': True},
      {'pc': 'pc-a', 'time': 100.0, 'name': 'menu.txt', 'confidential': False}]


def rec(t, path, sha, crc=1, size=10, pc='pc-a', **kw):
    return {'time': t, 'pc': pc, 'event': 'close_write', 'path': path, 'sha256': sha, 'crc32': crc, 'size': size,
            'removable': path.startswith('/media/usb'), **kw}


SECRET = rec(100.5, '/home/work/Downloads/secret.txt', 'S', crc=7)
MENU = rec(100.6, '/home/work/Downloads/menu.txt', 'M', crc=8)


def fired(*records):
    return [a['rules'] for a in host_alerts([SECRET, MENU, *records], DL)]


def test_download_alone_and_ordinary_files_are_quiet():
    assert fired() == []
    assert fired(rec(105, '/media/usb/menu.txt', 'M', crc=8)) == []


def test_confidential_content_is_followed():
    assert fired(rec(105, '/media/usb/secret.txt', 'S', crc=7)) == [['H1']]
    assert fired(rec(105, '/home/work/Documents/notes.txt', 'S', crc=7)) == [['H2']]
    z = rec(105, '/home/work/Documents/a.zip', 'Z', crc=9, members=[{'name': 'secret.txt', 'size': 10, 'crc32': 7}])
    assert fired(z) == [['H3']]


def test_known_blind_spot_changed_content():
    assert fired(rec(105, '/media/usb/part.txt', 'OTHER', crc=5, size=4)) == []


def test_large_upload_to_unapproved_site_only():
    w = lambda site, n: {'time': 1, 'src': '10.10.0.101', 'site': site, 'method': 'PUT', 'uri': '/x', 'bytes_in': n, 'status': 201}
    got = upload_alerts([w('www.fileshare.test', 600_000), w('www.fileshare.test', 100), w('portal.partner.test', 9_000_000)],
                        {'10.10.0.101': 'pc-a'})
    assert len(got) == 1 and got[0]['pc'] == 'pc-a'


def test_alert_belongs_to_the_episode_on_that_computer():
    windows = [{'episode': 1, 'pc': 'pc-a', 't0': 90, 't1': 110}, {'episode': 2, 'pc': 'pc-b', 't0': 90, 't1': 110}]
    assert to_episodes([{'pc': 'pc-a', 'time': 105}], windows) == {1}


def test_scores_and_combinations():
    ep = combine(pd.DataFrame({'server': [True, True, False], 'network': [True, False, False], 'computers': [False, True, False]}))
    assert list(ep['at least two of three']) == [True, True, False]
    s = scores(pd.Series([True, False, False]), ep['server and network'])
    assert (s['recall'], s['precision'], s['F1'], s['MCC']) == (1.0, 1.0, 1.0, 1.0)
