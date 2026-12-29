"""Pausing a live run must not change the planned hour of the episodes it missed."""
import sys
from datetime import datetime, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'cloud'))
from scenario import reschedule_missed  # noqa: E402


def test_missed_episodes_keep_their_hour_on_a_later_day():
    now = datetime.now().astimezone()
    eps = [{'episode': 0, 'at': now - timedelta(hours=30)},       # long gone
           {'episode': 1, 'at': now - timedelta(hours=2)},        # missed during the pause
           {'episode': 2, 'at': now + timedelta(hours=1)},        # still ahead: unchanged
           {'episode': 3, 'at': now - timedelta(hours=5)}]        # already done: unchanged
    planned = {e['episode']: e['at'] for e in eps}
    moved = reschedule_missed(eps, done={3})
    at = {e['episode']: e['at'] for e in eps}
    assert moved == 3                                             # episode 0 moves twice, episode 1 once
    for k in (0, 1):
        assert at[k] >= now - timedelta(seconds=60)
        assert (at[k].hour, at[k].minute) == (planned[k].hour, planned[k].minute)
    assert at[2] == planned[2] and at[3] == planned[3]
    assert [e['at'] for e in eps if e['episode'] != 3] == sorted(e['at'] for e in eps if e['episode'] != 3)
