"""Connector mapping from Nextcloud audit lines to model events (no Docker needed).
The message texts are copied from a real Nextcloud 31 audit log."""
import sys
from datetime import timezone
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'cloud'))
from connector import Connector, parse_line  # noqa: E402

UA_APP, UA_WEB = 'python-httpx/0.28.1', 'Mozilla/5.0 (DLP test browser)'


class FakeLookup:
    def __init__(self):
        self.file_tags = {168: ['confidential', 'sensitivity-high'], 200: []}

    def tags(self, fid):
        return self.file_tags.get(fid, [])

    def groups(self, user):
        return {'staff-01': ['staff'], 'manager-01': ['manager']}.get(user, [])


def line(msg, user='staff-01', url='/remote.php/dav/files/staff-01/x.txt', ua=UA_APP, t='2026-11-04T22:15:00+00:00'):
    return {'message': msg, 'user': user, 'url': url, 'userAgent': ua, 'time': t}


@pytest.fixture
def conn():
    return Connector(FakeLookup(), local_tz=timezone.utc)


def test_parse_ignores_unrelated_lines():
    assert parse_line(line('Cache entry inserted for fileid "111", path "cache" on storageid "5"')) is None
    assert parse_line(line('File with id "168" accessed: "/staff-01/files/a.txt"'))[0] == 'read'


def test_password_login_and_read(conn):
    ev = conn.event('r1', [line('Login attempt: "staff-01"', user='--'), line('Login successful: "staff-01"'),
                           line('File with id "168" accessed: "/staff-01/files/conf.txt"')])
    assert (ev['through_pwd'], ev['through_pin'], ev['through_mfa']) == (1, 0, 0)
    assert ev['operation'] == 'read' and ev['data_modification'] == 0
    assert ev['confidential_data_access'] == 1 and ev['confidential_file_transfer'] == 0
    assert ev['data_sensitivity'] == 'high' and ev['authority'] == 'staff' and ev['hour'] == 22


def test_app_password_is_pin_and_session_reuse(conn):
    conn.event('r1', [line('Login attempt: "staff-01"', user='--'), line('Login attempt: "staff-01"', user='--'),
                      line('Login successful: "staff-01"'),
                      line('File with id "200" written to: "/staff-01/files/doc.txt"')])
    # the same client's next request has no login lines: its session method is reused
    ev = conn.event('r2', [line('File with id "200" accessed: "/staff-01/files/doc.txt"')])
    assert (ev['through_pwd'], ev['through_pin'], ev['through_mfa']) == (0, 1, 0)


def test_browser_login_with_totp_is_mfa(conn):
    conn.event('l1', [line('Login attempt: "manager-01"', user='--', url='/login', ua=UA_WEB),
                      line('Login successful: "manager-01"', user='manager-01', url='/login', ua=UA_WEB)])
    conn.event('l2', [line('Successful two factor attempt by user manager-01 (manager-01) with provider TOTP',
                           user='manager-01', url='/login/challenge/totp', ua=UA_WEB)])
    ev = conn.event('a1', [line('The file "/manager-01/files/conf.txt" with ID "168" has been shared via link '
                                'with permissions "1" (Share ID: 2)', user='manager-01', ua=UA_WEB)])
    assert (ev['through_pwd'], ev['through_pin'], ev['through_mfa']) == (0, 0, 1)
    assert ev['external_destination'] == 'external' and ev['confidential_file_transfer'] == 1
    assert ev['operation'] == 'move' and ev['authority'] == 'manager'


def test_internal_share_and_unknown_session(conn):
    ev = conn.event('a1', [line('The file "/staff-01/files/conf.txt" with ID "168" has been shared to the user '
                                '"manager-01" with permissions "1"  (Share ID: 1)')])
    assert ev['external_destination'] == 'internal'
    assert ev['through_pwd'] is None          # no login seen for this client: left unknown -> review


def test_share_wins_over_read_and_deleted_file_keeps_tags(conn):
    ev = conn.event('a1', [line('File with id "168" accessed: "/staff-01/files/conf.txt"'),
                           line('The file "/staff-01/files/conf.txt" with ID "168" has been shared via link')])
    assert ev['_action'] == 'share via link'
    conn.lookup.file_tags.pop(168)            # deleted: the tag mapping is gone
    ev = conn.event('a2', [line('File with id "168" deleted: "/staff-01/files/conf.txt"')])
    assert ev['confidential_data_access'] == 1 and ev['data_modification'] == 1


def test_login_only_request_makes_no_event(conn):
    assert conn.event('l1', [line('Login attempt: "staff-01"', user='--'), line('Login successful: "staff-01"')]) is None
