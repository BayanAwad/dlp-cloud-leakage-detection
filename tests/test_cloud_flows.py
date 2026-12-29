"""Network view: access-log lines -> transfer records (no Docker needed).
The lines are copied from the lab's real access and audit logs (2026-11-28)."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'cloud'))
from flows import kind_of, parse_access, transfers, zone_of  # noqa: E402

DOWNLOAD = ('{"time":"2026-11-28T07:06:59+0000","src":"203.0.113.23","src_port":37322,"dst_port":80,"method":"GET",'
            '"url":"/public.php/dav/files/i9Kafmt2J28b5SE/","status":200,"bytes_out":60856,"bytes_in":465,'
            '"duration_us":38646,"req_id":"WABIejzp4PHYhZ7aMkc9","user":"-","user_agent":"Mozilla/5.0 (outside receiver)"}')
OFFICE_READ = ('{"time":"2026-11-28T07:05:57+0000","src":"10.10.0.10","src_port":58428,"dst_port":80,"method":"GET",'
               '"url":"/remote.php/dav/files/intern-01/netcheck-1.txt","status":200,"bytes_out":2225,"bytes_in":571,'
               '"duration_us":624977,"req_id":"0xbwETn0fUDgJ7pTBOf2","user":"intern-01","user_agent":"python-httpx/0.28.1"}')
AUDIT = {'reqId': 'WABIejzp4PHYhZ7aMkc9', 'time': '2026-11-28T07:06:59+00:00', 'remoteAddr': '203.0.113.23',
         'user': '--', 'url': '/public.php/dav/files/i9Kafmt2J28b5SE/?accept=zip',
         'message': 'File with id "575" accessed: "/intern-01/files/netcheck-2.txt"'}


def test_zones():
    assert zone_of('10.10.0.10') == 'office'
    assert zone_of('203.0.113.23') == 'internet'
    assert zone_of('172.18.0.1') == 'host'
    assert zone_of('not an address') == 'unknown'


def test_kinds():
    assert kind_of('GET', '/public.php/dav/files/TOKEN/') == ('link-download', 'TOKEN')
    assert kind_of('GET', '/s/TOKEN/download') == ('link-open', 'TOKEN')
    assert kind_of('GET', '/remote.php/dav/files/u/a.txt') == ('file-read', None)
    assert kind_of('PUT', '/remote.php/dav/files/u/a.txt') == ('file-write', None)
    assert kind_of('POST', '/ocs/v2.php/apps/files_sharing/api/v1/shares')[0] == 'share'
    assert kind_of('POST', '/login')[0] == 'login'
    assert kind_of('DELETE', '/remote.php/dav/files/u/a.txt')[0] == 'other'


def test_outside_download_record():
    t = parse_access(DOWNLOAD)
    assert (t['peer'], t['zone'], t['peer_name']) == ('203.0.113.23', 'internet', 'outside receiver B')
    assert (t['kind'], t['link_token'], t['bytes_out']) == ('link-download', 'i9Kafmt2J28b5SE', 60856)
    assert t['user'] is None and t['req_id'] == 'WABIejzp4PHYhZ7aMkc9'
    assert parse_access('   ') is None


def test_office_read_record():
    t = parse_access(OFFICE_READ)
    assert (t['zone'], t['kind'], t['user'], t['bytes_out']) == ('office', 'file-read', 'intern-01', 2225)


def test_join_gives_owner_and_file(tmp_path):
    access, audit = tmp_path / 'access.log', tmp_path / 'audit.log'
    access.write_text(DOWNLOAD + '\n' + OFFICE_READ + '\n')
    audit.write_text(json.dumps(AUDIT) + '\n')
    rows = {r['req_id']: r for r in transfers(access, audit)}
    d = rows['WABIejzp4PHYhZ7aMkc9']
    assert (d['owner'], d['file_id'], d['path']) == ('intern-01', 575, 'netcheck-2.txt')
    assert rows['0xbwETn0fUDgJ7pTBOf2']['owner'] is None          # no audit line for it in this fixture
