"""Zeek conn.log -> flow records, and linking flows to web transfers (no Docker needed).
The conn.log line is copied from the lab's internet sensor (2026-11-28)."""
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'cloud'))
from flows import parse_access  # noqa: E402
from zeekflows import flows, link, parse_conn  # noqa: E402

CONN = ('{"ts":1795850221.423317,"uid":"CSnTvl3BSW9hTNkUdk","id.orig_h":"203.0.113.21","id.orig_p":48188,'
        '"id.resp_h":"203.0.113.2","id.resp_p":80,"proto":"tcp","service":"http","duration":0.019,'
        '"orig_bytes":107,"resp_bytes":1088,"conn_state":"SF","orig_pkts":6,"resp_pkts":4}')
ACCESS = ('{"time":"%s","src":"203.0.113.21","src_port":48188,"dst_port":80,"method":"GET","url":"/status.php",'
          '"status":200,"bytes_out":1088,"bytes_in":107,"duration_us":13000,"req_id":"-","user":"-","user_agent":"curl"}')


def test_parse_conn():
    f = parse_conn(CONN, 'internet')
    assert (f['client'], f['client_port'], f['server']) == ('203.0.113.21', 48188, '203.0.113.2')
    assert (f['bytes_to_client'], f['bytes_to_server'], f['pkts_to_client'], f['state']) == (1088, 107, 4, 'SF')
    assert f['start'] == datetime.fromtimestamp(1795850221.423317, timezone.utc)
    assert parse_conn('', 'office') is None


def test_flows_reads_each_network(tmp_path):
    (tmp_path / 'internet').mkdir()
    (tmp_path / 'internet' / 'conn.log').write_text(CONN + '\n')
    rows = flows(tmp_path)
    assert len(rows) == 1 and rows[0]['network'] == 'internet'


def test_link_by_client_address_and_port():
    f = parse_conn(CONN, 'internet')
    t = parse_access(ACCESS % f['start'].strftime('%Y-%m-%dT%H:%M:%S%z'))
    other_port = {**t, 'peer_port': 1}
    linked, unlinked = link([t, other_port], [f])
    assert linked['flow_uid'] == 'CSnTvl3BSW9hTNkUdk' and linked['flow_bytes_to_client'] == 1088
    assert unlinked['flow_uid'] is None
