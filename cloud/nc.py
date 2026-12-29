"""Act as a test user in the Nextcloud test cloud.

Every action returns the server's request id (X-Request-Id response header),
which Nextcloud also writes on each audit-log line of that request. The
scenario runner stores it next to the action's true label, so the evaluation
can join labels to the connector's events exactly.
"""
import json
import re
import time
from pathlib import Path

import httpx
import pyotp

HERE = Path(__file__).resolve().parent
BASE = 'http://localhost:8080'                    # direct: setup and the admin
# lab gateways (docker-compose.yml): each reaches the cloud from its own network address
GATEWAYS = {
    'office':  ('http://localhost:8081', '10.10.0.10'),     # employees in the office
    'partner': ('http://localhost:8091', '203.0.113.21'),   # a known business partner
    'ext-a':   ('http://localhost:8092', '203.0.113.22'),   # an outside receiver
    'ext-b':   ('http://localhost:8093', '203.0.113.23'),   # another outside receiver
}
OCS_SHARES = '/ocs/v2.php/apps/files_sharing/api/v1/shares'
SHARE_USER, SHARE_LINK = 0, 3


def load_config():
    env = dict(line.split('=', 1) for line in (HERE / '.env').read_text().split() if '=' in line)
    state = json.loads((HERE / '.state.json').read_text())
    return env, state


def _token(html):
    return re.search(r'data-requesttoken="([^"]+)"', html).group(1)


class Session:
    """One work session of one user, logged in the way that user logs in."""

    def __init__(self, uid, env, state, via='office', base=None):
        self.uid, self.mode = uid, state[uid]['mode']
        self.dav = f'/remote.php/dav/files/{uid}'
        BASE = GATEWAYS[via][0] if via else globals()['BASE']   # employees work through the office network
        headers = {'OCS-APIRequest': 'true', 'Accept': 'application/json'}
        if base:                                    # from an employee computer: straight to the server's
            BASE = base                             # office address, under the cloud's own name
            headers['Host'] = 'localhost:8080'
        if self.mode == 'password':
            self.c = httpx.Client(base_url=BASE, auth=(uid, env['NC_TEST_PASSWORD']), headers=headers, timeout=60)
        elif self.mode == 'app':
            self.c = httpx.Client(base_url=BASE, auth=(uid, state[uid]['app_password']), headers=headers, timeout=60)
        else:                                       # browser login with password + TOTP
            self.c = httpx.Client(base_url=BASE, timeout=60, follow_redirects=False,
                                  headers={**headers, 'Origin': 'http://localhost:8080' if base else BASE, 'User-Agent': 'Mozilla/5.0 (DLP test browser)'})
            r = self.c.post('/login', data={'user': uid, 'password': env['NC_TEST_PASSWORD'],
                                            'requesttoken': _token(self.c.get('/login').text)})
            if not r.headers.get('location', '').rstrip('/').endswith('/login/challenge/totp'):
                raise RuntimeError(f'{uid}: password step failed ({r.status_code} {r.headers.get("location")})')
            totp = pyotp.TOTP(state[uid]['totp_secret'])
            for attempt in range(2):
                page = self.c.get('/login/challenge/totp')
                r = self.c.post('/login/challenge/totp', data={'challenge': totp.now(), 'requesttoken': _token(page.text)})
                if r.status_code == 303 and 'challenge' not in r.headers.get('location', ''):
                    break
                # a code can be used once: wait for the next 30-second code and try again
                time.sleep(31 - time.time() % 30)
            else:
                raise RuntimeError(f'{uid}: TOTP step failed ({r.status_code})')
            self.c.headers['requesttoken'] = _token(self.c.get('/apps/files/').text)

    def close(self):
        self.c.close()

    def _do(self, method, url, **kw):
        r = self.c.request(method, url, **kw)
        if r.status_code >= 400:
            raise RuntimeError(f'{self.uid} {method} {url}: HTTP {r.status_code}')
        return r

    # each method returns (request id, extra)
    def upload(self, name, content):
        r = self._do('PUT', f'{self.dav}/{name}', content=content)
        return r.headers.get('X-Request-Id'), int(r.headers['OC-FileId'][:8])

    def read(self, name):
        return self._do('GET', f'{self.dav}/{name}').headers.get('X-Request-Id'), None

    def modify(self, name, content):
        return self._do('PUT', f'{self.dav}/{name}', content=content).headers.get('X-Request-Id'), None

    def move(self, name, new_name):
        r = self._do('MOVE', f'{self.dav}/{name}', headers={'Destination': f'{BASE}{self.dav}/{new_name}',
                                                            'Overwrite': 'T'})
        return r.headers.get('X-Request-Id'), None

    def delete(self, name):
        return self._do('DELETE', f'{self.dav}/{name}').headers.get('X-Request-Id'), None

    def share_user(self, name, to_user, permissions=1):     # 1 = read; 17 = read + may share it on
        r = self._do('POST', OCS_SHARES, data={'path': f'/{name}', 'shareType': SHARE_USER,
                                               'shareWith': to_user, 'permissions': permissions})
        return r.headers.get('X-Request-Id'), r.json()['ocs']['data']['id']

    def share_link(self, name):
        r = self._do('POST', OCS_SHARES, data={'path': f'/{name}', 'shareType': SHARE_LINK, 'permissions': 1})
        return r.headers.get('X-Request-Id'), r.json()['ocs']['data']['url']

    def tag(self, file_id, tag_id):
        r = self._do('PUT', f'/remote.php/dav/systemtags-relations/files/{file_id}/{tag_id}')
        return r.headers.get('X-Request-Id'), None


def public_download(share_url, via):
    """Someone outside the company opens a public link and downloads the file.

    share_url is the link Nextcloud returned (http://localhost:8080/s/<token>);
    via names the gateway the receiver comes from, i.e. the transfer's destination.
    Returns (request id, bytes received).
    """
    token = share_url.rstrip('/').rsplit('/', 1)[-1]
    with httpx.Client(base_url=GATEWAYS[via][0], timeout=120, follow_redirects=True,
                      headers={'User-Agent': 'Mozilla/5.0 (outside receiver)'}) as c:
        r = c.get(f'/s/{token}/download')        # redirects to the file itself, kept on this gateway
        if r.status_code >= 400:
            raise RuntimeError(f'download via {via}: HTTP {r.status_code}')
        if not str(r.url).startswith(GATEWAYS[via][0]):
            raise RuntimeError(f'download left the {via} gateway: {r.url}')
        return r.headers.get('X-Request-Id'), len(r.content)


def tag_ids(env):
    """System tag name -> id (looked up as the admin)."""
    c = httpx.Client(base_url=BASE, auth=(env['NC_ADMIN_USER'], env['NC_ADMIN_PASSWORD']))
    body = ('<?xml version="1.0"?><d:propfind xmlns:d="DAV:" xmlns:oc="http://owncloud.org/ns">'
            '<d:prop><oc:id/><oc:display-name/></d:prop></d:propfind>')
    xml = c.request('PROPFIND', '/remote.php/dav/systemtags/', headers={'Depth': '1'}, content=body).text
    return {name: int(i) for i, name in re.findall(r'<oc:id>(\d+)</oc:id><oc:display-name>([^<]+)<', xml)}
