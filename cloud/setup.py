"""Configure the Nextcloud test cloud: audit log, roles, test users, file tags,
and each test user's login method.

    .venv\\Scripts\\python cloud\\setup.py      (after `docker compose up -d`)

Safe to re-run: existing groups, users, tags and login secrets are kept.
"""
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import httpx
import pyotp

HERE = Path(__file__).resolve().parent
STATE = HERE / '.state.json'
BASE = 'http://localhost:8080'

# how each test user logs in -> Through_pwd / Through_pin / Through_MFA in the model
#   password: WebDAV with the login password
#   app:      a device app password (the closest Nextcloud analogue of a PIN)
#   mfa:      browser login with password + TOTP code
LOGIN_MODES = {'intern-01': 'password', 'intern-02': 'mfa', 'staff-01': 'app', 'staff-02': 'password',
               'manager-01': 'mfa', 'manager-02': 'app', 'senior-manager-01': 'mfa',
               'senior-manager-02': 'password', 'lead-technician-01': 'app', 'lead-technician-02': 'mfa'}
CONTAINER = 'dlp-cloud-nextcloud-1'
DOCKER = shutil.which('docker') or r'C:\Program Files\Docker\Docker\resources\bin\docker.exe'

# Authority levels in the dataset -> Nextcloud groups
GROUPS = {'intern': 'intern', 'staff': 'staff', 'manager': 'manager',
          'senior-manager': 'senior manager', 'lead-technician': 'lead technician'}
USERS_PER_GROUP = 2
# file tags the connector reads for Confidential Data Access / Data Sensitivity Level
TAGS = ['confidential', 'sensitivity-low', 'sensitivity-medium', 'sensitivity-high']
AUDIT_LOG = '/var/log/nextcloud/audit.log'


def env():
    return dict(line.split('=', 1) for line in (HERE / '.env').read_text().split() if '=' in line)


def occ(*args, check=True, extra_env=None):
    cmd = [DOCKER, 'exec', '-u', 'www-data']
    for k in (extra_env or {}):
        cmd += ['-e', k]
    cmd += [CONTAINER, 'php', 'occ', *args]
    r = subprocess.run(cmd, capture_output=True, text=True, env={**os.environ, **(extra_env or {})})
    if check and r.returncode != 0:
        raise RuntimeError(f"occ {' '.join(args)} failed:\n{r.stdout}{r.stderr}")
    return r.stdout.strip()


def test_users():
    return [(f'{gid}-{i:02d}', gid) for gid in GROUPS for i in range(1, USERS_PER_GROUP + 1)]


def main():
    cfg = env()

    # audit log: every login, file action, share and tag change, as JSON lines
    subprocess.run([DOCKER, 'exec', CONTAINER, 'sh', '-c',
                    'mkdir -p /var/log/nextcloud && chown www-data:www-data /var/log/nextcloud'], check=True)
    occ('app:enable', 'admin_audit')
    occ('config:system:set', 'log_type_audit', '--value=file')
    occ('config:system:set', 'logfile_audit', f'--value={AUDIT_LOG}')
    occ('config:system:set', 'log.condition', 'apps', '0', '--value=admin_audit')
    occ('config:system:set', 'logdateformat', '--value=c')           # ISO 8601 timestamps
    occ('config:system:set', 'logtimezone', '--value=UTC')
    # no sample files for new users: they flood the audit log on first login
    occ('config:system:set', 'skeletondirectory', '--value=')
    occ('config:system:set', 'templatedirectory', '--value=')
    print('audit log ->', AUDIT_LOG, '(cloud/logs/audit.log on this laptop)')

    # two-factor login (TOTP), used for the Through_MFA attribute
    if 'twofactor_totp' not in occ('app:list'):
        print(occ('app:install', 'twofactor_totp', check=False) or 'twofactor_totp install attempted')
    occ('app:enable', 'twofactor_totp', check=False)

    existing_groups = occ('group:list', '--output=json')
    for gid, name in GROUPS.items():
        if f'"{gid}"' not in existing_groups:
            occ('group:add', '--display-name', name, gid)
    existing_users = occ('user:list', '--output=json')
    for uid, gid in test_users():
        if f'"{uid}"' not in existing_users:
            occ('user:add', '--password-from-env', '--group', gid, '--display-name', uid, uid,
                extra_env={'OC_PASS': cfg['NC_TEST_PASSWORD']})
    print('groups:', ', '.join(GROUPS.values()))
    print('users :', ', '.join(u for u, _ in test_users()))

    existing_tags = occ('tag:list', '--output=json')
    for tag in TAGS:
        if f'"{tag}"' not in existing_tags:
            occ('tag:add', tag, 'public')
    print('tags  :', ', '.join(TAGS))

    configure_logins(cfg)


def configure_logins(cfg):
    """App passwords for 'app' users, a TOTP secret for 'mfa' users (kept in cloud/.state.json)."""
    state = json.loads(STATE.read_text()) if STATE.exists() else {}
    for uid, mode in LOGIN_MODES.items():
        entry = state.setdefault(uid, {})
        entry['mode'] = mode
        if mode == 'app' and 'app_password' not in entry:
            out = occ('user:auth-tokens:add', '-n', uid)
            entry['app_password'] = re.search(r'[A-Za-z0-9]{40,}', out).group(0)
        if mode == 'mfa' and 'totp_secret' not in entry:
            occ('twofactorauth:disable', uid, 'totp', check=False)    # start from a clean state
            api = httpx.Client(base_url=BASE, auth=(uid, cfg['NC_TEST_PASSWORD']),
                               headers={'OCS-APIRequest': 'true', 'Accept': 'application/json'})
            secret = api.post('/index.php/apps/twofactor_totp/settings/enable', json={'state': 1}).json()['secret']
            r = api.post('/index.php/apps/twofactor_totp/settings/enable',
                         json={'state': 2, 'code': pyotp.TOTP(secret).now()})
            r.raise_for_status()
            entry['totp_secret'] = secret
    STATE.write_text(json.dumps(state, indent=2))
    for mode in ('password', 'app', 'mfa'):
        print(f'{mode:8s}:', ', '.join(u for u, m in LOGIN_MODES.items() if m == mode))


if __name__ == '__main__':
    main()
