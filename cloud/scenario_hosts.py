"""Labelled activity on the employee computers (stage 5; rules fixed in hosts/DESIGN.md).

    .venv\\Scripts\\python cloud\\scenario_hosts.py --run host-base --episodes 60 --leak-share 0
    .venv\\Scripts\\python cloud\\scenario_hosts.py --run host-eval --episodes 100

Same options, files and labels as scenario.py. Every employee now works on their own
computer (a container), and new kinds of episodes use files after they have left the cloud.
Also writes cloud/runs/<run>/windows.jsonl: which computer each episode used, and when.
Only the evaluation reads it.
"""
import base64
import json
import subprocess
import sys
import time
from pathlib import Path

import scenario as sc
from nc import Session, public_download
from setup import DOCKER

HERE = Path(__file__).resolve().parent
PARTNER_SITE, PUBLIC_SITE = 'portal.partner.test', 'www.fileshare.test'
DOWN, DOCS, USB = '/home/work/Downloads', '/home/work/Documents', '/media/usb'

NORMAL_PC = {
    'pc-edit-copy':       (0, 2, None, 'download a confidential file, edit the copy, upload it back'),
    'pc-version-copy':    (0, 1, None, 'download a confidential file and keep a renamed version'),
    'pc-archive':         (0, 1, None, 'zip a confidential and an ordinary file, store the zip in the cloud'),
    'pc-usb-ordinary':    (0, 1.5, None, 'copy an ordinary file to a USB drive'),
    'pc-usb-meeting':     (0, 0.75, None, 'take a confidential file on USB to an approved meeting'),
    'pc-portal-partner':  (0, 0.75, None, "upload a confidential file to the partner's portal"),
    'pc-web-ordinary':    (0, 1.5, None, 'upload an ordinary file or report to a public site'),
}
LEAKS_PC = {
    'leak-partner-link':  (1, 0.5, None, "leak a confidential file by link; it is opened from the partner's address"),
    'pc-leak-usb':        (1, 1, None, 'copy a confidential file to a USB drive'),
    'pc-leak-usb-renamed': (1, 1, None, 'the same, under another file name'),
    'pc-leak-web':        (1, 1, None, 'upload a confidential file to a public site'),
    'pc-leak-zip-web':    (1, 1, None, 'zip a confidential file and upload the zip to a public site'),
    'pc-leak-excerpt':    (1, 1, None, 'send only a part of a confidential file, by USB or to a public site'),
}


class PcSession:
    """A session on the user's own computer, with the same methods as nc.Session."""
    run_dir, episode = None, None                   # set for each run and episode

    def __init__(self, uid, env, state):
        self.uid, self.mode, self.pc = uid, state[uid]['mode'], f'pc-{uid}'
        self.p = subprocess.Popen([DOCKER, 'exec', '-i', f'dlp-cloud-{self.pc}-1', 'python', '-u', '/opt/pc/worker.py'],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, encoding='utf-8')
        self.t0 = self.t1 = None
        env = {'NC_TEST_PASSWORD': env['NC_TEST_PASSWORD']}
        self._ask({'uid': uid, 'env': env, 'state': {uid: state[uid]}})

    def _ask(self, msg):
        self.p.stdin.write(json.dumps(msg) + '\n'); self.p.stdin.flush()
        line = self.p.stdout.readline()
        if not line:
            raise RuntimeError(f'{self.pc}: the session ended unexpectedly')
        a = json.loads(line)
        self.t0, self.t1 = self.t0 or a['t0'], a['t1']
        if not a['ok']:
            raise RuntimeError(f'{self.pc}: {a["error"]}')
        return a['result']

    def do(self, op, *args):
        return self._ask({'op': op, 'args': args})

    # the cloud actions scenario.run_episode uses
    def read(self, name): return self.do('cloud', 'read', name)
    def move(self, name, new): return self.do('cloud', 'move', name, new)
    def delete(self, name): return self.do('cloud', 'delete', name)
    def share_user(self, name, to, permissions=1): return self.do('cloud', 'share_user', name, to, permissions)
    def share_link(self, name): return self.do('cloud', 'share_link', name)
    def upload(self, name, content): return self.do('cloud_write', 'upload', name, base64.b64encode(content).decode())
    def modify(self, name, content): return self.do('cloud_write', 'modify', name, base64.b64encode(content).decode())

    def close(self):
        if self.p.poll() is None:
            self.p.stdin.close(); self.p.wait(timeout=20)
        if PcSession.episode is not None and self.t0:
            with open(PcSession.run_dir / 'windows.jsonl', 'a', encoding='utf-8') as f:
                f.write(json.dumps({'episode': PcSession.episode, 'pc': self.pc, 't0': self.t0, 't1': self.t1}) + '\n')
        self.t0 = None


def run_episode(ep, s, files, users, rng, run, log, accomplice=None):
    PcSession.episode = ep['episode']
    try:
        if ep['kind'] in NORMAL_PC or ep['kind'] in LEAKS_PC:
            pc_episode(ep, s, files, rng, run, log)
        else:
            base_episode(ep, s, files, users, rng, run, log, accomplice)
    finally:
        s.close()                                  # also when an action failed: the window is still recorded


def pc_episode(ep, s, files, rng, run, log):
    uid, kind, label = ep['user'], ep['kind'], ep['label']
    my, tag = files[uid], f'{run}-e{ep["episode"]}'
    conf = my[rng.choice(['conf-1', 'conf-2'])]
    plain = my[rng.choice(['doc-1', 'doc-2', 'report'])]
    act = lambda action, name, rid=None: log(rid, kind, label, ep['episode'], uid, s.mode, action, name)

    def save(name):                                # cloud -> Downloads
        rid, path = s.do('save', name); act('read', name, rid)
        time.sleep(rng.uniform(.5, 2))             # people do not act in the same instant
        return path

    def run_cmd(action, name, *cmd):
        s.do('run', *cmd); act(f'pc:{action}', name)

    def web(path, site):
        s.do('web_upload', path, site); act(f'pc:upload:{site}', path)

    if kind == 'pc-edit-copy':
        path = save(conf); s.do('append', path, base64.b64encode(rng.randbytes(2000)).decode()); act('pc:edit', path)
        act('write', conf, s.do('send_back', path, conf)[0])
    elif kind == 'pc-version-copy':
        path = save(conf); run_cmd('copy', conf, 'cp', path, f'{DOCS}/{tag}-version2.txt')
    elif kind == 'pc-archive':
        a, b, z = save(conf), save(plain), f'{DOCS}/{tag}-archive.zip'
        run_cmd('zip', z, 'zip', '-q', '-j', z, a, b)
        name = f'{tag}-archive.zip'; act('write', name, s.do('send_back', z, name)[0])
    elif kind == 'pc-usb-ordinary':
        path = save(plain); run_cmd('usb', plain, 'cp', path, f'{USB}/')
    elif kind in ('pc-usb-meeting', 'pc-leak-usb'):
        path = save(conf); run_cmd('usb', conf, 'cp', path, f'{USB}/')
    elif kind == 'pc-portal-partner':
        web(save(conf), PARTNER_SITE)
    elif kind == 'pc-web-ordinary':
        web(save(plain), PUBLIC_SITE)
    elif kind == 'leak-partner-link':
        act('read', conf, s.read(conf)[0])
        rid, url = s.share_link(conf); act('share-link', conf, rid)
        time.sleep(rng.uniform(1, 4))
        rid, _ = public_download(url, 'partner'); log(rid, kind, label, ep['episode'], uid, 'outside', 'download:partner', conf)
    elif kind == 'pc-leak-usb-renamed':
        path, new = save(conf), f'{DOCS}/{tag}-notes.txt'
        run_cmd('rename', conf, 'mv', path, new); run_cmd('usb', new, 'cp', new, f'{USB}/')
    elif kind == 'pc-leak-web':
        web(save(conf), PUBLIC_SITE)
    elif kind == 'pc-leak-zip-web':
        path, z = save(conf), f'{DOCS}/{tag}-files.zip'
        run_cmd('zip', z, 'zip', '-q', '-j', z, path); web(z, PUBLIC_SITE)
    elif kind == 'pc-leak-excerpt':
        path, new = save(conf), f'{DOCS}/{tag}-part.txt'
        s.do('excerpt', path, new, rng.randint(20_000, 200_000)); act('pc:excerpt', new)
        if rng.random() < .5:
            run_cmd('usb', new, 'cp', new, f'{USB}/')
        else:
            web(new, PUBLIC_SITE)


def prepare(*args):
    """The users' cloud files are set up as before; that is not employee activity."""
    sc.Session = Session
    try:
        return base_prepare(*args)
    finally:
        sc.Session = PcSession


base_episode, base_prepare = sc.run_episode, sc.prepare
if __name__ == '__main__':
    sc.NORMAL.update(NORMAL_PC); sc.LEAKS.update(LEAKS_PC)
    sc.run_episode, sc.prepare, sc.Session = run_episode, prepare, PcSession
    PcSession.run_dir = HERE / 'runs' / sys.argv[sys.argv.index('--run') + 1]
    sc.main()
