"""Hands of the simulated employee: runs one work session on this computer.

Started by `docker exec -i` for one session. The first line on stdin says who logs in
(credentials arrive this way only; nothing is stored in the image). Every further line
is one action; the answer is one JSON line with the result and this computer's clock.
"""
import base64
import json
import subprocess
import sys
import time

import httpx

sys.path.insert(0, '/opt/lab')
from nc import Session  # noqa: E402  (cloud/nc.py, mounted read-only)

WEB = 'http://10.10.0.20'                             # the company's web gateway
DOWN, DOCS, USB = '/home/work/Downloads', '/home/work/Documents', '/media/usb'


class Pc:
    def __init__(self, hello):
        self.s = Session(hello['uid'], hello['env'], hello['state'], base='http://10.10.0.2')

    def cloud(self, method, *args):
        return getattr(self.s, method)(*args)

    def cloud_write(self, method, name, content):
        return getattr(self.s, method)(name, base64.b64decode(content))

    def save(self, name):                             # download a cloud file into Downloads
        r = self.s._do('GET', f'{self.s.dav}/{name}')
        with open(f'{DOWN}/{name}', 'wb') as f:
            f.write(r.content)
        return r.headers.get('X-Request-Id'), f'{DOWN}/{name}'

    def send_back(self, path, name):                  # upload a local file to the cloud
        with open(path, 'rb') as f:
            return self.s.upload(name, f.read())

    def run(self, *cmd):                              # cp, mv, zip, rm: the real programs
        subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL)

    def excerpt(self, path, new, size):               # part of a file saved as a new file
        with open(path, 'rb') as f, open(new, 'wb') as g:
            g.write(f.read(size))

    def append(self, path, content):                  # edit the local copy
        with open(path, 'ab') as f:
            f.write(base64.b64decode(content))

    def web_upload(self, path, site):
        with open(path, 'rb') as f:
            r = httpx.put(f'{WEB}/{path.rsplit("/", 1)[-1]}', content=f.read(), headers={'Host': site}, timeout=120)
        r.raise_for_status()


def main():
    pc = None
    for line in sys.stdin:
        msg, t0 = json.loads(line), time.time()
        try:
            if pc is None:
                pc, res = Pc(msg), None
            else:
                res = getattr(pc, msg['op'])(*msg['args'])
            ans = {'ok': True, 'result': res}
        except Exception as e:
            ans = {'ok': False, 'error': f'{type(e).__name__}: {e}'}
        print(json.dumps({**ans, 't0': t0, 't1': time.time()}), flush=True)


if __name__ == '__main__':
    main()
