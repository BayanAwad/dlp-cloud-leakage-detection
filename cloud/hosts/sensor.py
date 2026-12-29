"""File sensor of one employee computer: one JSON line per file written or renamed.

Watches the work folders and the removable drive with inotify and records what a
file-integrity monitor would: time, path, size and hashes. For a zip file it also
lists the members (name, size, CRC-32). It knows nothing about labels or tags.
"""
import hashlib
import json
import os
import subprocess
import time
import zipfile
import zlib

WATCH = ['/home/work/Downloads', '/home/work/Documents', '/media/usb']
PC = os.environ['PC_NAME']


def describe(path):
    sha, crc, size = hashlib.sha256(), 0, 0
    with open(path, 'rb') as f:
        while chunk := f.read(1 << 20):
            sha.update(chunk); crc = zlib.crc32(chunk, crc); size += len(chunk)
    rec = {'size': size, 'sha256': sha.hexdigest(), 'crc32': crc}
    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as z:
            rec['members'] = [{'name': i.filename, 'size': i.file_size, 'crc32': i.CRC} for i in z.infolist()]
    return rec


def main():
    out = open(f'/hostlogs/{PC}.jsonl', 'a', encoding='utf-8')
    p = subprocess.Popen(['inotifywait', '-m', '-q', '-e', 'close_write', '-e', 'moved_to', '-e', 'delete',
                          '--format', '%e|%w%f', *WATCH], stdout=subprocess.PIPE, text=True)
    for line in p.stdout:
        event, path = line.rstrip('\n').split('|', 1)
        rec = {'time': time.time(), 'pc': PC, 'event': event.split(',')[0].lower(), 'path': path,
               'removable': path.startswith('/media/usb')}
        if rec['event'] != 'delete':
            try:
                rec.update(describe(path))
            except OSError as e:                      # gone again before it could be read (zip's temporary file)
                rec['error'] = type(e).__name__
        out.write(json.dumps(rec) + '\n'); out.flush()


if __name__ == '__main__':
    main()
