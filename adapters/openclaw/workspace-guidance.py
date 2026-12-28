#!/usr/bin/python3
"""Update only the marked gateway guidance, or restore it if unchanged."""
import os
from pathlib import Path
import stat
import sys
import tempfile

BEGIN = '<!-- lmice coding_delegate begin -->'
END = '<!-- lmice coding_delegate end -->'


def replace(path, data):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError('workspace file must be a regular file')
    fd, name = tempfile.mkstemp(prefix='.agents-', dir=path.parent)
    try:
        os.fchmod(fd, stat.S_IMODE(info.st_mode))
        with os.fdopen(fd, 'w') as out:
            out.write(data)
        os.replace(name, path)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def main():
    action, file, backup, installed, guidance = sys.argv[1:]
    path, backup, installed = map(Path, (file, backup, installed))
    if action == 'update':
        current = path.read_text()
        block = Path(guidance).read_text().strip()
        if not block.startswith(BEGIN) or not block.endswith(END):
            raise ValueError('bad guidance')
        if current.count(BEGIN) != current.count(END) or current.count(BEGIN) > 1:
            raise ValueError('ambiguous guidance markers')
        if BEGIN in current:
            start = current.index(BEGIN)
            end = current.index(END, start) + len(END)
            updated = current[:start] + block + current[end:]
        else:
            updated = current.rstrip() + '\n\n' + block + '\n'
        # Exclusive creation preserves the previous snapshot and avoids races.
        for target, content in ((backup, current), (installed, updated)):
            fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, 'w') as out:
                out.write(content)
        replace(path, updated)
    elif action == 'rollback':
        if path.read_text() != installed.read_text():
            raise ValueError('workspace changed since update; leaving it intact')
        replace(path, backup.read_text())
    else:
        raise ValueError('action')


if __name__ == '__main__':
    main()
