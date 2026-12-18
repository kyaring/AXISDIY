"""Local lifecycle serialization; lock files are never unlinked."""
import fcntl
import json
import os
from pathlib import Path
import shutil
import time


def lock(root, name, wait=True):
    fd = os.open(root/name, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    stream = os.fdopen(fd, 'a')
    try:
        fcntl.flock(stream, fcntl.LOCK_EX | (0 if wait else fcntl.LOCK_NB))
    except BaseException:
        stream.close()
        raise
    return stream


def prepare(root):
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    st = root.lstat()
    if root.is_symlink() or st.st_uid != os.getuid() or st.st_mode & 0o077:
        raise PermissionError('state must be an owned private directory (0700)')


def stopped(root):
    return (root/'stopped').exists()


def pause(root, seconds):
    deadline = time.monotonic() + seconds
    while not stopped(root) and time.monotonic() < deadline:
        time.sleep(min(.1, max(0, deadline-time.monotonic())))


def stop(root):
    # Called under command.lock: explicit up cannot race stop/identity removal.
    (root/'stopped').touch(mode=0o600)
    deadline = time.monotonic() + 35
    while True:
        try:
            return lock(root, 'lock', False)
        except BlockingIOError:
            if time.monotonic() >= deadline:
                raise TimeoutError('client has not stopped; identity retained, retry logout')
            time.sleep(.1)


def erase(root):
    for name in ('identity', 'binding.json'):
        (root/name).unlink(missing_ok=True)
    network = root/'network'
    if network.is_symlink():
        network.unlink()
    elif network.exists():
        shutil.rmtree(network)
