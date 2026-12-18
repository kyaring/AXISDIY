"""Persistent isolated direct lab: unshare -Urnm python3 test_direct_lab.py ENGINE DIR."""
from contextlib import ExitStack
import os
from pathlib import Path
import sys
from test_solo_lab import isolated, mount_owned, lab

if __name__ == '__main__':
    if not isolated() or not mount_owned():
        sys.exit('use unshare -Urnm')
    os.umask(0o077)
    os.environ['SC_TEST_DIRECT'] = '1'
    root = Path(sys.argv[2]).resolve()
    root.mkdir(mode=0o700,parents=True,exist_ok=False)
    with ExitStack() as stack:
        lab(Path(sys.argv[1]).resolve(), root, stack, sc=True)
