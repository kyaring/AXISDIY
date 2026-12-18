"""Run real HTTPS lifecycle checks in an isolated namespace with loopback up."""
from pathlib import Path
import sys
from test_sc_web import run

if __name__ == '__main__':
    root = Path(sys.argv[1])
    root.mkdir(mode=0o700, parents=True, exist_ok=False)
    run(root, lifecycle=True)
    print('HTTPS lifecycle / concurrency / session logout passed')
