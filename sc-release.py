"""Build standalone S/C Python zipapps with sha256sum-compatible checksums."""
import argparse
import hashlib
from pathlib import Path
import shutil
import tempfile
import zipapp

from sc_origin import origin

parser = argparse.ArgumentParser()
parser.add_argument('output', type=Path)
parser.add_argument('--builtin-server', type=origin)
args = parser.parse_args()
src = Path(__file__).resolve().parent
if args.output.resolve() == src:
    parser.error("select an output directory outside the source root")
args.output.mkdir(parents=True, exist_ok=True)
checks = []
for role in ('server', 'client'):
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        modules = ['sc_subnet', 'sc_subnet_runtime', 'sc_direct', 'sc_lifecycle', 'sc_identity', 'sc_network', 'solo_enroll', 'control', 'node_adapter', 'sc_origin', 'sc_devices', 'sc_api', 'sc_api_routes', 'sc_policy', 'sc_exit', 'sc_dns']
        if role == 'server':
            modules.extend(['sc_web', 'sc_views', 'management'])
            (root/'__main__.py').write_text('from management import main\nmain()\n')
        else:
            shutil.copy(src/'axis-client', root/'__main__.py')
        for module in modules:
            shutil.copy(src/(module+'.py'), root)
        (root/'sc_distribution.py').write_text(f'SERVER = {args.builtin_server!r}\n')
        target = args.output/('axis-'+role)
        zipapp.create_archive(root, target, interpreter='/usr/bin/env python3')
        checks.append(f'{hashlib.sha256(target.read_bytes()).hexdigest()}  {target.name}\n')
(args.output/'SHA256SUMS').write_text(''.join(checks))
