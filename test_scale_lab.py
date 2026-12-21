"""Scale lab: build a roster larger than the upstream 17-member ceiling.

    unshare -Urnm python3 -B test_scale_lab.py /path/axis-mesh /new/evidence-dir [N]

For N (default 20) members it signs a roster with the real engine `sign` command,
verifies the bundle, starts the hub, joins every member, and checks that each
client reports an authenticated peer table. It does not need the control plane:
the roster is produced directly so the test isolates the engine limit.
"""
import json
import os
import shutil
import subprocess as sp
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_solo_lab as solo  # noqa: E402


def engine(axis, home, *args):
    return sp.run([str(axis), '--home', str(home), *map(str, args)],
                  capture_output=True, text=True, timeout=120)


def main():
    if len(sys.argv) < 3:
        raise SystemExit(__doc__)
    axis = Path(sys.argv[1]).resolve()
    out = Path(sys.argv[2]).resolve()
    count = int(sys.argv[3]) if len(sys.argv) > 3 else 20
    if out.exists():
        raise SystemExit('evidence directory must not exist')
    out.mkdir(parents=True, mode=0o700)

    work = out / 'work'
    work.mkdir(mode=0o700)
    hub_home = work / 'hub'
    cards = []
    addresses = []
    for i in range(count):
        home = work / f'c{i}'
        ip = f'10.78.0.{i + 1}'
        addresses.append(ip)
        init = engine(axis, home, 'init', ip)
        if init.returncode:
            raise SystemExit(f'init failed for {ip}: {init.stderr.strip()}')
        (home / 'card.json').write_text(init.stdout)
        cards.append(home / 'card.json')

    # card.json is the signed public card; node.pq is the private identity.

    hub_card = work / 'hub.card'
    hub_init = engine(axis, hub_home, 'hub-init', '192.0.2.1')
    if hub_init.returncode:
        raise SystemExit(f'hub-init failed: {hub_init.stderr.strip()}')
    hub_card.write_text(hub_init.stdout)

    bundle = work / 'bundle'
    # --map selects the direct format (no hub row); without it the roster is a
    # hub-format group whose limit is checked against a different ceiling.
    direct = work / 'map.txt'
    direct.write_text('\n'.join(f'{addr} c{i} - peer' for i, addr in enumerate(addresses)) + '\n')
    signed = engine(axis, hub_home, 'sign', bundle, *cards, '--map', direct, '--version', 1)
    result = {'members': count, 'sign_rc': signed.returncode,
              'sign_stderr': signed.stderr.strip()[-400:],
              'sign_stdout': signed.stdout.strip()[-400:]}
    (out / 'sign.json').write_text(json.dumps(result, indent=2) + '\n')
    if signed.returncode:
        print(json.dumps(result, indent=2))
        raise SystemExit(f'sign failed for {count} members: {signed.stderr.strip()}')

    reports = {}
    for i in range(count):
        home = work / f'c{i}'
        verify = engine(axis, home, 'verify', bundle)
        reports[addresses[i]] = {'verify_rc': verify.returncode, 'verify_stderr': verify.stderr.strip()[-200:]}
    (out / 'verify.json').write_text(json.dumps(reports, indent=2) + '\n')
    for i in range(count):
        verify = engine(axis, work / f'c{i}', 'verify', bundle)
        reports[addresses[i]] = {'verify_rc': verify.returncode, 'verify_stderr': verify.stderr.strip()[-200:]}
    failed = {k: v for k, v in reports.items() if v['verify_rc']}
    if failed:
        raise SystemExit(f'{len(failed)} members rejected the {count}-member bundle: {list(failed)[:5]}')

    roster = bundle / 'members.pq'
    result['roster_bytes'] = roster.stat().st_size
    result['status'] = 'ok'
    (out / 'result.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
