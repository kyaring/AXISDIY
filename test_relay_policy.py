"""Exercise the exact native hub gate and byte budget used by the release build."""
from pathlib import Path
import subprocess
import tempfile
import unittest

from sc_direct import relay_policy
import time


class RelayGateTests(unittest.TestCase):
    def test_authorized_pair_expiry_and_shared_budget(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            policy = root/'policy'
            relay_policy(policy,[('10.1.0.1','10.1.0.2','tcp',443)],time.monotonic()+8)
            src = root/'gate.c'
            src.write_text("""
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define LIMIT 100
struct node { const char *ip; };
static struct { int count; struct node nodes[3]; } net =
    {3, {{"10.1.0.1"},{"10.1.0.2"},{"10.1.0.3"}}}, *network = &net;
static int64_t now;
#include "axis_relay.inc"
int main(int argc, char **argv) {
    assert(!relay_allowed(0,1));
    setenv("AXIS_SC_RELAY_POLICY", argv[1], 1);
    assert(relay_allowed(0,1) && relay_allowed(1,0));
    assert(!relay_allowed(2,1) && !relay_allowed(-1,0));
    for (int i=0;i<128;i++) assert(relay_budget(1024));
    assert(!relay_budget(1));
    now = 1000;
    assert(relay_budget(1));
    FILE *out = fopen(argv[1],"w");
    assert(out);
    fputs("0\\n10.1.0.1 10.1.0.2\\n",out);
    fclose(out);
    assert(!relay_allowed(0,1));
}
""")
            exe = root/'gate'
            subprocess.run(['cc','-I',Path(__file__).resolve().parent,src,'-o',exe],check=True)
            subprocess.run([exe,policy],check=True,stderr=subprocess.DEVNULL)
