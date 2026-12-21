"""Apply the direct-only Mesh patch to the exact AXIS v13 source archive.

This produces a separate direct-only engine; never apply to the legacy binary.
Run: python3 axis_direct_patch.py /persistent/path/to/AXIS-checkout
"""
import hashlib
from pathlib import Path
import sys

REVISION = "5ca205db17a9e54ab84880f65a8f98a51dd68493"


def patch(root):
    root = Path(root)
    changes = {
        "main.c": [('    if (argc < 2 || !strcmp(argv[1], "--help")) {', '    if (argc == 2 && !strcmp(argv[1], "--direct-only-version")) {\n        puts("axis-sc-direct-v1 5ca205db17a9e54ab84880f65a8f98a51dd68493");\n        return 0;\n    }\n    if (argc >= 3 && !strcmp(argv[1], "migrate-card")) {\n        migrate(argv[2], argc == 4 ? argv[3] : NULL, 1, NULL);\n        return 0;\n    }\n    if (argc == 4 && !strcmp(argv[1], "migrate-key")) {\n        migrate(argv[2], NULL, 0, argv[3]);\n        return 0;\n    }\n    if (argc < 2 || !strcmp(argv[1], "--help")) {\n'), ('static void sign_cards(int n, char **args) {', 'static void migrate(const char *path, const char *ip, int card_mode, const char *out) {\n    SigningKey k;\n    {\n        enum { LEGACY = 32 + AXIS_DSA_SK + AXIS_MLKEM_SK_LEN + 32 + AXIS_DSA_PK + AXIS_MLKEM_PK_LEN };\n        uint8_t raw[LEGACY];\n        read_exact(path, raw, sizeof raw, 1);\n        memcpy(k.seed, raw, 32);\n        memcpy(k.sk, raw + 32, AXIS_DSA_SK);\n        memcpy(k.kem, raw + 32 + AXIS_DSA_SK, AXIS_MLKEM_SK_LEN);\n        memcpy(k.auth.pk, raw + 32 + AXIS_DSA_SK + AXIS_MLKEM_SK_LEN + 32, AXIS_DSA_PK);\n        memcpy(k.auth.kem, raw + 32 + AXIS_DSA_SK + AXIS_MLKEM_SK_LEN + 32 + AXIS_DSA_PK, AXIS_MLKEM_PK_LEN);\n        uint8_t node[32];\n        axis_node_id(node, k.seed);\n        CHECK(!memcmp(node, raw + 32 + AXIS_DSA_SK + AXIS_MLKEM_SK_LEN, 32), "legacy identity public node mismatch");\n        axis_wipe(raw, sizeof raw);\n    }\n    if (card_mode) {\n        CHECK(ip, "migration requires an IPv4 address");\n        host(ip);\n        Card c = {.auth = k.auth};\n        uint8_t pub[32];\n        axis_node_id(pub, k.seed);\n        hex(c.key, pub, 32);\n        strcpy(c.ip, ip);\n        Proof p = {.auth = k.auth};\n        CHECK(!axis_dsa_sign(p.sig, &c, sizeof c, purpose(0), k.sk), "card signature failed");\n        char text[sizeof p * 2 + 1];\n        hex(text, (uint8_t *)&p, sizeof p);\n        printf("{\\"key\\":\\"%s\\",\\"address\\":\\"%s\\",\\"pq\\":\\"%s\\"}\\n", c.key, c.ip, text);\n    } else {\n        CHECK(out, "migrate-key requires output path");\n        int fd = open(out, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);\n        CHECK(fd >= 0 && write(fd, &k, sizeof k) == (ssize_t)sizeof k && !fsync(fd) && !close(fd),\n              "cannot save migrated private identity");\n    }\n    axis_wipe(&k, sizeof k);\n}\nstatic void sign_cards(int n, char **args) {')],
        "node.c": [
            ('streams->active && streams->peer >= 0 ? "relay" : "waiting"', '"direct unavailable"'),
            ("else if (streams->peer >= 0) {", "else if (streams->peer >= 0 && l->known && relay_allowed(local_id,i)) {"),
            ('available via relay', 'awaiting authenticated direct path'),
            ("*b == 'F' && l->known", "*b == 'F' && relay_allowed(local_id,i) && l->known"),
        ],
        "hub.c": [
            ("((*b == 'F' && n > 33 && n <= 2081) || (*b == 'X' && n > 106 && n <= 3805))", "(*b == 'F' && n > 33 && n <= 2081)"),
            ("if (dst && dst != s) {", "if (dst && dst != s && relay_allowed(s->peer,dst->peer) && relay_budget(n)) {"),
        ],
        "transport.c": [
            ("// Defer peer setup until the initiator returns its confirmation.", "// Load signed peers before HELLO: this core requires per-peer admission."),
            ("type == AXIS_MSG_CONF && !s->dev.npeers", "type == AXIS_MSG_HELLO && !s->dev.npeers"),
            ("""void queue(Stream *s, uint8_t kind, const void *data, size_t n) {
""", """void queue(Stream *s, uint8_t kind, const void *data, size_t n) {
    /* Reject X unconditionally; F requires a configured relay policy path. */
    if (kind == 'X' || (kind == 'F' && !getenv("AXIS_SC_RELAY_POLICY"))) {
        s->fail = 1;
        return;
    }
"""),
            ("    relay = only;", '    CHECK(!only, "direct-only build rejects relay-only");\n    relay = 0;'),
        ],
    }
    from axis_capacity_patch import capacity_changes
    for name, edits in capacity_changes().items():
        changes.setdefault(name, []).extend(edits)
    from axis_peer_tcp import transform
    changes["transport.h"] = [("#pragma once", "#pragma once\n#include <stddef.h>\nint relay_allowed(int,int);\nint relay_budget(size_t);")]
    changes["transport.c"].append(("int lookup(const uint8_t *key) {", Path(__file__).with_name("axis_relay.inc").read_text() + "\nint lookup(const uint8_t *key) {"))
    pending = []
    for filename, replacements in changes.items():
        path = root / "mesh/native" / filename
        original = path.read_bytes()
        if hashlib.sha256(original).hexdigest() != HASHES[filename]:
            raise ValueError("wrong or already patched upstream source: " + filename)
        content = original.decode()
        for old, new in replacements:
            if old not in content:
                raise ValueError("missing patch context: " + filename)
            content = content.replace(old, new)
        pending.append((path, transform(filename, content)))
    for path, content in pending:
        path.write_text(content)


HASHES = {"main.c": '7697ba32bec9e3b245cb850147b445d21b3bcefe9b1f88262936c268f97b56ec', 'node.c': 'e85cb463bc89b21d8e4db360ec68ba614c72d56ebea026aeb918b38d48d7e267', 'hub.c': '273ecf107cf550aa3dbc09fc5d1ad178385847fc3ff2ffe2c29f04fd1da64894', 'transport.c': 'a58f8c5d72118eed6476c7aab7f1b52f6eba85543711255de853f1d654797048'}
HASHES["transport.h"] = "c86f8f2b77fcd7cebad8b0cd6dad5a225a4fd7843e9b99b2f1a4eeb56607d166"
HASHES.update({'mesh.h': '4f6a7d5e631d8034c88f4226da8c4c93a13a9c1f045b855042dada77bab928b9', 'roster.h': '281517a4965ffecd994146eb4a17b5750c02318eec723a98f11696650ca2d927', 'lan.c': '7fe076f15733368f814ac0e6e8af040f223dff9046551448c7896143b5db7d0f'})
if __name__ == "__main__":
    patch(sys.argv[1])
