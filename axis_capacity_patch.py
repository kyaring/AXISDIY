"""Extend only WAN rosters, preserving both historical signed wire formats."""
from pathlib import Path


def capacity_changes():
    compat = Path(__file__).with_name('axis_group5.inc').read_text()
    return {
        'mesh.h': [('LIMIT = 17, LEGACY = LIMIT + 1, SLOTS = 100',
                    'LIMIT = 100, LEGACY = 18, GROUP5 = 100, SLOTS = LIMIT + 1')],
        'lan.c': [('32 * LIMIT + 1','32 * (LEGACY - 1) + 1'), ('Peer peers[LIMIT]', 'Peer peers[LEGACY - 1]')],
        'node.c': [
            ('void node_tick(void) {', Path(__file__).with_name('axis_probe_set.inc').read_text() +
             '\nvoid node_tick(void) {\n    update_probe_set();'),
            ('if (links[i].known) {','if (links[i].known && (!probe_file || probe_enabled[i])) {')],
        'roster.h': [
            ('static OldBundle legacy;', 'static OldBundle legacy;\n' + compat),
            ('(group(p) ? SLOTS : LEGACY)', '(group(p) ? GROUP5 : wide(p) ? SLOTS : LEGACY)'),
            ('return group(p) ? "AXIS direct roster v5"', 'return wide(p) ? "AXIS WAN roster v6" : group(p) ? "AXIS direct roster v5"'),
            ('group(p) ? sizeof *p : sizeof(OldPolicy)', 'wide(p) ? sizeof *p : group(p) ? sizeof group5.p : sizeof(OldPolicy)'),
            ('if (group(&b->p)) return b;', 'if (wide(&b->p)) return b;\n    if (group(&b->p)) { convert_group5(b, 0); return &group5; }'),
            ('read_exact(path, b, sizeof *b, secret);','''if (st.st_size == sizeof group5) {
            read_exact(path, &group5, sizeof group5, secret);
            CHECK(!memcmp(group5.p.magic, "AXISPQ5", 8), "invalid group format");
            convert_group5(b, 1);
            return;
        }
        read_exact(path, b, sizeof *b, secret);'''),
            ('CHECK(group(&b->p), "invalid membership', 'CHECK(wide(&b->p), "invalid membership')],
        'main.c': [
            ('!p->hub && p->count <= SLOTS','!p->hub && p->count <= GROUP5'),
            ('(!memcmp(p->magic, "AXISPQ4", 8) && p->count <= LIMIT && p->hub <= 1)',
             '(wide(p) ? (p->hub == 1 && p->count <= LIMIT) : (!memcmp(p->magic, "AXISPQ4", 8) && p->count < LEGACY && p->hub <= 1))'),
            ('CHECK(p->count < SLOTS, "too many cards")','CHECK(p->count < LIMIT, "too many cards")'),
            ('} else CHECK(p->count <= LIMIT, "too many cards without --map");','''} else if (hub && p->count >= LEGACY) strcpy(p->magic, "AXISWN6");
    else CHECK(p->count < LEGACY, "too many cards without --map");'''),
            ('    if (argc < 2 || !strcmp(argv[1], "--help")) {','''    if (argc == 2 && !strcmp(argv[1], "--wan-capacity")) {
        puts("100");
        return 0;
    }
    if (argc < 2 || !strcmp(argv[1], "--help")) {''')]
    }
