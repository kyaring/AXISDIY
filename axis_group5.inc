static int wide(const Policy *p) { return !memcmp(p->magic, "AXISWN6", 8); }

typedef struct {
    uint8_t ct[AXIS_MLKEM_CT_LEN], encrypted[GROUP5][32], tag[16];
} Group5Box;
static struct {
    struct {
        char magic[8], version[21];
        uint8_t count, hub;
        Card nodes[GROUP5];
        uint8_t admin[AXIS_DSA_PK];
        Group5Box boxes[GROUP5];
        MemberInfo info[GROUP5];
    } p;
    uint8_t sig[AXIS_DSA_SIG];
} group5;

static void convert_group5(Bundle *b, int decode) {
#define FIELD(previous, current) do { if (decode) memcpy(current, previous, sizeof(previous)); else memcpy(previous, current, sizeof(previous)); } while (0)
    FIELD(group5.p.magic, b->p.magic);
    FIELD(group5.p.version, b->p.version);
    FIELD(group5.p.nodes, b->p.nodes);
    FIELD(group5.p.admin, b->p.admin);
    FIELD(group5.p.info, b->p.info);
    FIELD(group5.sig, b->sig);
    for (int i = 0; i < GROUP5; i++) {
        FIELD(group5.p.boxes[i].ct, b->p.boxes[i].ct);
        FIELD(group5.p.boxes[i].encrypted, b->p.boxes[i].encrypted);
        FIELD(group5.p.boxes[i].tag, b->p.boxes[i].tag);
    }
#undef FIELD
    if (decode) { b->p.count = group5.p.count; b->p.hub = group5.p.hub; }
    else { group5.p.count = b->p.count; group5.p.hub = b->p.hub; }
}
