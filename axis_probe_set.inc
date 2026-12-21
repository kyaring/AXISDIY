/* In large S/C networks probe only peers named by the current signed lease.
 * ACL enforcement stays in nftables. Standalone Mesh keeps its normal cadence. */
static unsigned char probe_enabled[LIMIT];
static int64_t next_probe_reload;
static const char *probe_file;

static void update_probe_set(void) {
    if (now < next_probe_reload)
        return;
    next_probe_reload = now + 500;
    probe_file = getenv("AXIS_WAN_PROBE_FILE");
    if (!probe_file)
        return;
    memset(probe_enabled, 0, sizeof probe_enabled);
    FILE *in = fopen(probe_file, "r");
    if (!in)
        return;
    char ip[64];
    while (fgets(ip, sizeof ip, in)) {
        ip[strcspn(ip, "\n")] = 0;
        for (int i = 0; i < network->count; i++)
            if (!strcmp(ip, network->nodes[i].ip)) {
                probe_enabled[i] = 1;
                break;
            }
    }
    fclose(in);
}
