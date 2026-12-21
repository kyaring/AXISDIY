#include <time.h>
/* Policy is atomically published by the local control agent. */
static unsigned char relay_pairs[LIMIT][LIMIT];
static int64_t relay_refresh, relay_until, relay_window;
static unsigned relay_bytes;
static unsigned long relay_packets;
static int relay_index(const char *ip) {
    for (int i = 0; i < network->count; i++)
        if (!strcmp(ip, network->nodes[i].ip)) return i;
    return -1;
}
int relay_allowed(int a, int b) {
    const char *file = getenv("AXIS_SC_RELAY_POLICY");
    if (!file || a < 0 || b < 0 || a >= network->count || b >= network->count) return 0;
    if (now >= relay_refresh) {
        relay_refresh = now + 250;
        relay_until = 0;
        memset(relay_pairs, 0, sizeof relay_pairs);
        FILE *in = fopen(file, "r");
        if (in) {
            long long expiry;
            char src[16], dst[16];
            struct timespec ts;
            if (!clock_gettime(CLOCK_MONOTONIC, &ts) && fscanf(in,"%lld",&expiry) == 1) {
                long long left = expiry - (ts.tv_sec * 1000LL + ts.tv_nsec / 1000000);
                if (left > 0 && left <= 60000) relay_until = now + left;
                while (fscanf(in,"%15s %15s",src,dst) == 2) {
                    int i = relay_index(src), j = relay_index(dst);
                    if (i >= 0 && j >= 0) relay_pairs[i][j] = relay_pairs[j][i] = 1;
                }
            }
            fclose(in);
        }
    }
    return now < relay_until && relay_pairs[a][b];
}
int relay_budget(size_t bytes) {
    if (now >= relay_window) {
        relay_window = now + 1000;
        relay_bytes = 0;
    }
    if (bytes > 131072 - relay_bytes) return 0;
    relay_bytes += bytes;
    if (!(relay_packets++ % 128)) fprintf(stderr,"hub relay packets=%lu\n",relay_packets);
    return 1;
}
