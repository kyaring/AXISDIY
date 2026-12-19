/* Peer TCP is a separate authenticated AXIS session; never a hub relay.
 * Explicit IPv4 candidates: AXIS_PEER_TCP_FILE lines "overlay-ip outer-ip port".
 * Explicit mode: only lower roster index dials the listener.
 * Automatic mode: both bind AXIS_PEER_TCP_PORT and dial at shared 4-second
 * UTC boundaries. Only the lower index initiates AXIS authentication.
 * No listener in automatic mode: the fixed TCP four-tuple admits one socket.
 */
#include <time.h>
static int peer_listener = -1;
static int peer_auto, peer_port;
static time_t peer_round, peer_loaded;
static Addr peer_candidates[LIMIT];
static int64_t peer_retry[LIMIT];

static Stream *peer_stream(int i) {
    for (int j = 1; j < slots; j++)
        if (streams[j].active && streams[j].peer == i)
            return streams + j;
    return NULL;
}
int peer_send(int i, const void *b, size_t n) {
    Stream *s = peer_stream(i);
    if (!s || s->fail || !s->ready)
        return 0;
    queue(s, 'D', b, n);
    return !s->fail;
}
static void peer_attach(Stream *s, int fd, Addr *addr, int expected) {
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    s->fd = fd;
    s->address = *addr;
    s->purpose = 1;
    s->automatic = peer_auto;
    s->peer = expected;
    s->active = 1;
    s->deadline = now + (peer_auto ? 3000 : 5000);
    if (axis_device_init(&s->dev, hub_private, network->count)) {
        s->fail = 1;
        return;
    }
    for (int i = 0; i < network->count; i++) {
        if (i == local_id)
            continue;
        axis_dpeer *p = axis_device_add_peer(&s->dev, members[i].key, psk[i], &path);
        if (!p) {
            s->fail = 1;
            return;
        }
        if (i == expected)
            s->remote = p;
    }
    if (expected >= 0 && (!peer_auto || local_id < expected)) {
        axis_keypair *kp = tx(s);
        if (kp)
            axis_keypair_put(kp);
    }
}
static void peer_accept(void) {
    Addr addr = {0};
    socklen_t len = sizeof addr;
    int fd = accept4(peer_listener, &addr.sa, &len, SOCK_NONBLOCK | SOCK_CLOEXEC);
    if (fd < 0)
        return;
    for (int j = 1; j < slots; j++)
        if (!streams[j].active) {
            peer_attach(streams + j, fd, &addr, -1);
            return;
        }
    close(fd);
}
static void peer_load(void) {
    const char *file = getenv(peer_auto ? "AXIS_PEER_TCP_AUTO_FILE" : "AXIS_PEER_TCP_FILE");
    if (peer_auto) memset(peer_candidates, 0, sizeof peer_candidates);
    if (!file)
        return;
    FILE *in = fopen(file, "r");
    CHECK(in, "cannot open peer TCP candidates");
    char line[256], overlay[64], outer[64], extra;
    unsigned p;
    while (fgets(line, sizeof line, in)) {
        CHECK(sscanf(line, "%63s %63s %u %c", overlay, outer, &p, &extra) == 3 &&
              p > 0 && p <= 65535, "invalid peer TCP candidate");
        int i;
        for (i = 0; i < network->count; i++)
            if (!strcmp(overlay, network->nodes[i].ip))
                break;
        /* A candidate for a not-yet-present signed member is ignored. */
        if (i == network->count || i == local_id)
            continue;
        Addr a = {0};
        a.v4.sin_family = AF_INET;
        a.v4.sin_port = htons(p);
        CHECK(inet_pton(AF_INET, outer, &a.v4.sin_addr) == 1 && valid_address(&a),
              "invalid peer TCP IPv4 address");
        CHECK(!peer_candidates[i].sa.sa_family, "duplicate peer TCP candidate");
        peer_candidates[i] = a;
    }
    CHECK(!ferror(in), "cannot read peer TCP candidates");
    fclose(in);
}
static void peer_init(void) {
    const char *p = getenv("AXIS_PEER_TCP_PORT");
    peer_auto = getenv("AXIS_PEER_TCP_AUTO_FILE") != NULL;
    if (p) {
        char *end;
        long n = strtol(p, &end, 10);
        CHECK(*p && !*end && n > 0 && n <= 65535, "invalid peer TCP port");
        peer_port = n;
        if (!peer_auto) {
            Addr a = {0};
            a.v4.sin_family = AF_INET;
            a.v4.sin_port = htons(n);
            peer_listener = bound(0, SOCK_STREAM, a);
            CHECK(peer_listener >= 0, "cannot bind peer TCP listener");
        }
    }
    peer_load();
}
static void peer_tick(void) {
    time_t wall = time(NULL);
    if (peer_auto && peer_loaded != wall) {
        peer_loaded = wall;
        peer_load();
    }
    for (int j = 1; j < slots; j++) {
        Stream *s = streams + j;
        if (!s->active || s->fail || !s->remote || now < s->ping ||
            (peer_auto && local_id > s->peer && !s->auth_started))
            continue;
        axis_keypair *kp = tx(s);
        if (kp) {
            axis_keypair_put(kp);
            queue(s, 'P', digest, 32);
            s->ping = now + 1000;
        }
    }
    if (peer_auto) {
        if (wall % 4 || peer_round == wall) return;
        peer_round = wall;
    }
    for (int i = peer_auto ? 0 : local_id + 1; i < network->count; i++) {
        if (i == local_id) continue;
        if (!peer_candidates[i].sa.sa_family || peer_stream(i) || now < peer_retry[i] || now < peer_closing_until[i])
            continue;
        peer_retry[i] = now + 2000;
        for (int j = 1; j < slots; j++) {
            if (streams[j].active)
                continue;
            int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
            if (fd < 0) {
                peer_error(i, "socket", errno);
                break;
            }
            if (peer_auto) {
                if (!peer_socket_options(fd, i)) { close(fd); break; }
                int one = 1;
                Addr source = {0};
                source.v4.sin_family = AF_INET;
                source.v4.sin_port = htons(peer_port);
                if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one) ||
                    bind(fd, &source.sa, sizeof(struct sockaddr_in))) {
                    peer_error(i, "bind", errno);
                    close(fd);
                    break;
                }
            }
            if (!connect(fd, &peer_candidates[i].sa, sizeof(struct sockaddr_in)) || errno == EINPROGRESS)
                peer_attach(streams + j, fd, peer_candidates + i, i);
            else {
                peer_error(i, "connect", errno);
                close(fd);
            }
            break;
        }
    }
}
