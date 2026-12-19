/* Linux peer TCP lifecycle; transport errors do not change AXIS authentication. */
#include <time.h>
#define PEER_USER_TIMEOUT_MS 5000
static unsigned peer_errors[LIMIT];
static int64_t peer_closing_until[LIMIT];

static void peer_error(int member, const char *operation, int error) {
    unsigned count = member >= 0 && member < LIMIT ? ++peer_errors[member] : 1;
    fprintf(stderr, "peer_tcp time=%lld member=%d operation=%s class=%s errno=%d message=%s consecutive=%u\n",
            (long long)time(NULL), member, operation,
            error == EADDRNOTAVAIL ? "local_tuple_busy" : "transport_error",
            error, strerror(error), count);
}

static int peer_socket_options(int fd, int member) {
    unsigned timeout = PEER_USER_TIMEOUT_MS;
    if (setsockopt(fd, IPPROTO_TCP, TCP_USER_TIMEOUT, &timeout, sizeof timeout)) {
        peer_error(member, "user_timeout", errno);
        return 0;
    }
    return 1;
}

static void peer_before_close(Stream *s) {
    if (!s->automatic)
        return; /* Preserve the explicit path's existing graceful close. */
    /* drop() is only used for a failed/expired session; normal business stays open.
     * A supervisor shutdown also invalidates the transport and calls drop(). */
    struct linger abortive = {.l_onoff = 1, .l_linger = 0};
    if (setsockopt(s->fd, SOL_SOCKET, SO_LINGER, &abortive, sizeof abortive))
        peer_error(s->peer, "abortive_close", errno);
    if (s->peer >= 0 && s->peer < LIMIT)
        peer_closing_until[s->peer] = now + 1000;
    fprintf(stderr, "peer_tcp time=%lld member=%d operation=close class=abnormal_session abortive=1\n",
            (long long)time(NULL), s->peer);
}

static void peer_shutdown(void) {
    for (int i = 1; i < slots; i++) {
        Stream *s = streams + i;
        if (s->active && s->automatic) {
            peer_before_close(s);
            close(s->fd);
            s->active = 0;
        }
    }
}
