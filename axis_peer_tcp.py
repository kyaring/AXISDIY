"""Fixed upstream transport adaptation; all inputs verified by axis_direct_patch."""
from pathlib import Path


def replace(text, old, new):
    if text.count(old) != 1:
        raise ValueError("peer TCP patch context not unique: " + old[:80])
    return text.replace(old, new, 1)


def transform(name, text):
    if name == 'main.c':
        return replace(text, '    if (argc < 2 || !strcmp(argv[1], "--help")) {',
                       '    if (argc == 2 && !strcmp(argv[1], "--peer-tcp-version")) {\n        puts("axis-peer-tcp-v3");\n        return 0;\n    }\n    if (argc < 2 || !strcmp(argv[1], "--help")) {')
    if name == 'transport.h':
        text = replace(text, 'CHANNELS = 2 * FAMILIES + LIMIT + CONNECTIONS',
                       'CHANNELS = 2 * FAMILIES + LIMIT + CONNECTIONS + 1')
        text = replace(text, 'int fd, f, active, fail;', 'int fd, f, active, fail, purpose, ready, auth_started, automatic;\n    int64_t ping;')
        return text + '\nint peer_send(int, const void *, size_t);\n'
    if name == 'node.c':
        return replace(text, '        if (l->active >= 0)\n            send_udp',
                       '        if (peer_send(i, b + 32, n))\n            continue;\n        if (l->active >= 0)\n            send_udp')
    if name != 'transport.c':
        return text
    text = replace(text, 'int lookup(const uint8_t *key) {', Path(__file__).with_name('axis_tcp_lifecycle.inc').read_text() + '\nint lookup(const uint8_t *key) {')
    text = replace(text, '    axis_device_free(&s->dev);', '    int control = !s->purpose;\n    peer_before_close(s);\n    axis_device_free(&s->dev);')
    text = replace(text, '    if (local_id >= 0) {\n        retry_at', '    if (local_id >= 0 && control) {\n        retry_at')
    text = replace(text, '        // Bind both login signatures', '''        if (s->purpose) {
            if (peer) {
                int i = lookup(peer->hs.pub);
                if (i < 0 || i == local_id || (s->remote && s->remote != peer) ||
                    (!s->remote && i >= local_id))
                    return 0;
                for (int j = 1; j < slots; j++)
                    if (streams + j != s && streams[j].active && !streams[j].fail &&
                        streams[j].peer == i)
                        return 0;
                s->remote = peer;
                s->peer = i;
                s->auth_started = 1;
            }
            emit(s, &out);
            return 1;
        }
        // Bind both login signatures''')
    text = replace(text, '    if (local_id < 0)\n        hub_frame', '''    if (s->purpose) {
        if (q[8] == 'P' && b.len == 41 && !memcmp(q + 9, digest, 32)) {
            if (!s->ready)
                printf("%s TCP direct authenticated\\n", network->nodes[s->peer].ip);
            if (s->peer >= 0 && s->peer < LIMIT) peer_errors[s->peer] = 0;
            s->ready = 1;
        } else if (q[8] == 'D' && s->ready && b.len > 9 && b.len <= 2057) {
            send(tunnel_fd(s->peer), q + 9, b.len - 9, 0);
        } else {
            return 0;
        }
        s->deadline = now + (s->automatic ? PEER_USER_TIMEOUT_MS : 8000);
        return 1;
    }
    if (local_id < 0)
        hub_frame''')
    text = replace(text, 'void wan(const Policy *p,', Path(__file__).with_name('axis_peer_tcp.inc').read_text() + '\nvoid wan(const Policy *p,')
    text = replace(text, 'slots = server ? CONNECTIONS : 1;', 'slots = server ? CONNECTIONS : getenv("AXIS_PEER_TCP_PORT") ? p->count + 1 : 1;')
    text = replace(text, '        node_init();', '        node_init();\n        peer_init();')
    # Bind the server sockets on the wildcard address inside the isolated network
    # namespace. The signed hub address remains the authenticated identity; pasta
    # forwards the public TCP/UDP port to the namespace.
    # Prefer the signed hub address when it exists in this namespace (isolated
    # tests); otherwise bind wildcard and let pasta forward the public port.
    text = replace(text,
        '            if (!relay)\n'
        '                udp[f] = bound(f, SOCK_DGRAM, server ? hubs[f] : a);\n'
        '            if (server) {\n'
        '                listener[f] = bound(f, SOCK_STREAM, hubs[f]);\n'
        '                CHECK(udp[f] >= 0 && listener[f] >= 0, "cannot bind signed hub address");\n'
        '            }',
        '            Addr listen_addr = a;\n'
        '            if (server) {\n'
        '                listen_addr = hubs[f];\n'
        '                if (!relay) udp[f] = bound(f, SOCK_DGRAM, listen_addr);\n'
        '                listener[f] = bound(f, SOCK_STREAM, listen_addr);\n'
        '                if (udp[f] < 0 || listener[f] < 0) {\n'
        '                    if (udp[f] >= 0) { close(udp[f]); udp[f] = -1; }\n'
        '                    if (listener[f] >= 0) { close(listener[f]); listener[f] = -1; }\n'
        '                    memset(&listen_addr, 0, sizeof listen_addr);\n'
        '                    listen_addr.sa.sa_family = family(f);\n'
        '                    *port(&listen_addr) = htons(HUB_PORT);\n'
        '                    if (!relay) udp[f] = bound(f, SOCK_DGRAM, listen_addr);\n'
        '                    listener[f] = bound(f, SOCK_STREAM, listen_addr);\n'
        '                }\n'
        '                CHECK(udp[f] >= 0 && listener[f] >= 0, "cannot bind hub listen address");\n'
        '            } else if (!relay) udp[f] = bound(f, SOCK_DGRAM, a);')
    text = replace(text, '            node_tick();', '            node_tick();\n            peer_tick();')
    text = replace(text, '        if (poll(pf, n, delay) < 0)', '        int peer_poll = n;\n        pf[n++] = (struct pollfd){peer_listener, POLLIN, 0};\n        if (poll(pf, n, delay) < 0)')
    text = replace(text, '        now = millis();\n        for (int i = 0;', '        now = millis();\n        if (pf[peer_poll].revents & POLLIN)\n            peer_accept();\n        for (int i = 0;')
    text = replace(text, '        s->fail = 1;\n        return;\n    }\n    if ((events & POLLOUT)', '        if (s->purpose) {\n            int error = 0; socklen_t len = sizeof error;\n            if (getsockopt(s->fd, SOL_SOCKET, SO_ERROR, &error, &len)) error = errno;\n            peer_error(s->peer, "poll", error);\n        }\n        s->fail = 1;\n        return;\n    }\n    if ((events & POLLOUT)')
    text = replace(text, '                outgoing(i);\n    }\n}', '                outgoing(i);\n    }\n    peer_shutdown();\n}')
    return text
