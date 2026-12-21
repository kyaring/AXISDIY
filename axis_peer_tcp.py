"""Fixed upstream transport adaptation; all inputs verified by axis_direct_patch."""
from pathlib import Path


def replace(text, old, new):
    if text.count(old) != 1:
        raise ValueError("peer TCP patch context not unique: " + old[:80])
    return text.replace(old, new, 1)


def patch_node(text):
    """Relay is a first-class state upstream; keep the client logic untouched."""
    return text


def patch_hub_frame(text):
    marker = "void hub_frame(Stream *s, uint8_t *b, size_t n) {"
    # The hub frame handler only exists after the upstream patch step, so skip
    # when the caller is still working on pre-patch sources of another file.
    if marker not in text:
        raise ValueError("hub frame header not found")
    head, body = text.split(marker, 1)
    tail_marker = "\n}\nvoid hub_udp("
    if tail_marker not in body:
        raise ValueError("hub frame tail not found")
    lead, tail = body.split(tail_marker, 1)
    relay = (
        "    } else if (!relay_fallback) {\n"
        "        s->fail = 1;\n"
        "    } else if ((*b == 'F' && n > 33 && n <= 2081) || (*b == 'X' && n > 106 && n <= 3805)) {\n"
        "        Stream *dst = online(lookup(b + 1));\n"
        "        if (dst && dst != s) {\n"
        "            memcpy(b + 1, members[s->peer].key, 32);\n"
        "            queue(dst, b[0], b + 1, n - 1);\n"
        "        }\n"
        "    } else\n        s->fail = 1;")
    anchor = "    } else\n        s->fail = 1;"
    if lead.count(anchor) != 1:
        raise ValueError("hub frame fail branch not unique")
    lead = lead.replace(anchor, relay, 1)
    return head + marker + lead + tail_marker + tail


def patch_hub(text):
    """Gate forwarded frames on a roster-level relay flag in hub.c."""
    marker = "void hub_frame(Stream *s, uint8_t *b, size_t n) {"
    if marker not in text:
        raise ValueError("hub frame header not found")
    head, body = text.split(marker, 1)
    tail_marker = "\n}\nvoid hub_udp("
    if tail_marker not in body:
        raise ValueError("hub frame tail not found")
    lead, tail = body.split(tail_marker, 1)
    anchor = "    } else\n        s->fail = 1;"
    if lead.count(anchor) != 1:
        raise ValueError("hub frame fail branch not unique")
    relay = (
        "    } else if (!relay_fallback) {\n"
        "        s->fail = 1;\n"
        "    } else if ((*b == 'F' && n > 33 && n <= 2081) || (*b == 'X' && n > 106 && n <= 3805)) {\n"
        "        Stream *dst = online(lookup(b + 1));\n"
        "        if (dst && dst != s) {\n"
        "            memcpy(b + 1, members[s->peer].key, 32);\n"
        "            queue(dst, b[0], b + 1, n - 1);\n"
        "        }\n"
        "    } else\n        s->fail = 1;")
    lead = lead.replace(anchor, relay, 1)
    return head + marker + lead + tail_marker + tail


def patch_node_frame(text):
    marker = "        advertise(i, *b == 'V', b + 33);\n}"
    want = ("        advertise(i, *b == 'V', b + 33);\n"
            "    else if (relay_fallback && *b == 'F' && l->known && n > 33 && n <= 2081)\n"
            "        send(l->fd, b + 33, n - 33, 0);\n}")
    if text.count(marker) != 1:
        raise ValueError("node relay anchor not found")
    return text.replace(marker, want, 1)

def patch_node_hint(text):
    """Tell the tunnel where to reach a peer when no direct path exists.

    The tunnel encrypts to the peer, so it must have an endpoint. Without a
    direct path the only reachable endpoint is the local loopback bridge: the
    hub then carries the encrypted frames to the real peer.
    """
    marker = "            install(network->nodes + i, i, l->hint, 1);"
    if text.count(marker) != 1:
        raise ValueError("relay hint anchor not found")
    return text.replace(marker, "            install(network->nodes + i, i, l->hint, 0);", 1)



def transform(name, text):
    if name == 'main.c':
        return replace(text, '    if (argc < 2 || !strcmp(argv[1], "--help")) {',
                       '    if (argc == 2 && !strcmp(argv[1], "--peer-tcp-version")) {\n        puts("axis-peer-tcp-v3");\n        return 0;\n    }\n    if (argc < 2 || !strcmp(argv[1], "--help")) {')
    if name == 'transport.h':
        text = replace(text, 'CHANNELS = 2 * FAMILIES + LIMIT + CONNECTIONS',
                       'CHANNELS = 2 * FAMILIES + LIMIT + CONNECTIONS + 1')
        text = replace(text, 'extern int local_id, relay;',
                       'extern int local_id, relay, relay_fallback;')
        text = replace(text, 'int fd, f, active, fail;', 'int fd, f, active, fail, purpose, ready, auth_started, automatic;\n    int64_t ping;')
        return text + '\nint peer_send(int, const void *, size_t);\n'
    if name == 'hub.c':
        return patch_hub(text)
    if name == 'node.c':
        text = replace(text, '        if (l->active >= 0)\n            send_udp',
                       '        if (peer_send(i, b + 32, n))\n            continue;\n        if (l->active >= 0)\n            send_udp')
        text = patch_node(text)
        text = patch_node_hint(text)
        return patch_node_frame(text)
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
    text = replace(text, 'slots = server ? CONNECTIONS : 1;', 'slots = CONNECTIONS;')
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
        '                udp[f] = bound(f, SOCK_DGRAM, listen_addr);\n'
        '                listener[f] = bound(f, SOCK_STREAM, listen_addr);\n'
        '                if (udp[f] < 0 || listener[f] < 0) {\n'
        '                    if (udp[f] >= 0) { close(udp[f]); udp[f] = -1; }\n'
        '                    if (listener[f] >= 0) { close(listener[f]); listener[f] = -1; }\n'
        '                    memset(&listen_addr, 0, sizeof listen_addr);\n'
        '                    listen_addr.sa.sa_family = family(f);\n'
        '                    *port(&listen_addr) = htons(HUB_PORT);\n'
        '                    udp[f] = bound(f, SOCK_DGRAM, listen_addr);\n'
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
