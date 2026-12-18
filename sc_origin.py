"""Canonical HTTPS origin safe for display in a shell command."""
import re
from urllib.parse import urlsplit

try:
    from sc_distribution import SERVER
except ImportError:
    SERVER = None


def origin(value):
    uri = urlsplit(value)
    if not re.fullmatch(r'https://(?:[a-zA-Z0-9.-]+|\[[a-fA-F0-9:]+\])(?::[0-9]+)?/?', value) or not uri.hostname:
        raise ValueError('expected an HTTPS origin')
    if uri.port == 0:
        raise ValueError('invalid port')
    return value.rstrip('/')
