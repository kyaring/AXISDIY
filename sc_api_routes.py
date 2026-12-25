"""REST API v1 routes. Mounted before the HTML console in Console._get/_post."""
import ipaddress
import json
import time


class ApiError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status
        self.message = message


def bearer(handler):
    header = handler.headers.get('Authorization', '')
    scheme, _, value = header.partition(' ')
    return value.strip() if scheme.lower() == 'bearer' else ''


def routes():
    """table: (method, pattern, scope, handler name)"""
    return [
        ('GET', '/api/v1/me', None, 'me'),
        ('GET', '/api/v1/devices', 'devices:read', 'list_devices'),
        ('GET', '/api/v1/devices/{id}', 'devices:read', 'get_device'),
        ('POST', '/api/v1/devices/{id}', 'devices:write', 'update_device'),
        ('DELETE', '/api/v1/devices/{id}', 'devices:write', 'delete_device'),
        ('GET', '/api/v1/tokens', 'devices:read', 'list_tokens'),
        ('POST', '/api/v1/tokens', 'devices:write', 'create_token'),
        ('DELETE', '/api/v1/tokens/{id}', 'devices:write', 'revoke_token'),
        ('GET', '/api/v1/accounts', 'accounts:read', 'list_accounts'),
        ('POST', '/api/v1/accounts/{owner}/disabled', 'accounts:write', 'disable_account'),
        ('POST', '/api/v1/accounts/{owner}/role', 'admin', 'set_role'),
        ('GET', '/api/v1/capacity', 'devices:read', 'get_capacity'),
        ('POST', '/api/v1/capacity', 'admin', 'set_capacity'),
        ('GET', '/api/v1/webhooks', 'admin', 'list_hooks'),
        ('POST', '/api/v1/webhooks', 'admin', 'create_hook'),
        ('DELETE', '/api/v1/webhooks/{id}', 'admin', 'delete_hook'),
    ]


def match(method, path):
    """Return (handler_name, scope, params) or None."""
    for verb, pattern, scope, name in routes():
        if verb != method:
            continue
        parts = pattern.strip('/').split('/')
        given = path.strip('/').split('/')
        if len(parts) != len(given):
            continue
        params = {}
        for want, got in zip(parts, given):
            if want.startswith('{') and want.endswith('}'):
                params[want[1:-1]] = got
            elif want != got:
                break
        else:
            return name, scope, params
    return None


class Api:
    """Handlers are thin: they validate input, then reuse the console's own helpers."""

    def __init__(self, handler, store, db, owner, scopes):
        self.h = handler
        self.store = store
        self.db = db
        self.owner = owner
        self.scopes = scopes

    def device_rows(self, where='', args=()):
        return [dict(r) for r in self.db.execute(
            'SELECT id,name,address,revoked,last_seen,rx_bytes,tx_bytes,created_at '
            'FROM sc_devices WHERE owner=? AND legacy_role IS NULL ' + where + ' ORDER BY id',
            (self.owner,) + args)]

    def serialize(self, row):
        now = int(time.time())
        return {
            'id': row['id'],
            'name': row['name'],
            'address': str(ipaddress.IPv4Interface(row['address']).ip),
            'revoked': bool(row['revoked']),
            'online': bool(row['last_seen']) and now - row['last_seen'] <= 45,
            'last_seen': row['last_seen'],
            'rx_bytes': row['rx_bytes'] or 0,
            'tx_bytes': row['tx_bytes'] or 0,
            'created_at': row['created_at'],
        }

    # --- handlers ---
    def me(self, params, data):
        return {'account': self.owner, 'scopes': sorted(self.scopes)}

    def list_devices(self, params, data):
        return {'devices': [self.serialize(r) for r in self.device_rows()]}

    def _own(self, raw):
        try:
            device_id = int(raw)
        except (TypeError, ValueError):
            raise ApiError(404, 'device not found') from None
        row = self.db.execute('SELECT * FROM sc_devices WHERE id=? AND owner=? AND legacy_role IS NULL',
                              (device_id, self.owner)).fetchone()
        if not row:
            raise ApiError(404, 'device not found')
        return row

    def get_device(self, params, data):
        return self.serialize(self._own(params['id']))

    def update_device(self, params, data):
        import sc_devices
        row = self._own(params['id'])
        name = (data or {}).get('name')
        sc_devices.rename(self.db, self.owner, row['id'], name)
        sc_api_emit(self.db, self.owner, 'device.renamed', {'id': row['id'], 'name': name})
        return {'id': row['id'], 'name': name}

    def delete_device(self, params, data):
        import sc_devices
        row = self._own(params['id'])
        sc_devices.retire(self.db, row['id'], self.owner)
        sc_api_emit(self.db, self.owner, 'device.retired', {'id': row['id']})
        return {'id': row['id'], 'retired': True}

    def list_tokens(self, params, data):
        rows = self.db.execute('SELECT id,name,scopes,created,expires,revoked,last_used '
                               'FROM sc_api_tokens WHERE owner=? ORDER BY id', (self.owner,))
        return {'tokens': [dict(r) for r in rows]}

    def create_token(self, params, data):
        import sc_api
        data = data or {}
        token = sc_api.issue(self.db, self.owner, data.get('name', 'api'),
                             data.get('scopes') or ['devices:read'], int(data.get('days', 90)),
                             grantor=self.scopes)
        return {'token': token}

    def revoke_token(self, params, data):
        import sc_api
        sc_api.revoke(self.db, self.owner, int(params['id']))
        return {'revoked': True}

    def _require_admin(self):
        row = self.db.execute('SELECT role FROM sc_accounts WHERE owner=?', (self.owner,)).fetchone()
        if not row or row['role'] != 'admin':
            raise ApiError(403, 'administrator scope required')

    def list_accounts(self, params, data):
        self._require_admin()
        rows = self.db.execute('SELECT owner,role,disabled FROM sc_accounts ORDER BY owner')
        return {'accounts': [dict(r) for r in rows]}

    def disable_account(self, params, data):
        import sc_devices
        self._require_admin()
        target, disabled = params['owner'], bool((data or {}).get('disabled', True))
        if target == self.owner and disabled:
            raise ApiError(400, 'cannot disable the calling account')
        sc_devices.set_disabled(self.db, target, disabled, actor=self.owner)
        sc_api_emit(self.db, self.owner, 'account.disabled', {'owner': target, 'disabled': disabled})
        return {'owner': target, 'disabled': disabled}

    def set_role(self, params, data):
        import sc_devices
        self._require_admin()
        role = (data or {}).get('role')
        sc_devices.set_role(self.db, params['owner'], role, actor=self.owner)
        return {'owner': params['owner'], 'role': role}

    def get_capacity(self, params, data):
        from sc_web import capacity, active_count
        return {'tier': capacity(self.db), 'used': active_count(self.db)}

    def set_capacity(self, params, data):
        from sc_web import set_capacity
        self._require_admin()
        tier = int((data or {}).get('tier', 0))
        set_capacity(self.db, tier)
        sc_api_emit(self.db, self.owner, 'capacity.changed', {'tier': tier})
        return {'tier': tier}

    def list_hooks(self, params, data):
        rows = self.db.execute('SELECT id,url,events,active,created FROM sc_webhooks WHERE owner=? ORDER BY id',
                               (self.owner,))
        return {'webhooks': [dict(r) for r in rows]}

    def create_hook(self, params, data):
        import sc_api
        data = data or {}
        secret = sc_api.add_hook(self.db, self.owner, data.get('url', ''),
                                 data.get('events') or list(sc_api.EVENTS))
        return {'secret': secret}

    def delete_hook(self, params, data):
        hook = int(params['id'])
        if self.db.execute('DELETE FROM sc_webhooks WHERE id=? AND owner=?',
                           (hook, self.owner)).rowcount != 1:
            raise ApiError(404, 'webhook not found')
        # 队列里的待投递行必须一起删掉，否则会成为永久孤儿被每轮扫描
        self.db.execute('DELETE FROM sc_webhook_queue WHERE hook=?', (hook,))
        return {'deleted': True}


def sc_api_emit(db, owner, event, payload):
    import sc_api
    sc_api.emit(db, owner, event, payload)
