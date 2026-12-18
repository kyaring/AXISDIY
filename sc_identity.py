"""Wire encoding shared by the device and enrollment service."""
import base64
import json

from cryptography.hazmat.primitives import serialization


def public_text(key):
    raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return base64.b64encode(raw).decode()


def message(operation, fields):
    return json.dumps(['axis-sc-v1', operation, fields], sort_keys=True,
                      separators=(',', ':')).encode()


def signed(key, operation, **fields):
    fields['public_key'] = public_text(key)
    signature = key.sign(message(operation, fields))
    return dict(fields, signature=base64.b64encode(signature).decode())
