# Node adapter contract

apply(root: Path, node: str, desired: dict) replaces the complete managed configuration for node inside root. desired has keys version (integer), enabled (boolean), address (CIDR string or null), peers (list of objects with name, address, endpoint, fingerprint strings). Reapplying identical desired must be safe. Return None or True on success. Raise ConnectionError or TimeoutError if offline, any other exception on failure. A disabled node receives no peers. Never change host networking.
