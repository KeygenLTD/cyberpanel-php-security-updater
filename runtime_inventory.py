"""Inventory separate panel/phpMyAdmin and WebAdmin runtimes without replacing them."""
import hashlib
import os
import stat
from pathlib import Path

from safe_io import open_regular

TARGETS = (
    ('CyberPanel / phpMyAdmin', '/usr/local/lscp/fcgi-bin/lsphp'),
    ('OpenLiteSpeed WebAdmin', '/usr/local/lsws/admin/fcgi-bin/admin_php'),
    ('OpenLiteSpeed WebAdmin', '/usr/local/lsws/admin/fcgi-bin/lsphp'),
)


def digest(path):
    result = hashlib.sha256()
    with open_regular(path) as stream:
        st = os.fstat(stream.fileno())
        if st.st_uid != 0 or st.st_mode & 0o022:
            raise RuntimeError('Runtime is not root-owned and protected')
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            result.update(block)
    return result.hexdigest()


def independent_runtimes(managed, targets=TARGETS):
    records = []
    for role, name in targets:
        path = Path(name)
        if not os.path.lexists(str(path)):
            continue
        item = {'role': role, 'path': name, 'state': 'unverified-independent-runtime'}
        try:
            resolved = str(path.resolve(strict=True))
            # Only a true alias tracks future package replacement. A matching
            # independent copy today is not guaranteed to be maintained tomorrow.
            if path.is_symlink() and resolved in managed:
                # Verify the resolved binary is a trusted regular file.
                item['sha256'] = digest(resolved)
                item.update(state='managed-alias', version=managed[resolved])
            else:
                item['sha256'] = digest(resolved)
                for binary, version in managed.items():
                    if item['sha256'] == digest(binary):
                        item.update(state='independent-copy-matches-current-package',
                                    matching_version=version, matching_binary=binary)
                        break
        except (OSError, RuntimeError, ValueError) as exc:
            item['diagnostic'] = str(exc)
        records.append(item)
    return records
