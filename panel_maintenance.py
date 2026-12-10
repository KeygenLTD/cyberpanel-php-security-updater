"""Opt-in, same-branch maintenance of independently copied admin PHP binaries.

Never substitutes an unknown build or a package-owned target. A separately
built WebAdmin binary requires a vendor-compatible source explicitly attested
by the administrator. No arbitrary commands or shell evaluation are accepted.
"""
import hashlib
import os
from pathlib import Path
import re
import stat
import uuid
import subprocess
from safe_io import open_regular_at, private_directory_at
from runtime_inventory import TARGETS
from branch_health import binary_branch

ROLES = {path: role for role, path in TARGETS}
SERVICES = {path: ('lscpd' if path.startswith('/usr/local/lscp/') else 'lsws')
            for path in ROLES}


def trusted_dir(path):
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    path = Path(path)
    if not path.is_absolute() or '..' in path.parts:
        raise RuntimeError('Unsafe runtime directory path')
    fd = os.open('/', flags)
    try:
        for part in path.parts[1:]:
            next_fd = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = next_fd
            info = os.fstat(fd)
            if info.st_uid != 0 or info.st_mode & 0o022:
                raise RuntimeError('Untrusted runtime directory')
        return fd
    except BaseException:
        os.close(fd)
        raise


def trusted_file(parent, name):
    fd = open_regular_at(parent, name)
    st = os.fstat(fd)
    if st.st_uid != 0 or st.st_mode & 0o6022 or not st.st_mode & 0o100 or st.st_nlink != 1:
        os.close(fd)
        raise RuntimeError('Untrusted executable ownership, mode or hardlinks')
    return fd


def hash_fd(fd):
    os.lseek(fd, 0, os.SEEK_SET)
    h = hashlib.sha256()
    for block in iter(lambda: os.read(fd, 1024 * 1024), b''):
        h.update(block)
    return h.hexdigest()


def copy_fd(src, parent, name, mode, gid, attributes=None):
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                 0o600, dir_fd=parent)
    try:
        os.lseek(src, 0, os.SEEK_SET)
        for block in iter(lambda: os.read(src, 1024 * 1024), b''):
            view = memoryview(block)
            while view:
                view = view[os.write(fd, view):]
        os.fchown(fd, 0, gid)
        os.fchmod(fd, mode)
        for key, value in (attributes or {}).items():
            os.setxattr(fd, key, value)
        os.fsync(fd)
    finally:
        os.close(fd)


def executable_version(path):
    # Never load site/user PHP configuration during the privileged probe.
    out = subprocess.check_output([str(path), '-n', '-v'], cwd='/',
                                  env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C'},
                                  stderr=subprocess.STDOUT, universal_newlines=True, timeout=30)
    match = re.search(r'^PHP (\d+\.\d+\.\d+)\b', out, re.M)
    if not match or 'litespeed' not in out.lower():
        raise RuntimeError('Cannot verify LiteSpeed PHP executable version/SAPI')
    return tuple(int(n) for n in match.group(1).split('.'))


def package_owned(path, backend):
    cmd = (['dpkg-query', '-S', str(path)] if backend == 'apt'
           else ['rpm', '-qf', str(path)])
    result = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            universal_newlines=True, timeout=30, env=dict(os.environ, LC_ALL='C'))
    if result.returncode == 0:
        return True
    message = result.stdout + result.stderr
    if result.returncode == 1 and ('is not owned by any package' in message
                                  or 'no path found matching pattern' in message):
        return False
    raise RuntimeError('Cannot determine package ownership for runtime')


def managed_source_owned(source, backend):
    cmd = (['dpkg-query', '-S', str(source)] if backend == 'apt'
           else ['rpm', '-qf', '--qf', '%{NAME}\n', str(source)])
    out = subprocess.check_output(cmd, universal_newlines=True, timeout=30,
                                  env=dict(os.environ, LC_ALL='C'))
    branch = binary_branch(str(source))
    if backend == 'apt':
        expected = re.compile(r'^lsphp' + branch + r'(?:-[A-Za-z0-9+.-]+)?(?::[a-z0-9-]+)?: ' + re.escape(str(source)) + r'$')
    else:
        expected = re.compile(r'^lsphp' + branch + r'(?:-[A-Za-z0-9_+.-]+)?$')
    if not out.splitlines() or not all(expected.fullmatch(line) for line in out.splitlines()):
        raise RuntimeError('Replacement binary not owned by matching installed LSPHP package')


def health(url):
    from daily import check_sites
    check_sites([url], [])


def restart(service):
    subprocess.run(['systemctl', 'restart', service], check=True, timeout=120)
    subprocess.run(['systemctl', 'is-active', '--quiet', service], check=True, timeout=30)


def plan_copies(config, before, managed, backend, blocked=()):
    plan = []
    for target, setting in sorted(config.items()):
        source = setting['source']
        if source not in managed or binary_branch(source) in blocked:
            continue
        item = next((x for x in before if x['path'] == target), None)
        if not item:
            raise RuntimeError('Configured admin PHP path does not exist')
        if item['state'] == 'managed-alias':
            if str(Path(target).resolve(strict=True)) != source:
                raise RuntimeError('Configured runtime alias has an unexpected destination')
            # Alias already tracks the package; refresh and health-check after updates.
            plan.append({'target': target, 'source': source, 'url': setting['health_url'],
                         'alias': True, 'sha256': item['sha256']})
            continue
        if package_owned(target, backend):
            raise RuntimeError('Admin runtime is package-owned; use its vendor package update')
        actual = item.get('sha256')
        if not actual or (item.get('matching_binary') != source
                          and setting.get('expected_old_sha256') != actual):
            raise RuntimeError('Admin runtime provenance not established; explicit compatible-source attestation required')
        managed_source_owned(source, backend)
        old = executable_version(target)
        new = executable_version(source)
        if old[:2] != new[:2] or new < old:
            raise RuntimeError('Admin PHP replacement changes branch or downgrades')
        health(setting['health_url'])
        plan.append({'target': target, 'source': source, 'url': setting['health_url'],
                     'alias': False, 'sha256': actual, 'old_version': list(old)})
    return plan


def replace_copy(item, backend, restart_fn=restart, health_fn=health):
    target, source = Path(item['target']), Path(item['source'])
    managed_source_owned(source, backend)
    if package_owned(target, backend):
        raise RuntimeError('Refusing to replace a package-owned admin binary')
    parent, source_parent = trusted_dir(target.parent), None
    old = new = backup_dir = None
    temporary = '.php-update-' + uuid.uuid4().hex
    backup = 'original-' + uuid.uuid4().hex
    replaced = False
    try:
        source_parent = trusted_dir(source.parent)
        old = trusted_file(parent, target.name)
        new = trusted_file(source_parent, source.name)
        if hash_fd(old) != item['sha256']:
            raise RuntimeError('Admin PHP changed after maintenance preview')
        version = executable_version(source)
        old_version = tuple(item['old_version'])
        if version[:2] != old_version[:2] or version < old_version:
            raise RuntimeError('Admin PHP branch mismatch or downgrade')
        expected = hash_fd(new)
        if expected == item['sha256']:
            return {'target': str(target), 'sha256': expected, 'version': version,
                    'state': 'copy-current', 'changed': False}
        info = os.fstat(old)
        attributes = {key: os.getxattr(old, key) for key in os.listxattr(old)}
        if 'security.capability' in attributes:
            raise RuntimeError('Admin executable has capabilities; vendor maintenance required')
        backup_dir = private_directory_at(parent, '.php-updater-backups')
        copy_fd(old, backup_dir, backup, 0o600, 0)
        os.fsync(backup_dir)
        copy_fd(new, parent, temporary, stat.S_IMODE(info.st_mode), info.st_gid, attributes)
        test = trusted_file(parent, temporary)
        try:
            if hash_fd(test) != expected:
                raise RuntimeError('Staged admin PHP digest mismatch')
        finally:
            os.close(test)
        current = os.stat(target.name, dir_fd=parent, follow_symlinks=False)
        if (current.st_dev, current.st_ino) != (info.st_dev, info.st_ino):
            raise RuntimeError('Admin PHP target changed')
        os.replace(temporary, target.name, src_dir_fd=parent, dst_dir_fd=parent)
        replaced = True
        os.fsync(parent)
        if executable_version(target) != version:
            raise RuntimeError('Installed admin PHP version mismatch')
        restart_fn(SERVICES[str(target)])
        health_fn(item['url'])
        return {'target': str(target), 'sha256': expected, 'version': version,
                'state': 'copy-updated', 'changed': True,
                'backup': str(target.parent / '.php-updater-backups' / backup)}
    except BaseException:
        if replaced:
            # Restore only this binary, not the website package transaction.
            recovery = '.php-restore-' + uuid.uuid4().hex
            saved = open_regular_at(backup_dir, backup)
            try:
                copy_fd(saved, parent, recovery, stat.S_IMODE(info.st_mode), info.st_gid, attributes)
            finally:
                os.close(saved)
            os.replace(recovery, target.name, src_dir_fd=parent, dst_dir_fd=parent)
            os.fsync(parent)
            restart_fn(SERVICES[str(target)])
            health_fn(item['url'])
        raise
    finally:
        try:
            os.unlink(temporary, dir_fd=parent)
        except FileNotFoundError:
            pass
        for fd in (backup_dir, new, old, source_parent, parent):
            if fd is not None:
                os.close(fd)


def maintain(plan, backend, package_changed, report):
    results = report.setdefault('admin_runtime_updates', [])
    for item in plan:
        if item['alias']:
            if package_changed:
                restart(SERVICES[item['target']])
            health(item['url'])
            results.append({'target': item['target'], 'state': 'alias-verified'})
        else:
            results.append(replace_copy(item, backend))
