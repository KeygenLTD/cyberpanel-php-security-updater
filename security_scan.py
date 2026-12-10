#!/usr/bin/env python3
"""Read-only compromise/web-shell scanner with optional operator-approved quarantine."""
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
try:
    import pwd
except ImportError:  # Windows unit-test compatibility; production target is Linux.
    pwd = None
import re
import shutil
import stat
import errno
import uuid
from safe_io import (terminal_text, open_directory, open_regular, open_regular_at,
                     private_directory_at)

from scan_cache import MISS, fingerprint, scan_cache

TEXT_EXTENSIONS = {'.php', '.phtml', '.php5', '.php7', '.php8', '.phar', '.inc', '.htaccess', '.js'}
PHP_EXTENSIONS = {'.php', '.phtml', '.php5', '.php7', '.php8', '.phar', '.inc'}
KNOWN_SHELL_NAMES = re.compile(
    r'(?i)(?:^|[-_.])(c99|r57|wso|phpshell2?|b374k|filesman|alfa[-_ ]?shell|mini[-_ ]?shell|priv8)(?:[-_.]|$)'
)
UPLOAD_PATH = re.compile(r'(?i)/(?:wp-content/)?uploads?/')
COMMAND_EXEC = re.compile(r'(?i)\b(shell_exec|system|passthru|exec|popen|proc_open|pcntl_exec)\s*\(')
OBFUSCATION = re.compile(r'(?i)\b(base64_decode|gzinflate|gzuncompress|str_rot13|hex2bin)\s*\(')
DYNAMIC_EVAL = re.compile(r'(?i)\b(eval|assert)\s*\(')
REQUEST_INPUT = re.compile(r'(?i)\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b')
REMOTE_IO = re.compile(r'(?i)\b(curl_exec|fsockopen|pfsockopen|stream_socket_client|socket_create)\s*\(')
VARIABLE_CALL = re.compile(r'(?i)\$[A-Za-z_][A-Za-z0-9_]*\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)')
LONG_ENCODED = re.compile(r'[A-Za-z0-9+/]{300,}={0,2}')
JS_CREDENTIAL_ACCESS = re.compile(r'(?i)(?:document\.cookie|localStorage|sessionStorage)')
JS_SUSPICIOUS_SINK = re.compile(r'(?i)(?:fetch\s*\(|XMLHttpRequest|navigator\.sendBeacon|new\s+WebSocket\s*\()')
LITESPEED_JS_CACHE = re.compile(r'(?i)/wp-content/litespeed/js/[a-f0-9]{16,}\.js$')
LITESPEED_CACHE_PATH = re.compile(r'(?i)(?:^|/)wp-content/litespeed(?:/|$)')
PERSISTENCE_TOKENS = re.compile(r'(?i)(curl|wget|bash\s+-c|python\s+-c|perl\s+-e|php\s+-r|nc\s|ncat|socat|/dev/tcp/)')

MAX_FILE_BYTES = 8 * 1024 * 1024
DEFAULT_QUARANTINE = Path('/var/lib/cyberpanel-php-security-updater/quarantine')


def sha256_file(path):
    digest = hashlib.sha256()
    with open_regular(path) as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(block)
    return digest.hexdigest()


def owner_name(uid):
    if pwd is None:
        return str(uid)
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return str(uid)


def discover_web_roots(home=Path('/home')):
    roots = []
    if not home.is_dir():
        return roots
    for child in home.iterdir():
        if child.is_symlink() or not child.is_dir():
            continue
        candidate = child / 'public_html'
        if candidate.is_dir() and not candidate.is_symlink():
            roots.append(candidate)
        # CyberPanel default child domains are siblings of public_html.
        for sub in child.iterdir():
            if (not sub.is_symlink() and sub.is_dir() and
                    re.fullmatch(r'[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)+', sub.name)):
                roots.append(sub)
    return sorted(set(roots))


def read_text_limited(path, max_bytes=MAX_FILE_BYTES):
    with open_regular(path) as stream:
        data = stream.read(max_bytes + 1)
    truncated = len(data) > max_bytes
    data = data[:max_bytes]
    return data.decode('utf-8', errors='replace'), truncated


def classify_file(path, text):
    reasons = []
    score = 0
    lower_path = path.as_posix().lower()
    suffix = path.suffix.lower()

    if KNOWN_SHELL_NAMES.search(path.name):
        score += 40
        reasons.append('Known web-shell family/name indicator')
    if suffix in PHP_EXTENSIONS and UPLOAD_PATH.search(lower_path):
        score += 30
        reasons.append('Executable PHP-family file inside an uploads directory')
    if suffix != '.js' and COMMAND_EXEC.search(text):
        score += 20
        reasons.append('OS command execution primitive present')
    if suffix != '.js' and OBFUSCATION.search(text):
        score += 15
        reasons.append('Obfuscation/decoder primitive present')
    if suffix != '.js' and DYNAMIC_EVAL.search(text):
        score += 15
        reasons.append('Dynamic code evaluation primitive present')
    if suffix != '.js' and REQUEST_INPUT.search(text) and (COMMAND_EXEC.search(text) or DYNAMIC_EVAL.search(text) or VARIABLE_CALL.search(text)):
        score += 30
        reasons.append('Request-controlled input reaches execution-like code')
    if suffix != '.js' and REMOTE_IO.search(text):
        score += 10
        reasons.append('Outbound/network primitive present')
    if suffix != '.js' and VARIABLE_CALL.search(text):
        score += 25
        reasons.append('Variable function invocation from request input')
    if suffix != '.js' and LONG_ENCODED.search(text):
        score += 10
        reasons.append('Large encoded-looking blob present')
    if suffix == '.js':
        credential_access = bool(JS_CREDENTIAL_ACCESS.search(text))
        network_sink = bool(JS_SUSPICIOUS_SINK.search(text))
        if credential_access and network_sink:
            score += 35
            reasons.append('Browser cookie/storage access combined with outbound transfer')
        elif credential_access and not LITESPEED_JS_CACHE.search(lower_path):
            score += 10
            reasons.append('Browser cookie/storage access present')

    if '<?php' in text[:2048].lower() and path.suffix.lower() not in PHP_EXTENSIONS:
        score += 35
        reasons.append('PHP code found in a non-PHP extension')

    score = min(score, 100)
    if score >= 80:
        severity = 'CRITICAL'
    elif score >= 55:
        severity = 'HIGH'
    elif score >= 30:
        severity = 'MEDIUM'
    elif score:
        severity = 'LOW'
    else:
        severity = 'CLEAN'
    return score, severity, reasons


def iter_recent_files(roots, cutoff, deep=False):
    seen = set()
    for root in roots:
        for current, dirs, files in os.walk(str(root), followlinks=False):
            if LITESPEED_CACHE_PATH.search(Path(current).as_posix().replace('\\', '/')):
                dirs[:] = []
                continue
            dirs[:] = [d for d in dirs if d not in {'.git', 'node_modules', 'vendor'}
                       and not LITESPEED_CACHE_PATH.search((Path(current) / d).as_posix().replace('\\', '/'))]
            for name in files:
                path = Path(current) / name
                try:
                    st = path.lstat()
                except OSError:
                    continue
                if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                    continue
                birth = getattr(st, 'st_birthtime', None)
                relevant_times = [st.st_mtime, st.st_ctime]
                if birth is not None:
                    relevant_times.append(birth)
                if not deep and max(relevant_times) < cutoff:
                    continue
                key = (st.st_dev, st.st_ino)
                if key in seen:
                    continue
                seen.add(key)
                yield path, st


def suspicious_persistence(cutoff, cache=None):
    candidates = []
    paths = [Path('/etc/crontab'), Path('/etc/cron.d'), Path('/var/spool/cron'), Path('/etc/systemd/system'),
             Path('/tmp'), Path('/var/tmp'), Path('/dev/shm')]
    for base in paths:
        if not base.exists():
            continue
        iterable = [base] if base.is_file() else base.rglob('*')
        for path in iterable:
            try:
                st = path.lstat()
                if not stat.S_ISREG(st.st_mode) or stat.S_ISLNK(st.st_mode) or st.st_mtime < cutoff or st.st_size > MAX_FILE_BYTES:
                    continue
                finding = cache.get('persistence', path, st) if cache else MISS
                if finding is MISS:
                    text, _ = read_text_limited(path)
                    finding = None
                    if PERSISTENCE_TOKENS.search(text):
                        finding = {
                            'path': str(path),
                            'modified': dt.datetime.fromtimestamp(st.st_mtime, dt.timezone.utc).isoformat(),
                            'owner': owner_name(st.st_uid),
                            'reason': 'Recent persistence/temp file contains command/downloader/network execution indicators'
                        }
                    if cache:
                        cache.put('persistence', path, st, finding)
            except (OSError, UnicodeError, RuntimeError):
                continue
            if finding:
                candidates.append(finding)
    return candidates


def related_log_hits(finding, limit=20):
    needle = Path(finding['path']).name
    hits = []
    for base in (Path('/home'), Path('/usr/local/lsws/logs'), Path('/var/log')):
        if not base.exists():
            continue
        try:
            files = base.rglob('*.log')
        except OSError:
            continue
        for log in files:
            if len(hits) >= limit:
                break
            try:
                if log.stat().st_size > 100 * 1024 * 1024:
                    continue
                with open_regular(log) as stream:
                    for line_no, raw in enumerate(stream, 1):
                        line = raw.decode('utf-8', errors='replace')
                        if needle in line:
                            hits.append({'log': str(log), 'line': line_no, 'text': line.rstrip()[:500]})
                            if len(hits) >= limit:
                                break
            except (OSError, UnicodeError, RuntimeError):
                continue
    return hits


def inspect_web_file(path, st):
    if path.suffix.lower() not in TEXT_EXTENSIONS and path.name != '.htaccess':
        with open_regular(path) as probe:
            head = probe.read(min(st.st_size, 128 * 1024)).lower()
        if b'<?php' not in head and b'<?=' not in head:
            return None
    text, truncated = read_text_limited(path)
    score, severity, reasons = classify_file(path, text)
    if not score:
        return None
    return {
        'path': str(path),
        'score': score,
        'severity': severity,
        'reasons': reasons,
        'sha256': sha256_file(path),
        'size': st.st_size,
        'owner': owner_name(st.st_uid),
        'uid': st.st_uid,
        'mode': oct(stat.S_IMODE(st.st_mode)),
        'modified': dt.datetime.fromtimestamp(st.st_mtime, dt.timezone.utc).isoformat(),
        'truncated_analysis': truncated,
    }


def scan(days=7, deep=False, roots=None, progress=None, since=None, cache=None):
    if os.geteuid() != 0:
        raise RuntimeError('Root required for complete security scan')
    if deep:
        cache = None
    roots = [Path(p) for p in (roots or discover_web_roots())]
    now = dt.datetime.now(dt.timezone.utc)
    if since:
        start = dt.datetime.strptime(since, '%Y-%m-%d').replace(tzinfo=dt.timezone.utc)
        if start > now:
            raise RuntimeError('--since cannot be in the future')
        cutoff = start.timestamp()
    else:
        cutoff = now.timestamp() - (days * 86400)
        start = dt.datetime.fromtimestamp(cutoff, dt.timezone.utc)
    findings = []
    inspected = 0
    total_roots = len(roots)
    for root_index, root in enumerate(roots, 1):
        root_inspected = 0
        if progress:
            progress('root_start', root=str(root), index=root_index, total=total_roots,
                     inspected=inspected, findings=len(findings))
        for path, st in iter_recent_files([root], cutoff, deep=deep):
            inspected += 1
            root_inspected += 1
            if progress and (root_inspected == 1 or root_inspected % 500 == 0):
                progress('progress', root=str(root), index=root_index, total=total_roots,
                         inspected=inspected, root_inspected=root_inspected,
                         findings=len(findings))
            if st.st_size > MAX_FILE_BYTES:
                continue
            try:
                finding = cache.get('web', path, st) if cache else MISS
                if finding is MISS:
                    finding = inspect_web_file(path, st)
                    if fingerprint(path.lstat()) != fingerprint(st):
                        continue
                    if cache:
                        cache.put('web', path, st, finding)
            except (OSError, RuntimeError):
                continue
            if not finding:
                continue
            findings.append(finding)
            if progress:
                progress('finding', root=str(root), index=root_index, total=total_roots,
                         inspected=inspected, root_inspected=root_inspected,
                         finding=findings[-1], findings=len(findings))
        if progress:
            progress('root_done', root=str(root), index=root_index, total=total_roots,
                     inspected=inspected, root_inspected=root_inspected,
                     findings=len(findings))
    findings.sort(key=lambda x: (-x['score'], x['path']))
    if progress:
        progress('persistence_start', inspected=inspected, findings=len(findings))
    persistence = suspicious_persistence(cutoff, cache) if cache else suspicious_persistence(cutoff)
    if progress:
        progress('persistence_done', inspected=inspected, findings=len(findings),
                 persistence=len(persistence))
    high = [f for f in findings if f['score'] >= 55]
    compromise = 'HIGH CONFIDENCE' if any(f['score'] >= 80 and len(f['reasons']) >= 2 for f in findings) else (
        'SUSPICIOUS' if high else 'NO KNOWN INDICATORS FOUND'
    )
    return {
        'schema': 1,
        'mode': 'security-scan',
        'days': None if since else days,
        'since': start.isoformat(),
        'scan_until': now.isoformat(),
        'deep': deep,
        'roots': [str(p) for p in roots],
        'files_inspected': inspected,
        'cached_classifications': cache.hits if cache else 0,
        'findings': findings,
        'persistence_findings': persistence,
        'evidence_of_compromise': compromise,
        'time': dt.datetime.now(dt.timezone.utc).isoformat(),
    }


def _digest_fd(fd):
    os.lseek(fd, 0, os.SEEK_SET)
    digest = hashlib.sha256()
    for block in iter(lambda: os.read(fd, 1024 * 1024), b''):
        digest.update(block)
    return digest.hexdigest()


def _identity(st):
    return (st.st_dev, st.st_ino)


def quarantine(path, expected_sha256, root=DEFAULT_QUARANTINE):
    """Move into a private staging directory, then verify the moved inode.

    Never chmod a source inode or follow a swapped link. Cross-filesystem
    moves fail closed; an ambiguous moved entry stays isolated for review.
    """
    path, root = Path(path).absolute(), Path(root).absolute()
    if not re.fullmatch(r'[0-9a-f]{64}', expected_sha256):
        raise RuntimeError('Invalid expected SHA256')
    parent = open_directory(path.parent)
    source = quarantine_parent = dest = stage = moved = None
    try:
        source = open_regular_at(parent, path.name)
        original = os.fstat(source)
        if original.st_nlink != 1 or _digest_fd(source) != expected_sha256:
            raise RuntimeError('File changed since scan or has multiple hard links; refusing quarantine')
        # The application state parent must already be private/trusted.
        # Create the final root through its pinned, non-symlink parent.
        quarantine_parent = open_directory(root.parent)
        info = os.fstat(quarantine_parent)
        if info.st_uid != os.geteuid() or info.st_mode & 0o022:
            raise RuntimeError('Quarantine parent must be owned by the invoking user and not writable by others')
        dest = private_directory_at(quarantine_parent, root.name)
        # Fresh directory per event prevents overwriting any prior evidence.
        key = expected_sha256 + '-' + uuid.uuid4().hex
        os.mkdir(key, 0o700, dir_fd=dest)
        stage = private_directory_at(dest, key)
        before_move = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
        if _identity(before_move) != _identity(original) or before_move.st_nlink != 1:
            raise RuntimeError('File changed before quarantine')
        try:
            os.rename(path.name, 'payload', src_dir_fd=parent, dst_dir_fd=stage)
        except OSError as exc:
            if exc.errno == errno.EXDEV:
                raise RuntimeError('Quarantine needs a private destination on the same filesystem; file was not copied or removed') from exc
            raise
        # Rename could have raced. The destination is controlled by root;
        # inspect using NOFOLLOW and never operate on an unexpected inode.
        try:
            moved = open_regular_at(stage, 'payload')
            st = os.fstat(moved)
            if (_identity(st) != _identity(original) or st.st_nlink != 1
                    or _digest_fd(moved) != expected_sha256):
                raise RuntimeError('Moved entry does not match approved file')
        except (OSError, RuntimeError) as exc:
            raise RuntimeError('Quarantine race detected; isolated entry requires manual review: ' +
                               str(root / key / 'payload')) from exc
        # Create a NEW root-owned copy with restrictive permissions. Never
        # chmod a site-owned inode, which may acquire hardlinks or be held open.
        out = os.open('evidence', os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                      os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=stage)
        try:
            os.lseek(moved, 0, os.SEEK_SET)
            with os.fdopen(os.dup(moved), 'rb') as src, os.fdopen(os.dup(out), 'wb') as dst:
                shutil.copyfileobj(src, dst, 1024 * 1024)
                dst.flush()
                os.fsync(dst.fileno())
            os.fchmod(out, 0o600)
        finally:
            os.close(out)
        proof = open_regular_at(stage, 'evidence')
        try:
            if _digest_fd(proof) != expected_sha256:
                raise RuntimeError('Quarantine evidence changed during copy; review isolated entry')
        finally:
            os.close(proof)
        metadata = {'original_path': str(path), 'sha256': expected_sha256,
                    'quarantined_at': dt.datetime.now(dt.timezone.utc).isoformat()}
        fd = os.open('manifest.json', os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                     os.O_NOFOLLOW, 0o600, dir_fd=stage)
        with os.fdopen(fd, 'w') as stream:
            json.dump(metadata, stream, indent=2, sort_keys=True)
            stream.write('\n')
            stream.flush()
            os.fsync(stream.fileno())
        os.fsync(stage)
        os.unlink('payload', dir_fd=stage)
        os.fsync(stage)
        os.fsync(parent)
        os.fsync(dest)
        return {'target': str(root / key / 'evidence'), 'manifest': str(root / key / 'manifest.json'),
                'sha256': expected_sha256}
    finally:
        for fd in (moved, stage, dest, quarantine_parent, source, parent):
            if fd is not None:
                os.close(fd)


def evidence_preview(path, max_lines=80):
    path = Path(path)
    text, _ = read_text_limited(path, 128 * 1024)
    lines = text.splitlines()
    interesting = []
    patterns = (COMMAND_EXEC, OBFUSCATION, DYNAMIC_EVAL, REQUEST_INPUT, REMOTE_IO, VARIABLE_CALL)
    for idx, line in enumerate(lines, 1):
        if any(p.search(line) for p in patterns):
            interesting.append((idx, line[:500]))
            if len(interesting) >= max_lines:
                break
    return interesting


def human_summary(report):
    lines = ['CyberPanel Security Scan', '']
    lines.append('Web roots: {}'.format(len(report['roots'])))
    lines.append('Files inspected: {}'.format(report['files_inspected']))
    lines.append('Cached classifications reused: {}'.format(report.get('cached_classifications', 0)))
    lines.append('Suspicious files: {}'.format(len(report['findings'])))
    lines.append('Persistence indicators: {}'.format(len(report['persistence_findings'])))
    lines.append('Evidence of compromise: {}'.format(report['evidence_of_compromise']))
    if report['findings']:
        lines.append('')
        for finding in report['findings']:
            lines.append('[{}] {}  score={}/100'.format(terminal_text(finding['severity']), terminal_text(finding['path']), finding['score']))
            lines.append('  SHA256: {}'.format(finding['sha256']))
            lines.append('  Modified: {}  Owner: {}'.format(terminal_text(finding['modified']), terminal_text(finding['owner'])))
            for reason in finding['reasons']:
                lines.append('  - {}'.format(terminal_text(reason)))
    if report['persistence_findings']:
        lines.append('')
        lines.append('Persistence / temp indicators:')
        for item in report['persistence_findings']:
            lines.append('  - {} ({})'.format(terminal_text(item['path']), terminal_text(item['reason'])))
    lines.append('')
    lines.append('No files were deleted automatically.')
    return '\n'.join(lines)


def interactive_review(report):
    for finding in report['findings']:
        print('')
        print('[{}] {}  {}/100'.format(terminal_text(finding['severity']), terminal_text(finding['path']), finding['score']))
        while True:
            choice = input('[V]iew evidence  [L]ogs  [Q]uarantine  [I]gnore  [N]ext: ').strip().lower()
            if choice in ('i', 'n', ''):
                break
            if choice == 'v':
                rows = evidence_preview(finding['path'])
                if not rows:
                    print('No execution-oriented lines selected for preview.')
                for line_no, text in rows:
                    print('{:>6}: {}'.format(line_no, terminal_text(text)))
            elif choice == 'l':
                hits = related_log_hits(finding)
                if not hits:
                    print('No related filename hits found in searched logs.')
                for hit in hits:
                    print('{}:{} {}'.format(terminal_text(hit['log']), hit['line'], terminal_text(hit['text'])))
            elif choice == 'q':
                confirm = input('Type QUARANTINE to move this file out of the web root: ').strip()
                if confirm != 'QUARANTINE':
                    print('Cancelled.')
                    continue
                result = quarantine(finding['path'], finding['sha256'])
                print('Quarantined: {}'.format(terminal_text(result['target'])))
                break
            else:
                print('Unknown choice.')


def live_progress(event, **data):
    if event == 'root_start':
        print('[{}/{}] Scanning {}'.format(data['index'], data['total'], terminal_text(data['root'])), flush=True)
    elif event == 'progress':
        print('  Files checked: {}  |  this site: {}  |  findings: {}'.format(
            data['inspected'], data['root_inspected'], data['findings']), flush=True)
    elif event == 'finding':
        finding = data['finding']
        print('  [{}] {}  score={}/100'.format(
            terminal_text(finding['severity']), terminal_text(finding['path']), finding['score']), flush=True)
    elif event == 'root_done':
        print('  Done: {} files on this site, {} total finding(s)'.format(
            data['root_inspected'], data['findings']), flush=True)
    elif event == 'persistence_start':
        print('Checking persistence locations: cron, systemd, /tmp, /var/tmp, /dev/shm', flush=True)
    elif event == 'persistence_done':
        print('Persistence check complete: {} indicator(s)'.format(data['persistence']), flush=True)


def run_security_scan(days=7, deep=False, interactive=False, json_output=False, since=None):
    if days < 1 or days > 3650:
        raise RuntimeError('--days must be 1..3650')
    progress = None if json_output else live_progress
    if not json_output:
        print('CyberPanel Security Scan')
        print('Live progress enabled.\n')
    if not json_output and since:
        print('Scan window: {} -> now'.format(terminal_text(since)))
    if deep or os.geteuid() != 0:
        report = scan(days=days, deep=deep, progress=progress, since=since)
    else:
        rules = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
        with scan_cache(rules) as cache:
            report = scan(days=days, deep=deep, progress=progress, since=since, cache=cache)
    if json_output:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(human_summary(report))
    if interactive and report['findings']:
        interactive_review(report)
    return report
