import datetime as dt
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import updater as u
import security_scan as s
import daily
from safe_io import terminal_text


class ReviewRegression(unittest.TestCase):
    def test_missing_recovery_is_rejected_on_backend(self):
        with self.assertRaisesRegex(RuntimeError, 'backup'):
            u.apply_backup(SimpleNamespace(secure_update=True, backup=None))
        self.assertEqual(u.apply_backup(SimpleNamespace(secure_update=True, operator_snapshot_confirmed=True))['method'],
                         'operator-confirmed-snapshot')

    def test_changed_preview_rejected(self):
        with self.assertRaisesRegex(RuntimeError, 'changed'):
            u.verify_approved_preview(SimpleNamespace(approved_preview=[1]), {'preview': [2]})

    def test_versionlock_blocks_even_glob(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            lock = root / 'custom.list'
            lock.write_text('lsphp83-*\n')
            (root / 'versionlock.conf').write_text('[main]\nenabled=1\nlocklist={}\n'.format(lock))
            with self.assertRaisesRegex(RuntimeError, 'versionlock'):
                u.check_dnf_versionlocks([folder])
            lock.write_text('# comment\n')
            u.check_dnf_versionlocks([folder])

    def test_child_domain_discovery(self):
        with tempfile.TemporaryDirectory() as folder:
            home = Path(folder)
            main = home / 'main.example'
            for name in ('public_html', 'child.example', 'logs'):
                (main / name).mkdir(parents=True)
            self.assertEqual(set(s.discover_web_roots(home)), {main / 'public_html', main / 'child.example'})

    def test_terminal_controls_escaped(self):
        self.assertEqual(terminal_text('a\x1b[2J\nb'), r'a\x1b[2J\nb')

    def test_deleted_extension_marks_worker_stale(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            pid = root / '123'
            pid.mkdir()
            (pid / 'stat').write_text('123 (lsphp) ' + ' '.join(str(n) for n in range(3, 53)))
            (pid / 'maps').write_text('aa-bb r-xp 0 00:00 123 /usr/lib/php/opcache.so (deleted)\n')
            with patch.object(u.os, 'readlink', return_value='/usr/local/lsws/lsphp83/bin/lsphp'):
                proc = u.processes(root)[0]
            self.assertTrue(proc['deleted'])
            self.assertFalse(proc['executable_deleted'])
            self.assertEqual(proc['deleted_libraries'], ['/usr/lib/php/opcache.so'])

    def test_failure_mail_uses_local_transport(self):
        with patch('daily.shutil.which', return_value='/usr/sbin/sendmail'), \
                patch('daily.subprocess.run', return_value=SimpleNamespace(returncode=0)) as send:
            daily.notify_failure('ops@example.com', {'transaction_completed': True, 'error': 'secret diagnostic'})
        self.assertEqual(send.call_args[0][0], ['/usr/sbin/sendmail', '-i', '-t'])
        self.assertIn(b'ops@example.com', send.call_args[1]['input'])
        self.assertNotIn(b'secret diagnostic', send.call_args[1]['input'])
