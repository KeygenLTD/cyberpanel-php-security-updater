import unittest
from unittest.mock import patch
import branch_health as b
import panel_maintenance as p


class BranchHealthTests(unittest.TestCase):
    def test_shared_branch_excluded(self):
        sites = [{'site': name, 'handlers': [{'binary': '/usr/local/lsws/lsphp{}/bin/lsphp'.format(branch)}]}
                 for name, branch in [('a.example', '83'), ('b.example', '83'), ('c.example', '84')]]
        mapping = {'https://' + site['site'] + '/': site['site'] for site in sites}
        checks = [{'url': url, **({'error': 'down'} if name == 'a.example' else {'status': 200})}
                  for url, name in mapping.items()]
        blocked = b.blocked_branches(sites, mapping, checks)
        self.assertEqual(blocked, {'83'})
        b.ensure_allowed_transaction([{'name': 'lsphp84-opcache'}], blocked)
        with self.assertRaises(RuntimeError):
            b.ensure_allowed_transaction([{'name': 'lsphp83-common'}], blocked)

    def test_unknown_site_never_isolated(self):
        with self.assertRaises(RuntimeError):
            b.blocked_branches([{'site': 'a.example', 'handlers': []}],
                               {'https://a.example/': 'a.example'},
                               [{'url': 'https://a.example/', 'error': 'down'}])


class PanelPlanTests(unittest.TestCase):
    def test_copy_plan_provenance_and_same_branch(self):
        target = '/usr/local/lscp/fcgi-bin/lsphp'
        source = '/usr/local/lsws/lsphp83/bin/lsphp'
        settings = {target: {'source': source, 'health_url': 'https://panel.example/'}}
        before = [{'path': target, 'state': 'independent-copy-matches-current-package',
                   'matching_binary': source, 'sha256': 'a' * 64}]
        with patch.object(p, 'package_owned', return_value=False), \
                patch.object(p, 'managed_source_owned'), \
                patch.object(p, 'executable_version', side_effect=[(8,3,1), (8,3,2)]), \
                patch.object(p, 'health'):
            plan = p.plan_copies(settings, before, {source:'8.3.2'}, 'dnf4')
        self.assertEqual(plan[0]['old_version'], [8,3,1])
        with patch.object(p, 'package_owned', return_value=True):
            with self.assertRaisesRegex(RuntimeError, 'package-owned'):
                p.plan_copies(settings, before, {source:'8.3.2'}, 'dnf4')

    def test_unknown_copy_rejected(self):
        target = '/usr/local/lscp/fcgi-bin/lsphp'
        source = '/usr/local/lsws/lsphp83/bin/lsphp'
        with patch.object(p, 'package_owned', return_value=False):
            with self.assertRaisesRegex(RuntimeError, 'provenance'):
                p.plan_copies({target: {'source':source, 'health_url':'https://panel.example/'}},
                              [{'path':target,'state':'unverified-independent-runtime','sha256':'a'*64}],
                              {source:'8.3.2'}, 'dnf4')
