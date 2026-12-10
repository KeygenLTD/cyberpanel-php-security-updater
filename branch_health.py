"""Isolate unhealthy sites only at the shared PHP package branch boundary."""
import re
from urllib.parse import urlsplit


def binary_branch(binary):
    match = re.fullmatch(r'/usr/local/lsws/lsphp([0-9]{2,3})/bin/lsphp', binary or '')
    return match.group(1) if match else None


def package_branch(name):
    match = re.match(r'^lsphp([0-9]{2,3})(?:-|$)', name)
    return match.group(1) if match else None


def blocked_branches(sites, configured, checks):
    """Require a complete operator URL/site mapping and locally resolved handlers.

    Unknown/inherited handlers, ambiguous sites or mismatched endpoints fail
    closed. Shared branches cannot be isolated between individual sites.
    """
    by_site = {}
    for site in sites:
        name = site.get('site')
        if not name or name in by_site:
            raise RuntimeError('Ambiguous site inventory; branch isolation refused')
        branches = {binary_branch(h.get('binary')) for h in site.get('handlers', [])}
        if not branches or None in branches:
            raise RuntimeError('Unresolved PHP handler; branch isolation refused')
        by_site[name] = branches
    if not by_site or set(configured.values()) != set(by_site):
        raise RuntimeError('Health mapping does not cover all discovered vhosts')
    if set(configured) != {item['url'] for item in checks}:
        raise RuntimeError('Health results do not cover the configured URL mapping')
    failed = set()
    for item in checks:
        site = configured[item['url']]
        if urlsplit(item['url']).hostname != site.lower():
            raise RuntimeError('Health URL host does not match its vhost name')
        if 'error' in item:
            failed.update(by_site[site])
    return failed


def ensure_allowed_transaction(preview, blocked):
    if any(package_branch(item['name']) in blocked for item in preview):
        raise RuntimeError('Resolved transaction includes an unhealthy shared PHP branch')
