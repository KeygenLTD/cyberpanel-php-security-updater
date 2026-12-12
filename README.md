# CyberPanel PHP Security Updater

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE) [![CI](https://github.com/KeygenLTD/cyberpanel-php-security-updater/actions/workflows/ci.yml/badge.svg)](https://github.com/KeygenLTD/cyberpanel-php-security-updater/actions/workflows/ci.yml)

Apply LiteSpeed PHP (LSPHP) updates on CyberPanel servers while keeping each site on its current PHP branch. A site on PHP 8.3 can receive an 8.3 patch while keeping the same PHP selection in CyberPanel.

**CyberPanel + OpenLiteSpeed** · AlmaLinux 8, 9 and 10 · Ubuntu 22.04 and 24.04

[Install and preview](#install-and-preview) · [Daily updates](#daily-updates) · [Share on X](https://twitter.com/intent/tweet?text=CyberPanel%20PHP%20Security%20Updater&url=https%3A%2F%2Fgithub.com%2FKeygenLTD%2Fcyberpanel-php-security-updater) · [LinkedIn](https://www.linkedin.com/sharing/share-offsite/?url=https%3A%2F%2Fgithub.com%2FKeygenLTD%2Fcyberpanel-php-security-updater)

![Daily PHP maintenance flow: check HTTPS, update LSPHP packages on the same branch, then verify HTTPS and PHP workers](docs/daily-php-flow.svg)

| I want to… | Use |
| --- | --- |
| See available PHP updates | `sudo php-security-update --check` |
| Update PHP and check sites every day | [Enable daily updates](#daily-updates) |
| Scan site files for suspicious changes | `sudo php-security-update --security-scan` |
| Review and apply updates now | `sudo php-security-update --secure-update` |

## Releases and licensing

Version 0.2.1 addresses the CyberPanel team's review. [GitHub Releases](https://github.com/KeygenLTD/cyberpanel-php-security-updater/releases) lists published packages and their SHA-256 checksums. A package is published only after the unit, AlmaLinux and Ubuntu integration jobs pass. For reproducible installations use a published release tag rather than a moving branch; verify both the checksum and the GitHub Sigstore-signed build provenance before extracting an archive. Do not execute the moving main branch as root.

This independent project is licensed under the [MIT License](LICENSE). It is not an official CyberPanel or LiteSpeed product. Automated restore is not provided; a current, tested backup or operator-confirmed recovery snapshot and post-update site checks are required.

## Install and preview

On a supported server, download the pinned release as an unprivileged user. Install GitHub CLI from a trusted package source first. Verify the archive before elevating privileges.

```bash
version=0.2.1
repo=KeygenLTD/cyberpanel-php-security-updater
name=cyberpanel-php-security-updater-$version
gh release download "v$version" -R "$repo" -p "$name.tar.gz" -p "$name.tar.gz.sha256"
sha256sum -c "$name.tar.gz.sha256"
gh attestation verify "$name.tar.gz" -R "$repo" --signer-workflow "$repo/.github/workflows/ci.yml"
```

Proceed only after both checks succeed, and only into a new versioned directory. Do not overwrite a running installation.

```bash
sudo install -d -m 0755 /opt
# Copy into a root-owned staging directory, reverify there, then extract.
sudo install -d -m 0700 /opt/.cyberpanel-updater-staging
sudo install -m 0600 "$name.tar.gz" "$name.tar.gz.sha256" /opt/.cyberpanel-updater-staging/
sudo sh -c 'cd /opt/.cyberpanel-updater-staging && sha256sum -c "$1.tar.gz.sha256" && gh attestation verify "$1.tar.gz" -R "$2" --signer-workflow "$2/.github/workflows/ci.yml"' sh "$name" "$repo"
sudo tar --extract --gzip --file "/opt/.cyberpanel-updater-staging/$name.tar.gz" --directory /opt --no-same-owner --no-same-permissions --keep-old-files
sudo chown -R root:root "/opt/$name"
sudo chmod -R go-w "/opt/$name"
sudo ln -s "/opt/$name/bin/php-security-update" /usr/local/bin/php-security-update
sudo php-security-update --check
```

For upgrades, disable the daily timer, wait for the current maintenance service to finish, verify the new release as above, install it in a new directory, atomically replace the command symlink under root control and run the read-only check before reenabling the timer. Retain the previous version for recovery. Existing Git-based installations should migrate instead of running `git pull` as root. The system Python needs DNF4/RPM bindings on AlmaLinux or `python3-apt` on Ubuntu.

## Daily updates

**Turn on per server.** The timer runs daily at **03:00 UTC (06:00 in Türkiye)**. Package changes can start between 03:00 and 04:00 UTC.

1. Check each configured HTTPS endpoint. A failed check blocks package changes.
2. Resolve a signed transaction for installed LSPHP packages and check the configured recovery option. A missing dependency, package removal or downgrade blocks the update.
3. After a package change, request a PHP worker refresh and check HTTPS, OpenLiteSpeed and PHP workers again. Results appear in the system journal.

### 1. Configure sites and the backup

Create `/etc/cyberpanel-php-security-updater/daily.json`, owned by root with mode `0600`.

```json
{
  "https_urls": ["https://example.com/"],
  "backup": "/root/backups/server-backup.tar",
  "backup_sha256": "REPLACE_WITH_THE_BACKUP_SHA256",
  "restore_tested": true
}
```

List a final HTTPS URL returning 2xx for each affected site. An uncached page that exercises PHP is a good target. The updater verifies TLS and does not follow redirects. Keep the backup path and digest current. Set `restore_tested` after testing a restore of the server, including sites, databases, web configuration and package state.

If you manage snapshots in a provider panel, you can replace the three backup-file fields with `"operator_snapshot_confirmed": true`. The journal records the snapshot as confirmed by the operator. The updater does not contact the provider or check the expiry date. Keep your snapshot current while the timer is enabled.

### 2. Enable and check the timer

```bash
cd "/opt/cyberpanel-php-security-updater-$version"
sudo install -m 0644 systemd/cyberpanel-php-security-update.{service,timer} \
  /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now cyberpanel-php-security-update.timer
systemctl list-timers cyberpanel-php-security-update.timer
sudo journalctl -u cyberpanel-php-security-update.service -n 50 --no-pager
```

To stop future scheduled runs, use `sudo systemctl disable --now cyberpanel-php-security-update.timer`. If the journal reports `transaction_completed: true` alongside an error, packages changed and a follow-up check failed. Check the site before retrying. Optional `notification_email` in daily.json sends failure notices through a configured local sendmail-compatible transport; acceptance is not delivery confirmation. By default a failed pre-update URL blocks the transaction. For opt-in branch isolation, configure `site_health_mapping` mapping every `https_urls` entry to its exact local vhost name (e.g. `{"https://example.com/":"example.com"}`). All discovered vhosts must have resolved PHP handlers and be covered; all sites sharing a failed site's PHP branch are excluded together. Unknown admin PHP dependencies prevent isolation. Partial maintenance returns exit code 2 and triggers configured failure mail. Stale workers trigger a bounded refresh/recheck; persistent stale mappings block updates.

## Manual security scan

```bash
sudo php-security-update --security-scan
sudo php-security-update --security-scan --days 30 --interactive
```

The scan looks for web-shell and compromise indicators in main and default child-domain directories. Interactive quarantine uses pinned directory descriptors, refuses symlinks and hard links, verifies moved evidence and never changes a site's file permissions. Cross-filesystem quarantine is refused; configure recovery before handling such findings manually. The private quarantine parent must exist (create with `sudo install -d -m 0700 /var/lib/cyberpanel-php-security-updater`). Ambiguous moved entries remain isolated for manual review. Daily PHP maintenance does not run the scan.

Repeated scans reuse results for unchanged files, including previous findings. New or changed files are analyzed again. The cache is private to root in `/var/lib/cyberpanel-php-security-updater/scan-cache` and invalidates automatically when the scanner changes. Use `--security-scan --deep` to reanalyze all supported web files regardless of age or cache. Persistence locations keep their configured time window.

## Panel PHP and WebAdmin coverage

Daily mode optionally maintains separate panel and WebAdmin copies using root-owned `daily.json` configuration. This is not a CyberPanel or OpenLiteSpeed upgrade and does not install an unrelated package. Each target requires explicit vendor compatibility confirmation, a same-branch installed LSPHP source and a real HTTPS health endpoint for that runtime.

```json
{
  "runtime_updates": {
    "/usr/local/lscp/fcgi-bin/lsphp": {
      "source": "/usr/local/lsws/lsphp83/bin/lsphp",
      "compatibility_confirmed": true,
      "health_url": "https://panel.example.com:8090/",
      "expected_old_sha256": "REPLACE_WITH_ACTUAL_64_HEX_DIGEST_IF_COPY_DIFFERS"
    }
  }
}
```

Merge this object into the existing daily configuration, with the actual compatible source and real endpoint; omit expected_old_sha256 if the existing copy matches the source. A WebAdmin target (`/usr/local/lsws/admin/fcgi-bin/admin_php` or `lsphp`) can be configured similarly **only if the operator has confirmed the vendor-specific build compatibility**. Do not blindly substitute a website PHP binary for a custom WebAdmin build. Package-owned targets are never overwritten; use their vendor package workflow. The updater retains a private original binary, stages and verifies the replacement, restarts the appropriate service, checks HTTPS, and restores the original binary if the replacement fails. This restores only that file, not the website package transaction. A successful HTTP response is not proof of authenticated phpMyAdmin or WebAdmin functionality; configure a meaningful endpoint and verify actual panel operations. Unconfigured or unverifiable independent runtimes are reported as incomplete coverage.


## One-off updates

Run `sudo php-security-update --secure-update` to scan files, review findings, preview the PHP package changes, and approve installation. Confirm a current recovery snapshot with a tested restore procedure, or provide a backup file, SHA-256 and restore attestation; declining recovery cancels the update. The exact approved preview is compared with the apply transaction. DNF versionlock rules block the updater rather than being bypassed. Verify the affected sites through their real HTTPS routes after the update.

<details>
<summary>Explicit apply, package policy and reports</summary>

For a one-off update with a verified backup and a maintenance window, use:

```bash
sudo php-security-update --apply \
  --approve APPLY-LSPHP-UPDATES \
  --backup /root/backups/server-backup.tar \
  --backup-sha256 "$BACKUP_SHA256" \
  --restore-tested \
  --window-start "$START_UTC" --window-end "$END_UTC" \
  --report-prefix /root/php-apply
```

Provide UTC timestamps in `YYYY-MM-DDTHH:MM:SSZ` format. The same validated package transaction is applied without a second resolve. Only already-installed LSPHP packages with the same name and architecture can be upgraded. Package signatures or trusted APT metadata are required. Review dependency changes separately. A newer repository version alone does not establish that a particular CVE is fixed.

Use `--json` for machine-readable output and `--report-prefix` to write JSON and text files. Exit code `0` means the requested workflow passed. Exit code `2` means it was blocked, failed or could not be fully verified.

</details>

<details>
<summary>Stale PHP workers and development checks</summary>

After a package update, existing workers can still hold the old PHP executable or deleted mapped shared libraries (including PHP extensions). The daily mode requests the LiteSpeed worker refresh and reports any stale workers it can still see. The one-off `--terminate-stale` option uses SIGTERM within the approved maintenance window and requires Linux pidfd support. Stock EL8 platform Python lacks that support. During maintenance, use the documented LiteSpeed procedure and verify the live sites afterwards. Keep a tested recovery plan for package or application failures.

```bash
python3 -m unittest discover -s tests -v
shellcheck bin/php-security-update
```

[CI](.github/workflows/ci.yml) includes Linux package transaction tests. See [OpenLiteSpeed detached PHP](https://docs.openlitespeed.org/config/php/detached/) and [PHP support lifecycle](https://www.php.net/supported-versions.php).

</details>

---

Use **Star** to save this repository on GitHub. Explore [Linux Kernel Security Updater](https://github.com/KeygenLTD/linux-kernel-security-updater) or browse [Keygen LTD projects](https://github.com/KeygenLTD).
