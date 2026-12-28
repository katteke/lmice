# OpenClaw's newest verified backup into Plugroot's nightly export
# (adapters/openclaw/README.md, "Backup"). Inserted into
# /opt/plugroot-state/.plugroot/local/bin/plugroot-backup-export after the
# sign-in store's block, then the root copy in /usr/local/sbin replaced
# (old file kept as .bak-DATE). Runs as root in the
# export; the archive is OpenClaw's own (`openclaw backup create --verify`,
# 03:10), so a copy is whole. Restore: `sudo -u lmassist /opt/openclaw/openclaw
# backup restore FILE` on the new machine, after the install.
if [[ -d /var/lib/lmassist/backups ]]; then
  openclaw_newest=$(runuser -u lmassist -- find /var/lib/lmassist/backups -maxdepth 1 -type f -name '*.tar.gz' -printf '%T@ %p\n' | sort -n | tail -n 1 | cut -d' ' -f2-)
  if [[ -n "${openclaw_newest}" ]]; then
    install -d -m 0700 "${staging_root}/assistant"
    # Read as the service user, even if a path changes after find.
    (umask 077; runuser -u lmassist -- cat -- "${openclaw_newest}" >"${staging_root}/assistant/openclaw-backup.tar.gz")
  fi
fi
