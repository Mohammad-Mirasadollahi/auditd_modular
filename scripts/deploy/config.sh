# shellcheck shell=sh
# The config file /etc/auditd-modular/config.toml and the DET-081 watches; --config alone ends here.
# Part of scripts/deploy.sh, sourced by it: uses and sets its variables; not run on its own.
# ---- config file (docs/config.md)
CFGF=/etc/auditd-modular/config.toml
# sha256 of the files earlier versions shipped: such a file was never edited, so it is updated (docs/config.md)
# 8d893f1 (first config.toml), 30d45a3 (1.4.1), 269ab37 (1.5.0 before the discovery filters)
CFGF_SHIPPED="d65ebf018b3d18da22dcb8f43f4fc4a913756a514c3cadfbe82f07fc8b6b568b
d6e9af599104f3687f5f93abeea87e490d5eda0e414a79fcff481ff4c559559a
f36077b2571c3c7ff0472c38fa4a9752ac16973540b544f986a34bec2a8ff096"
config_step() {
  echo "== Config file ($CFGF, docs/config.md)"
  if [ -f "$CFGF" ] && cmp -s "$CFGF" "$REPO/auditd/config.example.toml"; then
    echo "unchanged: $CFGF (as shipped)"
  elif [ -f "$CFGF" ] && echo "$CFGF_SHIPPED" | grep -qx "$(sha256sum "$CFGF" | cut -d' ' -f1)"; then
    echo "update: $CFGF (left as an earlier version shipped it, never edited: replaced by this version's example; the old one is in the backup)"
    run mkdir -p "$BACKUP"; run cp -p "$CFGF" "$BACKUP/"
    run install -m 0640 "$REPO/auditd/config.example.toml" "$CFGF"
  elif [ -f "$CFGF" ]; then
    echo "unchanged: $CFGF (yours; never overwritten)"
    if [ "$CFGMODE" -eq 1 ] && ! grep -q '^name = "builtin-' "$CFGF"; then
      echo "NOTE: $CFGF has no builtin-* rule: the filters this project used to set in the kernel rules and in Laurel"
      echo "      (forks, threads, cgroup xattrs, loopback, trusted network programs) are not applied on this host."
      echo "      Copy the section 'Filters moved from the kernel rules and Laurel' of $REPO/auditd/config.example.toml"
    fi
  else
    echo "install: $CFGF (shipped filters as builtin-* rules; examples as comments)"
    run install -d -m 0755 /etc/auditd-modular
    run install -m 0640 "$REPO/auditd/config.example.toml" "$CFGF"
  fi
  if [ "$APPLY" -ne 1 ]; then
    [ -f "$CFGF" ] && "$BIN/auditd-modular-enrich" --config-check "$CFGF" | sed 's/^/DRY-RUN: check: /'
    echo "DRY-RUN: chown root:_laurel $CFGF; systemctl reload auditd-modular-enrich (when the check passes)"
    return 0
  fi
  # the enricher runs as _laurel: it reads the file through its group
  id _laurel >/dev/null 2>&1 && chown root:_laurel "$CFGF" && chmod 0640 "$CFGF"
  if ! "$BIN/auditd-modular-enrich" --config-check "$CFGF"; then
    echo "ERROR: $CFGF has errors (above): the enricher was not reloaded and keeps the rules it uses" >&2
    return 1
  fi
  if systemctl is-active --quiet auditd-modular-enrich.service; then
    if ! cmp -s "$BIN/auditd-modular-enrich" /usr/local/sbin/auditd-modular-enrich; then
      echo "NOTE: the installed enricher differs from this repository's: to update it, deploy.sh --rules none --enrich --apply"
    fi
    systemctl reload auditd-modular-enrich.service && echo "enricher reloaded: journalctl -u auditd-modular-enrich shows config_loaded"
  else
    echo "NOTE: the enricher is not running; it reads the file when it starts"
  fi
}
net_watch_step() {  # with the enricher: the DET-081 watches follow the config file's trusted programs
  [ "$CFGMODE" -eq 1 ] && [ -f "$CFGF" ] || return 0
  tmp=$(mktemp)
  if ! nf_gen > "$tmp"; then rm -f "$tmp"; echo "ERROR: $NETF not regenerated (above)" >&2; return 1; fi
  if [ -f "$NETF" ] && cmp -s "$tmp" "$NETF"; then rm -f "$tmp"; echo "unchanged: $NETF"; return 0; fi
  echo "install: $NETF (DET-081 watches of the programs the config file trusts)"
  if [ "$APPLY" -eq 1 ]; then
    mkdir -p "$BACKUP"; [ -f "$NETF" ] && cp -p "$NETF" "$BACKUP/"
    install -m 0640 "$tmp" "$NETF"; rm -f "$tmp"; RULES_CHANGED=1
  else rm -f "$tmp"; fi
}
if [ "$DO_CFG" -eq 1 ] && [ "$OTHER" -eq 0 ]; then
  # --config alone: the file and the watches of the programs it trusts; no rule module
  rc=0; config_step || rc=1
  [ "$rc" -eq 0 ] && { net_watch_step || rc=1; }
  [ "$rc" -eq 0 ] && { watch_step || rc=1; }
  if [ "$RULES_CHANGED" -eq 1 ]; then
    [ "$APPLY" -eq 1 ] && { load_rules || { echo "ERROR: the rules did not load as written: no integrity baseline" >&2; rc=1; }; }
  elif [ "$APPLY" -ne 1 ]; then echo "DRY-RUN: augenrules --load and the skip rule, if a rule file changes"; fi
  if [ "$rc" -eq 0 ] && [ -x /usr/local/sbin/auditd-modular-integrity ]; then
    run /usr/local/sbin/auditd-modular-integrity --baseline
  fi
  exit $rc
fi
