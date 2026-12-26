# shellcheck shell=sh
# [[watch]] entries of the config file as kernel rules, and loading the rules.
# Part of scripts/deploy.sh, sourced by it: uses and sets its variables; not run on its own.
# ---- watches of the config file (docs/config.md section 22) and loading the rules
WATCHF=/etc/audit/rules.d/98-config-watch.rules
RULES_CHANGED=0
watch_step() {  # the [[watch]] entries -> $WATCHF; removed when there is none
  echo "== Watches of the config file ($WATCHF)"
  tmp=$(mktemp)
  if [ -f "$CFGF" ] && ! "$BIN/auditd-modular-enrich" --config-watch-rules "$CFGF" > "$tmp"; then
    rm -f "$tmp"; echo "ERROR: $WATCHF not regenerated (above)" >&2; return 1
  fi
  if [ ! -s "$tmp" ]; then
    rm -f "$tmp"
    if [ ! -f "$WATCHF" ]; then echo "none"; return 0; fi
    echo "remove: $WATCHF (no [[watch]] in $CFGF)"
    if [ "$APPLY" -eq 1 ]; then mkdir -p "$BACKUP"; mv "$WATCHF" "$BACKUP/"; RULES_CHANGED=1; fi
    return 0
  fi
  if [ -f "$WATCHF" ] && cmp -s "$tmp" "$WATCHF"; then rm -f "$tmp"; echo "unchanged: $WATCHF"; return 0; fi
  echo "install: $WATCHF ($(grep -c '^-w ' "$tmp") watches)"
  if [ "$APPLY" -eq 1 ]; then
    mkdir -p "$BACKUP"; [ -f "$WATCHF" ] && cp -p "$WATCHF" "$BACKUP/"
    install -m 0640 "$tmp" "$WATCHF"; RULES_CHANGED=1
  else grep -- '^-w ' "$tmp" | sed 's/^/DRY-RUN:   /'; fi
  rm -f "$tmp"
}
load_quiet() {  # augenrules --load; its errors shown, auditctl's note on every -w line ("Old style ...") not
  rc=0; out=$(augenrules --load 2>&1) || rc=$?
  printf '%s\n' "$out" | grep -v -e '^Old style watch rules are slower' -e '^No rules' -e '^$' -e '^enabled ' \
    -e '^failure ' -e '^pid ' -e '^rate_limit ' -e '^backlog' -e '^lost ' -e '^loginuid_immutable ' >&2 || true
  [ "$rc" -eq 0 ] || echo "ERROR: augenrules reported a failure (above): the other rules are loaded" >&2
  return "$rc"
}
load_rules() {  # rules.d, then the skip rule and the read gate from the rules loaded (a new read watch needs it);
  # status 1 when a load or the skip rule failed (the caller then writes no integrity baseline)
  lrc=0; load_quiet || lrc=1
  install -m 0700 "$REPO/scripts/gen-skip-rules.sh" /usr/local/sbin/auditd-modular-skip-rules
  sk=$(/usr/local/sbin/auditd-modular-skip-rules --apply) || { echo "ERROR: auditd-modular-skip-rules --apply failed" >&2; lrc=1; }
  if [ "$sk" = changed ]; then
    echo "skip rule and read gate regenerated: loading again"
    lrc=0; load_quiet || lrc=1   # all rules once more: only this load counts (load.sh)
  fi
  /usr/local/sbin/auditd-modular-skip-rules --check || lrc=1
  return "$lrc"
}
