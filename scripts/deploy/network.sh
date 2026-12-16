# shellcheck shell=sh
# Host rules (32-persistence-host.rules) and the trusted network programs (49-network-trusted.rules).
# Part of scripts/deploy.sh, sourced by it: uses and sets its variables; not run on its own.
if [ "$DO_HOST" -eq 1 ]; then
  echo "== Host rules (32-persistence-host.rules)"
  [ -f /etc/audit/rules.d/32-persistence-host.rules ] && run cp -p /etc/audit/rules.d/32-persistence-host.rules "$BACKUP/"
  if [ "$APPLY" -eq 1 ]; then sh "$REPO/scripts/gen-host-rules.sh" --apply; else sh "$REPO/scripts/gen-host-rules.sh" | grep -c '^-' | sed 's/^/DRY-RUN: would write rules: /'; fi
fi

net_mismatch=0
if [ -f "$NETF" ]; then
  if [ "$CFGMODE" -eq 1 ] && grep -q '^-a never' "$NETF"; then net_mismatch=1; fi
  if [ "$CFGMODE" -eq 0 ] && ! grep -q '^-a never' "$NETF" && grep -q '^-w ' "$NETF"; then net_mismatch=1; fi
fi
if [ "$DO_NET" -eq 1 ] || [ "$net_mismatch" -eq 1 ] || { [ "$DO_CFG" -eq 1 ] && [ "$CFGMODE" -eq 1 ]; }; then
  if [ "$CFGMODE" -eq 1 ]; then
    echo "== Network trusted programs: DET-081 watches from the config file ($NETF; the config file drops their connections)"
  else
    echo "== Network trusted list ($NETF, auditd/network-trusted.conf)"
  fi
  if [ ! -x "$BIN/auditd-modular-net-filter" ]; then echo "ERROR: $BIN/auditd-modular-net-filter missing (sh scripts/build.sh)" >&2
  elif [ "$CFGMODE" -eq 1 ] && [ ! -f "$CFGF" ] && [ "$APPLY" -eq 1 ]; then echo "ERROR: no $CFGF (deploy.sh --config)" >&2
  else
    tmp=$(mktemp)
    if [ "$CFGMODE" -eq 1 ] && [ ! -f "$CFGF" ]; then echo "DRY-RUN: generated from $CFGF once it is installed"
    elif nf_gen > "$tmp"; then
      if [ -f "$NETF" ] && cmp -s "$tmp" "$NETF"; then echo "unchanged: $NETF"
      elif [ "$APPLY" -eq 1 ]; then
        [ -f "$NETF" ] && cp -p "$NETF" "$BACKUP/"
        install -m 0640 "$tmp" "$NETF"; echo "written: $NETF ($(grep -c '^-w ' "$NETF") programs)"
      else echo "DRY-RUN: write $NETF ($(grep -c '^-w ' "$tmp") programs, $(grep -c '^-a never' "$tmp") never rules)"; fi
    else echo "ERROR: $NETF not regenerated (above)" >&2; fi
    rm -f "$tmp"
  fi
fi
