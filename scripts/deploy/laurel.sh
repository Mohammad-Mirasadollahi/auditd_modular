# shellcheck shell=sh
# Laurel's config and plugin file, and the keys of auditd.conf.
# Part of scripts/deploy.sh, sourced by it: uses and sets its variables; not run on its own.
if [ "$DO_HOST" -eq 1 ]; then
  echo "== Server roles (Laurel labels)"
  if [ "$APPLY" -eq 1 ]; then sh "$REPO/scripts/gen-laurel-roles.sh" --apply
  else sh "$REPO/scripts/gen-laurel-roles.sh" | grep -c '^label' | sed 's/^/DRY-RUN: would write role lines: /'; fi
fi
if [ "$DO_LAUREL" -eq 1 ] || [ "$DO_HOST" -eq 1 ] || ! laurel_filters_match; then
  echo "== Laurel"
  [ "$DO_LAUREL" -eq 1 ] || echo "NOTE: Laurel's filter lists do not fit this host (enricher: $([ "$CFGMODE" -eq 1 ] && echo yes || echo no)): installing laurel/config.toml"
  [ -x /usr/local/sbin/laurel ] || echo "WARNING: /usr/local/sbin/laurel not found"
  lc=$(mktemp); laurel_conf_render > "$lc"
  for pair in "$lc:/etc/laurel/config.toml" "$REPO/auditd/plugins.d/laurel.conf:/etc/audit/plugins.d/laurel.conf"; do
    src="${pair%%:*}"; dst="${pair#*:}"
    if [ -f "$dst" ] && cmp -s "$src" "$dst"; then echo "unchanged: $dst"; continue; fi
    echo "install: $dst"; [ -f "$dst" ] && diff -u "$dst" "$src" || true
    [ -f "$dst" ] && run cp -p "$dst" "$BACKUP/"
    run install -D -m 0640 "$src" "$dst"
    [ "$dst" = /etc/laurel/config.toml ] && [ "$APPLY" -eq 1 ] && echo "NOTE: Laurel reads its config at start: systemctl restart auditd (or the next reboot) applies it"
  done
  rm -f "$lc"
fi

if [ "$DO_CONF" -eq 1 ]; then
  echo "== auditd.conf"
  conf=/etc/audit/auditd.conf
  run cp -p "$conf" "$BACKUP/"
  grep -Ev '^\s*(#|$)' "$REPO/auditd/auditd.conf.settings" | while IFS= read -r line; do
    key=$(echo "$line" | cut -d= -f1 | tr -d ' '); val=$(echo "$line" | cut -d= -f2- | sed 's/^ *//')
    cur=$(awk -F= -v k="$key" '{gsub(/ /,"",$1)} $1==k {sub(/^ */,"",$2); print $2}' "$conf")
    if [ "$cur" = "$val" ]; then echo "unchanged: $key = $val"; continue; fi
    echo "set: $key = $val (was: ${cur:-<unset>})"
    if grep -qE "^\s*$key\s*=" "$conf"; then
      run sed -i "s|^\s*$key\s*=.*|$key = $val|" "$conf"
    elif [ "$APPLY" -eq 1 ]; then
      echo "$key = $val" >> "$conf"
    else
      echo "DRY-RUN: append '$key = $val'"
    fi
  done
fi
