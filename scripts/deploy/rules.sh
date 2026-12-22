# shellcheck shell=sh
# Rule modules: the lock check, the selection and their installation.
# Part of scripts/deploy.sh, sourced by it: uses and sets its variables; not run on its own.
enabled=$(auditctl -s | awk '$1=="enabled"{print $2}')
if [ "$enabled" = "2" ]; then
  echo "WARNING: audit rules are locked (enabled 2). File changes apply only after reboot."
fi

# ---- select rule files
select_rules() {
  for f in "$REPO"/rules.d/*.rules; do
    p=$(basename "$f" | cut -c1-2)
    if [ "$p" = 03 ]; then
      # kernel filters for 11 and 31, only on a host without the enricher (docs/config.md section 15)
      [ "$CFGMODE" -eq 0 ] && [ "$RULES" != none ] && { [ -z "$RULES" ] || case ",$RULES," in *,03,*|*,11,*|*,31,*) true ;; *) false ;; esac; } && echo "$f"
      continue
    fi
    if { [ "$p" = 51 ] || [ "$p" = 98 ]; } && [ "$CFGMODE" -eq 0 ]; then continue; fi   # its events are sorted and dropped by the enricher
    if [ "$RULES" = "none" ]; then
      continue
    elif [ -z "$RULES" ]; then
      echo "$f"
    else
      case ",$RULES," in *",$p,"*) echo "$f" ;; esac
    fi
  done
}

run mkdir -p "$BACKUP"
echo "== Rule modules"
if [ -f /etc/audit/rules.d/99-finalize.rules ]; then
  # Earlier versions shipped an optional lock (-e 2). The project no longer locks the rules.
  echo "remove: /etc/audit/rules.d/99-finalize.rules (old -e 2 lock; moved to $BACKUP)"
  run mv /etc/audit/rules.d/99-finalize.rules "$BACKUP/"
fi
if [ "$CFGMODE" -eq 1 ] && [ -f /etc/audit/rules.d/03-kernel-filters.rules ]; then
  echo "remove: /etc/audit/rules.d/03-kernel-filters.rules (with the enricher these filters are config rules; moved to $BACKUP)"
  run mv /etc/audit/rules.d/03-kernel-filters.rules "$BACKUP/"
fi
for f in $(select_rules); do
  dst=/etc/audit/rules.d/$(basename "$f")
  if [ -f "$dst" ] && cmp -s "$f" "$dst"; then echo "unchanged: $dst"; continue; fi
  echo "install: $dst"; [ -f "$dst" ] && diff -u "$dst" "$f" || true
  [ -f "$dst" ] && run cp -p "$dst" "$BACKUP/"
  run install -m 0640 "$f" "$dst"
done
