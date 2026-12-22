# shellcheck shell=sh
# Integrity check, enricher, config file, capacity monitor, process watcher, DNS watcher, discovery watcher.
# Part of scripts/deploy.sh, sourced by it: uses and sets its variables; not run on its own.
if [ "$DO_INTEG" -eq 1 ]; then
  echo "== Integrity check (DET-078)"
  for pair in "scripts/integrity.sh:/usr/local/sbin/auditd-modular-integrity:0700" \
              "auditd/systemd/auditd-modular-integrity.service:/etc/systemd/system/auditd-modular-integrity.service:0644" \
              "auditd/systemd/auditd-modular-integrity.timer:/etc/systemd/system/auditd-modular-integrity.timer:0644"; do
    src="$REPO/${pair%%:*}"; rest="${pair#*:}"; dst="${rest%%:*}"; mode="${rest#*:}"
    if [ -f "$dst" ] && cmp -s "$src" "$dst"; then echo "unchanged: $dst"; continue; fi
    echo "install: $dst"
    [ -f "$dst" ] && run cp -p "$dst" "$BACKUP/"
    run install -m "$mode" "$src" "$dst"
  done
  run install -d -m 0700 /var/lib/auditd-modular   # before --host-rules: the generator watches the baseline here
  run systemctl daemon-reload
  # Started after the baseline is written (below): a timer started now would run once at once, without a baseline
  run systemctl enable auditd-modular-integrity.timer
fi

if [ "$DO_ENRICH" -eq 1 ]; then
  echo "== Command-line enricher (auditd-modular-enrich)"
  id _laurel >/dev/null 2>&1 || echo "WARNING: user _laurel not found (create it as in README, Laurel step)"
  for pair in "rust/target/release/auditd-modular-enrich:/usr/local/sbin/auditd-modular-enrich:0755" \
              "auditd/systemd/auditd-modular-enrich.service:/etc/systemd/system/auditd-modular-enrich.service:0644"; do
    src="$REPO/${pair%%:*}"; rest="${pair#*:}"; dst="${rest%%:*}"; mode="${rest#*:}"
    if [ -f "$dst" ] && cmp -s "$src" "$dst"; then echo "unchanged: $dst"; continue; fi
    echo "install: $dst"
    [ -f "$dst" ] && run cp -p "$dst" "$BACKUP/"
    run install -m "$mode" "$src" "$dst"
  done
  run systemctl daemon-reload
  run systemctl enable auditd-modular-enrich.service
  run systemctl restart auditd-modular-enrich.service
fi

if [ "$DO_CFG" -eq 1 ]; then config_step && watch_step || true; fi

if [ -n "$CEILING" ]; then
  echo "== Ceiling of this host: $CEILING events/s (/etc/auditd-modular/capacity.conf)"
  f=/etc/auditd-modular/capacity.conf
  [ -f "$f" ] && run cp -p "$f" "$BACKUP/"
  if [ "$APPLY" -eq 1 ]; then
    mkdir -p /etc/auditd-modular
    old=$(grep -vE '^\s*ceiling\s*=' "$f" 2>/dev/null || true)
    { [ -n "$old" ] && echo "$old" || echo "# auditd-modular-capacity: warn_pct, queue_pct and window can be set here too"
      echo "ceiling = $CEILING"; } > "$f.tmp" && chmod 0644 "$f.tmp" && mv "$f.tmp" "$f"
  else echo "DRY-RUN: write ceiling = $CEILING to $f"; fi
fi

if [ "$DO_CAP" -eq 1 ]; then
  echo "== Capacity monitor (auditd-modular-capacity)"
  for pair in "rust/target/release/auditd-modular-capacity:/usr/local/sbin/auditd-modular-capacity:0755" \
              "auditd/systemd/auditd-modular-capacity.service:/etc/systemd/system/auditd-modular-capacity.service:0644"; do
    src="$REPO/${pair%%:*}"; rest="${pair#*:}"; dst="${rest%%:*}"; mode="${rest#*:}"
    if [ -f "$dst" ] && cmp -s "$src" "$dst"; then echo "unchanged: $dst"; continue; fi
    echo "install: $dst"
    [ -f "$dst" ] && run cp -p "$dst" "$BACKUP/"
    run install -m "$mode" "$src" "$dst"
  done
  [ -f /etc/auditd-modular/capacity.conf ] || [ -n "$CEILING" ] || \
    echo "NOTE: no ceiling set; measure it (tests/perf/stress.py --capacity) and run deploy.sh --ceiling N --apply"
  run systemctl daemon-reload
  run systemctl enable auditd-modular-capacity.service
  run systemctl restart auditd-modular-capacity.service
fi

if [ "$DO_PW" -eq 1 ]; then
  echo "== Process watcher (auditd-modular-procwatch)"
  for pair in "rust/target/release/auditd-modular-procwatch:/usr/local/sbin/auditd-modular-procwatch:0755" \
              "auditd/systemd/auditd-modular-procwatch.service:/etc/systemd/system/auditd-modular-procwatch.service:0644"; do
    src="$REPO/${pair%%:*}"; rest="${pair#*:}"; dst="${rest%%:*}"; mode="${rest#*:}"
    if [ -f "$dst" ] && cmp -s "$src" "$dst"; then echo "unchanged: $dst"; continue; fi
    echo "install: $dst"
    [ -f "$dst" ] && run cp -p "$dst" "$BACKUP/"
    run install -m "$mode" "$src" "$dst"
  done
  run systemctl daemon-reload
  run systemctl enable auditd-modular-procwatch.service
  run systemctl restart auditd-modular-procwatch.service
fi

if [ "$DO_DNS" -eq 1 ]; then
  echo "== DNS watcher (auditd-modular-dnswatch)"
  for pair in "rust/target/release/auditd-modular-dnswatch:/usr/local/sbin/auditd-modular-dnswatch:0755" \
              "auditd/systemd/auditd-modular-dnswatch.service:/etc/systemd/system/auditd-modular-dnswatch.service:0644"; do
    src="$REPO/${pair%%:*}"; rest="${pair#*:}"; dst="${rest%%:*}"; mode="${rest#*:}"
    if [ -f "$dst" ] && cmp -s "$src" "$dst"; then echo "unchanged: $dst"; continue; fi
    echo "install: $dst"
    [ -f "$dst" ] && run cp -p "$dst" "$BACKUP/"
    run install -m "$mode" "$src" "$dst"
  done
  run systemctl daemon-reload
  run systemctl enable auditd-modular-dnswatch.service
  run systemctl restart auditd-modular-dnswatch.service
fi

if [ "$DO_ENUM" -eq 1 ]; then
  echo "== Discovery watcher (auditd-modular-enumwatch)"
  # not every kernel has kprobe events (CONFIG_KPROBE_EVENTS); a container has no tracefs
  if [ ! -e /sys/kernel/tracing/kprobe_events ] && [ ! -e /sys/kernel/debug/tracing/kprobe_events ]; then
    echo "NOTE: not installed: this kernel has no kprobe_events in /sys/kernel/tracing (DET-128, DET-130 and DET-131 are not available)"
  else
    for pair in "rust/target/release/auditd-modular-enumwatch:/usr/local/sbin/auditd-modular-enumwatch:0755" \
                "auditd/systemd/auditd-modular-enumwatch.service:/etc/systemd/system/auditd-modular-enumwatch.service:0644"; do
      src="$REPO/${pair%%:*}"; rest="${pair#*:}"; dst="${rest%%:*}"; mode="${rest#*:}"
      if [ -f "$dst" ] && cmp -s "$src" "$dst"; then echo "unchanged: $dst"; continue; fi
      echo "install: $dst"
      [ -f "$dst" ] && run cp -p "$dst" "$BACKUP/"
      run install -m "$mode" "$src" "$dst"
    done
    run systemctl daemon-reload
    run systemctl enable auditd-modular-enumwatch.service
    run systemctl restart auditd-modular-enumwatch.service
  fi
fi

if [ "$DO_FLOW" -eq 1 ]; then
  echo "== Byte count watcher (auditd-modular-flowwatch)"
  for pair in "rust/target/release/auditd-modular-flowwatch:/usr/local/sbin/auditd-modular-flowwatch:0755" \
              "auditd/systemd/auditd-modular-flowwatch.service:/etc/systemd/system/auditd-modular-flowwatch.service:0644"; do
    src="$REPO/${pair%%:*}"; rest="${pair#*:}"; dst="${rest%%:*}"; mode="${rest#*:}"
    if [ -f "$dst" ] && cmp -s "$src" "$dst"; then echo "unchanged: $dst"; continue; fi
    echo "install: $dst"
    [ -f "$dst" ] && run cp -p "$dst" "$BACKUP/"
    run install -m "$mode" "$src" "$dst"
  done
  run systemctl daemon-reload
  run systemctl enable auditd-modular-flowwatch.service
  run systemctl restart auditd-modular-flowwatch.service
fi

if [ "$DO_COLLECT" -eq 1 ]; then
  echo "== Collection watcher (auditd-modular-collectwatch)"
  for pair in "rust/target/release/auditd-modular-collectwatch:/usr/local/sbin/auditd-modular-collectwatch:0755" \
              "auditd/systemd/auditd-modular-collectwatch.service:/etc/systemd/system/auditd-modular-collectwatch.service:0644"; do
    src="$REPO/${pair%%:*}"; rest="${pair#*:}"; dst="${rest%%:*}"; mode="${rest#*:}"
    if [ -f "$dst" ] && cmp -s "$src" "$dst"; then echo "unchanged: $dst"; continue; fi
    echo "install: $dst"
    [ -f "$dst" ] && run cp -p "$dst" "$BACKUP/"
    run install -m "$mode" "$src" "$dst"
  done
  run systemctl daemon-reload
  run systemctl enable auditd-modular-collectwatch.service
  run systemctl restart auditd-modular-collectwatch.service
fi

if [ "$DO_STEALTH" -eq 1 ]; then
  echo "== Stealth watcher (auditd-modular-stealthwatch)"
  for pair in "rust/target/release/auditd-modular-stealthwatch:/usr/local/sbin/auditd-modular-stealthwatch:0755" \
              "auditd/systemd/auditd-modular-stealthwatch.service:/etc/systemd/system/auditd-modular-stealthwatch.service:0644"; do
    src="$REPO/${pair%%:*}"; rest="${pair#*:}"; dst="${rest%%:*}"; mode="${rest#*:}"
    if [ -f "$dst" ] && cmp -s "$src" "$dst"; then echo "unchanged: $dst"; continue; fi
    echo "install: $dst"
    [ -f "$dst" ] && run cp -p "$dst" "$BACKUP/"
    run install -m "$mode" "$src" "$dst"
  done
  run systemctl daemon-reload
  run systemctl enable auditd-modular-stealthwatch.service
  run systemctl restart auditd-modular-stealthwatch.service
fi

# also with --tty-audit USERS, which sets whose lines it records (tty.sh)
if [ "$DO_HIST" -eq 1 ] || { [ -n "$TTY_USERS" ] && [ "$TTY_USERS" != off ]; }; then
  echo "== Shell watcher (auditd-modular-shellwatch): changes of the shell history"
  SW_CONF=/etc/auditd-modular/shellwatch.conf
  # not every kernel has uprobe events (CONFIG_UPROBE_EVENTS); a container has no tracefs
  if [ ! -e /sys/kernel/tracing/uprobe_events ] && [ ! -e /sys/kernel/debug/tracing/uprobe_events ]; then
    echo "NOTE: not installed: this kernel has no uprobe_events in /sys/kernel/tracing (EventID 155 and typed lines are not available)"
  else
    for pair in "rust/target/release/auditd-modular-shellwatch:/usr/local/sbin/auditd-modular-shellwatch:0755" \
                "auditd/systemd/auditd-modular-shellwatch.service:/etc/systemd/system/auditd-modular-shellwatch.service:0644"; do
      src="$REPO/${pair%%:*}"; rest="${pair#*:}"; dst="${rest%%:*}"; mode="${rest#*:}"
      if [ -f "$dst" ] && cmp -s "$src" "$dst"; then echo "unchanged: $dst"; continue; fi
      echo "install: $dst"
      if [ -f "$dst" ]; then run mkdir -p "$BACKUP"; run cp -p "$dst" "$BACKUP/"; fi
      run install -m "$mode" "$src" "$dst"
    done
    # without --tty-audit the users stay as they are; nobody on a new host
    if [ -n "$TTY_USERS" ] && [ "$TTY_USERS" != off ]; then sw_line="USERS=$TTY_USERS"
    elif [ -f "$SW_CONF" ]; then sw_line=$(cat "$SW_CONF"); else sw_line="USERS="; fi
    if [ -f "$SW_CONF" ] && [ "$(cat "$SW_CONF")" = "$sw_line" ]; then echo "unchanged: $SW_CONF ($sw_line)"; else
      echo "install: $SW_CONF ($sw_line)"
      run install -d -m 0755 /etc/auditd-modular
      if [ "$APPLY" -eq 1 ]; then printf '%s\n' "$sw_line" > "$SW_CONF"; chmod 0644 "$SW_CONF"; fi
    fi
    run systemctl daemon-reload
    run systemctl enable auditd-modular-shellwatch.service
    run systemctl restart auditd-modular-shellwatch.service
  fi
fi
