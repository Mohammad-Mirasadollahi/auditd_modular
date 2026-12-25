# shellcheck shell=sh
# The container watcher (--containers), and all that belongs to containers taken off again (--no-containers).
# Part of scripts/deploy.sh, sourced by it: uses and sets its variables; not run on its own.
# (CW_UNIT, CW_CONF and what the kernel can do: checks.sh)

if [ "$DO_CONT" = 1 ]; then
  echo "== Container watcher (auditd-modular-contwatch)"
  for pair in "rust/target/release/auditd-modular-contwatch:/usr/local/sbin/auditd-modular-contwatch:0755" \
              "auditd/systemd/$CW_UNIT:/etc/systemd/system/$CW_UNIT:0644"; do
    src="$REPO/${pair%%:*}"; rest="${pair#*:}"; dst="${rest%%:*}"; mode="${rest#*:}"
    if [ -f "$dst" ] && cmp -s "$src" "$dst"; then echo "unchanged: $dst"; continue; fi
    echo "install: $dst"
    [ -f "$dst" ] && run cp -p "$dst" "$BACKUP/"
    run install -m "$mode" "$src" "$dst"
  done
  run systemctl daemon-reload
  run systemctl enable "$CW_UNIT"
  run systemctl restart "$CW_UNIT"
  if ! cw_probes && [ -z "$TETRAGON" ] && ! grep -qs '^SENSOR=tetragon' "$CW_CONF"; then
    if kernel_btf && kernel_is 4018; then
      echo "NOTE: what processes in containers do is not seen yet: this kernel ($(uname -r)) has no probes that name their arguments (Linux 6.6 with BTF). Add a sensor with"
      echo "      --tetragon FILE (docs/operations.md, \"Containers\"). What the engines and Kubernetes tell is recorded without it"
    else
      echo "NOTE: what processes in containers do cannot be seen with this kernel ($(uname -r)): it has no BTF (/sys/kernel/btf/vmlinux), which its own"
      echo "      probes and Tetragon need, or is older than 4.18. What the engines and Kubernetes tell is recorded"
    fi
  fi
  [ -f /etc/audit/rules.d/32-persistence-host.rules ] && [ "$DO_HOST" -eq 0 ] &&
    echo "NOTE: add --host-rules after installing an engine or Kubernetes: the rules for its socket and files are generated for what this host has"
fi

if [ "$DO_CONT" = off ]; then
  echo "== Container watcher: off"
  # (any of them: a run that was broken off left the others, and --tetragon alone writes the config file)
  if [ -f "/etc/systemd/system/$CW_UNIT" ] || [ -f /usr/local/sbin/auditd-modular-contwatch ] || [ -f "$CW_CONF" ] || [ -d /var/lib/auditd-modular-contwatch ]; then
    # its probes and trace buffers are removed when it stops
    if [ -f "/etc/systemd/system/$CW_UNIT" ]; then run systemctl disable --now "$CW_UNIT"; fi
    for f in "/etc/systemd/system/$CW_UNIT" /usr/local/sbin/auditd-modular-contwatch "$CW_CONF"; do
      [ -f "$f" ] || continue
      echo "remove: $f (moved to $BACKUP)"
      run mv "$f" "$BACKUP/"
    done
    # where it stopped to read the audit log of Kubernetes
    [ -d /var/lib/auditd-modular-contwatch ] && run mv /var/lib/auditd-modular-contwatch "$BACKUP/contwatch-state"
    run systemctl daemon-reload
  else
    echo "not installed"
  fi
fi
