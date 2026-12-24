# shellcheck shell=sh
# Laurel's log in RAM or on disk, and --no-enrich.
# Part of scripts/deploy.sh, sourced by it: uses and sets its variables; not run on its own.
# ---- Laurel's log in RAM or on disk (docs/design.md, "Log storage: one copy on disk")
laurel_drained() {  # 0 when the enricher has read Laurel's current log to its end (or is not running)
  epid=$(systemctl show -p MainPID --value auditd-modular-enrich.service 2>/dev/null)
  [ -n "$epid" ] && [ "$epid" != 0 ] || return 0
  size=$(stat -c %s /var/log/laurel/audit.log 2>/dev/null) || return 0
  for fd in /proc/"$epid"/fd/*; do
    [ "$(readlink "$fd")" = /var/log/laurel/audit.log ] || continue
    pos=$(awk '$1=="pos:"{print $2}' /proc/"$epid"/fdinfo/"${fd##*/}")
    [ "${pos:-0}" -ge "$size" ] && return 0
  done
  return 1
}
laurel_switch() {  # $1: start (to RAM) or stop (to disk)
  # Every step is checked, but auditd and the services always start again, even when a step fails (lab: an unmount
  # refused as "busy" once left auditd stopped). The capacity monitor reads Laurel's log too: it is stopped as well.
  echo "stopping auditd and Laurel for the switch (kernel events of the next seconds reach only the kernel log)"
  ok=1
  systemctl stop auditd.service || ok=0
  i=0; until laurel_drained || [ $i -ge 30 ]; do sleep 1; i=$((i + 1)); done
  laurel_drained || echo "WARNING: the enricher did not finish Laurel's log in 30 s; its last events may be missing"
  svcs=""
  for u in auditd-modular-enrich auditd-modular-capacity; do
    systemctl is-active --quiet "$u.service" && svcs="$svcs $u" && systemctl stop "$u.service"
  done
  # Laurel's process state (labels such as remote_ssh, parent links) moves with it: without it, processes started
  # before the switch lose their labels (lab: acceptance test 2)
  keep=$(mktemp); cp -p /var/log/laurel/state "$keep" 2>/dev/null || : > "$keep"
  if ! systemctl "$1" var-log-laurel.mount; then
    ok=0; echo "ERROR: could not $1 var-log-laurel.mount; still open:" >&2; fuser -vm /var/log/laurel >&2 || true
  fi
  if [ "$ok" -eq 1 ]; then
    [ -s "$keep" ] && cp -p "$keep" /var/log/laurel/state
    f=/var/log/laurel/audit.log
    [ -f "$f" ] || install -o _laurel -g _laurel -m 0640 /dev/null "$f"
    st=/var/lib/auditd-modular-enrich/state.json
    if [ -f "$st" ]; then  # the enricher goes on with the file Laurel will append to, from its current end
      python3 -I -c 'import json,os,sys; p,f=sys.argv[1:]; s=os.stat(f); st=os.stat(p)
d=json.load(open(p)); d["ino"],d["offset"]=s.st_ino,s.st_size; d.pop("boot",None); open(p+".new","w").write(json.dumps(d))
os.chown(p+".new",st.st_uid,st.st_gid); os.chmod(p+".new",0o600); os.replace(p+".new",p)' "$st" "$f" || ok=0
    fi
  fi
  rm -f "$keep"
  systemctl start auditd.service || { ok=0; echo "ERROR: auditd did not start: systemctl status auditd" >&2; }
  for u in $svcs; do systemctl start "$u.service" || ok=0; done
  RESTARTED=1
  [ "$ok" -eq 1 ] || { echo "ERROR: the switch failed; auditd and the services were started again" >&2; return 1; }
}
RESTARTED=0
if [ "$LAURELLOG" = ram ]; then
  echo "== Laurel's log in RAM (var-log-laurel.mount)"
  uid=$(id -u _laurel 2>/dev/null) && gid=$(id -g _laurel) || { echo "ERROR: user _laurel not found" >&2; exit 1; }
  tmp=$(mktemp); sed -e "s/@UID@/$uid/" -e "s/@GID@/$gid/" "$REPO/auditd/systemd/var-log-laurel.mount" > "$tmp"
  for pair in "$tmp:$MOUNT_UNIT" "$REPO/auditd/systemd/auditd.service.d/auditd-modular-laurel-ram.conf:$MOUNT_DROPIN"; do
    src="${pair%%:*}"; dst="${pair#*:}"
    if [ -f "$dst" ] && cmp -s "$src" "$dst"; then echo "unchanged: $dst"; continue; fi
    echo "install: $dst"; [ -f "$dst" ] && run cp -p "$dst" "$BACKUP/"
    run install -D -m 0644 "$src" "$dst"
  done
  rm -f "$tmp"
  run systemctl daemon-reload
  run systemctl enable var-log-laurel.mount
  if mountpoint -q /var/log/laurel; then echo "unchanged: /var/log/laurel is mounted"
  elif [ "$APPLY" -eq 1 ]; then laurel_switch start || exit 1
  else echo "DRY-RUN: stop auditd, wait for the enricher, mount /var/log/laurel (tmpfs), start auditd"; fi
elif [ "$LAURELLOG" = disk ]; then
  echo "== Laurel's log on disk"
  if [ -f "$MOUNT_UNIT" ]; then
    if [ "$APPLY" -eq 1 ]; then
      # First drop auditd's Wants= on the mount: starting auditd again would mount it again (lab)
      systemctl disable var-log-laurel.mount
      mv "$MOUNT_DROPIN" "$BACKUP/" 2>/dev/null || true
      systemctl daemon-reload
      if mountpoint -q /var/log/laurel; then laurel_switch stop || exit 1; fi
      mv "$MOUNT_UNIT" "$BACKUP/"
      systemctl daemon-reload
    else echo "DRY-RUN: stop auditd, wait for the enricher, unmount /var/log/laurel, remove $MOUNT_UNIT, start auditd"; fi
  else echo "unchanged: not in RAM"; fi
fi
if [ "$RESTARTED" -eq 0 ] && [ "$APPLY" -eq 1 ]; then
  apid=$(auditctl -s | awk '$1=="pid"{print $2}')
  if [ -n "$apid" ] && [ "$apid" != 0 ] && [ /etc/audit/auditd.conf -nt /proc/"$apid" ]; then
    echo "NOTE: auditd.conf changed after auditd started (e.g. write_logs): systemctl restart auditd"
  fi
fi

if [ "$NO_ENRICH" -eq 1 ]; then
  echo "== Command-line enricher: disable"
  run systemctl disable --now auditd-modular-enrich.service
  echo "NOTE: point the SIEM back at /var/log/laurel/audit.log"
fi
