# shellcheck shell=sh
# Tetragon as the sensor of auditd-modular-contwatch, for kernels before 6.6 (containers/tetragon/; https://tetragon.io).
# Part of scripts/deploy.sh, sourced by it: uses and sets its variables; not run on its own.
#   --tetragon FILE          the release tarball, already on this host: nothing is downloaded here. Not needed again while its release stays the same
#   --tetragon off           stops ours and moves it to the backup folder
# What it needs was looked at in checks.sh, which also sets TG_*, tg_arch, tg_sum and tg_found.
# In the environment:
#   TETRAGON_SENSOR=yes      the watcher uses it on a kernel that does not need it as well
#   TETRAGON_POLICIES=yes    a Tetragon of somebody else runs: load our policies into that one, and change nothing else of it
# Ours has names of its own (auditd-modular-tetragon) and is only installed where there is no other: two cannot run at the same time.
TG_BPF=/sys/fs/bpf/auditd-modular-tetragon   # conf.d/bpf-dir; while it starts, that of the last start is there as "_old" (cmd/tetragon/main.go)

tg_keep() {  # $1: a file or directory of ours goes to the backup folder, with its path: a program and a directory have the same name
  [ -e "$1" ] || return 0
  run mkdir -p "$BACKUP/tetragon${1%/*}" || return 1
  run mv "$1" "$BACKUP/tetragon${1%/*}/"
}
tg_install() {  # $1: source, $2: destination, $3: mode
  if [ -f "$2" ] && cmp -s "$1" "$2"; then echo "unchanged: $2"; return 0; fi
  echo "install: $2"
  # "|| return": a caller that looks at the answer switches "set -e" off
  if [ -f "$2" ]; then run mkdir -p "$BACKUP/tetragon${2%/*}" || return 1; run cp -p "$2" "$BACKUP/tetragon${2%/*}/" || return 1; fi
  run install -D -m "$3" "$1" "$2" || return 1
  TG_CHANGED=1
}
tg_sensor() {  # $1: tetragon, or nothing: the watcher finds its sensor by itself
  tg_line=$(sed -n 's/^SENSOR=//p' "$CW_CONF" 2>/dev/null | tail -n 1)
  if [ -z "$1" ] && [ "$tg_line" != tetragon ]; then return 0; fi
  if [ -n "$1" ] && [ "$tg_line" = "$1" ]; then echo "unchanged: $CW_CONF (SENSOR=$1)"; return 0; fi
  echo "install: $CW_CONF (SENSOR=${1:-auto})"
  if [ "$APPLY" -eq 1 ]; then
    mkdir -p "$BACKUP" /etc/auditd-modular || return 1
    if [ -f "$CW_CONF" ]; then cp -p "$CW_CONF" "$BACKUP/" || return 1; else install -m 0644 /dev/null "$CW_CONF" || return 1; fi
    tg_rest=$(grep -v '^SENSOR=' "$CW_CONF" || true)
    { if [ -n "$tg_rest" ]; then printf '%s\n' "$tg_rest"; fi; echo "SENSOR=${1:-auto}"; } > "$CW_CONF" || return 1
  fi
  if [ "$DO_CONT" = 1 ]; then return 0; fi   # containers.sh starts the watcher
  if [ -f "/etc/systemd/system/$CW_UNIT" ]; then run systemctl try-restart "$CW_UNIT" || return 0
  else echo "NOTE: auditd-modular-contwatch is not installed: nothing reads Tetragon's log (--containers)"; fi
}
tg_into_other() {  # $1: what shows it
  echo "NOTE: there is a Tetragon already ($1): ours is not installed, and nothing of that one is changed."
  if [ -e "$TG_UNIT" ]; then echo "      Ours is from before that and cannot run beside it: --tetragon off removes it."; fi
  echo "      The watcher can use it when it has the options enable-process-ns=true, enable-process-cred=true and an export-filename (when that is"
  echo "      not /var/log/tetragon/tetragon.log: TETRAGON_LOG= in $CW_CONF), its filters let our policies through, and it has loaded them:"
  echo "        for p in $REPO/containers/tetragon/policies/*.yaml; do tetra tracingpolicy add \"\$p\"; done"
  echo "      One of cut.yaml and cut-idmap.yaml is always refused. After a restart of Tetragon they have to be loaded again."
  [ "${TETRAGON_POLICIES:-no}" = yes ] || { echo "      TETRAGON_POLICIES=yes sh scripts/deploy.sh --rules none --tetragon FILE --apply loads them."; return 0; }
  tg_out_of_other
  for tg_p in "$REPO"/containers/tetragon/policies/*.yaml; do
    run tetra --server-address "unix://$TG_SOCK" tracingpolicy add "$tg_p" || echo "WARNING: not loaded: $tg_p"
  done
}
tg_out_of_other() {  # our policies that TETRAGON_POLICIES=yes has loaded into a Tetragon of somebody else; one of a name that is there is not taken again
  if ! command -v tetra >/dev/null || [ ! -S "$TG_SOCK" ]; then return 0; fi
  for tg_p in $(tetra --server-address "unix://$TG_SOCK" tracingpolicy list 2>/dev/null | grep -oE 'auditd-modular-[a-z0-9-]+' | sort -u); do
    if [ "${TETRAGON_POLICIES:-no}" = yes ]; then
      run tetra --server-address "unix://$TG_SOCK" tracingpolicy delete "$tg_p" || echo "WARNING: not deleted: $tg_p"
    else
      echo "NOTE: a Tetragon that is not ours still has our policy $tg_p: tetra tracingpolicy delete $tg_p (or TETRAGON_POLICIES=yes before this command)"
    fi
  done
}
tg_unpack() {  # the programs of the tarball; it was checked, and is checked again as the copy that is unpacked
  tg_tmp=$(mktemp -d /var/tmp/auditd-modular-tetragon.XXXXXX) || return 1
  tg_top="$tg_tmp/new/tetragon-$TG_VERSION-$tg_arch"
  if cp "$TETRAGON" "$tg_tmp/tetragon.tar.gz" && echo "$tg_sum  $tg_tmp/tetragon.tar.gz" | sha256sum -c --quiet - && mkdir "$tg_tmp/new" \
     && tar -xzf "$tg_tmp/tetragon.tar.gz" -C "$tg_tmp/new" --no-same-owner --no-same-permissions \
     && [ -f "$tg_top/usr/local/bin/tetragon" ] && [ -f "$tg_top/usr/local/bin/tetra" ] && [ -d "$tg_top/usr/local/lib/tetragon/bpf" ] \
     && mkdir -p "$TG_DIR" && rm -f "$TG_DIR/version" && { [ ! -e "$TG_DIR/bpf" ] || tg_keep "$TG_DIR/bpf"; } \
     && cp -R "$tg_top/usr/local/lib/tetragon/bpf" "$TG_DIR/bpf" && chmod -R u=rwX,go=rX "$TG_DIR/bpf" \
     && tg_install "$tg_top/usr/local/bin/tetragon" "$TG_BIN" 0755 && tg_install "$tg_top/usr/local/bin/tetra" "$TG_TETRA" 0755 \
     && echo "$TG_VERSION $tg_sum" > "$TG_DIR/version"; then tg_ok=0; else tg_ok=1; fi
  rm -rf "$tg_tmp"; tg_tmp=""
  return $tg_ok
}
tg_deploy() {  # 1: it is not there, or does not run. The rest of the deployment goes on, and ends with status 1
  TG_CHANGED=0
  if tg_here; then
    echo "unchanged: Tetragon $TG_VERSION"
  else
    echo "install: Tetragon $TG_VERSION ($TG_BIN, $TG_TETRA, $TG_DIR/bpf)"
    if [ "$APPLY" -eq 1 ]; then
      tg_unpack || { echo "ERROR: Tetragon was not installed" >&2; return 1; }
      TG_CHANGED=1
    else
      echo "DRY-RUN: unpack $TETRAGON in a new directory below /var/tmp and copy these from it"
    fi
  fi
  run install -d -m 0755 "$TG_DIR" "$TG_DIR/conf.d" "$TG_DIR/policies" "$TG_DIR/none" || return 1
  for tg_d in conf.d policies; do
    for tg_f in "$REPO/containers/tetragon/$tg_d"/*; do tg_install "$tg_f" "$TG_DIR/$tg_d/${tg_f##*/}" 0644 || return 1; done
    # of an earlier version: every file there counts
    for tg_f in "$TG_DIR/$tg_d"/*; do
      if [ -e "$tg_f" ] && [ ! -e "$REPO/containers/tetragon/$tg_d/${tg_f##*/}" ]; then echo "remove: $tg_f"; tg_keep "$tg_f" || return 1; TG_CHANGED=1; fi
    done
  done
  tg_install "$REPO/containers/tetragon/auditd-modular-tetragon.service" "$TG_UNIT" 0644 || return 1
  run systemctl daemon-reload || return 1
  run systemctl enable auditd-modular-tetragon.service || return 1
  if ! cw_probes || [ "${TETRAGON_SENSOR:-no}" = yes ]; then tg_sensor tetragon || return 1; else
    echo "NOTE: this kernel ($(uname -r)) has what the watcher needs by itself: it does not use Tetragon (TETRAGON_SENSOR=yes before the command changes that)"
  fi
  if [ "$TG_CHANGED" -eq 1 ] || ! systemctl is-active --quiet auditd-modular-tetragon.service; then
    run systemctl restart auditd-modular-tetragon.service || { echo "ERROR: Tetragon did not start: journalctl -u auditd-modular-tetragon" >&2; return 1; }
  fi
}

if [ "$TETRAGON" = off ]; then
  echo "== Tetragon (auditd-modular-tetragon): off"
  if [ -e "$TG_UNIT" ] || [ -e "$TG_BIN" ] || [ -e "$TG_DIR" ]; then
    if [ -e "$TG_UNIT" ]; then run systemctl disable --now auditd-modular-tetragon.service; fi
    # what it leaves in the kernel when it was killed
    for tg_d in "$TG_BPF" "${TG_BPF}_old"; do if [ -d "$tg_d" ]; then run rm -rf "$tg_d"; fi; done
    # (with --no-containers the file goes to the backup folder as it is)
    [ "$DO_CONT" = off ] || tg_sensor ""
    for tg_f in "$TG_UNIT" "$TG_BIN" "$TG_TETRA" "$TG_DIR"; do tg_keep "$tg_f"; done
    run systemctl daemon-reload
    echo "moved to $BACKUP/tetragon; its log stays in /var/log/tetragon"
  else
    echo "not installed"
    tg_out_of_other
  fi
elif [ -n "$TETRAGON" ]; then
  echo "== Tetragon (auditd-modular-tetragon): the sensor of the container watcher on older kernels"
  if [ -n "$tg_found" ]; then
    tg_into_other "$tg_found"
  else
    if ! kernel_is 5004; then
      echo "NOTE: before Linux 5.4 most policies load only when the distribution brought large BPF programs back (RHEL 8 did); the journal says which"
    fi
    tg_deploy || TG_FAILED=1
  fi
fi
