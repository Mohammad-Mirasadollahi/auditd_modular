# shellcheck shell=sh
# What --containers and --tetragon need, looked at before anything on the host is changed: status 2 when it is not there.
# Part of scripts/deploy.sh, sourced by it: uses and sets its variables; not run on its own.
. "$REPO/scripts/deploy/tetragon_release.sh"
CW_UNIT=auditd-modular-contwatch.service
CW_CONF=/etc/auditd-modular/contwatch.conf
TG_DIR=/usr/local/lib/auditd-modular-tetragon
TG_BIN=/usr/local/sbin/auditd-modular-tetragon
TG_TETRA=/usr/local/sbin/auditd-modular-tetra
TG_UNIT=/etc/systemd/system/auditd-modular-tetragon.service
TG_SOCK=/run/tetragon/tetragon.sock

# Is this Linux $1 or later (major * 1000 + minor)?
kernel_is() {
  k_all=$(uname -r); k_major=${k_all%%.*}; k_minor=${k_all#*.}; k_minor=${k_minor%%[!0-9]*}
  [ $((k_major * 1000 + ${k_minor:-0})) -ge "$1" ]
}
# Does it describe its own data (BTF)? Both the kernel's own probes and Tetragon need that
kernel_btf() { [ -r /sys/kernel/btf/vmlinux ]; }
# Do this kernel's own probes name their arguments, and what these point to (CONFIG_PROBE_EVENTS_BTF_ARGS, Linux 6.6)? The file says what the kernel knows
# (kernel/trace/trace.c, readme_msg). Not readable (tracefs is not mounted): the version decides
TRACE_README=/sys/kernel/tracing/README
cw_probes() {
  kernel_btf && kernel_is 6006 || return 1
  if [ -r "$TRACE_README" ]; then grep -qF '<argname>[->field' "$TRACE_README"; fi
}

tg_here() {  # this release is installed: the archive is not needed again
  [ -x "$TG_BIN" ] && [ -x "$TG_TETRA" ] && [ "$(cat "$TG_DIR/version" 2>/dev/null)" = "$TG_VERSION $tg_sum" ]
}
tg_other() {  # what shows that there is another Tetragon; nothing when there is none
  for tg_f in /etc/systemd/system/tetragon.service /usr/lib/systemd/system/tetragon.service /lib/systemd/system/tetragon.service /usr/local/bin/tetragon /usr/bin/tetragon; do
    if [ -e "$tg_f" ]; then echo "$tg_f"; return 0; fi
  done
  if systemctl is-active --quiet auditd-modular-tetragon.service 2>/dev/null; then return 0; fi
  # one in a container shows the same file or the same directory. (Ours has a directory of another name: conf.d/bpf-dir)
  tg_pid=$(cat /run/tetragon/tetragon.pid 2>/dev/null || true)
  case "$tg_pid" in ''|*[!0-9]*) ;; *) if [ -d "/proc/$tg_pid" ]; then echo "process $tg_pid (/run/tetragon/tetragon.pid)"; return 0; fi ;; esac
  if [ -d /sys/fs/bpf/tetragon ]; then echo "/sys/fs/bpf/tetragon"; fi
}

if [ "$DO_CONT" = 1 ] && [ ! -x "$REPO/rust/target/release/auditd-modular-contwatch" ] && ! command -v cargo >/dev/null 2>&1; then
  echo "ERROR: rust/target/release has no auditd-modular-contwatch, and there is no cargo: build the programs on a build host (sh scripts/build.sh)" >&2; exit 2
fi

tg_release "$(uname -m)" || tg_sum=none
if [ "$ALL" -eq 1 ]; then
  # what belongs to containers is not part of --all, but what is installed of it is brought up to date with the rest
  if [ "$DO_CONT" = 0 ] && [ -f "/etc/systemd/system/$CW_UNIT" ]; then DO_CONT=1; fi
  if [ -z "$TETRAGON" ] && [ -f "$TG_UNIT" ]; then
    if tg_here; then TETRAGON=installed; else echo "NOTE: the installed Tetragon is of another release than $TG_VERSION: --tetragon FILE brings the new one"; fi
  fi
fi
case "$TETRAGON" in ''|off) ;; *)
  if [ "$tg_sum" = none ]; then echo "ERROR: there is no Tetragon for $(uname -m)" >&2; exit 2; fi
  tg_found=$(tg_other)
  if [ -n "$tg_found" ]; then
    if [ "${TETRAGON_POLICIES:-no}" = yes ] && { ! command -v tetra >/dev/null || [ ! -S "$TG_SOCK" ]; }; then
      echo "ERROR: TETRAGON_POLICIES=yes needs the program tetra and the socket $TG_SOCK of the Tetragon that is there ($tg_found)" >&2; exit 2
    fi
  elif ! kernel_btf || ! kernel_is 4018; then
    echo "ERROR: Tetragon and our policies need Linux 4.18 or later with BTF (/sys/kernel/btf/vmlinux); this is $(uname -r)" >&2; exit 2
  elif tg_here; then :
  elif [ ! -f "$TETRAGON" ]; then
    echo "--tetragon needs the release archive of Tetragon (a file), or off: $TETRAGON is not there. Bring this file to the host (nothing is downloaded here):" >&2
    echo "  $tg_url" >&2
    echo "  SHA-256 $tg_sum" >&2
    exit 2
  elif [ "$(sha256sum < "$TETRAGON" | cut -d' ' -f1)" != "$tg_sum" ]; then
    echo "ERROR: $TETRAGON is not $tg_file: its SHA-256 is not $tg_sum" >&2; exit 2
  fi ;;
esac
