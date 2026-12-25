# shellcheck shell=sh
# Backup folder, the dry-run wrapper, the deploy marker for the integrity timer, the Rust binaries.
# Part of scripts/deploy.sh, sourced by it: uses and sets its variables; not run on its own.
STAMP=$(date +%Y%m%d-%H%M%S)
BACKUP=/root/auditd-modular-backup/$STAMP
run() { if [ "$APPLY" -eq 1 ]; then "$@"; else echo "DRY-RUN: $*"; fi; }
# While rules and files change, the integrity timer must not compare against the old baseline (a false ALERT):
# the marker makes its --check skip, and goes away when this script ends, however it ends.
if [ "$APPLY" -eq 1 ]; then
  mkdir -p /var/lib/auditd-modular && chmod 700 /var/lib/auditd-modular
  : > /var/lib/auditd-modular/deploying
  tg_tmp=""   # where tetragon.sh unpacks
  trap 'rm -f /var/lib/auditd-modular/deploying; [ -z "$tg_tmp" ] || rm -rf "$tg_tmp"' EXIT
  trap 'exit 1' HUP INT TERM   # dash runs the trap on EXIT only when the shell ends by itself
fi

BIN="$REPO/rust/target/release"
bins_ready() {  # the Rust binaries exist and match their sources; builds them if not (and cargo is there)
  sh "$REPO/scripts/build.sh" --check && return 0
  if [ "$APPLY" -ne 1 ]; then
    # a dry run touches nothing, rust/target included
    echo "DRY-RUN: the binaries are missing or older than rust/: would build them (scripts/build.sh)"; return 0
  fi
  if command -v cargo >/dev/null; then
    echo "== Build (scripts/build.sh): the binaries are missing or older than rust/"
    sh "$REPO/scripts/build.sh" >/dev/null && return 0
    echo "ERROR: build failed: run sh scripts/build.sh to see why" >&2; return 1
  fi
  if [ -x "$BIN/auditd-modular-enrich" ]; then
    echo "WARNING: rust/target/release is older than rust/ and cargo is not installed: installing the binaries as they are"
    return 0
  fi
  echo "ERROR: no binaries in rust/target/release and no cargo: build them on a build host (sh scripts/build.sh)" >&2
  return 1
}
if [ "$DO_ENRICH" -eq 1 ] || [ "$DO_CAP" -eq 1 ] || [ "$DO_PW" -eq 1 ] || [ "$DO_DNS" -eq 1 ] || [ "$DO_ENUM" -eq 1 ] || [ "$DO_FLOW" -eq 1 ] || [ "$DO_COLLECT" -eq 1 ] || [ "$DO_STEALTH" -eq 1 ] || [ "$DO_HIST" -eq 1 ] || [ "$DO_NET" -eq 1 ] || [ "$DO_CFG" -eq 1 ] || [ "$DO_CONT" = 1 ] \
   || { [ -n "$TTY_USERS" ] && [ "$TTY_USERS" != off ]; }; then bins_ready; fi
