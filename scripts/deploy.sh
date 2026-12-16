#!/bin/sh
# Deploy Auditd-Modular files on the local host (run ON the server, from the copied repo directory).
# Default is a dry run: shows what would change and touches nothing.
#
# Usage:
#   sh scripts/deploy.sh --all [--ceiling N] [--apply]     everything below
#   sh scripts/deploy.sh [--apply] [--rules 00,10,20] [--laurel] [--auditd-conf] [--host-rules] [--integrity] [--enrich]
#                        [--backlog N] [--raw-log yes|no] [--laurel-log ram|disk] [--no-enrich] [--capacity] [--ceiling N]
#                        [--procwatch] [--dnswatch] [--net-filter] [--config]
#   sh scripts/deploy.sh --config [--apply]                after editing /etc/auditd-modular/config.toml: only that
#     --all            = --laurel --auditd-conf --host-rules --integrity --enrich --capacity --procwatch --dnswatch --net-filter
#                      --config --laurel-log ram, with all rule modules: one copy of each event on disk, the enricher's log
#                      (--auditd-conf turns auditd's raw log off). docs/design.md, "Log storage: one copy on disk".
#                      The per-host knobs (--backlog, --raw-log, --ceiling) are not set by --all; add them if needed.
#     --rules LIST     rule modules by numeric prefix (default: all); "none" installs no rule module
#                      (to install or update only a component, e.g. --rules none --enrich)
#     --laurel         install laurel/config.toml and the auditd plugin file
#     --auditd-conf    set the keys from auditd/auditd.conf.settings in /etc/audit/auditd.conf
#     --host-rules     generate 32-persistence-host.rules for this host (scripts/gen-host-rules.sh)
#     --integrity      install the integrity check (scripts/integrity.sh) and its 15-minute systemd timer
#     --enrich         install the command-line enricher (auditd-modular-enrich, service auditd-modular-enrich):
#                      writes /var/log/auditd-modular/audit.log with parent command lines; point the SIEM there
#   Capacity knobs for this host only (docs/performance.md, "Raising the ceiling"):
#     --backlog N      kernel queue size, written to 01-host-backlog.rules (overrides -b of 00-base.rules);
#                      helps with bursts, not with sustained load.
#     --raw-log yes|no auditd's own raw log (write_logs). Laurel writes the JSON log either way; "no" saves auditd
#                      CPU and disk, but ausearch/aureport then have nothing to read. Needs: systemctl restart auditd
#     --laurel-log ram|disk  where Laurel's log is kept. ram (default with --all): /var/log/laurel is a 128 MB tmpfs
#                      (var-log-laurel.mount), as Laurel's log is only the enricher's input. disk: a normal directory.
#                      A change stops auditd for a few seconds, waits until the enricher has read Laurel's log to its
#                      end, mounts or unmounts, and starts both again (kernel events of those seconds reach only the
#                      kernel log).
#     --no-enrich      stop and disable the command-line enricher (point the SIEM back at Laurel's log); needs
#                      --laurel-log disk, since Laurel's log is then the final log
#   --capacity       install the capacity monitor (auditd-modular-capacity, service of the same name): logs to
#                    /var/log/auditd-modular/capacity.log, the journal and the audit trail when this host goes
#                    above its ceiling, its kernel queue fills or records are lost
#   --ceiling N      this host's ceiling in events/s (from tests/perf/stress.py --capacity), written to
#                    /etc/auditd-modular/capacity.conf; the monitor rereads it, no restart needed
#   --net-filter     generate 49-network-trusted.rules (auditd-modular-net-filter): outbound connections of
#                    trusted system programs (package updates, NTP, DNS upstream, ...) are not recorded; docs/network.md
#   --config         the config file /etc/auditd-modular/config.toml (docs/config.md): installs the example
#                    (auditd/config.example.toml, every rule commented out) when the file does not exist, never
#                    overwrites it; checks it (auditd-modular-enrich --config-check) and reloads the enricher only when
#                    the check passes. Its [[watch]] entries become 98-config-watch.rules (docs/config.md section 22),
#                    loaded with the skip rule regenerated. Alone (no other option), it does only this (and the
#                    DET-081 watches) and records the integrity baseline: no rule module is installed.
#   --procwatch      install the process watcher (auditd-modular-procwatch, service of the same name): writes
#                    a USER record (EventID 5, DET-080) for every process killed by a signal (docs/event-ids.md)
#   --dnswatch       install the DNS watcher (auditd-modular-dnswatch, service of the same name): a USER record
#                    (EventID 22, DET-088) for every DNS query a process sends, with that process (docs/event-ids.md)
#     --apply          actually change the system (otherwise dry run)
# The enricher, capacity monitor, process watcher and network filter generator are Rust binaries
# (docs/design.md, "Implementation (Rust)") from rust/target/release: built here by scripts/build.sh when they are
# missing or older than their sources and cargo is installed; otherwise build them on a build host first.
# Every --apply ends by regenerating 02-skip-unwatched.rules from the loaded rules (scripts/gen-skip-rules.sh) and
# loading again when it changed. When the integrity check is installed, it then records a new baseline.
# The rules are never locked: a 99-finalize.rules (-e 2) left by an earlier version is moved to the backup folder.
set -eu

REPO=$(cd "$(dirname "$0")/.." && pwd)
DO_CFG=0; OTHER=0
APPLY=0; ALL=0; RULES=""; DO_LAUREL=0; DO_CONF=0; DO_HOST=0; DO_INTEG=0; DO_ENRICH=0; BACKLOG=""; RAWLOG=""; LAURELLOG=""; NO_ENRICH=0; DO_CAP=0; CEILING=""; DO_PW=0; DO_DNS=0; DO_NET=0
while [ $# -gt 0 ]; do
  case "$1" in --apply|--config) ;; *) OTHER=1 ;; esac
  # options with a value: the value must be there and must not be another option (--rules --apply took "--apply")
  case "$1" in --rules|--backlog|--raw-log|--laurel-log|--ceiling)
    case "${2:-}" in ''|--*) echo "$1 needs a value (sh $0 --help)" >&2; exit 2 ;; esac ;;
  esac
  case "$1" in
    -h|--help) sed -n '2,/^set /p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'; exit 0 ;;
    --apply) APPLY=1 ;;
    --config) DO_CFG=1 ;;
    --all) ALL=1 ;;
    --rules) shift; RULES="$1" ;;
    --laurel) DO_LAUREL=1 ;;
    --auditd-conf) DO_CONF=1 ;;
    --host-rules) DO_HOST=1 ;;
    --integrity) DO_INTEG=1 ;;
    --enrich) DO_ENRICH=1 ;;
    --backlog) shift; BACKLOG="$1"
      case "$BACKLOG" in ''|*[!0-9]*) echo "--backlog needs a number" >&2; exit 2 ;; esac ;;
    --raw-log) shift; RAWLOG="$1"
      case "$RAWLOG" in yes|no) ;; *) echo "--raw-log needs yes or no" >&2; exit 2 ;; esac ;;
    --laurel-log) shift; LAURELLOG="$1"
      case "$LAURELLOG" in ram|disk) ;; *) echo "--laurel-log needs ram or disk" >&2; exit 2 ;; esac ;;
    --no-enrich) NO_ENRICH=1 ;;
    --capacity) DO_CAP=1 ;;
    --procwatch) DO_PW=1 ;;
    --dnswatch) DO_DNS=1 ;;
    --net-filter) DO_NET=1 ;;
    --ceiling) shift; CEILING="$1"
      case "$CEILING" in ''|*[!0-9]*) echo "--ceiling needs a number (events/s)" >&2; exit 2 ;; esac ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
  shift
done

if [ "$ALL" -eq 1 ]; then
  [ "$NO_ENRICH" -eq 1 ] && { echo "--all installs the enricher; it cannot be combined with --no-enrich" >&2; exit 2; }
  DO_LAUREL=1; DO_CONF=1; DO_HOST=1; DO_INTEG=1; DO_ENRICH=1; DO_CAP=1; DO_PW=1; DO_DNS=1; DO_NET=1; DO_CFG=1
  [ -n "$LAURELLOG" ] || LAURELLOG=ram
fi
MOUNT_UNIT=/etc/systemd/system/var-log-laurel.mount
MOUNT_DROPIN=/etc/systemd/system/auditd.service.d/auditd-modular-laurel-ram.conf
if [ "$NO_ENRICH" -eq 1 ] && { [ "$LAURELLOG" = ram ] || { [ -z "$LAURELLOG" ] && [ -f "$MOUNT_UNIT" ]; }; }; then
  echo "--no-enrich makes Laurel's log the final log: add --laurel-log disk (it is in RAM now)" >&2; exit 2
fi

[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }
command -v auditctl >/dev/null || { echo "auditd is not installed" >&2; exit 1; }

STAMP=$(date +%Y%m%d-%H%M%S)
BACKUP=/root/auditd-modular-backup/$STAMP
run() { if [ "$APPLY" -eq 1 ]; then "$@"; else echo "DRY-RUN: $*"; fi; }
# While rules and files change, the integrity timer must not compare against the old baseline (a false ALERT):
# the marker makes its --check skip, and goes away when this script ends, however it ends.
if [ "$APPLY" -eq 1 ]; then
  mkdir -p /var/lib/auditd-modular && chmod 700 /var/lib/auditd-modular
  : > /var/lib/auditd-modular/deploying
  trap 'rm -f /var/lib/auditd-modular/deploying' EXIT
fi

BIN="$REPO/rust/target/release"
bins_ready() {  # the Rust binaries exist and match their sources; builds them if not (and cargo is there)
  sh "$REPO/scripts/build.sh" --check && return 0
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
if [ "$DO_ENRICH" -eq 1 ] || [ "$DO_CAP" -eq 1 ] || [ "$DO_PW" -eq 1 ] || [ "$DO_DNS" -eq 1 ] || [ "$DO_NET" -eq 1 ] || [ "$DO_CFG" -eq 1 ]; then bins_ready; fi

# ---- where the shipped filters live (docs/config.md section 15)
# With the enricher (installed, or installed now) they are rules of the config file: Laurel's filter-keys and
# filter-sockaddr are empty, 03-kernel-filters.rules is not installed and 49-network-trusted.rules has no "never"
# rule. Without the enricher (--no-enrich) nothing reads the config file, so the old filters stay.
CFGMODE=0
if [ "$NO_ENRICH" -eq 0 ]; then
  if [ "$DO_ENRICH" -eq 1 ] || systemctl is-enabled --quiet auditd-modular-enrich.service 2>/dev/null; then CFGMODE=1; fi
fi
LAUREL_CONF=/etc/laurel/config.toml
NETF=/etc/audit/rules.d/49-network-trusted.rules
laurel_conf_render() {  # laurel/config.toml as this host needs it: with the enricher, without the two filter lists
  if [ "$CFGMODE" -eq 1 ]; then
    awk '/^filter-keys *=/ { print "filter-keys = [ ]   # with the enricher: config file, builtin-fork-tracking"; next }
         /^filter-sockaddr *=/ { print "filter-sockaddr = [ ]   # with the enricher: config file, builtin-loopback-*"
                                 if ($0 !~ /]/) skip = 1; next }
         skip { if ($0 ~ /]/) skip = 0; next }
         { print }' "$REPO/laurel/config.toml"
  else
    cat "$REPO/laurel/config.toml"
  fi
}
laurel_filters_match() {  # 0 when the installed Laurel config's filter lists fit this host's mode
  [ -f "$LAUREL_CONF" ] || return 0
  if [ "$CFGMODE" -eq 1 ]; then ! grep -qE '^filter-keys *= *\[ *"|^filter-sockaddr *= *\[ *("|$)' "$LAUREL_CONF"
  else grep -qE '^filter-keys *= *\[ *"' "$LAUREL_CONF"; fi
}
nf_gen() {  # 49-network-trusted.rules for this host's mode, to stdout (notes on stderr)
  if [ "$CFGMODE" -eq 1 ]; then "$BIN/auditd-modular-net-filter" --config "$CFGF"
  else "$BIN/auditd-modular-net-filter" --shipped "$REPO/auditd/network-trusted.conf"; fi
}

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
}
load_rules() {  # rules.d, then the skip rule and the read gate from the rules loaded (a new read watch needs it)
  load_quiet
  install -m 0700 "$REPO/scripts/gen-skip-rules.sh" /usr/local/sbin/auditd-modular-skip-rules
  if [ "$(/usr/local/sbin/auditd-modular-skip-rules --apply)" = changed ]; then
    echo "skip rule and read gate regenerated: loading again"
    load_quiet
  fi
  /usr/local/sbin/auditd-modular-skip-rules --check || true
}

# ---- config file (docs/config.md)
CFGF=/etc/auditd-modular/config.toml
# sha256 of the files earlier versions shipped: such a file was never edited, so it is updated (docs/config.md)
# 8d893f1 (first config.toml)
CFGF_SHIPPED="d65ebf018b3d18da22dcb8f43f4fc4a913756a514c3cadfbe82f07fc8b6b568b"
config_step() {
  echo "== Config file ($CFGF, docs/config.md)"
  if [ -f "$CFGF" ] && cmp -s "$CFGF" "$REPO/auditd/config.example.toml"; then
    echo "unchanged: $CFGF (as shipped)"
  elif [ -f "$CFGF" ] && echo "$CFGF_SHIPPED" | grep -qx "$(sha256sum "$CFGF" | cut -d' ' -f1)"; then
    echo "update: $CFGF (left as an earlier version shipped it, never edited: replaced by this version's example; the old one is in the backup)"
    run mkdir -p "$BACKUP"; run cp -p "$CFGF" "$BACKUP/"
    run install -m 0640 "$REPO/auditd/config.example.toml" "$CFGF"
  elif [ -f "$CFGF" ]; then
    echo "unchanged: $CFGF (yours; never overwritten)"
    if [ "$CFGMODE" -eq 1 ] && ! grep -q '^name = "builtin-' "$CFGF"; then
      echo "NOTE: $CFGF has no builtin-* rule: the filters this project used to set in the kernel rules and in Laurel"
      echo "      (forks, threads, cgroup xattrs, loopback, trusted network programs) are not applied on this host."
      echo "      Copy the section 'Filters moved from the kernel rules and Laurel' of $REPO/auditd/config.example.toml"
    fi
  else
    echo "install: $CFGF (shipped filters as builtin-* rules; examples as comments)"
    run install -d -m 0755 /etc/auditd-modular
    run install -m 0640 "$REPO/auditd/config.example.toml" "$CFGF"
  fi
  if [ "$APPLY" -ne 1 ]; then
    [ -f "$CFGF" ] && "$BIN/auditd-modular-enrich" --config-check "$CFGF" | sed 's/^/DRY-RUN: check: /'
    echo "DRY-RUN: chown root:_laurel $CFGF; systemctl reload auditd-modular-enrich (when the check passes)"
    return 0
  fi
  # the enricher runs as _laurel: it reads the file through its group
  id _laurel >/dev/null 2>&1 && chown root:_laurel "$CFGF" && chmod 0640 "$CFGF"
  if ! "$BIN/auditd-modular-enrich" --config-check "$CFGF"; then
    echo "ERROR: $CFGF has errors (above): the enricher was not reloaded and keeps the rules it uses" >&2
    return 1
  fi
  if systemctl is-active --quiet auditd-modular-enrich.service; then
    if ! cmp -s "$BIN/auditd-modular-enrich" /usr/local/sbin/auditd-modular-enrich; then
      echo "NOTE: the installed enricher differs from this repository's: to update it, deploy.sh --rules none --enrich --apply"
    fi
    systemctl reload auditd-modular-enrich.service && echo "enricher reloaded: journalctl -u auditd-modular-enrich shows config_loaded"
  else
    echo "NOTE: the enricher is not running; it reads the file when it starts"
  fi
}
net_watch_step() {  # with the enricher: the DET-081 watches follow the config file's trusted programs
  [ "$CFGMODE" -eq 1 ] && [ -f "$CFGF" ] || return 0
  tmp=$(mktemp)
  if ! nf_gen > "$tmp"; then rm -f "$tmp"; echo "ERROR: $NETF not regenerated (above)" >&2; return 1; fi
  if [ -f "$NETF" ] && cmp -s "$tmp" "$NETF"; then rm -f "$tmp"; echo "unchanged: $NETF"; return 0; fi
  echo "install: $NETF (DET-081 watches of the programs the config file trusts)"
  if [ "$APPLY" -eq 1 ]; then
    mkdir -p "$BACKUP"; [ -f "$NETF" ] && cp -p "$NETF" "$BACKUP/"
    install -m 0640 "$tmp" "$NETF"; rm -f "$tmp"; RULES_CHANGED=1
  else rm -f "$tmp"; fi
}
if [ "$DO_CFG" -eq 1 ] && [ "$OTHER" -eq 0 ]; then
  # --config alone: the file and the watches of the programs it trusts; no rule module
  rc=0; config_step || rc=1
  [ "$rc" -eq 0 ] && { net_watch_step || rc=1; }
  [ "$rc" -eq 0 ] && { watch_step || rc=1; }
  if [ "$RULES_CHANGED" -eq 1 ]; then load_rules
  elif [ "$APPLY" -ne 1 ]; then echo "DRY-RUN: augenrules --load and the skip rule, if a rule file changes"; fi
  if [ "$rc" -eq 0 ] && [ -x /usr/local/sbin/auditd-modular-integrity ]; then
    run /usr/local/sbin/auditd-modular-integrity --baseline
  fi
  exit $rc
fi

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

if [ "$DO_LAUREL" -eq 1 ] || ! laurel_filters_match; then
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

if [ -n "$BACKLOG" ]; then
  echo "== Kernel queue for this host: -b $BACKLOG (01-host-backlog.rules)"
  [ "$BACKLOG" -lt 8192 ] && echo "WARNING: below 8192; bursts will drop records sooner"
  f=/etc/audit/rules.d/01-host-backlog.rules
  [ -f "$f" ] && run cp -p "$f" "$BACKUP/"
  if [ "$APPLY" -eq 1 ]; then
    printf '%s\n' "## 01-host-backlog.rules - written by deploy.sh --backlog (host-specific; overrides 00-base.rules)" \
      "-b $BACKLOG" > "$f"; chmod 0640 "$f"
  else echo "DRY-RUN: write $f with -b $BACKLOG"; fi
fi

if [ -n "$RAWLOG" ]; then
  echo "== auditd raw log: write_logs = $RAWLOG"
  conf=/etc/audit/auditd.conf
  cur=$(awk -F= '{gsub(/ /,"",$1)} $1=="write_logs" {gsub(/ /,"",$2); print $2}' "$conf")
  if [ "$cur" = "$RAWLOG" ]; then echo "unchanged: write_logs = $RAWLOG"
  else
    run cp -p "$conf" "$BACKUP/"
    if grep -qE '^\s*write_logs\s*=' "$conf"; then run sed -i "s|^\s*write_logs\s*=.*|write_logs = $RAWLOG|" "$conf"
    elif [ "$APPLY" -eq 1 ]; then echo "write_logs = $RAWLOG" >> "$conf"; else echo "DRY-RUN: append 'write_logs = $RAWLOG'"; fi
  fi
fi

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
d=json.load(open(p)); d["ino"],d["offset"]=s.st_ino,s.st_size; open(p+".new","w").write(json.dumps(d))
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

echo "== Load"
if [ "$APPLY" -eq 1 ]; then
  load_quiet   # errors shown; auditctl's notes on every -w line and the status lines are not
  # 02-skip-unwatched.rules from the rules just loaded (docs/performance.md, "Skip rule for unwatched syscalls");
  # loaded again only when it changed. The installed copy is what the integrity check runs (--check).
  install -m 0700 "$REPO/scripts/gen-skip-rules.sh" /usr/local/sbin/auditd-modular-skip-rules
  [ -f /etc/audit/rules.d/02-skip-unwatched.rules ] && cp -p /etc/audit/rules.d/02-skip-unwatched.rules "$BACKUP/"
  if [ "$(/usr/local/sbin/auditd-modular-skip-rules --apply)" = changed ]; then
    echo "== Skip rule for unwatched syscalls changed: loading again"
    load_quiet
  fi
  /usr/local/sbin/auditd-modular-skip-rules --check || true
  pkill -HUP -x auditd || true
  sleep 2
  auditctl -s
  if [ -x /usr/local/sbin/auditd-modular-integrity ]; then
    /usr/local/sbin/auditd-modular-integrity --baseline
    systemctl is-enabled --quiet auditd-modular-integrity.timer 2>/dev/null && systemctl start auditd-modular-integrity.timer
    [ "$enabled" = "2" ] && echo "NOTE: locked: after the reboot that loads the new rules, run: auditd-modular-integrity --baseline"
  fi
  echo "Backup: $BACKUP"
else
  echo "DRY-RUN: augenrules --load && pkill -HUP -x auditd"
  echo "DRY-RUN: regenerate 02-skip-unwatched.rules (scripts/gen-skip-rules.sh --apply), load again if it changed"
  if [ -x /usr/local/sbin/auditd-modular-integrity ] || [ "$DO_INTEG" -eq 1 ]; then
    echo "DRY-RUN: auditd-modular-integrity --baseline"
  fi
fi
