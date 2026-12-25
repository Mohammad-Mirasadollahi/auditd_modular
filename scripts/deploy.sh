#!/bin/sh
# Deploy Auditd-Modular files on the local host (run ON the server, from the copied repo directory).
# Default is a dry run: shows what would change and touches nothing.
#
# Usage:
#   sh scripts/deploy.sh --all [--ceiling N] [--apply]     everything below
#   sh scripts/deploy.sh [--apply] [--rules 00,10,20] [--laurel] [--auditd-conf] [--host-rules] [--integrity] [--enrich]
#                        [--backlog N] [--raw-log yes|no] [--laurel-log ram|disk] [--no-enrich] [--capacity] [--ceiling N]
#                        [--procwatch] [--dnswatch] [--enumwatch] [--flowwatch] [--collectwatch] [--stealthwatch] [--history] [--net-filter] [--config] [--ima]
#                        [--tty-audit USERS|off] [--decoy PATHS|off] [--containers] [--no-containers] [--tetragon FILE|off] [--kube-audit]
#   sh scripts/deploy.sh --config [--apply]                after editing /etc/auditd-modular/config.toml: only that
#     --all            = --laurel --auditd-conf --host-rules --integrity --enrich --capacity --procwatch --dnswatch --enumwatch --flowwatch --collectwatch --stealthwatch --history --net-filter
#                      --config --ima --laurel-log ram, with all rule modules: one copy of each event on disk, the enricher's log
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
#   --enumwatch      install the discovery watcher (auditd-modular-enumwatch, service of the same name): USER records for a
#                    program, other than ps and the like, that reads the list of processes (EventID 153, DET-128) and for one
#                    of no package that reads other information about the host (EventID 154, DET-130, DET-131). Needs kernel probes through tracefs; skipped with a note where the kernel has none.
#   --flowwatch      install the byte count watcher (auditd-modular-flowwatch, service of the same name): USER records for the bytes a
#                    process sent to another host (EventID 158, DET-132), a large upload (EventID 159, DET-133) and a program that
#                    sends to a network for the first time (EventID 159, DET-134; not in the first 7 days). Limits:
#                    /etc/auditd-modular/flowwatch.conf (docs/operations.md). Before Linux 6.5 only TCP is counted.
#   --collectwatch   install the collection watcher (auditd-modular-collectwatch, service of the same name): USER records when a program
#                    opens a keyboard, screen, microphone, camera or another session's terminal, asks for a password, hooks a library,
#                    reads or copies many private files, makes an archive of them, forges ARP or answers DHCP, or a session connects to
#                    a database (EventIDs 160 to 165, DET-135 to DET-150). Limits and exceptions: /etc/auditd-modular/collectwatch.conf
#                    (docs/operations.md). Needs Linux 6.6 with BTF.
#   --stealthwatch   install the stealth watcher (auditd-modular-stealthwatch, service of the same name): USER records when a program of no
#                    package has the name, place or content of another or was made here (EventID 166), a process hides what it is (167),
#                    the kernel, a mount, a disk or a virtual machine hides something (168), an account or service passes for another (169),
#                    or a program waits for packets without a port (170): DET-156 to DET-175. Limits and exceptions:
#                    /etc/auditd-modular/stealthwatch.conf (docs/operations.md). Needs Linux 6.6 with BTF.
#   --history        install the shell watcher (auditd-modular-shellwatch, service of the same name): USER records (EventID 155,
#                    DET-095, DET-096) for commands that a bash keeps out of its history or does not save, entries cleared or
#                    deleted, and lines that disappear from a history file, by whatever program. No typed text is recorded
#                    unless --tty-audit names the user. Skipped with a note where the kernel has no user probes.
#   --ima            the IMA policy ima/ima-policy as /etc/ima/ima-policy (loaded at boot by systemd, and now when no
#                    IMA policy is loaded yet): the kernel hashes every kernel module loaded from a file, and EventID 6
#                    carries that hash (docs/event-ids.md, "Kernel modules"). Never replaces another IMA policy.
#   --tty-audit USERS  record what USERS type in interactive sessions (pam_tty_audit, from their next login), and
#                    each line of their bash as soon as Enter is pressed (shell watcher auditd-modular-shellwatch,
#                    service of the same name; the kernel writes a shell's input only when it exits): EventID
#                    134 with the lines, and DET-095/DET-096 for commands kept out of the shell history or history
#                    cleared (a space before the command, unset HISTFILE, set +o history, history -c...;
#                    docs/event-ids.md "Terminal input"). USERS: user names or patterns, comma-separated ("root",
#                    "root,admin", "*" for everyone); "off" ends it (the
#                    watcher of --history stays, without typed lines). Not part of --all: it records every key typed
#                    (secrets on a command line too; password prompts with echo off are not recorded). Debian/Ubuntu
#                    (pam-auth-update); elsewhere it prints the PAM line to add.
#   --containers     install the container watcher (auditd-modular-contwatch, service of the same name): USER records for containers of Docker,
#                    containerd, CRI-O, Podman, LXC and systemd-nspawn and for the pods of Kubernetes: one that starts (EventID 171) and what
#                    it may do to the host, a program that enters one (173), a program that is not of its image (174), a way out to the host
#                    (175), secrets, accounts, logs and mounts, what the engines do with images (176): DET-183 to DET-193, DET-196 to
#                    DET-202 (DET-194 and DET-195, the files of engines and clusters on the host, come with --host-rules). Settings:
#                    /etc/auditd-modular/contwatch.conf (docs/operations.md, "Containers"). Needs Linux 6.6 with BTF, or --tetragon. Not part
#                    of --all, for only some hosts have an engine; where it is installed, --all updates it.
#   --no-containers  stop and remove what --containers, --tetragon and --kube-audit installed (moved to the backup)
#   --tetragon FILE  on a kernel older than 6.6: install Tetragon (https://tetragon.io) from its release archive as the sensor of the
#                    container watcher, with our policies; the archive is checked, never downloaded here. "off" removes it
#   --kube-audit     on each server of a Kubernetes cluster: the audit policy of its API server, so that the container watcher can tell what
#                    is asked of the cluster (EventID 177). k3s and RKE2: installed; kubeadm, k0s and MicroK8s: what to write where is
#                    printed. The cluster is not restarted: the command is printed
#   --decoy PATHS    files that no program has a reason to open, comma-separated absolute paths: any open is EventID 106 or 11
#                    with DET-127 (33-decoy.rules). A file that does not exist is made, with made-up credentials in it
#                    (mode 0600, the owner and group of its directory); one that exists is watched as it is, never changed. "off" removes the rules
#                    and moves the files made here to the backup. Not part of --all: choose names that fit this host and
#                    are not in any document.
#     --apply          actually change the system (otherwise dry run)
# The enricher, capacity monitor, process watcher and network filter generator are Rust binaries
# (docs/design.md, "Implementation (Rust)") from rust/target/release: built here by scripts/build.sh when they are
# missing or older than their sources and cargo is installed; otherwise build them on a build host first.
# Every --apply ends by regenerating 02-skip-unwatched.rules from the loaded rules (scripts/gen-skip-rules.sh) and
# loading again when it changed. When the integrity check is installed, it then records a new baseline.
# The rules are never locked: a 99-finalize.rules (-e 2) left by an earlier version is moved to the backup folder.
set -eu

REPO=$(cd "$(dirname "$0")/.." && pwd)
DEPLOY_ARGS="$*"
DO_CFG=0; OTHER=0; DO_IMA=0; TTY_USERS=""
APPLY=0; ALL=0; RULES=""; DO_LAUREL=0; DO_CONF=0; DO_HOST=0; DO_INTEG=0; DO_ENRICH=0; BACKLOG=""; RAWLOG=""; LAURELLOG=""; NO_ENRICH=0; DO_CAP=0; CEILING=""; DO_PW=0; DO_DNS=0; DO_NET=0; DO_ENUM=0; DO_FLOW=0; DO_COLLECT=0; DO_STEALTH=0; DO_HIST=0; DECOYS=""; DO_CONT=0; NO_CONT=0; DO_KUBE=0; TETRAGON=""; TG_FAILED=0
while [ $# -gt 0 ]; do
  case "$1" in --apply|--config) ;; *) OTHER=1 ;; esac
  # options with a value: the value must be there and must not be another option (--rules --apply took "--apply")
  case "$1" in --rules|--backlog|--raw-log|--laurel-log|--ceiling|--tty-audit|--decoy|--tetragon)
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
    --enumwatch) DO_ENUM=1 ;;
    --flowwatch) DO_FLOW=1 ;;
    --collectwatch) DO_COLLECT=1 ;;
    --stealthwatch) DO_STEALTH=1 ;;
    --history) DO_HIST=1 ;;
    --decoy) shift; DECOYS="$1"
      # written into an audit rule file: plain absolute paths only
      case "$DECOYS" in off) ;; *[!A-Za-z0-9/._@+,-]*|*..*|*/|*/,*|*,|*,,*) DECOYS="" ;; esac
      for p in $(printf %s "$DECOYS" | tr ',' ' '); do case "$p" in off|/*) ;; *) DECOYS="" ;; esac; done
      [ -n "$DECOYS" ] || { echo "--decoy needs absolute paths of files separated by commas (letters, digits and / . _ @ + -), or off" >&2; exit 2; } ;;
    --containers) DO_CONT=1 ;;
    --no-containers) NO_CONT=1 ;;
    --kube-audit) DO_KUBE=1 ;;
    --tetragon) shift; TETRAGON="$1" ;;
    --net-filter) DO_NET=1 ;;
    --ima) DO_IMA=1 ;;
    --tty-audit) shift; TTY_USERS="$1"
      # written into a PAM file: user names and pam_tty_audit patterns only
      case "$TTY_USERS" in *[!A-Za-z0-9._*,-]*|,*|*,|*,,*) echo "--tty-audit needs user names or patterns separated by commas (root,admin or *), or off" >&2; exit 2 ;; esac ;;
    --ceiling) shift; CEILING="$1"
      case "$CEILING" in ''|*[!0-9]*) echo "--ceiling needs a number (events/s)" >&2; exit 2 ;; esac ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
  shift
done

if [ "$NO_CONT" -eq 1 ]; then
  case "$DO_CONT/$DO_KUBE/$TETRAGON" in 0/0/|0/0/off) ;; *)
    echo "--no-containers takes off what --containers, --kube-audit and --tetragon FILE install; it cannot be combined with them" >&2; exit 2 ;;
  esac
  DO_CONT=off; DO_KUBE=off; TETRAGON=off
  # the rules for the files of an engine that is gone are refused by the kernel: they are made anew
  if [ -f /etc/audit/rules.d/32-persistence-host.rules ]; then DO_HOST=1; fi
fi
if [ "$ALL" -eq 1 ]; then
  [ "$NO_ENRICH" -eq 1 ] && { echo "--all installs the enricher; it cannot be combined with --no-enrich" >&2; exit 2; }
  DO_LAUREL=1; DO_CONF=1; DO_HOST=1; DO_INTEG=1; DO_ENRICH=1; DO_CAP=1; DO_PW=1; DO_DNS=1; DO_ENUM=1; DO_FLOW=1; DO_COLLECT=1; DO_STEALTH=1; DO_HIST=1; DO_NET=1; DO_CFG=1; DO_IMA=1
  [ -n "$LAURELLOG" ] || LAURELLOG=ram
fi
MOUNT_UNIT=/etc/systemd/system/var-log-laurel.mount
MOUNT_DROPIN=/etc/systemd/system/auditd.service.d/auditd-modular-laurel-ram.conf
if [ "$NO_ENRICH" -eq 1 ] && { [ "$LAURELLOG" = ram ] || { [ -z "$LAURELLOG" ] && [ -f "$MOUNT_UNIT" ]; }; }; then
  echo "--no-enrich makes Laurel's log the final log: add --laurel-log disk (it is in RAM now)" >&2; exit 2
fi

. "$REPO/scripts/deploy/checks.sh"
[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }
command -v auditctl >/dev/null || { echo "auditd is not installed" >&2; exit 1; }

# The steps, in this order (scripts/deploy/: each file is one step and shares this script's variables)
. "$REPO/scripts/deploy/common.sh"
. "$REPO/scripts/deploy/filters.sh"
. "$REPO/scripts/deploy/watch.sh"
. "$REPO/scripts/deploy/config.sh"
. "$REPO/scripts/deploy/rules.sh"
. "$REPO/scripts/deploy/laurel.sh"
. "$REPO/scripts/deploy/record.sh"
record_deploy
. "$REPO/scripts/deploy/services.sh"
. "$REPO/scripts/deploy/tetragon.sh"
. "$REPO/scripts/deploy/kube.sh"
. "$REPO/scripts/deploy/containers.sh"
. "$REPO/scripts/deploy/kernel.sh"
. "$REPO/scripts/deploy/laurel_log.sh"
. "$REPO/scripts/deploy/network.sh"
. "$REPO/scripts/deploy/ima.sh"
. "$REPO/scripts/deploy/tty.sh"
. "$REPO/scripts/deploy/decoy.sh"
. "$REPO/scripts/deploy/load.sh"
if [ "$TG_FAILED" -eq 1 ]; then echo "ERROR: all the rest is installed, but Tetragon is not running (above)" >&2; exit 1; fi
