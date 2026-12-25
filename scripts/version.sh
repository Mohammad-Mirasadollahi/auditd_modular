#!/bin/sh
# version.sh - the versions of Auditd-Modular and of everything it runs on: what deploy.sh installed, each binary and
# service, the rule modules, auditd, Laurel, the kernel, systemd and the OS. Changes nothing.
#
# Usage: auditd-modular-version          (installed by deploy.sh; as root for the kernel audit status)
#        sh scripts/version.sh            (from a copy of the repository: also that copy's version)
#        auditd-modular-version --help
# The binaries are never run: their version is read from the file (the text auditd-modular-version=X; that every
# binary carries since this command was added), so a daemon is never started by mistake.
set -u

case "${1:-}" in
  "") ;;
  -h|--help) sed -n '2,9p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
  *) echo "unknown option: $1 (see --help)" >&2; exit 2 ;;
esac

SBIN=/usr/local/sbin
DEPLOYED=/etc/auditd-modular/deployed
row() { printf '  %-27s %s\n' "$1" "$2"; }
val() { [ -r "$DEPLOYED" ] && sed -n "s/^$1=//p" "$DEPLOYED" | head -n 1; }

# version of a binary without running it
binver() {
  v=$(grep -aom1 'auditd-modular-version=[0-9][0-9A-Za-z.+-]*;' "$1" 2>/dev/null | cut -d= -f2 | tr -d ';')
  [ -n "$v" ] && echo "$v" || echo "unknown (built before binaries carried their version)"
}
state() {  # service state, or nothing when there is no such unit
  command -v systemctl >/dev/null || return 0
  s=$(systemctl is-active "$1" 2>/dev/null)
  [ "$s" = inactive ] && ! systemctl cat "$1" >/dev/null 2>&1 && return 0
  echo ", service $s"
}
copy_of() {  # version (and git commit) of a copy of the repository
  [ -f "$1/rust/Cargo.toml" ] || return 1
  v=$(sed -n 's/^version = "\(.*\)"$/\1/p' "$1/rust/Cargo.toml" | head -n 1)
  c=""
  if [ -d "$1/.git" ] && command -v git >/dev/null; then
    c=$(git -C "$1" describe --tags --always --dirty 2>/dev/null) && c=" (git $c)"
  elif [ -f "$1/offline/BUNDLE" ]; then   # unpacked from an archive of offline-bundle.sh
    c=$(sed -n 's/^commit=\([0-9a-f]\{7\}\).*/ (git \1)/p' "$1/offline/BUNDLE")
  fi
  echo "$v$c"
}

echo "Auditd-Modular"
if [ "$(id -u)" -ne 0 ] && [ ! -r "$DEPLOYED" ]; then
  row "deployed" "run as root to read the deploy record"
elif [ -r "$DEPLOYED" ]; then
  row "deployed" "$(val version)$(c=$(val commit); [ -n "$c" ] && echo " (git $c)"), $(val date)"
  row "deployed from" "$(val repo) ($(val options))"
else
  row "deployed" "no record yet ($DEPLOYED, written by deploy.sh --apply)"
fi
here=$(cd "$(dirname "$0")/.." 2>/dev/null && pwd)
if v=$(copy_of "$here"); then
  row "this copy" "$v, $here"
elif r=$(val repo) && [ -n "$r" ] && v=$(copy_of "$r"); then
  d="$(val version)$(c=$(val commit); [ -n "$c" ] && echo " (git $c)")"
  [ "$v" = "$d" ] && n="" || n=" (differs from what is deployed: run deploy.sh to install it)"
  row "copy it came from" "$v, $r$n"
fi
for b in enrich procwatch dnswatch shellwatch enumwatch flowwatch collectwatch stealthwatch contwatch capacity; do
  f=$SBIN/auditd-modular-$b
  if [ -f "$f" ]; then row "auditd-modular-$b" "$(binver "$f")$(state "auditd-modular-$b")"; else row "auditd-modular-$b" "not installed"; fi
done
if [ -f "$SBIN/auditd-modular-tetragon" ]; then   # deploy.sh --tetragon: somebody else's program under a name of ours
  row "auditd-modular-tetragon" "Tetragon $(sed 's/ .*//' /usr/local/lib/auditd-modular-tetragon/version 2>/dev/null)$(state auditd-modular-tetragon)"
fi
if [ -f "$SBIN/auditd-modular-integrity" ]; then
  t=""; command -v systemctl >/dev/null && t=", timer $(systemctl is-active auditd-modular-integrity.timer 2>/dev/null)"
  row "auditd-modular-integrity" "installed$t"
else
  row "auditd-modular-integrity" "not installed"
fi
if [ -f /usr/share/pam-configs/auditd-modular-tty ]; then
  # deploy.sh --tty-audit: the users whose terminal input is recorded (EventID 134)
  row "TTY auditing" "on for $(sed -n 's/.*pam_tty_audit.so enable=\([^ ]*\).*/\1/p' /usr/share/pam-configs/auditd-modular-tty) (pam_tty_audit)"
else
  row "TTY auditing" "off"
fi
n=$(ls /etc/audit/rules.d/*.rules 2>/dev/null | wc -l)
if [ "$(id -u)" -eq 0 ] && command -v auditctl >/dev/null; then
  row "rules" "$n files in /etc/audit/rules.d, $(auditctl -l 2>/dev/null | grep -vc '^No rules') loaded"
else
  row "rules" "$n files in /etc/audit/rules.d (run as root for the loaded rules)"
fi

echo
echo "Audit pipeline"
if command -v auditctl >/dev/null; then
  a=$(auditctl -v 2>/dev/null | sed -n 's/.*version //p')
  p=""
  if command -v dpkg-query >/dev/null; then p=$(dpkg-query -W -f '${Version}' auditd 2>/dev/null) && p=" (package auditd $p)"
  elif command -v rpm >/dev/null; then p=$(rpm -q audit 2>/dev/null) && p=" (package $p)"; fi
  row "auditd" "${a:-unknown}$p$(state auditd)"
  if [ "$(id -u)" -eq 0 ]; then
    s=$(auditctl -s 2>/dev/null)
    row "kernel audit" "enabled=$(echo "$s" | awk '$1=="enabled"{print $2}') lost=$(echo "$s" | awk '$1=="lost"{print $2}') backlog_limit=$(echo "$s" | awk '$1=="backlog_limit"{print $2}')"
  fi
else
  row "auditd" "not installed"
fi
l=$(command -v laurel 2>/dev/null || { [ -x $SBIN/laurel ] && echo $SBIN/laurel; })
if [ -n "$l" ]; then row "Laurel" "$("$l" --version 2>/dev/null | head -n 1) ($l)"; else row "Laurel" "not installed"; fi

echo
echo "System"
row "kernel" "$(uname -r) ($(uname -m))"
if [ -r /etc/os-release ]; then row "OS" "$(. /etc/os-release && echo "${PRETTY_NAME:-$NAME}")"; fi
command -v systemctl >/dev/null && row "systemd" "$(systemctl --version | head -n 1 | cut -d' ' -f2-)"
exit 0
