#!/bin/sh
# offline-install.sh - install from the unpacked archive of scripts/offline-bundle.sh, on a server without a connection
# (docs/operations.md, "Installation without a connection"). Run as root in the unpacked directory; opens no connection.
# Default is a dry run, as in deploy.sh: shows what would change and changes nothing on the system.
#
# Usage: sh scripts/offline-install.sh [--packages] [--laurel] [--replace-laurel] [any option of deploy.sh ...] [--apply]
#     sh scripts/offline-install.sh --packages --all            dry run: everything a new server needs
#     sh scripts/offline-install.sh --packages --all --apply    install it
#     (on a host with containers: also --containers, and on the servers of a Kubernetes cluster --kube-audit)
#     --packages         auditd (audit) and python3 from the bundle, with what they need and this system lacks, through apt or
#                        dnf. Of what is installed only packages that these depend on change, when they are older (libaudit1)
#     --laurel           Laurel (/usr/local/sbin/laurel) and its user _laurel when it is missing or older, then deploy.sh's
#                        own --laurel (its configuration). --all includes it, as in deploy.sh
#     --replace-laurel   also over a newer Laurel, or one that does not tell its version
#     --apply            do it (also given to deploy.sh)
#     everything else    is given to scripts/deploy.sh, which runs last: sh scripts/deploy.sh --help
# First every file is compared with SHA256SUMS: a changed, missing or extra file stops the installation. That finds a damaged or
# mixed-up copy; whether it is the right archive only the SHA-256 that offline-bundle.sh printed can tell. After changing a file here
# (laurel/config.toml, auditd/network-trusted.conf, ...) or building here, use scripts/deploy.sh, not this script.
set -eu
export LC_ALL=C

die() { echo "offline-install.sh: $*" >&2; exit 1; }
have() { command -v "$1" >/dev/null; }

TOP=$(cd "$(dirname "$0")/.." && pwd)
LAUREL_BIN=/usr/local/sbin/laurel
BACKUPS=/root/auditd-modular-backup
APPLY=0; PACKAGES=0; DO_LAUREL=0; REPLACE=0; n=$#
while [ "$n" -gt 0 ]; do   # what is not only for this script stays in "$@", for deploy.sh
  a=$1; shift; n=$((n - 1))
  case "$a" in
    -h|--help) sed -n '2,/^set /p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'; exit 0 ;;
    --packages) PACKAGES=1; continue ;;
    --replace-laurel) REPLACE=1; continue ;;
    --laurel|--all) DO_LAUREL=1 ;;
    --apply) APPLY=1 ;;
  esac
  set -- "$@" "$a"
done
if [ "$REPLACE" -eq 1 ] && [ "$DO_LAUREL" -eq 0 ]; then die "--replace-laurel needs --laurel or --all"; fi

T=$(mktemp -d); trap 'rm -rf "$T"' EXIT; trap 'exit 1' HUP INT TERM
run() { if [ "$APPLY" -eq 1 ]; then "$@"; else echo "DRY-RUN: $*"; fi; }

# ---- the bundle is complete and unchanged
cd "$TOP"
if [ ! -f SHA256SUMS ] || [ ! -f offline/BUNDLE ]; then die "$TOP is not an unpacked bundle of offline-bundle.sh"; fi
find . ! -type d ! -type f > "$T/odd"
[ ! -s "$T/odd" ] || { cat "$T/odd" >&2; die "not plain files (above): unpack the archive again, into a new directory"; }
find . -type f ! -path ./SHA256SUMS | sort > "$T/files"
sed 's/^[0-9a-f]* [ *]//' SHA256SUMS | sort > "$T/listed"
if ! diff "$T/listed" "$T/files" > "$T/diff"; then
  sed -n 's/^</missing:/p; s/^>/extra:/p' "$T/diff" | head -n 20 >&2
  die "the files are not those of SHA256SUMS (above): unpack the archive again, into a new directory; if they were made here (a build, tests), use scripts/deploy.sh"
fi
sha256sum -c --quiet --strict SHA256SUMS >&2 || die "changed files (above): unpack the archive again, into a new directory"
of() { sed -n "s/^$1=//p" offline/BUNDLE; }
echo "== Bundle: Auditd-Modular $(of version), commit $(of commit), $(of arch): every file as in SHA256SUMS"

# ---- before anything is changed: does it fit this system, are the options right
[ "$(id -u)" -eq 0 ] || die "run as root"
case "$(uname -m)" in x86_64) arch=amd64 ;; aarch64) arch=arm64 ;; *) arch=$(uname -m) ;; esac
[ "$arch" = "$(of arch)" ] || die "the bundle is for $(of arch), this system is $arch"
sh scripts/deploy.sh "$@" --help >/dev/null || exit 2   # deploy.sh reads its options in order: a wrong one ends it before --help

older() { [ "$1" != "$2" ] && [ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | head -n 1)" = "$1" ]; }   # version $1 < $2
glibc_fits() {  # glibc_fits WHAT FILE...: the newest glibc version that a symbol of the files asks for is here
  what=$1; shift
  need=$(cat "$@" | grep -ao 'GLIBC_2\.[0-9.]*' | sed 's/^GLIBC_//' | sort -uV | tail -n 1)
  libc=$(getconf GNU_LIBC_VERSION 2>/dev/null | cut -d' ' -f2)
  [ -z "$need" ] || { [ -n "$libc" ] && ! older "$libc" "$need"; } || die "$what: needs glibc $need, this system has ${libc:-another C library}. $GLIBC_HELP"
}
GLIBC_HELP="Make the bundle on a machine with this system's release, or, with cargo here and a bundle with --source: sh scripts/build.sh, then scripts/deploy.sh"
if [ -f rust/target/release/auditd-modular-enrich ]; then
  glibc_fits "the programs" rust/target/release/auditd-modular-*
  # copied or unpacked without its time stamps: the checksums above say that the programs belong to these sources
  sh scripts/build.sh --check || touch rust/target/release/.auditd-modular-built
  sh scripts/build.sh --check || die "programs are missing or not executable in rust/target/release: unpack the archive again with tar, on a file system with permissions"
elif ! have cargo; then
  die "the bundle has no programs, and cargo, which builds them, is not installed"
fi
NEW_AUDITD=0; have auditctl || NEW_AUDITD=1
[ "$APPLY" -eq 0 ] || [ "$NEW_AUDITD" -eq 0 ] || [ "$PACKAGES" -eq 1 ] || die "auditd is not installed: add --packages, or install it first"
if [ "$APPLY" -eq 1 ]; then   # options that do not go together: deploy.sh ends with 2 before its first step
  (for a; do shift; [ "$a" = --apply ] || set -- "$@" "$a"; done; sh scripts/deploy.sh "$@") > /dev/null 2> "$T/options" || [ $? -ne 2 ] || { cat "$T/options" >&2; exit 2; }
fi
# which package manager the bundle was made with; both families have the other's tools as packages
P=$TOP/offline/packages
if [ -f "$P/Packages" ]; then KIND=apt; elif [ -d "$P/repodata" ]; then KIND=dnf; else KIND=none; fi
refuses_stop() {  # upstream's auditd.service has RefuseManualStop=yes, and RHEL and relatives ship it so
  if [ "$NEW_AUDITD" -eq 1 ]; then [ "$KIND" = dnf ]; else [ "$(systemctl show auditd -p RefuseManualStop --value 2>/dev/null)" = yes ]; fi
}
case " $* " in *" --laurel-log ram "*) RAM=1 ;; *" --laurel-log "*) RAM=0 ;; *" --all "*) RAM=1 ;; *) RAM=0 ;; esac
if [ "$RAM" -eq 1 ] && ! mountpoint -q /var/log/laurel && refuses_stop; then
  die "Laurel's log in RAM (part of --all) needs 'systemctl stop auditd', which auditd refuses on this system: add --laurel-log disk"
fi

# ---- packages: the bundle's directory is the only package source that apt or dnf gets to see
apt_local() {  # APT_CONFIG is read first (apt.conf(5)): the system's own apt configuration, with its hooks and proxies, is left out
  APT_CONFIG=$T/apt/conf DEBIAN_FRONTEND=noninteractive apt-get "$@"
}
packages_apt() {
  mkdir -p "$T/apt/lists/partial" "$T/apt/cache/archives/partial" "$T/apt/none"
  # trusted: its files were just compared with SHA256SUMS
  echo "deb [trusted=yes] file:$P ./" > "$T/apt/list"
  cat > "$T/apt/conf" <<END
Dir::Etc::Parts "$T/apt/none"; Dir::Etc::main "/dev/null";
Dir::Etc::SourceList "$T/apt/list"; Dir::Etc::SourceParts "$T/apt/none";
Dir::State::Lists "$T/apt/lists"; Dir::Cache "$T/apt/cache";
APT::Sandbox::User "root"; APT::Install-Recommends "false"; APT::Get::Remove "false";
DPkg::Options { "--force-confdef"; "--force-confold"; };
END
  apt_local -qq update || return 1
  if [ "$APPLY" -eq 1 ]; then apt_local -y install "$@"; return; fi
  apt_local -s install "$@" > "$T/apt/plan" || return 1
  sed -n 's/^Inst/DRY-RUN: apt-get install/p' "$T/apt/plan"
}
packages_dnf() {
  id=auditd-modular-offline
  # a cache of its own: the system's may hold the index of an earlier bundle at the same path (cachedir: dnf 4, system_cachedir: dnf 5 as root)
  # gpgcheck off: offline-bundle.sh checked the signatures, SHA256SUMS the files; the distribution's key may not be imported here
  set -- --repofrompath="$id,file://$P" --repo="$id" --setopt="$id.gpgcheck=0" --setopt="$id.repo_gpgcheck=0" --setopt=plugins=False \
    --setopt=install_weak_deps=False --setopt="cachedir=$T/dnf" --setopt="system_cachedir=$T/dnf" install "$@"
  if [ "$APPLY" -eq 1 ]; then dnf -y "$@"; else dnf --assumeno "$@" || true; fi   # --assumeno shows the list and ends with 1
}
installed() {
  if [ "$KIND" = apt ]; then [ "$(dpkg-query -W -f '${db:Status-Status}' "$1" 2>/dev/null)" = installed ]; else rpm -q --whatprovides "$1" >/dev/null; fi
}
if [ "$PACKAGES" -eq 1 ]; then
  echo "== Packages"
  { [ -f "$P/NAMES" ] && [ "$KIND" != none ]; } || die "the bundle has no packages (offline-bundle.sh --packages)"
  case "$P" in *[!A-Za-z0-9/._+-]*) die "$TOP: move it to a path with letters, digits and / . _ + - only" ;; esac
  os=$(. /etc/os-release && echo "$ID ${VERSION_ID:-}"); from=$(of packages)
  # RHEL and relatives: the packages of a minor release fit the others of the same major release
  if [ "$KIND" = dnf ]; then os=${os%%.*}; from=${from%%.*}; fi
  [ "$os" = "$from" ] || die "the packages are for '$(of packages)', this system is '$os': make the bundle on a machine with the same release"
  missing=""; rules=/etc/audit/rules.d/audit.rules; HAD_RULES=0; [ ! -e "$rules" ] || HAD_RULES=1
  for p in $(cat "$P/NAMES"); do if installed "$p"; then echo "installed already: $p"; else missing="$missing $p"; fi; done
  if [ -n "$missing" ]; then
    echo "install:$missing"
    # shellcheck disable=SC2086  # a list of names
    "packages_$KIND" $missing || die "the packages were not installed (above)"
  fi
  # README, step 4: the distribution's default rules would load after this project's. A file that was there before the package is not its own
  if [ "$NEW_AUDITD" -eq 1 ] && [ "$HAD_RULES" -eq 0 ] && { [ -f "$rules" ] || [ "$APPLY" -eq 0 ]; }; then
    d=$BACKUPS/distro-default; [ ! -e "$d/audit.rules" ] || d=$BACKUPS/$(date +%Y%m%d-%H%M%S)-distro-default
    echo "move: $rules (the package's default rules) to $d/"
    run mkdir -p "$d"; run mv "$rules" "$d/"
  fi
fi

# ---- Laurel as in README.md, step 3
LAUREL_NEW=0
if [ "$DO_LAUREL" -eq 1 ]; then
  echo "== Laurel program and user"
  mkdir "$T/laurel"; tar -xzf offline/laurel/laurel-*.tar.gz -C "$T/laurel"
  src=$(echo "$T"/laurel/*/bin/laurel); v=${src%/bin/laurel}; v=${v##*/laurel-}; v=${v%%-*}   # laurel-0.8.2-x86_64-glibc/bin/laurel
  GLIBC_HELP="Laurel's static build (musl) has to be installed by hand: https://github.com/threathunters-io/laurel/releases/tag/v$v"
  old=none
  [ ! -e "$LAUREL_BIN" ] || old=$("$LAUREL_BIN" --version 2>/dev/null | sed -n '1s/^[^0-9]*\([0-9][0-9.]*\).*/\1/p')
  if [ "$old" = "$v" ]; then echo "unchanged: $LAUREL_BIN ($v)"
  elif [ "$old" != none ] && [ "$REPLACE" -eq 0 ] && { [ -z "$old" ] || older "$v" "$old"; }; then
    echo "NOTE: $LAUREL_BIN is version ${old:-unknown}, the bundle has $v: left as it is (--replace-laurel replaces it)"
  else
    glibc_fits "Laurel $v" "$src"
    echo "install: $LAUREL_BIN $v (was: ${old:-unknown})"
    if [ "$old" != none ]; then
      b=$BACKUPS/$(date +%Y%m%d-%H%M%S)-laurel
      run mkdir -p "$b"; run cp -p "$LAUREL_BIN" "$b/"
    fi
    run install -m 0755 "$src" "$LAUREL_BIN"
    [ "$APPLY" -eq 0 ] || "$LAUREL_BIN" --version >/dev/null || die "$LAUREL_BIN does not run"
    LAUREL_NEW=1
  fi
  id _laurel >/dev/null 2>&1 || run useradd --system --home-dir /var/log/laurel --create-home _laurel
fi

# ---- this project
if have auditctl; then
  echo "== scripts/deploy.sh $*"
  sh scripts/deploy.sh "$@" || die "deploy.sh failed (above); what was installed before it stays"
elif [ "$APPLY" -eq 1 ]; then
  die "auditctl is still missing: Auditd-Modular was not installed (on RHEL 10 and Fedora it is in the package audit-rules)"
else
  echo "== scripts/deploy.sh $*: not shown, its dry run needs auditd$([ "$PACKAGES" -eq 1 ] || echo " (add --packages, or install it first)")"
fi

echo
if [ "$APPLY" -eq 0 ]; then echo "Dry run: nothing was changed on the system. Add --apply to install."; exit 0; fi
echo "== Installed from the bundle"
[ -z "${missing:-}" ] || echo "packages:$missing (and what they needed, listed above)"
[ "$LAUREL_NEW" -eq 0 ] || echo "Laurel $v: $LAUREL_BIN"
echo "Auditd-Modular $(of version), commit $(of commit): deploy.sh $*"
echo "== Still to be done by hand"
if [ "$(systemctl show auditd -p RefuseManualStop --value 2>/dev/null)" = yes ]; then
  echo "- start Laurel with its configuration: auditctl --signal TERM, then systemctl start auditd (this auditd refuses systemctl restart)"
else
  echo "- start Laurel with its configuration: systemctl restart auditd"
fi
echo "- point the SIEM to /var/log/auditd-modular/audit.log (without the enricher: /var/log/laurel/audit.log)"
if [ -f /etc/audit/rules.d/audit.rules ]; then
  echo "- /etc/audit/rules.d/audit.rules loads after this project's rules: move it away unless its rules are yours (README, step 4)"
fi
if have getenforce && [ "$(getenforce)" = Enforcing ]; then
  echo "- SELinux is enforcing: Laurel needs its policy (contrib/selinux in Laurel's sources, not in this bundle)"
fi
case " $* " in *" --tetragon "*) ;; *)
  for f in offline/tetragon/tetragon-*.tar.gz; do
    [ ! -f "$f" ] || echo "- containers on a kernel before Linux 6.6 (this is $(uname -r)): sh scripts/deploy.sh --rules none --containers --tetragon $f --apply"
  done ;;
esac
echo "- check it (README, step 6): auditd-modular-version; sh scripts/health.sh"
