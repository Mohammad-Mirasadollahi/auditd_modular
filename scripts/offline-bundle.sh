#!/bin/sh
# offline-bundle.sh - everything a server without a connection to the Internet needs, in one archive (docs/operations.md,
# "Installation without a connection"). Run it on a machine with a connection; on the target run scripts/offline-install.sh.
#
# Usage: sh scripts/offline-bundle.sh [--out DIR] [--arch amd64|arm64] [--packages] [--tetragon] [--source]
#     --out DIR     where the archive and the downloads go (default: dist/)
#     --arch ARCH   the target's architecture (default: this machine's); for another one than this machine's there are no
#                   programs in the bundle: it needs --source, and cargo on the target
#     --packages    also the packages auditd (audit) and python3 and all that they depend on, for the distribution, release and
#                   architecture of THIS machine; from its own package sources, whose signatures are checked
#     --tetragon    also Tetragon, the sensor of the container watcher on kernels before Linux 6.6 (about 90 MB).
#                   Kubernetes needs no images: everything runs as a service on each node
#     --source      also the Rust crates (cargo vendor), so that the target can build the programs itself
# Writes DIR/auditd-modular-offline-VERSION-ARCH.tar.gz and prints its SHA-256: compare it on the target before unpacking.
# The repository is taken as of the current commit; changes that are not committed are left out, with a warning.
# Downloads (DIR/downloads/) are used again as long as their checksum is right. Nothing that was downloaded is run.
# Needs git, curl and GNU tar; cargo when the programs are missing or older than rust/; for --packages apt, or dnf with
# createrepo_c (and dnf-plugins-core for dnf 4).
set -eu
umask 022
export LC_ALL=C

LAUREL_URL=https://github.com/threathunters-io/laurel/releases/download/v0.8.2

die() { echo "offline-bundle.sh: $*" >&2; exit 1; }
machine() { case "$(uname -m)" in x86_64) echo amd64 ;; aarch64) echo arm64 ;; *) uname -m ;; esac; }

REPO=$(cd "$(dirname "$0")/.." && pwd)
OUT="$REPO/dist"; ARCH=$(machine); PACKAGES=0; TETRAGON=0; SOURCE=0
while [ $# -gt 0 ]; do
  case "$1" in
    --out|--arch) case "${2:-}" in ''|--*) echo "$1 needs a value (sh $0 --help)" >&2; exit 2 ;; esac ;;
  esac
  case "$1" in
    -h|--help) sed -n '2,/^set /p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'; exit 0 ;;
    --out) shift; OUT=$1 ;;
    --arch) shift; ARCH=$1 ;;
    --packages) PACKAGES=1 ;;
    --tetragon) TETRAGON=1 ;;
    --source) SOURCE=1 ;;
    *) echo "unknown option: $1 (see --help)" >&2; exit 2 ;;
  esac
  shift
done

# SHA-256 as GitHub states them for the files of the release (field "digest"):
# https://api.github.com/repos/threathunters-io/laurel/releases/tags/v0.8.2 (Laurel publishes no checksum file). Those of Tetragon: scripts/deploy/tetragon_release.sh
case "$ARCH" in
  amd64) LAUREL=laurel-0.8.2-x86_64-glibc.tar.gz
         LAUREL_SHA=c9b495acf67e9941760b24308145b513b2ee2a0a5bfe0a5bd70d5133c27c6e6c ;;
  arm64) LAUREL=laurel-0.8.2-aarch64-glibc.tar.gz
         LAUREL_SHA=fb15e9ff013a9ec65b8c81e76aed684a13d4f72ba68dcd8fdf8c1ba4e35c6a50
         echo "WARNING: the rule modules use x86_64 syscall numbers and were never tried on arm64 (README, Requirements)" >&2 ;;
  *) die "no Laurel build for architecture $ARCH (amd64 or arm64)" ;;
esac
if [ "$ARCH" != "$(machine)" ]; then
  [ "$PACKAGES" -eq 0 ] || die "--packages takes the packages of this machine ($(machine)): run it on a machine of the target's architecture"
  [ "$SOURCE" -eq 1 ] || \
    die "the programs are built for this machine ($(machine)): run it on a machine of the target's architecture, or add --source"
fi
for c in git curl tar sha256sum; do command -v "$c" >/dev/null || die "$c not found"; done
git -C "$REPO" rev-parse --verify -q HEAD >/dev/null || die "$REPO is not a git clone: the bundle is made from a commit"

mkdir -p "$OUT/downloads"; OUT=$(cd "$OUT" && pwd)
WORK=$(mktemp -d "$OUT/.offline-bundle.XXXXXX"); trap 'rm -rf "$WORK"' EXIT; trap 'exit 1' HUP INT TERM   # not in /tmp: often RAM

# fetch SHA256 URL: GOT = the file, in a directory of its own; a download of an earlier run is used when its checksum is right
fetch() {
  GOT="$OUT/downloads/$1/${2##*/}"
  if [ ! -f "$GOT" ]; then
    echo "download: $2"
    mkdir "$WORK/$1"
    curl -fsSL --proto '=https' --retry 3 -o "$WORK/$1/${2##*/}" "$2" || die "download failed: $2"
    echo "$1  $WORK/$1/${2##*/}" | sha256sum -c --quiet - || die "wrong SHA-256: $2 (expected $1); nothing was kept"
    mkdir -p "$OUT/downloads/$1"; mv "$WORK/$1/${2##*/}" "$GOT"
  fi
  echo "$1  $GOT" | sha256sum -c --quiet - || die "wrong SHA-256: $GOT was changed after the download; remove it and run this again"
}
debian_like() { (. /etc/os-release; case " $ID ${ID_LIKE:-} " in *" debian "*|*" ubuntu "*) ;; *) exit 1 ;; esac); }   # each family has the other's tools as packages
os_of() { (. /etc/os-release && echo "$ID ${VERSION_ID:-}"); }

# ---- the repository at the current commit
COMMIT=$(git -C "$REPO" rev-parse HEAD)
CT=$(git -C "$REPO" log -1 --format=%ct HEAD)
git -C "$REPO" -c tar.umask=022 archive --format=tar -o "$WORK/repo.tar" HEAD
mkdir "$WORK/top"; tar -xf "$WORK/repo.tar" -C "$WORK/top"
[ -f "$WORK/top/scripts/offline-install.sh" ] || die "the current commit has no scripts/offline-install.sh: the target could not install from the bundle"
V=$(sed -n 's/^version = "\(.*\)"$/\1/p' "$WORK/top/rust/Cargo.toml" | head -n 1)
echo "$V" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$' || die "version '$V' in rust/Cargo.toml is not X.Y.Z"
NAME=auditd-modular-offline-$V-$ARCH
TOP=$WORK/$NAME; mv "$WORK/top" "$TOP"
mkdir -p "$TOP/offline/laurel"
echo "== Auditd-Modular $V, commit $COMMIT, for $ARCH"
if [ -n "$(git -C "$REPO" status --porcelain)" ]; then
  echo "WARNING: these changes are not committed and not in the bundle:" >&2
  git -C "$REPO" status --porcelain | head -n 20 >&2
fi

# ---- the programs: built from exactly this commit
if [ "$ARCH" = "$(machine)" ]; then
  FROM=$REPO
  if [ -n "$(git -C "$REPO" status --porcelain -- rust)" ]; then
    echo "NOTE: rust/ has changes that are not committed: building the commit in a directory of its own"
    FROM=$WORK/build; mkdir "$FROM"; tar -xf "$WORK/repo.tar" -C "$FROM"
  fi
  sh "$FROM/scripts/build.sh" --check || { echo "== Build (scripts/build.sh)"; sh "$FROM/scripts/build.sh"; }
  BIN=$TOP/rust/target/release; mkdir -p "$BIN"
  for b in $(sed -n 's/^BINS="\(.*\)"$/\1/p' "$FROM/scripts/build.sh"); do cp "$FROM/rust/target/release/$b" "$BIN/"; done
  : > "$BIN/.auditd-modular-built"   # build.sh --check: the programs belong to these sources
  sh "$TOP/scripts/build.sh" --check || die "the programs that scripts/build.sh names (BINS) are not all in the bundle"
  # the newest version of glibc that a symbol asks for (the names are plain text in the file)
  NEED=$(cat "$BIN"/auditd-modular-* | grep -ao 'GLIBC_2\.[0-9.]*' | sed 's/^GLIBC_//' | sort -uV | tail -n 1)
  echo "programs: built with glibc $(getconf GNU_LIBC_VERSION | cut -d' ' -f2), they need glibc ${NEED:-(none)} or newer on the target"
else
  echo "NOTE: no programs in the bundle: the target builds them (sh scripts/build.sh, needs cargo)"
fi

if [ "$SOURCE" -eq 1 ]; then
  command -v cargo >/dev/null || die "--source needs cargo"
  echo "== Rust crates (cargo vendor)"
  mkdir "$TOP/rust/.cargo"
  # cargo checks each crate against the SHA-256 in Cargo.lock
  (cd "$TOP/rust" && cargo vendor --locked vendor > .cargo/config.toml 2> "$WORK/vendor.log") || { cat "$WORK/vendor.log" >&2; die "cargo vendor failed"; }
  grep -q '^directory = "vendor"' "$TOP/rust/.cargo/config.toml" || die "cargo vendor printed no configuration"
  printf '\n[net]\noffline = true\n' >> "$TOP/rust/.cargo/config.toml"
fi

# ---- Laurel, Tetragon
fetch "$LAUREL_SHA" "$LAUREL_URL/$LAUREL"; cp "$GOT" "$TOP/offline/laurel/"
if [ "$TETRAGON" -eq 1 ]; then
  . "$TOP/scripts/deploy/tetragon_release.sh"   # of the commit that the target gets
  tg_release "$ARCH"
  # shellcheck disable=SC2154  # set by tg_release
  fetch "$tg_sum" "$tg_url"
  mkdir "$TOP/offline/tetragon"; cp "$GOT" "$TOP/offline/tetragon/"
fi

# ---- packages: a small package source of their own, so that the target's package manager takes only what is missing there
apt_packages() {
  echo "auditd python3" > "$1/NAMES"
  # resolved as for a system with no package at all: what this machine has, the target may lack
  : > "$WORK/no-packages"
  # shellcheck disable=SC2046  # a list of names
  apt-get -s -o Dir::State::status="$WORK/no-packages" -o Debug::NoLocking=1 --no-install-recommends install $(cat "$1/NAMES") > "$WORK/resolved" \
    || die "apt cannot resolve the packages"
  # with the version: what is installed on this machine, held or phased must not change the choice (auditd needs libaudit1 of exactly its version)
  # shellcheck disable=SC2046
  (cd "$1" && apt-get -qq download $(sed -n 's/^Inst \([^ ]*\) (\([^ ]*\) .*/\1=\2/p' "$WORK/resolved")) || die "apt-get download failed (are the package lists fresh? apt-get update)"
  for f in "$1"/*.deb; do
    n=$(echo "${f##*/}" | sed 's/%3a/_/g')   # the ":" of a version: "%" has a meaning in the address of a file
    [ "${f##*/}" = "$n" ] || mv "$f" "$1/$n"
    # an entry of the index: the package's own fields and these three, https://wiki.debian.org/DebianRepository/Format
    dpkg-deb -f "$1/$n"
    printf 'Filename: ./%s\nSize: %s\nSHA256: %s\n\n' "$n" "$(wc -c < "$1/$n")" "$(sha256sum "$1/$n" | cut -d' ' -f1)"
  done > "$1/Packages"
}
dnf_packages() {
  command -v createrepo_c >/dev/null || die "--packages needs createrepo_c (dnf install createrepo_c dnf-plugins-core)"
  names="audit python3"
  # auditctl and augenrules, where they are a package of their own: RHEL 10 only recommends it, and it must not be missing
  # https://gitlab.com/redhat/centos-stream/rpms/audit/-/blob/c10s/audit.spec
  [ -z "$(dnf -q repoquery audit-rules 2>/dev/null)" ] || names="$names audit-rules"
  echo "$names" > "$1/NAMES"
  # shellcheck disable=SC2086
  dnf -y download --resolve --alldeps --destdir "$1" $names || die "dnf download failed (dnf 4 needs dnf-plugins-core)"
  rpmkeys --checksig "$1"/*.rpm > "$WORK/signatures" || true
  if grep -v ': digests signatures OK$' "$WORK/signatures" >&2 || [ ! -s "$WORK/signatures" ]; then
    die "packages without a good signature (is the distribution's key imported? rpm --import /etc/pki/rpm-gpg/...)"
  fi
  createrepo_c -q "$1" || die "createrepo_c failed"
}
PKG_OS=""
if [ "$PACKAGES" -eq 1 ]; then
  PKG_OS=$(os_of); mkdir "$TOP/offline/packages"
  echo "== Packages for $PKG_OS"
  if debian_like; then apt_packages "$TOP/offline/packages"
  elif command -v dnf >/dev/null; then dnf_packages "$TOP/offline/packages"
  else die "--packages knows apt and dnf only"; fi
fi

# ---- what it is, checksums, archive
printf 'version=%s\ncommit=%s\narch=%s\npackages=%s\n' "$V" "$COMMIT" "$ARCH" "$PKG_OS" > "$TOP/offline/BUNDLE"
(cd "$TOP" && find . -type f | sort | tr '\n' '\0' | xargs -0 -n 50 sha256sum) > "$WORK/sums"
mv "$WORK/sums" "$TOP/SHA256SUMS"
# one time for every file, the commit's: the programs are not older than their sources (build.sh --check)
tar -C "$WORK" --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$CT" -I 'gzip -9n' -cf "$WORK/$NAME.tar.gz" "$NAME"
mv "$WORK/$NAME.tar.gz" "$OUT/"
echo "== $OUT/$NAME.tar.gz ($(du -h "$OUT/$NAME.tar.gz" | cut -f1), $(wc -l < "$TOP/SHA256SUMS") files)"
echo "SHA-256, to compare on the target (sha256sum $NAME.tar.gz):"
(cd "$OUT" && sha256sum "$NAME.tar.gz")
