#!/bin/sh
# package-splunk.sh - build the installable package of the Splunk add-on (splunk/TA-auditd-modular) and check it first.
#
# Usage: sh scripts/package-splunk.sh                 check the add-on, then write dist/TA-auditd-modular-<version>.tgz
#        sh scripts/package-splunk.sh --out DIR       write the package to DIR
#        sh scripts/package-splunk.sh --no-check      skip tests/splunk/check.py (the version check still runs)
# The version is [launcher] version in default/app.conf; raise it whenever the add-on changes (Splunk compares it on
# upgrade). The check runs tests/splunk/check.py on this host's enricher log when there is one, else on the files
# only. The package holds the add-on folder and LICENSE, never local/ or local.meta, with the README links to the
# repository's docs turned into GitHub links. Changes nothing outside the output folder.
set -eu

REPO=$(cd "$(dirname "$0")/.." && pwd)
APP=TA-auditd-modular
SRC="$REPO/splunk/$APP"
URL=https://github.com/Mohammad-Mirasadollahi/auditd_modular/blob/main
OUT="$REPO/dist"
CHECK=1

while [ $# -gt 0 ]; do
  case "$1" in
    --out) [ $# -ge 2 ] && [ -n "$2" ] || { echo "package-splunk.sh: --out needs a folder" >&2; exit 2; }
           OUT=$2; shift 2 ;;
    --no-check) CHECK=0; shift ;;
    -h|--help) sed -n '2,11p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "package-splunk.sh: unknown option: $1 (see --help)" >&2; exit 2 ;;
  esac
done

[ -f "$SRC/default/app.conf" ] || { echo "package-splunk.sh: $SRC/default/app.conf not found" >&2; exit 1; }

# [launcher] version and [id] version must be the same X.Y.Z
confval() {  # confval <stanza> <key>
  sed -n "/^\[$1\]/,/^\[/{s/^$2[[:space:]]*=[[:space:]]*//p;}" "$SRC/default/app.conf" | head -n 1 | tr -d '\r '
}
V=$(confval launcher version); VID=$(confval id version)
echo "$V" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$' || { echo "package-splunk.sh: [launcher] version '$V' is not X.Y.Z" >&2; exit 1; }
[ "$V" = "$VID" ] || { echo "package-splunk.sh: [launcher] version $V differs from [id] version $VID" >&2; exit 1; }

if [ "$CHECK" -eq 1 ]; then
  command -v python3 >/dev/null || { echo "package-splunk.sh: python3 not found (or use --no-check)" >&2; exit 1; }
  echo "== tests/splunk/check.py"
  python3 -I "$REPO/tests/splunk/check.py" || { echo "package-splunk.sh: the check failed; no package written" >&2; exit 1; }
fi

T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
mkdir "$T/$APP"
# the tracked layout only: no local/, local.meta, editor or Python leftovers
(cd "$SRC" && find . -type f ! -path './local/*' ! -name local.meta ! -name '*.pyc' ! -path '*/__pycache__/*' \
   ! -name '.*' ! -name '*~' -print) | while IFS= read -r f; do
  mkdir -p "$T/$APP/$(dirname "$f")"; cp "$SRC/$f" "$T/$APP/$f"
done
cp "$REPO/LICENSE" "$T/$APP/LICENSE"
# ../../docs/x.md is outside the package: link to the repository instead
sed "s#](\.\./\.\./#]($URL/#g" "$SRC/README.md" > "$T/$APP/README.md"
if grep -q '](\.\./' "$T/$APP/README.md"; then echo "package-splunk.sh: README.md has a relative link out of the add-on" >&2; exit 1; fi
find "$T/$APP" -type d -exec chmod 755 {} +
find "$T/$APP" -type f -exec chmod 644 {} +

mkdir -p "$OUT"
PKG="$OUT/$APP-$V.tgz"
# same files, same package: fixed owner, order and time (the last commit of the add-on, when git knows it)
MT=$(git -C "$REPO" log -1 --format=%ct -- splunk 2>/dev/null || true); [ -n "$MT" ] || MT=$(date +%s)
if tar --version 2>/dev/null | grep -q 'GNU tar'; then
  tar -C "$T" --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$MT" -cf - "$APP" | gzip -9n > "$PKG"
else
  tar -C "$T" -cf - "$APP" | gzip -9n > "$PKG"
fi
echo "== $PKG"
tar -tzf "$PKG" | sed 's/^/  /'
if command -v sha256sum >/dev/null; then (cd "$OUT" && sha256sum "$APP-$V.tgz"); fi
