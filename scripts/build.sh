#!/bin/sh
# build.sh - build the Auditd-Modular host binaries (rust/, docs/design.md "Implementation (Rust)").
#
# Usage: sh scripts/build.sh            build rust/target/release/auditd-modular-{enrich,procwatch,dnswatch,shellwatch,enumwatch,flowwatch,collectwatch,stealthwatch,contwatch,capacity,net-filter}
#        sh scripts/build.sh --check    exit 0 if the binaries are there and newer than their sources, 1 otherwise
# Needs cargo and rustc (Debian/Ubuntu: apt install cargo). Dependencies are pinned in rust/Cargo.lock (--locked).
# Build once on a build host and copy the repository with rust/target/release to hosts without cargo:
# deploy.sh installs the binaries from there.
set -eu

REPO=$(cd "$(dirname "$0")/.." && pwd)
OUT="$REPO/rust/target/release"
BINS="auditd-modular-enrich auditd-modular-procwatch auditd-modular-dnswatch auditd-modular-shellwatch auditd-modular-enumwatch auditd-modular-flowwatch auditd-modular-collectwatch auditd-modular-stealthwatch auditd-modular-contwatch auditd-modular-capacity auditd-modular-net-filter"

STAMP="$OUT/.auditd-modular-built"  # written after a successful build (cargo leaves unchanged binaries as they are)

fresh() {
  for b in $BINS; do [ -x "$OUT/$b" ] || return 1; done
  [ -f "$STAMP" ] || return 1
  [ -z "$(find "$REPO/rust/src" "$REPO/rust/tables.json" "$REPO/rust/Cargo.toml" "$REPO/rust/Cargo.lock" \
           -newer "$STAMP" -print -quit 2>/dev/null)" ]
}

if [ "${1:-}" = "--check" ]; then fresh; exit $?; fi
command -v cargo >/dev/null || { echo "build.sh: cargo not found (apt install cargo)" >&2; exit 1; }
cd "$REPO/rust"
cargo build --release --locked
touch "$STAMP"
for b in $BINS; do ls -l "$OUT/$b"; done
