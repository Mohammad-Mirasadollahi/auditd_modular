# shellcheck shell=sh
# The version command (auditd-modular-version) and the record of what was deployed, read by it.
# Part of scripts/deploy.sh, sourced by it: uses and sets its variables; not run on its own.
# Installed on every deploy, before the integrity baseline (load.sh), which covers the command.
echo "== Version command (auditd-modular-version)"
dst=/usr/local/sbin/auditd-modular-version
if [ -f "$dst" ] && cmp -s "$REPO/scripts/version.sh" "$dst"; then
  echo "unchanged: $dst"
else
  echo "install: $dst"
  [ -f "$dst" ] && run cp -p "$dst" "$BACKUP/"
  run install -m 0755 "$REPO/scripts/version.sh" "$dst"
fi

# Called before the services are (re)started: /etc/auditd-modular/deployed says which version, commit and options
# were deployed, from where and when, and the enricher writes it in the start record of the run that follows.
record_deploy() {
  [ "$APPLY" -eq 1 ] || { echo "DRY-RUN: record the deployed version in /etc/auditd-modular/deployed"; return 0; }
  v=$(sed -n 's/^version = "\(.*\)"$/\1/p' "$REPO/rust/Cargo.toml" | head -n 1)
  c=""
  if [ -d "$REPO/.git" ] && command -v git >/dev/null; then c=$(git -C "$REPO" describe --tags --always --dirty 2>/dev/null || true)
  # unpacked from an archive of offline-bundle.sh
  elif [ -f "$REPO/offline/BUNDLE" ]; then c=$(sed -n 's/^commit=\([0-9a-f]\{7\}\).*/\1/p' "$REPO/offline/BUNDLE"); fi
  # in /etc/auditd-modular, readable by all: the enricher (user _laurel) writes it in its start record
  mkdir -p /etc/auditd-modular
  umask 022
  printf 'version=%s\ncommit=%s\ndate=%s\nrepo=%s\noptions=%s\n' "$v" "$c" "$(date '+%Y-%m-%d %H:%M:%S %Z')" "$REPO" \
    "$DEPLOY_ARGS" > /etc/auditd-modular/deployed.new
  chmod 0644 /etc/auditd-modular/deployed.new && mv -f /etc/auditd-modular/deployed.new /etc/auditd-modular/deployed
  echo "== Deployed: Auditd-Modular $v${c:+ (git $c)}; versions of every part: auditd-modular-version"
}
