# shellcheck shell=sh
# The version command (auditd-modular-version) and the record of what was deployed, read by it.
# Part of scripts/deploy.sh, sourced by it: uses and sets its variables; not run on its own.
# Installed on every deploy, before the integrity baseline (load.sh), which covers it.
echo "== Version command (auditd-modular-version)"
dst=/usr/local/sbin/auditd-modular-version
if [ -f "$dst" ] && cmp -s "$REPO/scripts/version.sh" "$dst"; then
  echo "unchanged: $dst"
else
  echo "install: $dst"
  [ -f "$dst" ] && run cp -p "$dst" "$BACKUP/"
  run install -m 0755 "$REPO/scripts/version.sh" "$dst"
fi

# Called at the end of deploy.sh, after the rules loaded: /var/lib/auditd-modular/deployed says which version,
# commit and options were deployed, from where and when.
record_deploy() {
  [ "$APPLY" -eq 1 ] || { echo "DRY-RUN: record the deployed version in /var/lib/auditd-modular/deployed"; return 0; }
  v=$(sed -n 's/^version = "\(.*\)"$/\1/p' "$REPO/rust/Cargo.toml" | head -n 1)
  c=""
  if [ -d "$REPO/.git" ] && command -v git >/dev/null; then c=$(git -C "$REPO" describe --tags --always --dirty 2>/dev/null || true); fi
  install -d -m 0700 /var/lib/auditd-modular
  printf 'version=%s\ncommit=%s\ndate=%s\nrepo=%s\noptions=%s\n' "$v" "$c" "$(date '+%Y-%m-%d %H:%M:%S %Z')" "$REPO" \
    "$DEPLOY_ARGS" > /var/lib/auditd-modular/deployed
  echo "== Deployed: Auditd-Modular $v${c:+ (git $c)}; versions of every part: auditd-modular-version"
}
