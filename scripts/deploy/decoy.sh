# shellcheck shell=sh
# Decoy files (--decoy PATHS|off; DET-127): any open of one is recorded, by whatever program.
# Part of scripts/deploy.sh, sourced by it: uses and sets its variables; not run on its own.
# Sources: T1083 https://attack.mitre.org/techniques/T1083/, T1552.001 https://attack.mitre.org/techniques/T1552/001/ (what the
# reader looks for), audit.rules(7)
# https://man7.org/linux/man-pages/man7/audit.rules.7.html (path).
# A rule on the open system calls without perm=: also an open for writing, and no event for `ls -l`.
DECOYF=/etc/audit/rules.d/33-decoy.rules
DECOYL=/etc/auditd-modular/decoys   # the files made here, one a line; mode 0600: a reader of it knows the decoys
decoy_text() {  # credentials that open nothing: random, for a host name that cannot exist (RFC 2606)
  r=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
  printf '# backup job, do not delete\nhost=db01.internal.invalid\nport=5432\nuser=backup\npassword=%s\n' "$r"
}
if [ "$DECOYS" = off ]; then
  echo "== Decoy files"
  if [ -f "$DECOYF" ]; then
    echo "remove: $DECOYF"
    run mkdir -p "$BACKUP"; run mv "$DECOYF" "$BACKUP/"
    if [ -f "$DECOYL" ]; then
      while IFS= read -r f; do
        [ -f "$f" ] || continue
        echo "remove: $f (made by --decoy)"; run mv "$f" "$BACKUP/decoy-$(basename "$f")"
      done < "$DECOYL"
      run mv "$DECOYL" "$BACKUP/"
    fi
  else echo "unchanged: no decoys"; fi
elif [ -n "$DECOYS" ]; then
  echo "== Decoy files (DET-127)"
  tmp=$(mktemp)
  {
    echo "## 33-decoy.rules — written by scripts/deploy.sh --decoy. Do not edit. Registry: DET-127 (docs/detection-registry.md)"
    echo "## https://attack.mitre.org/techniques/T1083/ https://attack.mitre.org/techniques/T1552/001/"
  } > "$tmp"
  for f in $(printf %s "$DECOYS" | tr ',' ' '); do
    d=$(dirname "$f")
    if [ ! -d "$d" ]; then echo "WARNING: $f left out: no directory $d"; continue; fi
    if [ -d "$f" ] || [ -L "$f" ]; then echo "WARNING: $f left out: a directory or a link"; continue; fi
    if [ -e "$f" ]; then echo "watch: $f (exists: not changed)"; else
      echo "make: $f (made-up credentials)"
      if [ "$APPLY" -eq 1 ]; then
        ( umask 077; decoy_text > "$f" ); chown --reference="$d" "$f"
        install -d -m 0755 /etc/auditd-modular
        ( umask 077; echo "$f" >> "$DECOYL" )
      fi
    fi
    for a in b64 b32; do echo "-a always,exit -F arch=$a -S open,openat,openat2 -F path=$f -k tactic_discovery_decoy"; done >> "$tmp"
  done
  if ! grep -q '^-a' "$tmp"; then echo "nothing to watch"
  elif [ -f "$DECOYF" ] && cmp -s "$tmp" "$DECOYF"; then echo "unchanged: $DECOYF"
  else
    echo "install: $DECOYF"
    if [ -f "$DECOYF" ]; then run mkdir -p "$BACKUP"; run cp -p "$DECOYF" "$BACKUP/"; fi
    run install -m 0640 "$tmp" "$DECOYF"
  fi
  rm -f "$tmp"
fi
