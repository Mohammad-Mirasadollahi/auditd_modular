# shellcheck shell=sh
# TTY auditing (--tty-audit USERS|off; EventID 134, docs/event-ids.md "Terminal input"): pam_tty_audit for the
# interactive sessions of USERS, so the kernel records what they type, and the shell watcher
# (auditd-modular-shellwatch, installed by services.sh), which reports each line of their bash at once (the kernel writes a
# shell's input only when it exits or 4 096 bytes are typed). Off by default and not part of --all: it
# records every key typed in those sessions (secrets typed on a command line included; input with echo off, such
# as password prompts, is not recorded). Part of scripts/deploy.sh, sourced by it: uses and sets its variables.
#
# Debian and Ubuntu: a pam-auth-update profile (pam-auth-update(8): profiles in /usr/share/pam-configs, --enable,
# --remove), so the line survives pam-auth-update runs of other packages. "optional": a kernel without audit (or a
# container without CAP_AUDIT_CONTROL) must never stop a login. "open_only": the flag is set at session start and not
# restored at its end (pam_tty_audit(8): needed for services that do not fork, such as sudo), so a logout writes no
# CONFIG_CHANGE op=tty_set new-enabled=0, the record of someone turning it off (DET-078).
# Other systems: the line to add is printed, nothing is changed.
TTY_PROFILE=/usr/share/pam-configs/auditd-modular-tty
SW_CONF=/etc/auditd-modular/shellwatch.conf
if [ -n "$TTY_USERS" ]; then
  echo "== TTY auditing (pam_tty_audit)"
  if [ "$TTY_USERS" = off ]; then
    # the watcher stays for the changes of the shell history (EventID 155), without the text of any line
    if [ -f "$SW_CONF" ] && [ "$(cat "$SW_CONF")" != "USERS=" ]; then
      echo "change: $SW_CONF (USERS=): the shell watcher records no typed lines; it still reports changes of the history"
      run mkdir -p "$BACKUP"; run cp -p "$SW_CONF" "$BACKUP/"
      if [ "$APPLY" -eq 1 ]; then echo "USERS=" > "$SW_CONF"; fi
      run systemctl try-restart auditd-modular-shellwatch.service
    fi
    if [ -f "$TTY_PROFILE" ]; then
      echo "remove: $TTY_PROFILE (new sessions are not recorded; running ones keep it until they end)"
      run env DEBIAN_FRONTEND=noninteractive pam-auth-update --package --remove auditd-modular-tty
      run mkdir -p "$BACKUP"; run mv "$TTY_PROFILE" "$BACKUP/"
    else
      echo "unchanged: TTY auditing is not installed"
    fi
  elif ! command -v pam-auth-update >/dev/null; then
    echo "WARNING: no pam-auth-update (not Debian/Ubuntu): PAM not changed. Add this line to the session part of the"
    echo "         PAM stack of interactive logins (for example /etc/pam.d/system-auth and password-auth):"
    echo "         session optional pam_tty_audit.so enable=$TTY_USERS open_only"
  else
    tmp=$(mktemp)
    cat > "$tmp" <<EOF
Name: Auditd-Modular: record terminal input of $TTY_USERS (pam_tty_audit; deploy.sh --tty-audit)
Default: yes
Priority: 0
Session-Type: Additional
Session-Interactive-Only: yes
Session:
	optional	pam_tty_audit.so enable=$TTY_USERS open_only
EOF
    if [ -f "$TTY_PROFILE" ] && cmp -s "$tmp" "$TTY_PROFILE"; then
      echo "unchanged: $TTY_PROFILE (users: $TTY_USERS)"
    else
      echo "install: $TTY_PROFILE (users: $TTY_USERS); from the next login of those users, what they type is recorded"
      if [ -f "$TTY_PROFILE" ]; then run mkdir -p "$BACKUP"; run cp -p "$TTY_PROFILE" "$BACKUP/"; fi
      run install -m 0644 "$tmp" "$TTY_PROFILE"
      run env DEBIAN_FRONTEND=noninteractive pam-auth-update --package --enable auditd-modular-tty
    fi
    rm -f "$tmp"
  fi
fi
