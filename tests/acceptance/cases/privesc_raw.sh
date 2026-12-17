# shellcheck shell=sh
# Tests 31-35: module 40 (credentials, sudoers, SUID, setresuid) and module 50 (raw sockets).
# Sourced by tests/acceptance/run.sh (uses its helpers and counters); not run on its own.
# ---- Module 40
# Open /etc/shadow read-only and read 0 bytes, with a tagged copy of head (nothing is printed or stored)
t31() { pysys "$TAG-t31" "os.close(os.open('/etc/shadow', os.O_RDONLY))"
        check 31 DET-025 tactic_cred_access "$TAG-t31"; }
# sudo ignores sudoers.d files whose name contains '.' (sudoers(5)), so a dot-file is never loaded
# An edit by rename (visudo, passwd, useradd replace the file so) and a delete keep the watch key: module 34 sorts
# before module 35 (DET-023), whose rename/unlink rule would otherwise take the key (found in the lab, 2026-12-15)
t32() { touch_rm /etc/sudoers.d t32; check 32 DET-026 tactic_privesc_sudo "$TAG-t32"
        f="/etc/sudoers.d/.$TAG-t32a"; touch "$f"; mv "$f" "/etc/sudoers.d/.$TAG-t32r"; rm -f "/etc/sudoers.d/.$TAG-t32r"
        check 32 DET-026 tactic_privesc_sudo "$TAG-t32r"; }
# Mode change of our own temp file via chmod, then via fchmodat2 (452); then deleted. No SUID bit: module 34 comes
# first and gives a SUID chmod its own key (tactic_privesc_suid). Tags t33a/t33b: neither is a prefix of the other.
t33() { f="/tmp/$TAG-t33a"; : > "$f"; chmod 0640 "$f"
        pysys "$TAG-t33b" "libc.syscall(452, -100, b'$f', 0o644, 0)"; rm -f "$f"
        check 33 DET-027 tactic_privesc_perm "$TAG-t33a"; check 33 DET-027 tactic_privesc_perm "$TAG-t33b"; }
# setresuid/setresgid to the current ids (root -> root): no change
t34() { pysys "$TAG-t34" "os.setresgid(0, 0, 0); os.setresuid(0, 0, 0)"; check 34 DET-028 tactic_privesc_uid "$TAG-t34"; }

# ---- Module 50. Raw sockets opened and closed immediately (nothing is received or sent).
# AF_PACKET+SOCK_RAW, and AF_INET+SOCK_RAW|SOCK_CLOEXEC (0x80000) to prove the a1&=3 bit test ignores flags.
t35() { pysys "$TAG-t35" "import socket; socket.socket(17, 3, 0).close(); socket.socket(2, 3 | 0x80000, 1).close()"
        check 35 DET-031 tactic_collection_raw_socket "$TAG-t35"
        pysys "$TAG-t35v6" "import socket; socket.socket(10, 3, 58).close()"
        check 35 DET-031 tactic_collection_raw_socket "$TAG-t35v6"; }
