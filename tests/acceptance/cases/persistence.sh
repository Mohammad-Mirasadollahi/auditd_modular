# shellcheck shell=sh
# Tests 21-28: module 30, a dot-file created and removed in each watched directory.
# Sourced by tests/acceptance/run.sh (uses its helpers and counters); not run on its own.
# ---- Module 30. Create and immediately remove a dot-file in each watched directory.
# Dot-files without the consumer's suffix are ignored by systemd, cron, ld.so, sshd (Include *.conf),
# PAM and profile.d (*.sh), so nothing is ever loaded. /etc/rc.local and /etc/ld.so.preload are NOT
# touched (creating them could change boot or every process); their watches are covered by the same rule type.
touch_rm() { f="$1/.$TAG-$2"; touch "$f"; rm -f "$f"; }
# tags that are not prefixes of each other: "t21" would also match the line of "t21u"
t21() { touch_rm /etc/systemd/system t21s; touch_rm /usr/lib/systemd/system t21u
        check 21 DET-015 tactic_persistence_systemd "$TAG-t21s"; check 21 DET-015 tactic_persistence_systemd "$TAG-t21u"; }
t22() { touch_rm /etc/cron.d t22; check 22 DET-016 tactic_persistence_cron "$TAG-t22"; }
t23() { touch_rm /etc/ld.so.conf.d t23; check 23 DET-017 tactic_persistence_ldpreload "$TAG-t23"; }
t24() { touch_rm /etc/ssh/sshd_config.d t24; check 24 DET-018 tactic_persistence_ssh "$TAG-t24"; }
t25() { touch_rm /etc/pam.d t25; check 25 DET-019 tactic_persistence_pam "$TAG-t25"; }
# No-op chmod (same mode) = attribute change on /etc/passwd without changing it; tagged copy of chmod
t26() { pysys "$TAG-t26" "os.chmod('/etc/passwd', os.stat('/etc/passwd').st_mode & 0o7777)"
        check 26 DET-020 tactic_persistence_account "$TAG-t26"; }
t27() { touch_rm /etc/profile.d t27; check 27 DET-021 tactic_persistence_shell "$TAG-t27"; }
# Package manager label: Laurel label-exe sets SYSCALL.LABELS "software_mgmt" on dpkg's exec event
t28() { dpkg --version >/dev/null
        pf=$(mktemp); echo '"exe":"/usr/bin/dpkg"' > "$pf"
        new_lines | grep -F -f "$pf" | grep -vF '"comm":"grep"' | grep -q '"LABELS":\[[^]]*"software_mgmt"' \
          && { echo "PASS  #28 dpkg exec labeled software_mgmt"; PASS=$((PASS + 1)); } \
          || { echo "FAIL  #28 software_mgmt label not seen on dpkg"; FAIL=$((FAIL + 1)); }
        rm -f "$pf"; }
