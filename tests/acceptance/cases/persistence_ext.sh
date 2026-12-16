# shellcheck shell=sh
# Tests 36-42: modules 31/32, extended persistence.
# Sourced by tests/acceptance/run.sh (uses its helpers and counters); not run on its own.
# ---- Modules 31/32 (extended persistence). Dot-files are ignored by every consumer below: systemd and
# run-parts skip hidden files; udev reads *.rules, modprobe.d *.conf, polkit *.rules, D-Bus *.conf,
# grub.d only executable files; PAM loads modules by name; Python reads *.pth. Each file is empty and removed at once.
tt() { touch_rm "$1" "$2"; check "$3" "$4" "$5" "$TAG-$2"; }  # tt <dir> <tag-suffix> <test> <det> <key>
t36() { tt /etc/systemd/user t36a 36 DET-033 tactic_persistence_systemd
        tt /run/systemd/system t36b 36 DET-033 tactic_persistence_systemd
        tt /etc/systemd/system-generators t36c 36 DET-034 tactic_persistence_generator
        tt /usr/lib/systemd/system-generators t36d 36 DET-034 tactic_persistence_generator; }
t37() { tt /etc/init.d t37a 37 DET-035 tactic_persistence_init
        tt /etc/rc2.d t37b 37 DET-035 tactic_persistence_init
        tt /etc/update-motd.d t37c 37 DET-037 tactic_persistence_motd
        tt /etc/udev/rules.d t37d 37 DET-038 tactic_persistence_udev
        tt /etc/modprobe.d t37e 37 DET-042 tactic_persistence_kmod_conf; }
t38() { tt /etc/skel t38a 38 DET-043 tactic_persistence_shell
        tt /etc/grub.d t38b 38 DET-050 tactic_persistence_boot
        tt /etc/initramfs-tools t38c 38 DET-050 tactic_persistence_boot; }
# New file in /usr/local/bin (DET-051); xattr on our own temp file (DET-052, same syscall setcap uses)
t39() { tt /usr/local/bin t39a 39 DET-051 tactic_persistence_binary
        f="/tmp/$TAG-t39b"; : > "$f"; pysys "$TAG-t39b" "os.setxattr('$f', 'user.acc', b'1')"; rm -f "$f"
        check 39 DET-052 tactic_persistence_capability "$TAG-t39b"; }
# Host-generated rules (32): run only after scripts/gen-host-rules.sh --apply and a load/reboot
t40() { tt /etc/apt/apt.conf.d t40a 40 DET-040 tactic_persistence_pkg_hook
        tt /usr/lib/x86_64-linux-gnu/security t40b 40 DET-045 tactic_persistence_pam
        tt /etc/polkit-1/rules.d t40c 40 DET-047 tactic_persistence_polkit
        tt /etc/dbus-1/system.d t40d 40 DET-048 tactic_persistence_dbus
        tt /etc/networkd-dispatcher t40e 40 DET-049 tactic_persistence_netdispatch; }
t41() { p=$(python3 -I -c 'import site; print(site.getsitepackages()[0])'); [ -d "$p" ] || p=/usr/lib/python3/dist-packages
        tt "$p" t41a 41 DET-046 tactic_persistence_python
        tt /etc/xdg/autostart t41b 41 DET-039 tactic_persistence_autostart; }
# Per-user files of the first login user that has a ~/.ssh without authorized_keys2 (never touches existing files)
t42() { u=$(awk -F: '$3>=1000 && $3<65534 && $7 !~ /(nologin|false)$/ {print $6}' /etc/passwd |
          while read -r h; do [ -d "$h/.ssh" ] && [ ! -e "$h/.ssh/authorized_keys2" ] && { echo "$h"; break; }; done)
        if [ -z "$u" ]; then echo "SKIP  #42 no suitable user home"; return; fi
        f="$u/.ssh/authorized_keys2"; sh -c ": > $f; : $TAG-t42"; rm -f "$f"
        check 42 DET-044 tactic_persistence_ssh "authorized_keys2"; }
