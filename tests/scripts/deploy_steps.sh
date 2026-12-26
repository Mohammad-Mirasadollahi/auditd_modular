#!/bin/sh
# deploy_steps.sh - deploy.sh --containers, --tetragon and --kube-audit with --apply, on a made-up host: a copy of the scripts in which every path of the
# host is one below the test's own directory, with a systemctl, a uname and a tetra of its own. check.sh runs it as the user nobody, so that a path that
# the copy forgot cannot change the real host.
#
# Usage: sh tests/scripts/deploy_steps.sh REPOSITORY DIRECTORY   (an empty directory, which stays)
# Prints PASS and FAIL lines. Exit 1 on any failure.
set -u
REPO=$1; W=$2; FAIL=0
[ "$(id -u)" -ne 0 ] || { echo "deploy_steps.sh: not as root (check.sh runs it as nobody)" >&2; exit 2; }
H=$W/host; S=$W/repo; CALLS=$W/calls; OUT=$W/out
mkdir -p "$H" "$S/auditd" "$S/rust/target/release" "$W/bin" "$W/active"
cp -R "$REPO/scripts" "$REPO/containers" "$S/"; cp -R "$REPO/auditd/systemd" "$S/auditd/"
cd "$W" || exit 1

res() { if [ "$1" -eq 0 ]; then echo "PASS  $2"; else echo "FAIL  $2"; FAIL=1; fi; }
# ---- the copy: paths of the host, no other steps, and no root
sed -i -E "s#(^|[^A-Za-z0-9_./}*-])/(etc|usr|lib|run|var|sys|proc|root)/#\\1$H/\\2/#g" "$S/scripts/deploy.sh" "$S"/scripts/deploy/*.sh
sed -i 's|^\. "$REPO/scripts/deploy/rules.sh"$|run mkdir -p "$BACKUP"|' "$S/scripts/deploy.sh"   # of that step only this line
sed -i -E '/deploy\/(filters|watch|config|rules|laurel|record|services|kernel|laurel_log|network|ima|tty|decoy|load)\.sh"$/d; /^record_deploy$/d; /id -u/d; /^command -v auditctl/d' "$S/scripts/deploy.sh"
sed -i 's/^STAMP=.*/STAMP=$(date +%Y%m%d-%H%M%S-%N)/' "$S/scripts/deploy/common.sh"   # a run is shorter than a second here: a backup folder for each
echo 'exit 0' > "$S/scripts/build.sh"
[ "$(grep -c '^\. "\$REPO/scripts/deploy/' "$S/scripts/deploy.sh")" -eq 5 ]; res $? "the copy has five steps: checks, common, tetragon, kube, containers"
cat > "$W/bin/systemctl" <<EOF
#!/bin/sh
echo "systemctl \$*" >> "$CALLS"
for last; do :; done
case "\$1" in
  is-active) [ -e "$W/active/\$last" ] ;;
  restart) [ ! -e "$W/broken" ] || exit 1; : > "$W/active/\$last" ;;
  disable) rm -f "$W/active/\$last" ;;
esac
EOF
cat > "$W/bin/uname" <<EOF
#!/bin/sh
case "\$1" in -m) cat "$W/machine" ;; *) cat "$W/kernel" ;; esac
EOF
cat > "$W/tetra" <<EOF
#!/bin/sh
echo "tetra \$*" >> "$CALLS"
case "\$*" in *list) printf 'ID   NAME                    STATE\n1    auditd-modular-users    enabled\n2    somebody-else           enabled\n3    auditd-modular-cut      error\n' ;; esac
EOF
chmod 755 "$W/bin/systemctl" "$W/bin/uname" "$W/tetra"
echo x86_64 > "$W/machine"
# kernel <version> [btf|none] [probes|none]: whether it describes its data, and what the first line of tracefs says that it can do
kernel() {
  echo "$1" > "$W/kernel"; rm -f "$H/sys/kernel/btf/vmlinux"; mkdir -p "$H/sys/kernel/btf" "$H/sys/kernel/tracing"
  if [ "${2:-btf}" = btf ]; then : > "$H/sys/kernel/btf/vmlinux"; fi
  { echo '	Format: p[:[<group>/][<event>]] <place> [<args>]'
    if [ "${3:-probes}" = probes ]; then echo '	           <argname>[->field[->field|.field...]],'; fi; } > "$H/sys/kernel/tracing/README"
}

# deploy <status> <options...>: the output in $OUT, the commands of the stand-ins in $CALLS
deploy() {
  want=$1; shift; : > "$CALLS"
  PATH="$W/bin:$PATH" sh "$S/scripts/deploy.sh" --rules none "$@" --apply > "$OUT" 2>&1; rc=$?
  [ "$rc" -eq "$want" ]; r=$?; res $r "deploy.sh $* (status $rc, want $want)"
  [ $r -eq 0 ] || sed 's/^/      /' "$OUT" | tail -n 8
}
says() { grep -qF -- "$1" "$OUT"; res $? "  it says: $1"; }
quiet() { ! grep -qF -- "$1" "$OUT"; res $? "  it does not say: $1"; }
called() { grep -qxF -- "$1" "$CALLS"; res $? "  it calls: $1"; }
not_called() { ! grep -qF -- "$1" "$CALLS"; res $? "  it does not call: $1"; }
mode() { [ "$(stat -c %a "$H$1" 2>/dev/null)" = "$2" ]; res $? "  $1 has mode $2"; }
gone() { for g; do [ ! -e "$H$g" ]; res $? "  $g is gone"; done; }
there() { for g; do [ -e "$H$g" ]; res $? "  $g is there"; done; }
kept() { [ -n "$(find "$H/root/auditd-modular-backup" -path "*$1" 2>/dev/null)" ]; res $? "  the backup has $1"; }
snapshot() { (cd "$H" && find . -type f -exec sha256sum {} + | sort -k2); }
unchanged() { [ "$(snapshot)" = "$before" ]; res $? "  nothing is changed"; }

CW=/usr/local/sbin/auditd-modular-contwatch; CU=/etc/systemd/system/auditd-modular-contwatch.service; CC=/etc/auditd-modular/contwatch.conf
TB=/usr/local/sbin/auditd-modular-tetragon; TU=/etc/systemd/system/auditd-modular-tetragon.service; TD=/usr/local/lib/auditd-modular-tetragon
mkdir -p "$H/etc/systemd/system" "$H/usr/local/sbin" "$H/usr/local/lib" "$H/usr/local/bin" "$H/run/tetragon" "$H/var/tmp" "$H/var/lib" "$H/root" "$H/sys/fs/bpf"

echo "-- the container watcher"
kernel 7.0.0-48-generic
echo one > "$S/rust/target/release/auditd-modular-contwatch"; chmod 755 "$S/rust/target/release/auditd-modular-contwatch"
deploy 0 --containers; mode $CW 755; mode $CU 644; called "systemctl enable auditd-modular-contwatch.service"; called "systemctl restart auditd-modular-contwatch.service"; quiet "not seen"
deploy 0 --containers; says "unchanged: $H$CW"
kernel 5.15.0-100-generic; deploy 0 --containers; says "--tetragon FILE"
kernel 5.15.0-100-generic none; deploy 0 --containers; says "cannot be seen with this kernel"
# a kernel that is new enough and was built without such probes: it tells that itself
kernel 6.12.0-arm64 btf none; deploy 0 --containers; says "(Linux 6.6 with BTF)"; says "--tetragon FILE"
rm "$H/sys/kernel/tracing/README"; deploy 0 --containers; quiet "not seen"
echo two > "$S/rust/target/release/auditd-modular-contwatch"
kernel 6.6.0; deploy 0 --all; says "install: $H$CW"; kept /auditd-modular-contwatch

echo "-- Tetragon"
# an archive like that of the release, and its sum in the copy of the scripts
a=$W/tetragon-v1.8.0-amd64; mkdir -p "$a/usr/local/bin" "$a/usr/local/lib/tetragon/bpf"
echo tetragon > "$a/usr/local/bin/tetragon"; echo tetra > "$a/usr/local/bin/tetra"; echo bpf > "$a/usr/local/lib/tetragon/bpf/bpf_generic_kprobe.o"
tar -czf "$W/release.tar.gz" -C "$W" tetragon-v1.8.0-amd64
echo other > "$W/other.tar.gz"
sum=$(sha256sum < "$W/release.tar.gz" | cut -d' ' -f1)
sed -i -E "/x86_64\\|amd64/s/tg_sum=[0-9a-f]{64}/tg_sum=$sum/" "$S/scripts/deploy/tetragon_release.sh"
grep -q "$sum" "$S/scripts/deploy/tetragon_release.sh"; res $? "the copy knows the made-up archive"
before=$(snapshot)
kernel 5.15.0 none; deploy 2 --tetragon "$W/release.tar.gz"; says "with BTF"
kernel 4.4.0; deploy 2 --tetragon "$W/release.tar.gz"; says "Linux 4.18 or later"
kernel 5.15.0; before=$(snapshot); deploy 2 --containers --tetragon "$W/other.tar.gz"; says "its SHA-256 is not"; unchanged
deploy 2 --tetragon "$W/none.tar.gz"; says "releases/download/v1.8.0/tetragon-v1.8.0-amd64.tar.gz"; unchanged
echo riscv64 > "$W/machine"; deploy 2 --tetragon "$W/release.tar.gz"; says "no Tetragon for riscv64"; echo x86_64 > "$W/machine"
mkdir "$H/etc/auditd-modular"; printf '# mine\nTETRAGON_LOG=/x\n' > "$H$CC"
deploy 0 --tetragon "$W/release.tar.gz"
mode $TB 755; mode $TU 644; there $TD/bpf/bpf_generic_kprobe.o $TD/policies/open.yaml; called "systemctl restart auditd-modular-tetragon.service"
[ "$(cat "$H$TD/conf.d/bpf-dir")" = auditd-modular-tetragon ]; res $? "  its directory in the BPF file system has a name of its own"
[ "$(cat "$H$CC")" = "$(printf '# mine\nTETRAGON_LOG=/x\nSENSOR=tetragon')" ]; res $? "  contwatch.conf: SENSOR=tetragon is added, the rest is kept"
[ -z "$(ls -A "$H/var/tmp")" ]; res $? "  nothing is left in /var/tmp"
grep -q "^v1.8.0 $sum$" "$H$TD/version"; res $? "  the version is noted"
echo "option of an earlier version" > "$H$TD/conf.d/old-option"
deploy 0 --tetragon installed-already; says "unchanged: Tetragon v1.8.0"; gone $TD/conf.d/old-option; kept $TD/conf.d/old-option; called "systemctl restart auditd-modular-tetragon.service"
deploy 0 --tetragon installed-already; not_called "systemctl restart auditd-modular-tetragon.service"
rm "$W/active/auditd-modular-tetragon.service"; : > "$W/broken"
deploy 1 --tetragon installed-already --kube-audit; says "Tetragon did not start"; says "no Kubernetes on this host"; says "ERROR: all the rest is installed, but Tetragon is not running"
rm "$W/broken"
mkdir -p "$H/sys/fs/bpf/auditd-modular-tetragon/maps" "$H/sys/fs/bpf/auditd-modular-tetragon_old" "$H/sys/fs/bpf/tetragon"
deploy 0 --tetragon off
gone $TB /usr/local/sbin/auditd-modular-tetra $TU $TD /sys/fs/bpf/auditd-modular-tetragon /sys/fs/bpf/auditd-modular-tetragon_old; there /sys/fs/bpf/tetragon
kept $TB; kept $TD/bpf/bpf_generic_kprobe.o; called "systemctl disable --now auditd-modular-tetragon.service"
grep -qx "SENSOR=auto" "$H$CC"; res $? "  contwatch.conf: SENSOR=auto"
# (that directory is of somebody else's)
deploy 0 --tetragon "$W/none.tar.gz"; says "there is a Tetragon already ($H/sys/fs/bpf/tetragon)"; gone $TB $TU
rmdir "$H/sys/fs/bpf/tetragon"
kernel 6.8.0; deploy 0 --tetragon "$W/release.tar.gz"; says "it does not use Tetragon"; grep -qx "SENSOR=auto" "$H$CC"; res $? "  contwatch.conf stays"
kernel 6.8.0 btf none; deploy 0 --tetragon installed-already; quiet "it does not use Tetragon"; grep -qx "SENSOR=tetragon" "$H$CC"; res $? "  contwatch.conf: SENSOR=tetragon, for this kernel has no such probes"

echo "-- a run that was broken off, and all of it off"
mkdir -p "$H/var/lib/auditd-modular-contwatch" "$H/etc/audit/rules.d"
deploy 0 --no-containers
gone $CW $CU $CC $TB $TU $TD /var/lib/auditd-modular-contwatch; kept /contwatch-state; kept /contwatch.conf; called "systemctl disable --now auditd-modular-contwatch.service"
deploy 0 --no-containers; says "not installed"; not_called disable
echo left > "$H$CW"; deploy 0 --no-containers; gone $CW; not_called disable
rmdir "$H/etc/auditd-modular"; kernel 5.15.0; deploy 0 --tetragon "$W/release.tar.gz"; says "nothing reads Tetragon's log"
[ "$(cat "$H$CC")" = SENSOR=tetragon ]; res $? "  contwatch.conf is made when it is not there"
deploy 0 --no-containers; gone $CC $TB $TU $TD

echo "-- a Tetragon of somebody else"
cp "$W/tetra" "$W/bin/tetra"; echo theirs > "$H/usr/local/bin/tetragon"
python3 -I -c 'import socket, sys; socket.socket(socket.AF_UNIX).bind(sys.argv[1])' run.sock && mv run.sock "$H/run/tetragon/tetragon.sock"
kernel 5.15.0; deploy 0 --tetragon "$W/none.tar.gz"; says "there is a Tetragon already ($H/usr/local/bin/tetragon)"; gone $TB $TU; not_called "tracingpolicy add"
export TETRAGON_POLICIES=yes
deploy 0 --tetragon "$W/none.tar.gz"
called "tetra --server-address unix://$H/run/tetragon/tetragon.sock tracingpolicy delete auditd-modular-users"; not_called "delete somebody-else"
[ "$(grep -c "tracingpolicy add" "$CALLS")" -eq "$(find "$S/containers/tetragon/policies" -name '*.yaml' | wc -l)" ]; res $? "  it loads all of our policies"
unset TETRAGON_POLICIES
deploy 0 --no-containers; says "tetra tracingpolicy delete auditd-modular-cut"; not_called "tracingpolicy delete"
rm "$W/bin/tetra" "$H/usr/local/bin/tetragon" "$H/run/tetragon/tetragon.sock"

echo "-- the audit log of Kubernetes"
KP=/etc/rancher/k3s/auditd-modular-audit-policy.yaml; KD=/etc/rancher/k3s/config.yaml.d/zz-auditd-modular.yaml
mkdir -p "$H/var/lib/rancher/k3s/server/tls" "$H/etc/rancher/k3s"; : > "$H/var/lib/rancher/k3s/server/tls/server-ca.key"
printf '[Service]\nExecStart=%s/usr/local/bin/k3s \\\n    server \\\n\n' "$H" > "$H/etc/systemd/system/k3s-main.service"
printf 'token: secret-of-the-cluster\nkube-apiserver-arg:\n  - audit-log-path=/x\n' > "$H/etc/rancher/k3s/config.yaml"
before=$(snapshot); deploy 0 --kube-audit; says "audit settings of its own"; quiet secret-of-the-cluster; unchanged
printf 'token: secret-of-the-cluster\n' > "$H/etc/rancher/k3s/config.yaml"
echo "K3S_CONFIG_FILE=/opt/k3s.yaml" > "$H/etc/systemd/system/k3s-main.service.env"
before=$(snapshot); deploy 0 --kube-audit; says "config file of another name"; unchanged; rm "$H/etc/systemd/system/k3s-main.service.env"
deploy 0 --kube-audit; mode $KP 600; mode $KD 644; says "systemctl restart k3s-main"; not_called "restart k3s"; says "nothing reads this log"
# the rules for who deletes the log need its directory, which the API server makes
says "--rules none --host-rules --apply"; gone /var/lib/rancher/k3s/server/logs
mkdir -p "$H/var/lib/rancher/k3s/server/logs"; deploy 0 --kube-audit; quiet "--host-rules --apply"
[ "$(sed -n 's/.*audit-policy-file=\(.*\)"/\1/p' "$H$KD")" = "$H$KP" ]; res $? "  the drop-in names the policy"
deploy 0 --kube-audit --containers; says "unchanged: $H$KD"; quiet "nothing reads this log"
echo changed >> "$H$KP"; deploy 0 --all; says "of another version"; quiet "Audit log of the API server"
deploy 0 --kube-audit; says "install: $H$KP"; kept "/k3s-auditd-modular-audit-policy.yaml"
deploy 0 --no-containers; gone $KD $CW; there $KP; kept /k3s-zz-auditd-modular.yaml; says "systemctl restart k3s-main"
rm -r "$H/var/lib/rancher/k3s"
# RKE2 writes a policy of its own, and uses it only with a CIS profile
RD=/etc/rancher/rke2/config.yaml.d/zz-auditd-modular.yaml; M=$H/var/lib/rancher/rke2/agent/pod-manifests
mkdir -p "$M" "$H/etc/rancher/rke2"; echo "    - --secure-port=6443" > "$M/kube-apiserver.yaml"
printf 'rules:\n- level: Metadata\n' > "$H/etc/rancher/rke2/audit-policy.yaml"
deploy 0 --kube-audit; there $RD; says "systemctl restart rke2-server"; says "--rules none --host-rules --apply"; rm "$H$RD"
echo "    - --audit-policy-file=$H/etc/rancher/rke2/audit-policy.yaml" >> "$M/kube-apiserver.yaml"
deploy 0 --kube-audit; gone $RD; says "a policy that logs something"
rm -r "$H/var/lib/rancher"
# elsewhere the policy is copied by hand: it is only said when it is an old one of ours
P=$S/containers/kubernetes/audit-policy.yaml; mkdir -p "$H/etc/kubernetes" "$H/etc/k0s"
cp "$P" "$H/etc/k0s/auditd-modular-audit-policy.yaml"; printf 'kind: Policy\nrules:\n- level: Metadata\n' > "$H/etc/kubernetes/audit-policy.yaml"
deploy 0 --all; quiet "another version of our audit policy"
{ cat "$P"; echo "# old"; } > "$H/etc/kubernetes/audit-policy.yaml"; before=$(cat "$H/etc/kubernetes/audit-policy.yaml")
deploy 0 --all; says "cp $P $H/etc/kubernetes/audit-policy.yaml"; says "kube-apiserver.yaml out of that directory"; quiet "/etc/k0s/"; quiet "restart k0scontroller"; quiet "microk8s stop"; [ "$(cat "$H/etc/kubernetes/audit-policy.yaml")" = "$before" ]; res $? "  and it is not changed"
cat "$H/etc/kubernetes/audit-policy.yaml" > "$H/etc/k0s/auditd-modular-audit-policy.yaml"; deploy 0 --all; says "cp $P $H/etc/k0s/auditd-modular-audit-policy.yaml"; says "then: systemctl restart k0scontroller"
deploy 0 --kube-audit; says "another version of our audit policy"; deploy 0 --containers; quiet "another version of our audit policy"
# ---- loading the rules (load.sh, and load_rules of watch.sh): the old skip file can name directories that are gone, and then only the second load is right
printf '#!/bin/sh\nrc=$(head -n 1 "%s"); sed -i 1d "%s"; exit "$rc"\n' "$W/loads" "$W/loads" > "$W/bin/augenrules"
printf '#!/bin/sh\ncase "$1" in --apply) cat "%s"; [ -s "%s" ] ;; esac\n' "$W/skip" "$W/skip" > "$S/scripts/gen-skip-rules.sh"
for f in auditctl pkill sleep; do printf '#!/bin/sh\n' > "$W/bin/$f"; done
chmod 755 "$W/bin/augenrules" "$W/bin/auditctl" "$W/bin/pkill" "$W/bin/sleep"; mkdir -p "$H/usr/local/sbin" "$H/etc/audit/rules.d" "$W/backup"
# loads <expected status> <what the skip script says> <status of each load>...
loads() {
  want=$1; echo "$2" > "$W/skip"; [ -n "$2" ] || : > "$W/skip"; shift 2
  for how in '. "$REPO/scripts/deploy/load.sh"' load_rules; do
    printf '%s\n' "$@" > "$W/loads"
    (set -eu; PATH=$W/bin:$PATH; REPO=$S; APPLY=1; BACKUP=$W/backup; enabled=1; DO_INTEG=0; . "$S/scripts/deploy/watch.sh"; eval "$how") > "$OUT" 2>&1; rc=$?
    [ "$rc" -eq "$want" ] && [ ! -s "$W/loads" ]; res $? "loads $* (${how##*/}): status $want"
  done
}
loads 0 unchanged 0; loads 0 changed 1 0; loads 1 unchanged 1; loads 1 changed 0 1; loads 1 changed 1 1; loads 1 "" 0
exit $FAIL
