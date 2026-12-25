# shellcheck shell=sh
# The audit log of the API server of Kubernetes (--kube-audit; EventID 177, rust/src/bin/contwatch/kube.rs), and taken off again (--no-containers).
# Part of scripts/deploy.sh, sourced by it: uses and sets its variables; not run on its own.
# k3s and RKE2 read drop-in files: the policy and a drop-in are installed. The others are told what to write where: their files belong to kubeadm, k0s
# and snap. Nothing is restarted here, and an audit setting that is there already is never changed. Each server of a cluster has a log of its own: run
# this on each of them.
# Sources: https://docs.k3s.io/installation/configuration ("+" after a key appends; drop-in files in alphabetical order),
# https://docs.k3s.io/security/hardening-guide, https://docs.rke2.io/security/hardening_guide ("API Server audit configuration"),
# https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/, https://kubernetes.io/docs/reference/config-api/kubeadm-config.v1beta4/,
# https://docs.k0sproject.io/stable/configuration/, https://microk8s.io/docs/configuring-services
KUBE_POLICY="$REPO/containers/kubernetes/audit-policy.yaml"
KUBE_NAME=auditd-modular-audit-policy.yaml

# The audit settings in these files, as "FILE: SETTING"; not the whole line, which can hold the token of the cluster
kube_audit_of() {
  for f in "$@"; do
    [ -f "$f" ] || continue
    grep -v '^[[:space:]]*#' "$f" | grep -oE "(audit-(policy|log|webhook)[a-z-]*([\"']?[=:]|[[:space:]])|RKE2_AUDIT_POLICY_FILE=)[[:space:]]*[\"']?[^\"' ,]*" | sed "s|^|         $f: |" || true
  done
}

# The lines of these files that are no comment, each with those that go on after a "\" at its end
kube_lines() { cat "$@" 2>/dev/null | grep -v '^[[:space:]]*#' | sed -e ':a' -e '/\\$/N; s/\\\n/ /; ta'; }

# The services that run k3s as a server: k3s, or another name (INSTALL_K3S_NAME: https://docs.k3s.io/reference/env-variables)
KUBE_UNITS="/etc/systemd/system /usr/local/lib/systemd/system /usr/lib/systemd/system /lib/systemd/system"
k3s_services() {
  for d in $KUBE_UNITS; do for f in "$d"/k3s*.service; do
    if [ -f "$f" ] && kube_lines "$f" | grep -qE "^ExecStart=.*/k3s[\"']?[[:space:]]+[\"']?server([\"'[:space:]]|$)"; then f=${f##*/}; echo "${f%.service}"; fi
  done; done | sort -u
}

# Is it started with a config file of another name than the usual one ($1)? The words of a shell are cut out first: its -c is not that of k3s
kube_other_config() {
  usual=$1; shift
  kube_lines "$@" | sed -E -e 's#sh([[:space:]]+-[^[:space:]]*)*[[:space:]]+-[a-z]*c([[:space:]]|$)# #g' \
    -e "s#(_CONFIG_FILE=|(--config|-c)[\"']?([[:space:]]+|=))[\"']?$usual([\"'[:space:]]|\$)# #g" |
    grep -qE "(K3S|RKE2)_CONFIG_FILE=|(^|[[:space:]\"'])(--config|-c)([[:space:]\"'=]|$)"
}

# k3s or rke2, its services, and the text of the drop-in
kube_rancher() {
  dir=/etc/rancher/$1; dropin=$dir/config.yaml.d/zz-auditd-modular.yaml; changed=0
  name=$1; services=$2; text=$3; service=${2%% *}
  set -- "$dir/config.yaml"
  for f in "$dir"/config.yaml.d/*.yaml "$dir"/config.yaml.d/*.yml; do [ "$f" = "$dropin" ] || set -- "$@" "$f"; done
  for s in $services; do
    for d in $KUBE_UNITS; do
      set -- "$@" "$d/$s.service" "$d/$s.service.env" "$d/$s.env"
      for f in "$d/$s.service.d"/*.conf; do set -- "$@" "$f"; done
    done
    set -- "$@" "/etc/default/$s" "/etc/sysconfig/$s"
  done
  there=$(kube_audit_of "$@")
  if [ "$name" = rke2 ] && [ -f "$dir/audit-policy.yaml" ] && grep -E '^[[:space:]-]*level:' "$dir/audit-policy.yaml" | grep -qv 'None' &&
     grep -q -- "--audit-policy-file=$dir/audit-policy.yaml" /var/lib/rancher/rke2/agent/pod-manifests/kube-apiserver.yaml; then
    # RKE2 writes this file itself, with "level: None", when it has a CIS profile, and only then uses it (pkg/executor/staticpod/staticpod.go)
    there="$there
         $dir/audit-policy.yaml: a policy that logs something"
  fi
  if [ -n "$there" ]; then
    echo "WARNING: $name has audit settings of its own: nothing is changed"
    echo "$there" | sed '/^$/d'
    echo "         The watcher needs a log file (audit-log-path); one that is elsewhere than usual is given to it with KUBE_AUDIT=FILE in"
    echo "         /etc/auditd-modular/contwatch.conf. Signs are missing for what the policy does not log: compare it with $KUBE_POLICY"
    echo "         or take that file as audit-policy-file, and restart: systemctl restart $service"
    return 0
  fi
  if kube_other_config "$dir/config.yaml" "$@"; then
    echo "WARNING: $name is started with a config file of another name, and reads its drop-in files elsewhere: nothing is changed. Its drop-in directory"
    echo "         (FILE.d) needs a file zz-auditd-modular.yaml with these lines, and $KUBE_POLICY has to be copied to $dir/$KUBE_NAME:"
    printf '%s\n' "$text" | sed 's/^/           /'
    return 0
  fi
  # (not "install -d": it would change the mode of a directory that is there)
  [ -d "$dir/config.yaml.d" ] || run mkdir -p "$dir/config.yaml.d"
  # the policy first: with a drop-in that names a missing file the API server does not start
  if cmp -s "$KUBE_POLICY" "$dir/$KUBE_NAME"; then echo "unchanged: $dir/$KUBE_NAME"; else
    changed=1
    echo "install: $dir/$KUBE_NAME"
    if [ -f "$dir/$KUBE_NAME" ]; then run mkdir -p "$BACKUP"; run cp -p "$dir/$KUBE_NAME" "$BACKUP/$name-$KUBE_NAME"; fi
    run install -m 0600 "$KUBE_POLICY" "$dir/$KUBE_NAME"
  fi
  if [ -f "$dropin" ] && [ "$(cat "$dropin")" = "$text" ]; then echo "unchanged: $dropin"; else
    changed=1
    echo "install: $dropin"
    if [ -f "$dropin" ]; then run mkdir -p "$BACKUP"; run cp -p "$dropin" "$BACKUP/$name-zz-auditd-modular.yaml"; fi
    # for everybody to read: kubectl, crictl and ctr are k3s, and each call of an ordinary user reads the drop-in files too; k3s v1.28.15, v1.30.4 and
    # v1.31.0 to v1.31.2 end with an error at one that they cannot read (pkg/configfilearg/defaultparser.go)
    if [ "$APPLY" -eq 1 ]; then printf '%s\n' "$text" > "$dropin"; chmod 0644 "$dropin"; else printf '%s\n' "$text" | sed 's/^/DRY-RUN:   /'; fi
  fi
  if [ "$changed" -eq 1 ]; then
    echo "NOTE: $name reads this when it starts. When it suits you (the API server is away for a moment, pods go on): systemctl restart $service"
  elif [ ! -e "/var/lib/rancher/$name/server/logs/audit.log" ]; then
    echo "NOTE: installed, and there is no log yet: systemctl restart $service"
  fi
  # gen-host-rules.sh makes rules only for a directory that is there, and this one is made when the API server starts with the log. It is not made here: on RKE2
  # with SELinux it would get a type that the API server may only read (https://github.com/rancher/rke2-selinux, policy/centos9/rke2.te)
  [ -d "/var/lib/rancher/$name/server/logs" ] ||
    echo "      After that, once: sh scripts/deploy.sh --rules none --host-rules --apply (the rule for who deletes this log, DET-024, needs its directory)"
}

kube_kubeadm() {
  m=/etc/kubernetes/manifests/kube-apiserver.yaml
  there=$(kube_audit_of "$m")
  if [ -n "$there" ]; then
    echo "NOTE: the API server of kubeadm has audit settings: nothing to add when they name a log file and a policy"
    echo "$there"
    echo "      The watcher looks for /var/log/kubernetes/audit/audit.log; another file is given to it with KUBE_AUDIT=FILE in"
    echo "      /etc/auditd-modular/contwatch.conf. Compare the policy with $KUBE_POLICY"
    return 0
  fi
  cat <<EOF
NOTE: kubeadm: the API server has no audit log. Do this on each control plane node; nothing is changed here.
  1. The policy (without it the API server does not start):
       install -m 0600 $KUBE_POLICY /etc/kubernetes/audit-policy.yaml
  2. $m: keep a copy outside of that directory (the kubelet starts every file in it), then add
     under spec.containers[0].command:
       - --audit-policy-file=/etc/kubernetes/audit-policy.yaml
       - --audit-log-path=/var/log/kubernetes/audit/audit.log
       - --audit-log-maxage=30
       - --audit-log-maxbackup=10
       - --audit-log-maxsize=100
     under spec.containers[0].volumeMounts:
       - mountPath: /etc/kubernetes/audit-policy.yaml
         name: audit
         readOnly: true
       - mountPath: /var/log/kubernetes/audit/
         name: audit-log
         readOnly: false
     under spec.volumes:
       - name: audit
         hostPath:
           path: /etc/kubernetes/audit-policy.yaml
           type: File
       - name: audit-log
         hostPath:
           path: /var/log/kubernetes/audit/
           type: DirectoryOrCreate
     The kubelet starts the API server again by itself when the file is saved.
  3. So that "kubeadm upgrade" keeps it: kubectl -n kube-system edit configmap kubeadm-config, in ClusterConfiguration (kubeadm.k8s.io/v1beta4;
     in v1beta3 extraArgs is a map: audit-log-maxage: "30"):
       apiServer:
         extraArgs:
         - name: audit-policy-file
           value: /etc/kubernetes/audit-policy.yaml
         - name: audit-log-path
           value: /var/log/kubernetes/audit/audit.log
         - name: audit-log-maxage
           value: "30"
         - name: audit-log-maxbackup
           value: "10"
         - name: audit-log-maxsize
           value: "100"
         extraVolumes:
         - name: audit
           hostPath: /etc/kubernetes/audit-policy.yaml
           mountPath: /etc/kubernetes/audit-policy.yaml
           readOnly: true
           pathType: File
         - name: audit-log
           hostPath: /var/log/kubernetes/audit/
           mountPath: /var/log/kubernetes/audit/
           pathType: DirectoryOrCreate
EOF
}

kube_k0s() {
  there=$(kube_audit_of /etc/k0s/k0s.yaml)
  if [ -n "$there" ]; then
    echo "NOTE: the API server of k0s has audit settings; compare the policy with $KUBE_POLICY"
    echo "$there"
    return 0
  fi
  cat <<EOF
NOTE: k0s: no audit settings in /etc/k0s/k0s.yaml. Do this on each controller; nothing is changed here. The API server runs as the user kube-apiserver
     (where there is no such user, as root: then without "-o kube-apiserver"):
       install -m 0644 $KUBE_POLICY /etc/k0s/$KUBE_NAME
       install -d -m 0700 -o kube-apiserver /var/log/k0s
     in the config file of k0s (/etc/k0s/k0s.yaml, or the one that k0s is started with):
       spec:
         api:
           extraArgs:
             audit-policy-file: /etc/k0s/$KUBE_NAME
             audit-log-path: /var/log/k0s/kube-apiserver-audit.log
             audit-log-maxage: "30"
             audit-log-maxbackup: "10"
             audit-log-maxsize: "100"
     then: systemctl restart k0scontroller
EOF
}

kube_microk8s() {
  args=/var/snap/microk8s/current/args/kube-apiserver
  there=$(kube_audit_of "$args")
  if [ -n "$there" ]; then
    echo "NOTE: the API server of MicroK8s has audit settings; compare the policy with $KUBE_POLICY"
    echo "$there"
    return 0
  fi
  cat <<EOF
NOTE: MicroK8s: no audit settings in $args. Do this on each node with an API server; nothing is changed here:
       install -m 0600 $KUBE_POLICY /var/snap/microk8s/common/$KUBE_NAME
     add to $args:
       --audit-policy-file=/var/snap/microk8s/common/$KUBE_NAME
       --audit-log-path=/var/snap/microk8s/common/var/log/kube-apiserver-audit.log
       --audit-log-maxage=30
       --audit-log-maxbackup=10
       --audit-log-maxsize=100
     then: microk8s stop; microk8s start
     After that, once: sh scripts/deploy.sh --rules none --host-rules --apply (the rule for who deletes this log, DET-024, needs its directory)
EOF
}

if [ "$DO_KUBE" = 1 ]; then
  echo "== Audit log of the API server of Kubernetes"
  kube_here=0
  if [ -e /var/lib/rancher/k3s/server/tls/server-ca.key ]; then
    kube_here=1
    services=$(k3s_services | tr '\n' ' ')
    kube_rancher k3s "${services:-k3s}" "# Written by auditd-modular (scripts/deploy/kube.sh): the audit log of the API server
kube-apiserver-arg+:
  - \"audit-policy-file=/etc/rancher/k3s/$KUBE_NAME\"
  - \"audit-log-path=/var/lib/rancher/k3s/server/logs/audit.log\"
  - \"audit-log-maxage=30\"
  - \"audit-log-maxbackup=10\"
  - \"audit-log-maxsize=100\""
  fi
  if [ -e /var/lib/rancher/rke2/agent/pod-manifests/kube-apiserver.yaml ]; then
    kube_here=1
    kube_rancher rke2 rke2-server "# Written by auditd-modular (scripts/deploy/kube.sh): the audit log of the API server
# RKE2 mounts this file into the pod of the API server and adds the log (/var/lib/rancher/rke2/server/logs/audit.log) with its limits: 30 days, 10 files, 100 MB
audit-policy-file: \"/etc/rancher/rke2/$KUBE_NAME\""
  fi
  if [ -e /etc/kubernetes/manifests/kube-apiserver.yaml ]; then kube_here=1; kube_kubeadm; fi
  if [ -e /var/lib/k0s/pki/ca.key ]; then kube_here=1; kube_k0s; fi
  if [ -e /var/snap/microk8s/current/args/kube-apiserver ] && [ ! -e /var/snap/microk8s/current/var/lock/clustered.lock ]; then kube_here=1; kube_microk8s; fi
  if [ "$kube_here" -eq 1 ] && [ "$DO_CONT" != 1 ] && [ ! -f "/etc/systemd/system/$CW_UNIT" ]; then
    echo "NOTE: nothing reads this log until the container watcher is installed: --containers"
  fi
  if [ "$kube_here" -eq 0 ]; then
    if [ -d /var/lib/kubelet ] || [ -d /var/lib/rancher ] || [ -d /var/lib/k0s ] || [ -d /var/snap/microk8s ]; then
      echo "NOTE: this is a node without an API server (or its files are not in the usual place): nothing to do here. Run this on the servers of the cluster"
    else
      echo "NOTE: no Kubernetes on this host: nothing to do"
    fi
    echo "      A managed cluster has this log at the provider: EKS in CloudWatch Logs (control plane log type \"audit\"), AKS in Azure Monitor (diagnostic"
    echo "      setting, category kube-audit or kube-audit-admin), GKE in Cloud Audit Logs"
  fi
fi

if [ "$DO_KUBE" = 0 ] && [ "$ALL" -eq 1 ]; then
  for name in k3s rke2; do
    if [ -f "/etc/rancher/$name/$KUBE_NAME" ] && ! cmp -s "$KUBE_POLICY" "/etc/rancher/$name/$KUBE_NAME"; then
      echo "NOTE: the audit policy of $name is of another version than this one: --kube-audit brings the new one"
    fi
  done
fi
# Our policy where somebody has copied it as it is printed above (kubeadm, k0s, MicroK8s): known by its first line
for f in /etc/kubernetes/audit-policy.yaml "/etc/k0s/$KUBE_NAME" "/var/snap/microk8s/common/$KUBE_NAME"; do
  if [ "$DO_KUBE" = 1 ] || { [ "$DO_KUBE" = 0 ] && [ "$ALL" -eq 1 ]; }; then
    if [ -f "$f" ] && head -n 1 "$f" | grep -q 'for auditd-modular-contwatch' && ! cmp -s "$KUBE_POLICY" "$f"; then
      echo "NOTE: $f is another version of our audit policy. This one counts from the next start of the API server on, once it is there:"
      echo "      cp $KUBE_POLICY $f"
      case $f in
        */etc/kubernetes/*)
          echo "      then move /etc/kubernetes/manifests/kube-apiserver.yaml out of that directory, wait until the API server is gone (crictl ps), and move it back:"
          echo "      the kubelet does not look at the policy file, and deleting the pod with kubectl starts nothing anew" ;;
        */etc/k0s/*) echo "      then: systemctl restart k0scontroller" ;;
        *) echo "      then: microk8s stop; microk8s start" ;;
      esac
    fi
  fi
done

if [ "$DO_KUBE" = off ]; then
  for name in k3s rke2; do
    f=/etc/rancher/$name/config.yaml.d/zz-auditd-modular.yaml
    [ -f "$f" ] || continue
    echo "== Audit log of the API server of Kubernetes: off ($name)"
    echo "remove: $f (moved to $BACKUP)"
    run mkdir -p "$BACKUP"
    run mv "$f" "$BACKUP/$name-zz-auditd-modular.yaml"
    # RKE2 has the policy mounted into the pod of the API server, which does not start again without it
    if [ "$name" = k3s ]; then service=$(k3s_services | head -n 1); service=${service:-k3s}; else service=rke2-server; fi
    echo "NOTE: the API server goes on with the audit log until: systemctl restart $service. Only after that delete /etc/rancher/$name/$KUBE_NAME,"
    echo "      then: auditd-modular-integrity --baseline"
  done
  if grep -qs 'audit-policy-file' /etc/kubernetes/manifests/kube-apiserver.yaml; then
    echo "NOTE: the audit log of kubeadm's API server was set by hand and stays: /etc/kubernetes/manifests/kube-apiserver.yaml, and kubeadm-config"
  fi
fi
