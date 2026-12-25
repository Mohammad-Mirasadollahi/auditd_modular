"""Step 4c: the shipped builtin-* rules for container engines and clusters, on events as they stand in the final log."""
import json
import os
import re
import subprocess

from .common import BIN, REPO, check
from .decision import decide

K3S = "/var/lib/rancher/k3s/data/5a3b/bin/k3s"
RKE2 = "/var/lib/rancher/rke2/data/v1.37.4-rke2r1-0f1e2d/bin/"
SOCKET, CRED, OWN = "tactic_privesc_runtime_socket", "tactic_cred_files", "tactic_persistence_container_service"
MANIFEST, WIPE = "tactic_persistence_container_manifest", "tactic_evasion_log_wipe"
SERVER = {"Id": "ab" * 32, "Engine": "containerd", "Name": "kube-apiserver", "Pod": "kube-apiserver-a", "Namespace": "kube-system"}


def cases():
    """(what, name of the rule that drops it or None, key, EventID, program, service or the services of its path, path, changes)"""
    sock, cluster, plane, own, kube, pods, public = ("builtin-runtime-socket", "builtin-cred-cluster", "builtin-cred-control-plane",
                                                     "builtin-cluster-own-files", "builtin-cred-kube", "builtin-log-pods", "builtin-cred-public")
    ctrd = "/run/k3s/containerd/containerd.sock"
    watch = "/usr/local/sbin/auditd-modular-contwatch"
    login = {"AUID": "root"}
    yield "the container watcher asks dockerd", sock, SOCKET, 109, watch, "auditd-modular-contwatch", "/run/docker.sock", {}
    yield "the same program in a login session", None, SOCKET, 109, watch, None, "/run/docker.sock", login
    yield "a container that has a program at this path", None, SOCKET, 109, watch, None, "/run/docker.sock", {"Container": SERVER}
    yield "Docker's snap and its containerd", sock + "-bundled", SOCKET, 109, "/snap/docker/3265/bin/dockerd", "snap.docker.dockerd", "/run/snap.docker/containerd/containerd.sock", {}
    yield "k3s on its containerd", sock + "-cluster", SOCKET, 109, K3S, "k3s", ctrd, {}
    yield "k3s of an agent on its containerd", sock + "-cluster", SOCKET, 109, K3S, "k3s-agent", ctrd, {}
    yield "k0s on its containerd", sock + "-cluster", SOCKET, 109, "/usr/local/bin/k0s", "k0sworker", "/run/k0s/containerd.sock", {}
    yield "the kubelet of RKE2", sock + "-bundled", SOCKET, 109, RKE2 + "kubelet", "rke2-agent", ctrd, {}
    for exe, service in ((K3S, "cron"), (K3S, "nginx"), ("/usr/local/bin/k0s", "cron"), ("/usr/bin/k0s", None)):
        yield "k3s or k0s as a ctr of %s: %s" % (service, exe), None, SOCKET, 109, exe, service, ctrd, {}
    yield "k3s as a ctr of an administrator", None, SOCKET, 109, K3S, None, ctrd, login
    yield "k3s as a ctr in a group of this name below another service", None, SOCKET, 109, K3S, ["nginx", "k3s-agent"], ctrd, {}
    # keys, access files and store
    tls = "/var/lib/rancher/k3s/server/tls/server-ca.key"
    yield "k3s reads its key", cluster, CRED, 106, K3S, "k3s", tls, {}
    yield "k3s of an agent reads the kubelet's key", cluster, CRED, 106, K3S, "k3s-agent", "/var/lib/rancher/k3s/agent/client-kubelet.key", {}
    yield "etcd of the host reads its store", cluster, CRED, 106, "/usr/bin/etcd", "etcd", "/var/lib/etcd/member/snap/db", {}
    yield "k3s as a kubectl of a cron job that prints the key", None, CRED, 106, K3S, "cron", tls, {}
    yield "the same in a login session", None, CRED, 106, K3S, None, tls, login
    yield "the same in a group called like the service, below another one", None, CRED, 106, K3S, ["nginx", "k3s"], tls, {}
    yield "cp from a service without a login", None, CRED, 106, "/usr/bin/cp", "cron", "/var/lib/etcd/member/snap/db", {}
    yield "cp in the service of k3s", None, CRED, 106, "/usr/bin/cp", "k3s", tls, {}
    yield "a path that leads out", None, CRED, 106, K3S, "k3s", "/var/lib/rancher/k3s/server/../../../../../root/.ssh/id_rsa", {}
    yield "the API server's pod", plane, CRED, 106, "/usr/local/bin/kube-apiserver", None, "/etc/kubernetes/pki/ca.key", {"Container": SERVER}
    yield "etcd's pod", plane, CRED, 106, "/usr/local/bin/etcd", None, "/var/lib/etcd/member/snap/db", {"Container": dict(SERVER, Name="etcd")}
    api = "/usr/local/bin/kube-apiserver"
    yield "a user whose scope has the name of that container", None, CRED, 106, api, None, "/etc/kubernetes/admin.conf", dict(login, Container=SERVER)
    yield "a pod of this name in another namespace", None, CRED, 106, api, None, "/etc/kubernetes/pki/ca.key", {"Container": dict(SERVER, Namespace="default")}
    yield "etcdctl of somebody in etcd's pod", None, CRED, 106, "/usr/local/bin/etcdctl", None, "/etc/kubernetes/pki/etcd/server.key", {"Container": dict(SERVER, Name="etcd")}
    yield "a program that was brought there", None, CRED, 106, "/tmp/etcd", None, "/var/lib/etcd/member/snap/db", {"Container": dict(SERVER, Name="etcd")}
    # certificates
    yield "monitoring reads a certificate", public, CRED, 106, "/usr/bin/x", "node-exporter", "/etc/kubernetes/pki/apiserver.crt", {"mode": "0o100644"}
    yield "a link to a key, called like a certificate", None, CRED, 106, "/usr/bin/cat", None, "/var/lib/rancher/k3s/server/tls/zz.crt", dict(login, mode="0o100600")
    yield "the same, of a group", None, CRED, 106, "/usr/bin/cat", None, "/var/lib/rancher/k3s/server/tls/zz.crt", {"mode": "0o100640"}
    yield "a file whose mode is not known", None, CRED, 106, "/usr/bin/cat", None, "/etc/kubernetes/pki/ca.crt", {}
    # the administrator's access
    for exe, path in ((K3S, "/etc/rancher/k3s/k3s.yaml"), (RKE2 + "kubectl", "/etc/rancher/rke2/rke2.yaml"), ("/usr/bin/kubectl", "/etc/kubernetes/admin.conf"),
                      ("/usr/local/bin/helm", "/root/.kube/config"), ("/usr/local/bin/k0s", "/var/lib/k0s/pki/admin.conf"),
                      ("/snap/microk8s/8001/kubectl", "/var/snap/microk8s/8001/credentials/client.config")):
        own_file = kube if path.startswith("/root/") else kube + "-admin"
        yield "kubectl or helm: " + exe, own_file, CRED, 106, exe, None, path, login
        yield "the same from a service: " + exe, kube if own_file == kube else None, CRED, 106, exe, "nginx", path, {}
    yield "kubectl on a key of the cluster", None, CRED, 106, "/usr/bin/kubectl", None, "/etc/kubernetes/pki/ca.key", login
    yield "k0s as a kubectl on a key of the cluster", None, CRED, 106, "/usr/local/bin/k0s", None, "/var/lib/k0s/pki/ca.key", login
    yield "cat on the administrator's access", None, CRED, 106, "/usr/bin/cat", None, "/etc/rancher/k3s/k3s.yaml", login
    # what the distributions write themselves
    toml, crd = "/var/lib/rancher/k3s/agent/etc/containerd/config.toml", "/var/lib/rancher/k3s/server/manifests/coredns.yaml"
    yield "k3s writes the settings of its containerd", own, OWN, 11, K3S, "k3s", toml, {}
    yield "k3s writes its manifests", own, MANIFEST, 11, K3S, "k3s", crd, {}
    yield "k3s unpacks its programs", own, OWN, 11, "/usr/local/bin/k3s", "k3s", "/var/lib/rancher/k3s/data/5a3b-tmp/bin/runc", {}
    yield "k3s as a kubectl cp that writes a manifest", None, MANIFEST, 11, K3S, "cron", crd, {}
    yield "the same in a group called like the service, below another one", None, MANIFEST, 11, K3S, ["nginx", "k3s"], crd, {}
    yield "sh writes a manifest", None, MANIFEST, 11, "/usr/bin/dash", "k3s", crd, {}
    yield "k3s in a place of the administrator", None, OWN, 11, K3S, "k3s", "/etc/rancher/k3s/config.yaml", {}
    # the output of containers
    yield "the kubelet turns it over", pods, WIPE, 26, "/usr/bin/kubelet", "kubelet", "/var/log/pods/a_b_c/d/0.log", {}
    yield "Docker's snap removes it", pods, WIPE, 26, "/snap/docker/3265/bin/dockerd", "snap.docker.dockerd", "/var/snap/docker/common/var-lib-docker/containers/ab/ab-json.log", {}
    yield "k3s turns it over, in a directory that it has open", pods, WIPE, 100, K3S, "k3s", "0.log", {}
    for exe in (K3S, "/usr/local/bin/k0s"):
        yield "k3s or k0s as a kubectl of a cron job that empties a log: " + exe, None, WIPE, 102, exe, "cron", "auth.log", {}
    yield "the same in a group called like the service, below another one", None, WIPE, 102, K3S, ["nginx", "kubelet"], "auth.log", {}
    yield "k3s as a ctr of no service", None, WIPE, 102, K3S, None, "wtmp", {}
    yield "Docker's snap on another log", None, WIPE, 26, "/snap/docker/3265/bin/dockerd", "snap.docker.dockerd", "/var/log/syslog", {}
    yield "rm on it", None, WIPE, 26, "/usr/bin/rm", None, "/var/log/pods/a_b_c/d/0.log", login
    # the audit log of the API server
    k3slog, k0slog, api = "/var/lib/rancher/k3s/server/logs/audit", "/var/log/k0s/kube-apiserver-audit", "/var/lib/k0s/bin/kube-apiserver"
    old = "-2026-12-25T07-28-11.123.log"
    for f in (".log", old, old + ".gz"):
        yield "k3s on its audit" + f, pods, WIPE, 26, K3S, "k3s", k3slog + f, {}
        yield "k0s on its audit" + f, pods, WIPE, 26, api, "k0scontroller", k0slog + f, {}
    yield "MicroK8s on its own", pods, WIPE, 11, "/snap/microk8s/8000/kubelite", "snap.microk8s.daemon-kubelite", "/var/snap/microk8s/common/var/log/kube-apiserver-audit.log", {}
    yield "k3s on another file beside it", None, WIPE, 26, K3S, "k3s", k3slog + "-old.log", {}
    yield "k3s started by somebody", None, WIPE, 26, K3S, None, k3slog + ".log", login
    yield "rm on the audit log", None, WIPE, 26, "/usr/bin/rm", None, k3slog + old, login
    yield "a container with a program at this path", None, WIPE, 26, api, "k0scontroller", k0slog + ".log", {"Container": SERVER}
    yield "the API server of kubeadm, in a container", None, WIPE, 11, "/usr/local/bin/kube-apiserver", None, "/var/log/kubernetes/audit/audit.log", {"Container": SERVER}


def step_engines(d):
    print("== 4c. the shipped file: engines and clusters, the program on its own files as its own service only")
    import tomllib
    ex = os.path.join(REPO, "auditd/config.example.toml")
    rules = tomllib.load(open(ex, "rb"))["exclude"]
    src, want = d + "/engines.log", {}
    with open(src, "w") as f:
        for n, (what, rule, key, eid, exe, service, path, more) in enumerate(cases()):
            i = "1999999999.%03d:%d" % (n, 910000 + n)
            pid = {"EVENT_ID": "1999999998.000:1"}
            if service:
                pid["systemd_service"] = service if isinstance(service, list) else [service]
            e = {"ID": i, "EVENT": {"EventID": eid}, "SYSCALL": {"pid": 1000 + n, "auid": 0 if "AUID" in more else 4294967295, "AUID": more.get("AUID", "unset"), "UID": "root", "exe": exe, "key": key, "PID": pid},
                 "PATH": [{"item": 0, "name": os.path.dirname(path) + "/", "nametype": "PARENT"}, dict({"mode": more["mode"]} if "mode" in more else {}, item=1, name=path, nametype="NORMAL")]}
            if "Container" in more:
                e["EVENT"]["Container"] = more["Container"]
                pid["container"] = {"id": more["Container"]["Id"]}
            want[i] = (what, rule, e)
            f.write(json.dumps(e, separators=(",", ":")) + "\n")
    out = subprocess.run([BIN, "--config-dry-run", ex, "--input", src, "--samples", "99"], capture_output=True, text=True).stdout
    got, rule = {}, None
    for ln in out.splitlines():
        m = re.match(r"rule (\S+): ", ln)
        rule = m.group(1) if m else rule
        for i in re.findall(r"1999999999\.\d+:\d+", ln):
            got[i] = rule
    wrong = ["%s: %s (expected %s)" % (what, got.get(i, "kept"), r or "kept") for i, (what, r, _) in want.items() if got.get(i) != r]
    check(not wrong and any(got.values()), "%d cases%s" % (len(want), (": " + "; ".join(wrong)) if wrong else ""))
    wrong = [what for what, r, e in want.values() if decide(rules, e)[0] != ("drop" if r else "keep")]
    check(not wrong, "the same by the decision written again%s" % ((": " + "; ".join(wrong)) if wrong else ""))
