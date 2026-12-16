"""Test rules built from the events of the input, and their TOML text."""
import ipaddress
import json
from collections import Counter

from .decision import PROTECTED


def toml_of(rules):
    out = ["version = 1", ""]
    for r in rules:
        out += ["[[exclude]]", "name = %s" % json.dumps(r["name"]), "eventid = %s" % json.dumps(r["eventid"])]
        if "mode" in r:
            out.append("mode = %s" % json.dumps(r["mode"]))
        if r.get("keep_first_per_process"):
            out.append("keep_first_per_process = true")
        out.append("[exclude.match]")
        for path, ops in r["match"].items():
            parts = []
            for op, x in ops.items():
                if op == "regex":
                    parts.append("%s = '%s'" % (op, x))
                else:
                    parts.append("%s = %s" % (op, json.dumps(x)))
            out.append("%s = { %s }" % (json.dumps(path), ", ".join(parts)))
        out.append("")
    return "\n".join(out)


def build_rules(events):
    """Rules taken from the events themselves, so each one matches something."""
    by = Counter()
    exe1, keys, ips, ports, dirs = Counter(), Counter(), Counter(), Counter(), Counter()
    for ev in events:
        eid = ev["EVENT"]["EventID"]
        by[eid] += 1
        sc = ev.get("SYSCALL") if isinstance(ev.get("SYSCALL"), dict) else {}
        if eid == 1 and isinstance(sc.get("exe"), str):
            exe1[sc["exe"]] += 1
        if isinstance(sc.get("key"), str) and eid not in (1, 3) and eid not in PROTECTED:
            keys[(eid, sc["key"])] += 1
        net = ev["EVENT"].get("Network") or {}
        ip = net.get("DestinationIp")
        if eid == 3 and isinstance(ip, str):
            try:
                a = ipaddress.ip_address(ip)
                a = (a.ipv4_mapped if a.version == 6 else None) or a
                if a.version == 4:
                    ips[str(ipaddress.ip_network(str(a) + "/24", strict=False))] += 1
            except ValueError:
                pass
        if eid == 3 and isinstance(net.get("DestinationPort"), int):
            ports[net["DestinationPort"]] += 1
        for p in ev.get("PATH") or []:
            if isinstance(p, dict) and isinstance(p.get("name"), str) and p["name"].startswith("/"):
                dirs[(eid, "/" + p["name"].split("/")[1] + "/")] += 1
    rules = []
    top_exe = [e for e, _ in exe1.most_common(3)]
    if top_exe:
        rules.append({"name": "exec-top", "eventid": [1], "match": {"SYSCALL.exe": {"is": top_exe[0]}}})
    if len(top_exe) > 1:
        rules.append({"name": "exec-in-test", "eventid": [1], "mode": "test",
                      "match": {"SYSCALL.exe": {"in": top_exe[1:]}, "SYSCALL.UID": {"begins_with": "r"}}})
    if keys:
        (eid, key), _ = keys.most_common(1)[0]
        rules.append({"name": "key-contains", "eventid": [eid], "match": {"SYSCALL.key": {"contains": key[2:]}}})
        rules.append({"name": "comm-regex-test", "eventid": [eid], "mode": "test",
                      "match": {"SYSCALL.comm": {"regex": "^[a-k]"}}})
    if ips:
        rules.append({"name": "net-cidr", "eventid": [3], "match": {"EVENT.Network.DestinationIp": {"cidr": ips.most_common(1)[0][0]}}})
    if ports:
        p = ports.most_common(1)[0][0]
        rules.append({"name": "net-port", "eventid": [3, 125], "match": {"EVENT.Network.DestinationPort": {"ge": p, "le": p}}})
    if dirs:
        (eid, d), _ = dirs.most_common(1)[0]
        rules.append({"name": "path-array", "eventid": [eid], "match": {"PATH.name": {"begins_with": d}}})
    # an index into an array: the program name as typed (EXECVE.ARGV.0)
    argv0 = Counter(ev["EXECVE"]["ARGV"][0] for ev in events if ev["EVENT"]["EventID"] == 1
                    and isinstance((ev.get("EXECVE") or {}).get("ARGV"), list) and ev["EXECVE"]["ARGV"])
    if argv0:
        rules.append({"name": "argv-index", "eventid": [1], "match": {"EXECVE.ARGV.0": {"is": argv0.most_common(1)[0][0]}}})
    # keep_first_per_process on the second most common key: its first event of each process is kept
    if len(keys) > 1:
        (eid, key), _ = keys.most_common(2)[1]
        rules.append({"name": "keep-first", "eventid": [eid], "keep_first_per_process": True,
                      "match": {"SYSCALL.key": {"is": key}}})
    # matches nothing (no such program)
    rules.append({"name": "nothing", "eventid": [1], "match": {"SYSCALL.exe": {"is": "/nonexistent/x"}}})
    return rules
