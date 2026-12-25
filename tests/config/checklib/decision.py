"""The decision of docs/config.md, written again in Python to check the enricher against it."""
import ipaddress
import re


# ------------------------------------------------------------------ the decision, written again (docs/config.md)

def leaves(v, path):
    if isinstance(v, list):
        if path and path[0].isdigit():  # an index picks one element (SYSCALL.ARGV.0)
            if int(path[0]) < len(v):
                yield from leaves(v[int(path[0])], path[1:])
            return
        for x in v:
            yield from leaves(x, path)
    elif isinstance(v, dict):
        if path and path[0] in v:
            yield from leaves(v[path[0]], path[1:])
    elif not path:
        yield v


def text(v):
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float, str)):
        return str(v)
    return None


def in_net(s, net):
    try:
        ip = ipaddress.ip_address(s.strip())
    except (ValueError, AttributeError):
        return False
    n = ipaddress.ip_network(net, strict=False)
    if ip.version == 6 and ip.ipv4_mapped is not None and n.version == 4:
        ip = ip.ipv4_mapped
    if ip.version == 4 and n.version == 6:
        ip = ipaddress.IPv6Address("::ffff:" + str(ip))
    return ip.version == n.version and ip in n


def holds(op, x, v):
    if op in ("is", "in"):
        want = x if op == "in" else [x]
        return text(v) is not None and text(v) in [str(w) for w in want]
    if op == "cidr":
        return isinstance(v, str) and any(in_net(v, n) for n in (x if isinstance(x, list) else [x]))
    if op in ("lt", "le", "gt", "ge"):
        if not isinstance(v, (int, float)) or isinstance(v, bool):
            return False
        return {"lt": v < x, "le": v <= x, "gt": v > x, "ge": v >= x}[op]
    if not isinstance(v, str):
        return False
    return {"begins_with": v.startswith(x), "ends_with": v.endswith(x), "contains": x in v,
            "regex": re.search(x, v) is not None}[op]


PROGRAM = {"EVENT.Process.Image", "EVENT.Process.ParentImage", "EVENT.Program.Path", "EVENT.Terminal.Exe", "EVENT.History.Program",
           "EVENT.ChangedBy.Program", "EVENT.Service.ParentProgram", "EVENT.Sudo.Program"}  # and each field `exe`
CONTAINER = [["SYSCALL", "PID", "container"], ["EVENT", "Container"]]


def contained(ev):
    for path in CONTAINER:
        v = ev
        for k in path:
            v = v.get(k) if isinstance(v, dict) else None
        if v is not None:
            return True
    return False


def matches(rule, ev):
    # a rule that names a program and no container is for the programs of the host (section 5)
    paths = [p.split(".") for p in rule["match"]]
    names = any(p in PROGRAM or p.endswith(".exe") for p in rule["match"])
    if names and not any(p[:len(c)] == c for p in paths for c in CONTAINER) and contained(ev):
        return False
    for path, ops in rule["match"].items():
        p = path.split(".")
        for op, x in ops.items():
            if not any(holds(op, x, v) for v in leaves(ev.get(p[0]), p[1:])):
                return False
    return True


PROTECTED = {4, 16, 140, 141, 142, 143}


def decide(rules, ev):
    """('keep'|'drop'|'mark'|'protected', rule index)"""
    eid = (ev.get("EVENT") or {}).get("EventID")
    sc = ev.get("SYSCALL") if isinstance(ev.get("SYSCALL"), dict) else {}
    prot = eid in PROTECTED or sc.get("key") == "tactic_evasion_tamper"
    test = None
    pid = sc.get("PID") if isinstance(sc.get("PID"), dict) else {}
    first = isinstance(ev.get("ID"), str) and ev.get("ID") == pid.get("EVENT_ID")
    for i, r in enumerate(rules):
        if r.get("keep_first_per_process") and first:
            continue
        if eid in r["eventid"] and matches(r, ev):
            if prot:
                return "protected", i
            if r.get("mode", "drop") == "drop":
                return "drop", i
            if test is None:
                test = i
    return ("mark", test) if test is not None else ("keep", None)
