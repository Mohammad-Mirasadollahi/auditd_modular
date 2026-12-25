#!/usr/bin/python3 -I
"""Checks that the enricher's EventID tables (rust/tables.json, built into auditd-modular-enrich) follow
docs/event-ids.md, that its MITRE lists follow the registry, and that the binary classifies the cases the
document describes (auditd-modular-enrich --classify).

Usage: python3 -I tests/event-ids/check.py [--bin PATH]   (exit 0 = in step; prints every difference otherwise)
       default binary: rust/target/release/auditd-modular-enrich, else the installed one
"""
import json
import os
import re
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
BIN = os.path.join(ROOT, "rust", "target", "release", "auditd-modular-enrich")
if "--bin" in sys.argv:
    BIN = sys.argv[sys.argv.index("--bin") + 1]
elif not os.path.exists(BIN):
    BIN = "/usr/local/sbin/auditd-modular-enrich"


class E:
    """The tables as the Python enricher had them, from rust/tables.json, and the binary's classification."""
    T = json.load(open(os.path.join(ROOT, "rust", "tables.json"), encoding="utf-8"))
    EVENT_NAMES = {int(k): v for k, v in T["event_names"].items()}
    RECORD_RULES = [(tuple(r), n, None if c is None else ("unit", tuple(c[1])) if c[0] == "unit" else tuple(c))
                    for r, n, c in T["record_rules"]]
    SYSCALL_IDS, READ_KEYS, BY_KEY = T["syscall_ids"], T["read_keys"], T["by_key"]
    KEY_DETS, KEY_DET_BY_SYSCALL, DET_MITRE = T["key_dets"], T["key_det_by_syscall"], T["det_mitre"]
    RECORD_DETS = [(tuple(r), d, m) for r, d, m in T["record_dets"]]

    @staticmethod
    def classify_event(ev):
        r = subprocess.run([BIN, "--classify"], input=json.dumps(ev) + "\n", capture_output=True, text=True,
                           timeout=10)
        if r.returncode:
            sys.exit(f"{BIN} --classify failed: {r.stderr}")
        eid, dets, mitre = json.loads(r.stdout)
        return eid, dets, mitre

    @staticmethod
    def classify(types, sc_name, key, args):
        """A SYSCALL-only event (no record type in the tables depends on SYSCALL itself)."""
        assert not types
        return E.classify_event({"ID": "1:1", "SYSCALL": {"SYSCALL": sc_name, "key": key, "ARGV": args}})


DOC = open(os.path.join(ROOT, "docs", "event-ids.md"), encoding="utf-8").read()
REG = open(os.path.join(ROOT, "docs", "detection-registry.md"), encoding="utf-8").read()
FAIL = []


def check(name, doc, code):
    if doc == code:
        return
    if isinstance(doc, dict) and isinstance(code, dict):  # show only the entries that differ
        keys = sorted({k for k in doc.keys() | code.keys() if doc.get(k, "-") != code.get(k, "-")}, key=str)
        doc, code = {k: doc.get(k, "-") for k in keys}, {k: code.get(k, "-") for k in keys}
    FAIL.append(f"{name}:\n  document: {doc}\n  code:     {code}")


def table(header):
    """Rows (lists of cells) of the table whose header line starts with `header`."""
    lines = DOC.splitlines()
    for i, ln in enumerate(lines):
        if ln.startswith(header):
            rows = []
            for r in lines[i + 2:]:
                if not r.startswith("|"):
                    break
                rows.append([c.strip() for c in r.strip().strip("|").split("|")])
            return rows
    FAIL.append(f"table not found: {header}")
    return []


def ticks(s):
    return re.findall(r"`([^`]+)`", s)


# EventID list
check("EventID list", {int(r[0]): r[1] for r in table("| EventID | EventName |")}, E.EVENT_NAMES)

# Step 1: special records
doc_rules = []
for r in table("| Record type | EventID | Condition |"):
    cond = r[2]
    if cond.startswith("unit is"):
        c = ("unit", tuple(ticks(cond)))
    elif cond.startswith("any other unit"):
        c = ("unit_other",)
    elif cond.startswith("text starts with"):
        c = ("prefix", ticks(cond)[0])
    else:
        c = None
    doc_rules.append((tuple(ticks(r[0])), int(r[1]), c))
check("Step 1 records", doc_rules, [(tuple(t), n, c) for t, n, c in E.RECORD_RULES])

# Step 2: syscalls
SPECIAL = {"by flags": "open", "17 if": "mknod"}
doc_by_key = {}
doc_sc = {}
for r in table("| Syscall | EventID |"):
    if r[0] == "any other":
        continue
    if " with key " in r[1]:
        v = "key"
        for sc in ticks(r[0]):
            doc_by_key[sc] = {k: int(n) for n, k in re.findall(r"(\d+) with key `([^`]+)`", r[1])}
            other = re.search(r"else (\d+)$", r[1])  # "else 0" is the default of the code: written only when not 0
            if other and other.group(1) != "0":
                doc_by_key[sc]["*"] = int(other.group(1))
    else:
        v = next((k for p, k in SPECIAL.items() if r[1].startswith(p)), None) or int(r[1])
    for sc in ticks(r[0]):
        doc_sc[sc] = v
check("Step 2 syscalls", doc_sc, E.SYSCALL_IDS)
check("EventID by key", doc_by_key, E.BY_KEY)
check("read-only open keys", {k: int(n) for k, n in re.findall(r"key `(tactic_cred_raw_\w+)` → (\d+)", DOC.split(
    "Flags that cannot be read")[0].split("by their flags")[1])}, E.READ_KEYS)
check("open keys (any flags)", {k: int(n) for k, n in re.findall(r"key `(\w+)` → (\d+), whatever the flags", DOC)},
      E.T["open_keys"])

# DET by key
doc_keys, doc_by = {}, {}
for r in table("| Key | DET | Narrowed by syscall |"):
    dets = re.findall(r"DET-\d{3}", r[1])
    for k in ticks(r[0]):
        doc_keys[k] = dets
        for part in filter(None, (p.strip() for p in r[2].split(";"))):
            lhs, rhs = part.split("→")
            names = ticks(lhs) or (["*"] if "other syscalls" in lhs else [])
            for sc in names:
                doc_by.setdefault(k, {})[sc] = re.findall(r"DET-\d{3}", rhs)
check("DET by key", doc_keys, E.KEY_DETS)
check("DET narrowed by syscall", doc_by, E.KEY_DET_BY_SYSCALL)

# DET added by records
doc_rec = {}
for r in table("| Record | DET | MITRE |"):
    mt = None if r[2].startswith("from the registry") else re.findall(r"T\d{4}(?:\.\d{3})?", r[2].split("(")[0])
    for item in (x.strip() for x in r[0].split(",")):
        t = ticks(item)
        if not t:
            continue
        doc_rec[t[0] if len(t) == 1 else f"{t[0]}:{t[1]}"] = (r[1], mt)
check("DET added by records", doc_rec, {rec: (det, mt) for recs, det, mt in E.RECORD_DETS for rec in recs})

# MITRE of each DET against the registry
reg = {}
for ln in REG.splitlines():
    if ln.startswith("| DET-"):
        c = [x.strip() for x in ln.split("|")]
        t = list(dict.fromkeys(re.findall(r"T\d{4}(?:\.\d{3})?", c[4])))
        reg[c[1]] = [x for x in t if not any(y.startswith(x + ".") for y in t)]
for det, mt in E.DET_MITRE.items():
    check(f"MITRE of {det} (registry)", reg.get(det), mt)
used = {d for v in E.KEY_DETS.values() for d in v} | {d for _, d, _ in E.RECORD_DETS}
check("DETs without a MITRE entry in the code", [], sorted(used - set(E.DET_MITRE)))
check("DETs used but not in the registry", [], sorted(used - set(reg)))

# Behaviour described in the text of the document
C = E.classify
cases = [
    ("USER exewatch DELETED → 25, DET-086", E.classify_event({"ID": "1:1", "USER": {"msg": "auditd-modular-exewatch DELETED pid=1 uid=0"}}), (25, ["DET-086"], ["T1070.004"])),
    ("USER exewatch MEMFD → 25, DET-087", E.classify_event({"ID": "1:1", "USER": {"msg": "auditd-modular-exewatch MEMFD pid=1 uid=0"}}), (25, ["DET-087"], ["T1027.011"])),
    ("USER dnswatch QUERY → 22, DET-088", E.classify_event({"ID": "1:1", "USER": {"msg": "auditd-modular-dnswatch QUERY pid=1 ppid=0 uid=0 type=A"}}), (22, ["DET-088"], [])),
    ("USER dnswatch INFO → 142", E.classify_event({"ID": "1:1", "USER": {"msg": "auditd-modular-dnswatch INFO started"}}), (142, [], [])),
    ("openat read, other key → 106", C((), "openat", "tactic_cred_access", ["0x0", "0x0", "0x0", "0x0"])[0], 106),
    ("openat O_WRONLY|O_CREAT|O_TRUNC → 11", C((), "openat", "x", ["0x0", "0x0", "0x241", "0x0"])[0], 11),
    ("open O_TMPFILE → 107", C((), "open", "tactic_evasion_fileless", ["0x0", "0x410002", "0x0", "0x0"]), (107, ["DET-067"], ["T1027.011"])),
    ("openat read raw disk → 9", C((), "openat", "tactic_cred_raw_disk", ["0x0", "0x0", "0x0", "0x0"])[0], 9),
    ("openat2 raw mem → 127", C((), "openat2", "tactic_cred_raw_mem", ["0x0", "0x0", "0x0", "0x0"])[0], 127),
    ("openat2 other key → 11", C((), "openat2", "tactic_persistence_cron", ["0x0"] * 4)[0], 11),
    ("openat unreadable flags → 0", C((), "openat", "x", ["0x0", "0x0"])[0], 0),
    ("openat FIFO read with pipe key → 18, DET-090", C((), "openat", "tactic_execution_pipe_open", ["0xffffff9c", "0x0", "0x0", "0x0"]), (18, ["DET-090"], ["T1559"])),
    ("open FIFO written with pipe key → 18", C((), "open", "tactic_execution_pipe_open", ["0x0", "0x241", "0x1b6", "0x0"])[0], 18),
    ("openat2 with pipe key → 18", C((), "openat2", "tactic_execution_pipe_open", ["0x0"] * 4)[0], 18),
    ("mknodat FIFO → 17", C((), "mknodat", "tactic_execution_pipe", ["0x0", "0x0", "0x11a4", "0x0"])[0], 17),
    ("mknodat block device → 108", C((), "mknodat", "tactic_execution_pipe", ["0x0", "0x0", "0x61a4", "0x0"])[0], 108),
    ("exit_group → 5, DET-079", C((), "exit_group", "process_end", ["0x7", "0x0", "0x0", "0x0"]), (5, ["DET-079"], [])),
    ("ptrace POKEDATA with write key → 8, DET-089", C((), "ptrace", "tactic_evasion_inject_write", ["0x5", "0x3039", "0x1000", "0x0"]), (8, ["DET-089"], ["T1055.008"])),
    ("ptrace ATTACH → 10, DET-005", C((), "ptrace", "tactic_evasion_injection", ["0x10", "0x3039", "0x0", "0x0"]), (10, ["DET-005"], ["T1055.008"])),
    ("ptrace with another rule's key → 10", C((), "ptrace", "my_rule", ["0x18", "0x3039", "0x0", "0x0"]), (10, [], [])),
    ("sendto with network key → 3", C((), "sendto", "tactic_c2_network_out", ["0x3"] * 4), (3, ["DET-029"], ["T1071"])),
    ("sendto other key → 0", C((), "sendto", None, ["0x3"] * 4)[0], 0),
    ("32-bit socketcall bind → 125", C((), "socketcall", "tactic_c2_network_bind", ["0x2"] * 4)[0], 125),
    ("hardlink of trusted program → 101, DET-081", C((), "linkat", "tactic_evasion_net_filter", ["0x0"] * 4), (101, ["DET-081"], ["T1554"])),
    ("unknown syscall → 0", C((), "read", None, [])[0], 0),
    ("log_wipe syslog → DET-065", C((), "syslog", "tactic_evasion_log_wipe", ["0x5"])[1], ["DET-065"]),
    ("log_wipe unlinkat → DET-024", C((), "unlinkat", "tactic_evasion_log_wipe", ["0x0"] * 4)[1], ["DET-024"]),
    ("NETFILTER_CFG before SYSCALL → 133", E.classify_event({"ID": "1:1", "NETFILTER_CFG": [{}], "SYSCALL": {
        "SYSCALL": "sendmsg", "key": None, "ARGV": []}}), (133, ["DET-056"], ["T1686"])),
    ("exec with BPRM_FCAPS → 1, DET-076 first", E.classify_event({"ID": "1:1", "SYSCALL": {
        "SYSCALL": "execve", "key": "tactic_execution", "ARGV": []}, "BPRM_FCAPS": {}}),
        (1, ["DET-076", "DET-001"], ["T1548", "T1059"])),
    ("USER integrity, msg split by Laurel → 140", E.classify_event({"ID": "1:1", "USER": {
        "msg": {"text": "auditd-modular-integrity OK"}}}), (140, ["DET-078"], ["T1685.004"])),
    ("USER capacity → 141", E.classify_event({"ID": "1:1", "USER": {"msg": "auditd-modular-capacity WARN x"}})[0], 141),
    ("USER procwatch KILLED → 5, DET-080", E.classify_event({"ID": "1:1", "USER": {
        "msg": "auditd-modular-procwatch KILLED pid=1 ppid=1 uid=0 signal=9"}}), (5, ["DET-080"], ["T1685"])),
    ("USER enrich input_lost → 143", E.classify_event({"ID": "1:1", "USER": {"msg": "auditd-modular-enrich ALERT input_lost files=2"}})[:2], (143, [])),
    ("USER connwatch ACCEPT → 3, DET-082", E.classify_event({"ID": "1:1", "USER": {
        "msg": "auditd-modular-connwatch ACCEPT proto=tcp laddr=10.0.0.1 lport=22 raddr=10.0.0.2 rport=40000 uid=0 inode=1"}})[:2],
     (3, ["DET-082"])),
    ("USER procwatch started → 142", E.classify_event({"ID": "1:1", "USER": {"msg": "auditd-modular-procwatch INFO started"}})[:2], (142, ["DET-080"])),
    ("pidfd_send_signal → 112", C((), "pidfd_send_signal", "tactic_evasion_kill", ["0x3", "0x9", "0x0", "0x0"]), (112, ["DET-014"], ["T1685"])),
    ("USER other → 0", E.classify_event({"ID": "1:1", "USER": {"msg": "something else"}})[0], 0),
    ("SERVICE_START auditd → 4", E.classify_event({"ID": "1:1", "SERVICE_START": {"msg": {"unit": "auditd"}}})[0], 4),
    ("SERVICE_STOP other unit → 135", E.classify_event({"ID": "1:1", "SERVICE_STOP": {"msg": {"unit": "cron"}}})[0], 135),
    ("ADD_USER → 130, T1136.001", E.classify_event({"ID": "1:1", "ADD_USER": {}}), (130, ["DET-076"], ["T1136.001"])),
]
for name, got, want in cases:
    check(f"case: {name}", want, got)

# auditd-modular-enrich --config-check knows each object of EVENT that the document or the code names, and the fields of the flow watcher's
SCALAR = {"EventID", "EventName", "DET", "MITRE"}
CODE = "".join(open(os.path.join(d, f), encoding="utf-8").read() for d, _, fs in os.walk(os.path.join(ROOT, "rust", "src", "bin", "enrich")) for f in fs if f.endswith(".rs"))
objects = {n for n in re.findall(r"`EVENT\.([A-Z]\w+)", DOC) + re.findall(r'\.with\("([A-Z]\w+)"', CODE)}
fields = {"Network." + n for r in table("| Field of `EVENT.Network` | From |") for n in re.findall(r"`([A-Z]\w+)`", r[0])}
paths = sorted("EVENT." + n + ("" if n in SCALAR or "." in n else ".Id" if n not in ("Process", "Network") else {"Process": ".Image", "Network": ".LocalIp"}[n]) for n in objects | fields)
rules = "version = 1\n" + "".join(f'[[exclude]]\nname = "r{i}"\neventid = [1]\n[exclude.match]\n"{p}" = {{ is = "x" }}\n"SYSCALL.exe" = {{ is = "/x" }}\n' for i, p in enumerate(paths))
with tempfile.NamedTemporaryFile("w", suffix=".toml") as f:
    f.write(rules)
    f.flush()
    r = subprocess.run([BIN, "--config-check", f.name], capture_output=True, text=True, timeout=20)
check("objects and fields that --config-check does not know", [], sorted(set(re.findall(r"has no field '\w+'", r.stdout + r.stderr))))
check("--config-check on a rule for each object", (0, True), (r.returncode, len(objects) > 30 and len(fields) > 8))

if FAIL:
    print("\n".join(FAIL))
    print(f"FAIL: {len(FAIL)} difference(s) between docs/event-ids.md and the enricher")
    sys.exit(1)
print(f"OK: docs/event-ids.md and the enricher (rust/tables.json, {os.path.basename(BIN)}) agree ({len(E.EVENT_NAMES)} EventIDs, {len(E.SYSCALL_IDS)} "
      f"syscalls, {len(E.KEY_DETS)} keys, {len(cases)} cases); MITRE matches the registry")
