#!/usr/bin/python3 -I
"""Auditd-Modular process command-line enricher.

Laurel (v0.8.2) records a process's own command line (EXECVE.ARGV) but, for its parent, only the event ID,
pid, comm and exe (SYSCALL.PPID / SYSCALL.SPAWNED_BY). This service follows Laurel's JSON log and adds the
command line that each of those event IDs points to, so every event carries what Sysmon calls
ParentCommandLine (and, for non-exec events, the acting process's own CommandLine):

  SYSCALL.PPID.ARGV / ARGV_STR         command line of the parent process (ppid)
  SYSCALL.SPAWNED_BY.ARGV / ARGV_STR   command line of the process that spawned this one; only when it is a
                                       different process than PPID (after an exec without fork), to save space
  SYSCALL.PID.ARGV / ARGV_STR          command line of the acting process (non-exec events only;
                                       for exec events it is EXECVE.ARGV itself)
  ...ARGV_SOURCE = "proc"              only when the value was read from /proc instead of a logged exec
  EVENT {EventID, EventName, DET, MITRE}  Sysmon-style event type, written right after ID on every event
                                       (docs/event-ids.md is the specification; the tables below follow it)
  EVENT.Process, EVENT.Network         for EventIDs 3 and 125 only: the process that made the connection and
                                       the address, flat, with Sysmon's field names (docs/event-ids.md)

How an event ID is resolved:
  1. Laurel sets PID/PPID/SPAWNED_BY.EVENT_ID to the event in which that process was last exec'd (lab-observed,
     inferred: laurel(8) only says "the first event ID referring to the parent process or its start time").
     Every successful execve is logged (rules.d/10-process-tree.rules), so the ID is usually an exec event
     already read: its EXECVE.ARGV is the answer.
  2. A process that forked without exec (shell subshells, $(...)) or started before Laurel has an ID that is
     not an exec event, or no ID but a START_TIME (keyed "start:<START_TIME>:<pid>"). If the event is recent (default: < 10 s old) and the process is still alive, its
     /proc/<pid>/cmdline is read (proc(5)); a forked child inherits its parent's command line. For SPAWNED_BY
     the comm in /proc/<pid>/comm must match the logged comm (guards against pid reuse).
  3. Otherwise no ARGV is added.

Input:  Laurel's log (default /var/log/laurel/audit.log), followed across Laurel's renaming rotation.
Output: the same events, one JSON object per line, with the fields above added
        (default /var/log/auditd-modular/audit.log, rotated by size like Laurel's log). Lines that are not
        JSON are copied unchanged. The SIEM reads this file instead of Laurel's.
State:  read position and recent command lines (default /var/lib/auditd-modular-enrich/state.json), saved
        every 30 s and on stop. After a crash, up to 30 s of events can be written twice; none are skipped
        unless Laurel rotated its log more than once while this service was stopped.

Sources: laurel(8) v0.8.2 https://github.com/threathunters-io/laurel/blob/v0.8.2/man/laurel.8.md
         proc(5) /proc/pid/cmdline, /proc/pid/comm https://man7.org/linux/man-pages/man5/proc.5.html
         Sysmon Event ID 1 ParentCommandLine https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon
"""
import argparse
import collections
import json
import os
import re
import signal
import socket
import stat
import struct
import sys
import time

SAVE_EVERY = 30.0        # read position (a few bytes)
ARGV_SAVE_EVERY = 300.0  # command lines (up to --state-entries, several MB): only when changed, see main()
POLL = 0.2


class ArgvCache:
    """Event ID -> [argv list or None, source, JSON fragment or None]; least recently used entries are dropped first.

    The fragment (',"ARGV":[...],"ARGV_STR":"..."[,"ARGV_SOURCE":".."]') is built on first use (many processes are
    never referred to) and spliced into every event that refers to the process; once built, the list is dropped
    (fields() decodes the fragment when the slow path or the state file needs it). The cache is bounded by
    entries and by bytes: with long command lines a list of Python strings plus its fragment took 32.6 kB per
    8 kB command line in the lab (3.3 GB at 100 000 entries, far above the unit's MemoryMax)."""

    OVERHEAD = 250  # bytes per entry: dict slot, key, entry list (inferred from sys.getsizeof)

    def __init__(self, limit, max_bytes=128 << 20):
        self.limit, self.max_bytes = limit, max_bytes
        self.d = collections.OrderedDict()
        self.bytes = 0
        self.changes = 0  # put() calls since the last dump

    @staticmethod
    def size(v):
        if v[2] is not None:
            return len(v[2]) + ArgvCache.OVERHEAD
        return sum(map(len, v[0])) + 65 * len(v[0]) + ArgvCache.OVERHEAD  # str header + list slot

    def _trim(self):
        while self.d and (len(self.d) > self.limit or self.bytes > self.max_bytes):
            _, o = self.d.popitem(last=False)
            self.bytes -= self.size(o)

    def get(self, eid):
        v = self.d.get(eid)
        if v is not None:
            self.d.move_to_end(eid)
        return v

    def put(self, eid, argv, source):
        old = self.d.pop(eid, None)
        if old is not None:
            self.bytes -= self.size(old)
        v = [argv, source, None]
        self.d[eid] = v
        self.bytes += self.size(v)
        self.changes += 1
        self._trim()

    def fragment(self, v):
        if v[2] is not None:
            return v[2]
        argv, src = v[0], v[1]
        f = (',"ARGV":' + json.dumps(argv, ensure_ascii=False, separators=(",", ":")) +
             ',"ARGV_STR":' + json.dumps(" ".join(argv), ensure_ascii=False))
        if src != "exec":
            f += ',"ARGV_SOURCE":' + json.dumps(src)
        self.bytes -= self.size(v)
        v[2], v[0] = f.encode(), None
        self.bytes += self.size(v)
        self._trim()
        return v[2]

    @staticmethod
    def fields(v):
        """The entry as {"ARGV": [...], "ARGV_STR": "...", ["ARGV_SOURCE": ...]}."""
        if v[0] is not None:
            o = {"ARGV": v[0], "ARGV_STR": " ".join(v[0])}
            if v[1] != "exec":
                o["ARGV_SOURCE"] = v[1]
            return o
        return json.loads(b"{" + v[2][1:] + b"}")

    def dump(self, n):
        self.changes = 0
        items = list(self.d.items())[-n:]
        return [[k, self.fields(v)["ARGV"], v[1]] for k, v in items]

    def load(self, rows):
        for k, argv, src in rows:
            self.put(k, argv, src)


# ---------------------------------------------------------------- event IDs (docs/event-ids.md)
# Change docs/event-ids.md first, then these tables, then run tests/event-ids/check.py.
EVENT_NAMES = {
    0: "Other", 1: "ProcessCreate", 2: "FileCreateTime", 3: "NetworkConnect", 4: "AuditServiceStateChange", 5: "ProcessTerminate",
    6: "DriverLoad", 9: "RawAccessRead", 10: "ProcessAccess", 11: "FileCreate", 16: "AuditConfigChange",
    17: "PipeCreated", 26: "FileDeleteDetected",
    100: "FileRename", 101: "FileLink", 102: "FileTruncate", 103: "FilePermissionChange", 104: "FileOwnerChange",
    105: "FileAttributeChange", 106: "FileRead", 107: "MemoryFileCreate", 108: "DeviceNodeCreate",
    110: "ProcessFork", 111: "PrivilegeChange", 112: "ProcessSignal", 113: "ProcessNameChange",
    114: "NamespaceChange", 115: "MountChange", 116: "ExploitPrimitive",
    120: "KernelModuleUnload", 121: "KernelImageLoad", 122: "BpfProgram", 123: "SocketFilterAttach",
    124: "IoUringSetup", 125: "NetworkBind", 126: "RawSocketCreate", 127: "RawMemoryAccess", 128: "KernelLogClear",
    130: "AccountChange", 131: "ProcessCrash", 133: "FirewallConfigChange", 135: "ServiceStateChange",
    140: "IntegrityCheck", 141: "CapacityWarning", 142: "ProcessWatchStatus", 143: "EnricherStatus",
}
AUDIT_UNITS = ("auditd", "audit-rules", "auditd-modular-enrich", "auditd-modular-capacity", "auditd-modular-integrity",
               "auditd-modular-procwatch")
ACCOUNT_RECORDS = ("ADD_USER", "DEL_USER", "USER_MGMT", "ADD_GROUP", "DEL_GROUP", "GRP_MGMT")
# Step 1, in order; condition: None, ("unit", units) / ("unit_other",) / ("prefix", text)
RECORD_RULES = [
    (("CONFIG_CHANGE", "DAEMON_CONFIG"), 16, None),
    (("NETFILTER_CFG",), 133, None),
    (("ANOM_ABEND",), 131, None),
    (ACCOUNT_RECORDS, 130, None),
    (("DAEMON_START", "DAEMON_END", "DAEMON_ABORT"), 4, None),
    (("SERVICE_START", "SERVICE_STOP"), 4, ("unit", AUDIT_UNITS)),
    (("SERVICE_START", "SERVICE_STOP"), 135, ("unit_other",)),
    (("USER",), 140, ("prefix", "auditd-modular-integrity")),
    (("USER",), 141, ("prefix", "auditd-modular-capacity")),
    (("USER",), 5, ("prefix", "auditd-modular-procwatch KILLED")),
    (("USER",), 142, ("prefix", "auditd-modular-procwatch")),
    (("USER",), 143, ("prefix", "auditd-modular-enrich")),
    (("BPF",), 122, None),
]
# Step 2; "open", "mknod" are decided by arguments, "key" by the rule key (BY_KEY)
SYSCALL_IDS = {}
for _ids, _n in (
        (("execve", "execveat"), 1), (("utime", "utimes", "utimensat", "futimesat"), 2), (("connect",), 3),
        (("init_module", "finit_module"), 6), (("ptrace", "process_vm_readv", "process_vm_writev"), 10),
        (("creat", "mkdir", "mkdirat"), 11), (("open", "openat", "openat2"), "open"), (("mknod", "mknodat"), "mknod"),
        (("unlink", "unlinkat", "rmdir"), 26), (("rename", "renameat", "renameat2"), 100),
        (("link", "linkat", "symlink", "symlinkat"), 101), (("truncate", "ftruncate"), 102),
        (("chmod", "fchmod", "fchmodat", "fchmodat2"), 103), (("chown", "fchown", "lchown", "fchownat"), 104),
        (("setxattr", "lsetxattr", "fsetxattr", "removexattr", "lremovexattr", "fremovexattr", "ioctl"), 105),
        (("memfd_create",), 107), (("exit_group",), 5), (("fork", "vfork", "clone", "clone3"), 110),
        (("setuid", "setgid", "setreuid", "setregid", "setresuid", "setresgid"), 111),
        (("kill", "tkill", "tgkill", "rt_sigqueueinfo", "rt_tgsigqueueinfo", "pidfd_send_signal"), 112), (("prctl",), 113), (("unshare", "setns", "chroot", "pivot_root"), 114),
        (("mount", "umount2", "move_mount"), 115), (("userfaultfd",), 116), (("socket", "sendto", "sendmsg", "sendmmsg", "socketcall"), "key"),
        (("delete_module",), 120), (("kexec_load", "kexec_file_load"), 121), (("bpf",), 122), (("setsockopt",), 123),
        (("io_uring_setup",), 124), (("bind",), 125), (("syslog",), 128)):
    for _sc in _ids:
        SYSCALL_IDS[_sc] = _n
OPEN_FLAGS_ARG = {"open": 1, "openat": 2}           # openat2: flags are in a struct audit does not record
MKNOD_MODE_ARG = {"mknod": 1, "mknodat": 2}
O_ACCMODE, O_CREAT, O_TRUNC, O_TMPFILE_BIT = 3, 0x40, 0x200, 0x400000   # asm-generic/fcntl.h
S_IFMT, S_IFIFO = 0xF000, 0x1000                                        # linux/stat.h
READ_KEYS = {"tactic_cred_raw_disk": 9, "tactic_cred_raw_mem": 127}
_OUT = {"tactic_c2_network_out": 3}
BY_KEY = {"socket": {"tactic_privesc_exploit": 116, "tactic_collection_raw_socket": 126},
          "sendto": _OUT, "sendmsg": _OUT, "sendmmsg": _OUT,
          "socketcall": {"tactic_c2_network_out": 3, "tactic_c2_network_bind": 125}}
KEY_DETS = {
    "tactic_execution": ["DET-001"], "fork_tracking": ["DET-002"], "process_end": ["DET-079"],
    "tactic_evasion_fileless": ["DET-003", "DET-067"], "tactic_persistence_rootkit": ["DET-004"],
    "tactic_evasion_injection": ["DET-005"], "tactic_evasion_ebpf": ["DET-006"],
    "tactic_evasion_tamper": ["DET-007", "DET-078"], "tactic_evasion_mem_access": ["DET-008"],
    "tactic_evasion_iouring": ["DET-009"], "tactic_execution_pipe": ["DET-010"],
    "tactic_privesc_namespace": ["DET-011", "DET-073"], "tactic_evasion_mount": ["DET-012"],
    "tactic_cred_raw_mem": ["DET-013"], "tactic_cred_raw_disk": ["DET-013"], "tactic_evasion_kill": ["DET-014"],
    "tactic_persistence_systemd": ["DET-015", "DET-033"], "tactic_persistence_init": ["DET-015", "DET-035"],
    "tactic_persistence_cron": ["DET-016", "DET-036"], "tactic_persistence_ldpreload": ["DET-017"],
    "tactic_persistence_ssh": ["DET-018", "DET-044"], "tactic_persistence_pam": ["DET-019", "DET-045"],
    "tactic_persistence_account": ["DET-020"], "tactic_persistence_shell": ["DET-021", "DET-043"],
    "tactic_evasion_timestomp": ["DET-022"], "tactic_evasion_file_delete": ["DET-023"],
    "tactic_evasion_file_truncate": ["DET-023"], "tactic_evasion_log_wipe": ["DET-024", "DET-065"],
    "tactic_cred_access": ["DET-025"], "tactic_privesc_sudo": ["DET-026", "DET-061", "DET-074"],
    "tactic_privesc_perm": ["DET-027"], "tactic_privesc_uid": ["DET-028"], "tactic_c2_network_out": ["DET-029"],
    "tactic_c2_network_bind": ["DET-030"], "tactic_collection_raw_socket": ["DET-031"], "tactic_evasion_net_filter": ["DET-081"],
    "tactic_persistence_generator": ["DET-034"], "tactic_persistence_motd": ["DET-037"],
    "tactic_persistence_udev": ["DET-038"], "tactic_persistence_autostart": ["DET-039"],
    "tactic_persistence_pkg_hook": ["DET-040"], "tactic_persistence_pkg_scripts": ["DET-041"],
    "tactic_persistence_kmod_conf": ["DET-042"], "tactic_persistence_python": ["DET-046"],
    "tactic_persistence_polkit": ["DET-047"], "tactic_persistence_dbus": ["DET-048"],
    "tactic_persistence_netdispatch": ["DET-049"], "tactic_persistence_boot": ["DET-050"],
    "tactic_persistence_binary": ["DET-051"], "tactic_persistence_capability": ["DET-052"],
    "tactic_persistence_webshell": ["DET-053"], "tactic_execution_tmp": ["DET-054"],
    "tactic_evasion_root_cert": ["DET-055"], "tactic_evasion_firewall": ["DET-056"], "tactic_evasion_mac": ["DET-057"],
    "tactic_evasion_sysctl": ["DET-058"], "tactic_evasion_log_config": ["DET-059"],
    "tactic_evasion_history": ["DET-060"], "tactic_evasion_perm": ["DET-062"], "tactic_evasion_immutable": ["DET-063"],
    "tactic_evasion_socket_filter": ["DET-064"], "tactic_evasion_proc_name": ["DET-066"],
    "tactic_privesc_exec": ["DET-068"], "tactic_privesc_suid": ["DET-069"],
    "tactic_privesc_exploit": ["DET-070", "DET-071"], "tactic_privesc_kexec": ["DET-072"],
    "tactic_privesc_capability": ["DET-075"],
}
KEY_DET_BY_SYSCALL = {
    "tactic_evasion_fileless": {"memfd_create": ["DET-003"], "open": ["DET-067"], "openat": ["DET-067"]},
    "tactic_privesc_namespace": {"unshare": ["DET-011"], "setns": ["DET-011"], "chroot": ["DET-073"],
                                 "pivot_root": ["DET-073"]},
    "tactic_evasion_log_wipe": {"syslog": ["DET-065"], "*": ["DET-024"]},
    "tactic_privesc_exploit": {"userfaultfd": ["DET-070"], "socket": ["DET-071"]},
}
# Records that add a DET (before the key's); MITRE None = from the registry (DET_MITRE)
RECORD_DETS = [
    (("NETFILTER_CFG",), "DET-056", None), (("ANOM_ABEND",), "DET-076", ["T1068"]),
    (("BPRM_FCAPS",), "DET-076", ["T1548"]), (("ADD_GROUP", "DEL_GROUP", "GRP_MGMT"), "DET-076", ["T1098.007"]),
    (("ADD_USER", "DEL_USER", "USER_MGMT"), "DET-076", ["T1136.001"]),
    (("CONFIG_CHANGE",), "DET-078", None), (("USER:auditd-modular-integrity",), "DET-078", None),
    (("USER:auditd-modular-procwatch",), "DET-080", None),
]
# MITRE of each DET, as in docs/detection-registry.md (parent technique left out when a sub-technique is listed)
DET_MITRE = {
    "DET-001": ["T1059"], "DET-002": [], "DET-003": ["T1620"], "DET-004": ["T1547.006"], "DET-005": ["T1055.008"],
    "DET-006": ["T1205.002"], "DET-007": ["T1685.004"], "DET-008": ["T1055"], "DET-009": [], "DET-010": ["T1559"],
    "DET-011": ["T1611"], "DET-012": ["T1611", "T1564.013"], "DET-013": ["T1006"], "DET-014": ["T1685"],
    "DET-015": ["T1543.002"], "DET-016": ["T1053.003"], "DET-017": ["T1574.006"], "DET-018": ["T1098.004"],
    "DET-019": ["T1556.003"], "DET-020": ["T1136.001"], "DET-021": ["T1546.004"], "DET-022": ["T1070.006"],
    "DET-023": ["T1070.004"], "DET-024": ["T1685.006"], "DET-025": ["T1003.008"], "DET-026": ["T1548.003"],
    "DET-027": ["T1548.001", "T1222.002"], "DET-028": ["T1548"], "DET-029": ["T1071"], "DET-030": ["T1571"],
    "DET-031": ["T1040", "T1095"], "DET-033": ["T1543.002", "T1053.006"], "DET-034": ["T1543.002"],
    "DET-035": ["T1037.004"], "DET-036": ["T1053.002", "T1053.003"], "DET-037": ["T1037"], "DET-038": ["T1546.017"],
    "DET-039": ["T1547.013"], "DET-040": ["T1546.016"], "DET-041": ["T1546.016"], "DET-042": ["T1547.006"],
    "DET-043": ["T1546.004"], "DET-044": ["T1098.004"], "DET-045": ["T1556.003"], "DET-046": ["T1546.018"],
    "DET-047": [], "DET-048": [], "DET-049": [], "DET-050": ["T1542"], "DET-051": ["T1554"],
    "DET-052": ["T1548", "T1222.002", "T1564.014"], "DET-053": ["T1505.003"], "DET-054": ["T1027.011"],
    "DET-055": ["T1553.004"], "DET-056": ["T1686"], "DET-057": ["T1685"], "DET-058": ["T1685"], "DET-059": ["T1685"],
    "DET-060": ["T1070.003", "T1690"], "DET-061": ["T1548.003"], "DET-062": ["T1222.002"], "DET-063": ["T1222.002"],
    "DET-064": ["T1205.002"], "DET-065": ["T1685.006"], "DET-066": ["T1036"], "DET-067": ["T1027.011"],
    "DET-068": ["T1548.001", "T1548.003"], "DET-069": ["T1548.001"], "DET-070": ["T1068"], "DET-071": ["T1068"],
    "DET-072": ["T1547.006"], "DET-073": ["T1611"], "DET-074": ["T1548.003"], "DET-075": ["T1548"],
    "DET-076": ["T1068", "T1548", "T1098.007"], "DET-078": ["T1685.004"], "DET-079": [], "DET-080": ["T1685"], "DET-081": ["T1554"],
}


def _arg(args, n):
    try:
        return int(args[n], 16)
    except (TypeError, ValueError, IndexError):
        return None


def classify(types, sc_name, key, args, user_msg=None, unit=None):
    """EventID, DET list and MITRE list of one event (docs/event-ids.md, "How the EventID is chosen").
    types: record types in the event; sc_name/key/args: SYSCALL.SYSCALL, SYSCALL.key, SYSCALL.ARGV (or None);
    user_msg: text of a USER record; unit: unit of a SERVICE_START/STOP record."""
    eid = None
    for recs, n, cond in RECORD_RULES:
        if not any(t in types for t in recs):
            continue
        if cond is None:
            eid = n
        elif cond[0] == "unit" and unit in cond[1]:
            eid = n
        elif cond[0] == "unit_other" and unit not in AUDIT_UNITS:
            eid = n
        elif cond[0] == "prefix" and isinstance(user_msg, str) and user_msg.startswith(cond[1]):
            eid = n
        if eid is not None:
            break
    if eid is None and sc_name is not None:
        n = SYSCALL_IDS.get(sc_name, 0)
        if n == "open":
            if sc_name == "openat2":            # rule 5: no flags in the record
                n = READ_KEYS.get(key, 11)
            else:
                flags = _arg(args, OPEN_FLAGS_ARG[sc_name])
                if flags is None:                  # rule 4
                    n = 0
                elif flags & O_TMPFILE_BIT:        # rule 1
                    n = 107
                elif flags & O_ACCMODE or flags & (O_CREAT | O_TRUNC):   # rule 2
                    n = 11
                else:                              # rule 3
                    n = READ_KEYS.get(key, 106)
        elif n == "mknod":
            mode = _arg(args, MKNOD_MODE_ARG[sc_name])
            n = 17 if mode is not None and mode & S_IFMT == S_IFIFO else 108
        elif n == "key":
            n = BY_KEY[sc_name].get(key, 0)
        eid = n
    if eid is None:
        eid = 0
    dets, mitre = [], []
    user_text = user_msg if "USER" in types and isinstance(user_msg, str) else None
    for recs, det, mt in RECORD_DETS:
        if recs[0].startswith("USER:"):
            hit = user_text is not None and user_text.startswith(recs[0][5:])
        else:
            hit = any(t in types for t in recs)
        if hit and det not in dets:
            dets.append(det)
            mitre += mt if mt is not None else DET_MITRE.get(det, [])
    if key in KEY_DETS:
        by = KEY_DET_BY_SYSCALL.get(key, {})
        for det in by.get(sc_name) or by.get("*") or KEY_DETS[key]:
            if det not in dets:
                dets.append(det)
                mitre += DET_MITRE.get(det, [])
    mitre = list(dict.fromkeys(mitre))
    mitre = [t for t in mitre if not any(u.startswith(t + ".") for u in mitre)]
    return eid, dets, mitre


_EVENT_FRAGS = {}


def event_fragment(eid, dets, mitre):
    """',"EVENT":{...}' as bytes (cached: there are few distinct values)."""
    k = (eid, tuple(dets), tuple(mitre))
    f = _EVENT_FRAGS.get(k)
    if f is None:
        f = (',"EVENT":' + json.dumps(event_object(eid, dets, mitre), separators=(",", ":"))).encode()
        if len(_EVENT_FRAGS) < 10000:
            _EVENT_FRAGS[k] = f
    return f


def event_object(eid, dets, mitre):
    o = {"EventID": eid, "EventName": EVENT_NAMES[eid]}
    if dets:
        o["DET"] = dets
    if mitre:
        o["MITRE"] = mitre
    return o


def classify_event(ev):
    """classify() for a parsed event (the reference path)."""
    types = {k for k in ev if k not in ("ID", "EVENT")}
    sc = ev.get("SYSCALL")
    sc = sc if isinstance(sc, dict) else {}
    sc_name = sc.get("SYSCALL") if isinstance(sc.get("SYSCALL"), str) else None
    key = sc.get("key") if isinstance(sc.get("key"), str) else None
    args = sc.get("ARGV") if isinstance(sc.get("ARGV"), list) else None
    u = ev.get("USER")
    user_msg = u.get("msg") if isinstance(u, dict) else None
    if isinstance(user_msg, dict):  # Laurel splits "text: key: value" into an object; the text is in "text"
        user_msg = user_msg.get("text")
    unit = None
    for t in ("SERVICE_START", "SERVICE_STOP"):
        r = ev.get(t)
        if isinstance(r, dict) and isinstance(r.get("msg"), dict):
            unit = r["msg"].get("unit")
    return classify(types, sc_name, key, args, user_msg, unit)


SLOW = object()
# Laurel's SYSCALL record starts with these fields in this order (lab-observed in 83 855 of 83 855 events)
RE_SCFIELDS = re.compile(rb'"key":(null|"(?:[^"\\]|\\.)*"),"ARGV":\[([^\]]*)\],"ARCH":"[^"\\]*","SYSCALL":"([^"\\]*)"')
# Record order: the kernel writes a syscall's SYSCALL record at syscall exit, followed by its auxiliary records
# (EXECVE, PATH, CWD, SOCKADDR, BPRM_FCAPS, ...); records logged during the syscall (CONFIG_CHANGE,
# NETFILTER_CFG, BPF, AVC) come before it (kernel/auditsc.c audit_log_exit, inferred; lab: 711 792 events, the
# only special record after a first SYSCALL record was BPRM_FCAPS). So the fast path takes events whose first
# record is SYSCALL and that have no BPRM_FCAPS; all others are parsed.
RE_ID = re.compile(rb'^\{"ID":"([^"\\]+)"')
RE_OBJS = [
    ("PPID", re.compile(rb'"PPID":\{"EVENT_ID":"([^"\\]+)"\}'), b'"PPID":{'),
    ("SPAWNED_BY", re.compile(rb'"SPAWNED_BY":\{"EVENT_ID":"([^"\\]+)"([^{}]*)\}'), b'"SPAWNED_BY":{'),
    # "PID" cannot match inside "PPID": the key must start right after a quote
    ("PID", re.compile(rb'"PID":\{"EVENT_ID":"([^"\\]+)"\}'), b'"PID":{'),
]
# First occurrences after '"SYSCALL":{' are SYSCALL's own fields (they come before the enrichment objects)
RE_PIDNUM = re.compile(rb'"pid":(\d+)')
RE_PPIDNUM = re.compile(rb'"ppid":(\d+)')
RE_COMM = re.compile(rb'"comm":("(?:[^"\\]|\\.)*")')


def event_time(eid):
    try:
        return float(eid.split(":", 1)[0])
    except (ValueError, AttributeError):
        return 0.0


def read_proc(pid, comm=None):
    """Command line of a live process from /proc, or None. comm, when given, must match /proc/<pid>/comm."""
    try:
        pid = int(pid)
        if pid <= 0:
            return None
        if comm is not None:
            with open(f"/proc/{pid}/comm", "rb") as f:
                # comm is at most 15 bytes (TASK_COMM_LEN 16); Laurel logs the same kernel value
                if f.read().rstrip(b"\n").decode("utf-8", "replace") != comm[:15]:
                    return None
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            raw = f.read()
    except (OSError, ValueError, TypeError):
        return None
    if not raw:
        return None  # kernel threads and zombies have an empty cmdline
    return [a.decode("utf-8", "backslashreplace") for a in raw.rstrip(b"\0").split(b"\0")]


NET_EVENTS = {3: ("outbound", "Destination"), 125: ("listen", "Local")}
NET_SYSCALLS = {b"connect", b"bind", b"sendto", b"sendmsg", b"sendmmsg", b"socketcall"}


def process_fields(ev, sc):
    """EVENT.Process of a network event (docs/event-ids.md, "Process and network fields")."""
    d = lambda o: o if isinstance(o, dict) else {}
    pid, ppid, sb = d(sc.get("PID")), d(sc.get("PPID")), d(sc.get("SPAWNED_BY"))
    p = {"ProcessId": sc.get("pid")}
    if pid.get("EVENT_ID"):
        p["ProcessGuid"] = pid["EVENT_ID"]
    elif pid.get("START_TIME"):
        p["ProcessStartTime"] = pid["START_TIME"]
    if sc.get("exe") is not None:
        p["Image"] = sc["exe"]
    pt = d(ev.get("PROCTITLE")).get("ARGV")
    if isinstance(pid.get("ARGV"), list):
        p["CommandLine"], p["CommandLineSource"] = " ".join(pid["ARGV"]), pid.get("ARGV_SOURCE", "exec")
    elif isinstance(pt, list):
        p["CommandLine"], p["CommandLineSource"] = " ".join(pt), "proctitle"
    if isinstance(sc.get("EXE_HASH"), str):
        p["Hashes"] = "SHA256=" + sc["EXE_HASH"]
    for k, f in (("User", "UID"), ("LoginUser", "AUID")):
        if isinstance(sc.get(f), str):
            p[k] = sc[f]
    if pid.get("systemd_service"):
        p["Service"] = pid["systemd_service"]
    p["ParentProcessId"] = sc.get("ppid")
    if ppid.get("EVENT_ID"):
        p["ParentProcessGuid"] = ppid["EVENT_ID"]
    if sb.get("pid") is not None and sb.get("pid") == sc.get("ppid") and sb.get("exe") is not None:
        p["ParentImage"] = sb["exe"]
    if isinstance(ppid.get("ARGV_STR"), str):
        p["ParentCommandLine"] = ppid["ARGV_STR"]
    return p


def network_fields(ev, sc, eid):
    direction, side = NET_EVENTS[eid]
    n = {"Direction": direction, "Syscall": sc.get("SYSCALL")}
    for s in ev.get("SOCKADDR") or []:
        sa = s.get("SADDR") if isinstance(s, dict) else None
        if isinstance(sa, dict) and "addr" in sa:
            n["Family"] = sa.get("saddr_fam")
            n[side + "Ip"] = sa["addr"]
            if "port" in sa:
                n[side + "Port"] = sa["port"]
            break
    return n


class Enricher:
    def __init__(self, args):
        self.a = args
        self.cache = ArgvCache(args.cache_entries, args.cache_mb << 20)
        self.ev_frags = {}
        self.stats = collections.Counter()

    def own_argv(self, ev):
        ex = ev.get("EXECVE")
        if isinstance(ex, dict) and isinstance(ex.get("ARGV"), list):
            return ex["ARGV"]
        pt = ev.get("PROCTITLE")
        if isinstance(pt, dict) and isinstance(pt.get("ARGV"), list):
            return pt["ARGV"]
        return None

    def lookup(self, eid, pid, comm, recent):
        """Cache entry [argv, source, fragment] for an event ID, or None. pid and comm may be callables, so the
        fast path only decodes them when the cache misses."""
        hit = self.cache.get(eid)
        if hit is not None:
            return hit
        if recent:
            pid = pid() if callable(pid) else pid
            comm = comm() if callable(comm) else comm
        if recent and pid is not None:
            argv = read_proc(pid, comm)
            if argv is not None:
                self.cache.put(eid, argv, "proc")
                return self.cache.get(eid)
        return None

    def fragment(self, entry):
        return entry[2] if entry[2] is not None else self.cache.fragment(entry)

    def enrich_line(self, ln):
        """Fast path on the raw line: returns the new line, None when nothing changes, or SLOW when the line has
        a shape the patterns do not cover (then enrich() on the parsed event is used). Only exec events are
        parsed (to learn their command line); other events get the cached fragment spliced into the original
        bytes. A JSON string cannot contain an unescaped quote, so '"PPID":{"EVENT_ID":"' can only be a key."""
        m = RE_ID.match(ln)
        if not m:
            return None
        i = m.end() + 1
        if not ln.startswith(b'"SYSCALL":{', i) or b'"BPRM_FCAPS":' in ln:
            return SLOW  # first record is not SYSCALL, or BPRM_FCAPS (see the record order above): parse
        f = RE_SCFIELDS.search(ln, i)
        if f is None:
            return SLOW
        # Without special records the result depends only on syscall, key and (open/mknod) one argument:
        # computed once per combination
        keyb, argsb, name = f.group(1), f.group(2), f.group(3)
        if name in NET_SYSCALLS:
            return SLOW  # EVENT.Process/Network need the parsed event; these events are few
        kind = SYSCALL_IDS.get(name.decode())
        pos = (OPEN_FLAGS_ARG.get(name.decode()) if kind == "open" else
               MKNOD_MODE_ARG.get(name.decode()) if kind == "mknod" else None)
        parts = argsb.split(b",") if pos is not None else None
        ck = (name, keyb, parts[pos] if parts is not None and pos < len(parts) else None)
        ev_frag = self.ev_frags.get(ck)
        if ev_frag is None:
            try:
                key = None if keyb == b"null" else json.loads(keyb)
                args = [a.strip(b'"').decode() for a in argsb.split(b",")] if argsb else []
            except ValueError:
                return SLOW
            ev_frag = event_fragment(*classify((), name.decode(), key, args))
            if len(self.ev_frags) < 20000:
                self.ev_frags[ck] = ev_frag
        eid = m.group(1).decode()
        is_exec = b'"EXECVE":{' in ln
        if is_exec:
            try:
                argv = self.own_argv(json.loads(ln))
            except ValueError:
                return SLOW
            if argv is not None:
                self.cache.put(eid, argv, "exec")
        objs = {}
        for name, rx, key in RE_OBJS:
            mm = rx.search(ln, i)
            if mm is None and ln.find(key, i) >= 0:
                return SLOW
            objs[name] = mm
        pp, sb, pd = objs["PPID"], objs["SPAWNED_BY"], objs["PID"]
        def sb_obj():
            # decoded only when the cache misses; a bad shape returns {} (no /proc guard -> no /proc read)
            try:
                return json.loads(b'{"EVENT_ID":"' + sb.group(1) + b'"' + sb.group(2) + b"}")
            except ValueError:
                return {}

        def sb_pid():
            return sb_obj().get("pid") if sb is not None else None

        def sb_comm():
            return sb_obj().get("comm") if sb is not None else None
        same = pp is not None and sb is not None and pp.group(1) == sb.group(1)
        recent = (time.time() - event_time(eid)) < self.a.proc_max_age

        def num(rx):
            def f():
                mm = rx.search(ln, i)
                return int(mm.group(1)) if mm else None
            return f

        def comm_of_syscall():
            cm = RE_COMM.search(ln, i)
            try:
                return json.loads(cm.group(1)) if cm else None
            except ValueError:
                return ""
        inserts = [(m.end(), ev_frag)]
        if pp is not None:
            res = self.lookup(pp.group(1).decode(), sb_pid if same else num(RE_PPIDNUM),
                              sb_comm if same else None, recent)
            self.stats["hit_PPID" if res else "miss_PPID"] += 1
            if res:
                inserts.append((pp.end() - 1, self.fragment(res)))
        if sb is not None and not same:
            res = self.lookup(sb.group(1).decode(), sb_pid, sb_comm, recent)
            self.stats["hit_SPAWNED_BY" if res else "miss_SPAWNED_BY"] += 1
            if res:
                inserts.append((sb.end() - 1, self.fragment(res)))
        if pd is not None and not is_exec:  # PID.EVENT_ID == ID: forked process, see enrich()
            res = self.lookup(pd.group(1).decode(), num(RE_PIDNUM), comm_of_syscall, recent)
            self.stats["hit_PID" if res else "miss_PID"] += 1
            if res:
                inserts.append((pd.end() - 1, self.fragment(res)))
        for pos, frag in sorted(inserts, reverse=True):
            ln = ln[:pos] + frag + ln[pos:]
        return ln

    def enrich(self, ev):
        """Reference path on a parsed event; changes it in place, returns True when it changed."""
        eid = ev.get("ID")
        if not isinstance(eid, str):
            return False
        if "EVENT" not in ev:
            rest = {k: v for k, v in ev.items() if k != "ID"}
            ev.clear()
            ev["ID"] = eid
            ev["EVENT"] = event_object(*classify_event(rest | {"ID": eid}))
            ev.update(rest)
        sc = ev.get("SYSCALL")
        if not isinstance(sc, dict):
            return True
        is_exec = isinstance(ev.get("EXECVE"), dict)
        if is_exec and eid:
            argv = self.own_argv(ev)
            if argv is not None:
                self.cache.put(eid, argv, "exec")
        recent = (time.time() - event_time(eid)) < self.a.proc_max_age
        sb = sc.get("SPAWNED_BY")
        sb = sb if isinstance(sb, dict) else {}
        pp = sc.get("PPID")
        same = isinstance(pp, dict) and pp.get("EVENT_ID") is not None and pp.get("EVENT_ID") == sb.get("EVENT_ID")
        for field, pid, comm in (
            # PPID first: when SPAWNED_BY is the same process, its pid and comm guard the /proc read
            ("PPID", sb.get("pid") if same else sc.get("ppid"), sb.get("comm") if same else None),
            ("SPAWNED_BY", sb.get("pid"), sb.get("comm")),
            ("PID", sc.get("pid"), sc.get("comm")),
        ):
            o = sc.get(field)
            if not isinstance(o, dict) or "ARGV" in o:
                continue
            if "EVENT_ID" in o:
                ref = o["EVENT_ID"]
            elif "START_TIME" in o and pid is not None:
                ref = "start:%s:%s" % (o["START_TIME"], pid)  # started before Laurel: no event to point to
            else:
                continue
            if field == "SPAWNED_BY" and same:
                continue  # already in PPID.ARGV
            if field == "PID" and is_exec:
                continue  # an exec event's own command line is EXECVE.ARGV
            # PID.EVENT_ID == ID (lab): the first event of a process that never executed a program (forked); it is
            # not an exec event, so the cache misses and /proc is read
            res = self.lookup(ref, pid, comm, recent)
            if res is None:
                self.stats["miss_" + field] += 1
                continue
            o.update(ArgvCache.fields(res))
            self.stats["hit_" + field] += 1
        evo = ev.get("EVENT")
        if isinstance(evo, dict) and evo.get("EventID") in NET_EVENTS:
            evo["Process"] = process_fields(ev, sc)
            evo["Network"] = network_fields(ev, sc, evo["EventID"])
        return True


class RotatingWriter:
    """Size-based rotation like Laurel's: file, file.1 ... file.(generations-1)."""

    def __init__(self, path, size, generations):
        self.path, self.size, self.gens = path, size, generations
        self.f = open(path, "ab")
        # Only a regular file is rotated and has its mode set: --output /dev/null (tests) once renamed the device
        # to /dev/null.1 and left a regular file in its place (lab)
        self.regular = stat.S_ISREG(os.fstat(self.f.fileno()).st_mode)
        if not self.regular:
            self.size = float("inf")
        self.pos = self.f.tell() if self.regular else 0
        if self.regular:
            os.chmod(path, 0o640)

    def write(self, data):
        self.f.write(data)
        self.pos += len(data)  # no tell(): it costs a syscall per event
        if self.pos >= self.size:
            self.rotate()

    def rotate(self):
        self.f.close()
        for i in range(self.gens - 1, 0, -1):
            src = self.path if i == 1 else f"{self.path}.{i - 1}"
            if os.path.exists(src):
                os.replace(src, f"{self.path}.{i}")
        self.f = open(self.path, "ab")
        self.pos = 0
        os.chmod(self.path, 0o640)

    def flush(self):
        self.f.flush()
        if self.regular:
            os.fsync(self.f.fileno())


AUDIT_USER, NLM_F_REQUEST, NLM_F_ACK = 1005, 1, 4  # linux/audit.h, linux/netlink.h


def alert(text):
    """Report on stderr (journal) and as an audit USER record (EventID 143), so the SIEM sees it. Needs
    CAP_AUDIT_WRITE (see the unit); the record passes through Laurel and comes back through this enricher."""
    line = "auditd-modular-enrich " + text
    print(line, file=sys.stderr, flush=True)
    try:
        s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 9)  # NETLINK_AUDIT
        try:
            s.settimeout(2)
            body = line.encode() + b"\0"
            s.send(struct.pack("=LHHLL", 16 + len(body), AUDIT_USER, NLM_F_REQUEST | NLM_F_ACK, 1, 0) + body)
            s.recv(8192)
        finally:
            s.close()
    except OSError as e:
        print(f"enrich: audit write failed: {e}", file=sys.stderr, flush=True)


class Follower:
    """Reads complete lines from a file that is rotated by rename (file -> file.1 -> file.2 ...).

    Laurel's log is in RAM with few generations (docs/design.md, "Log storage"), so the reader can fall more than
    one rotation behind (a burst, the enricher restarting). After a file is finished, the next one is the
    generation just newer than it: if the finished file is now file.N, the next is file.(N-1). If the file is no
    longer among the generations, Laurel deleted it (and maybe newer ones) before they were read: on_lost is
    called and reading goes on with the oldest file left."""

    def __init__(self, path, ino, offset, on_lost=None):
        self.path = path
        self.f = None
        self.ino = None
        self.buf = b""
        self.on_lost = on_lost or (lambda files: None)
        if ino is None:
            self._open(path, 0)
            return
        n = self._index(ino)
        if n is not None:
            self._open(self._gen(n), offset)  # rotated while stopped: finish the older files first
        else:
            print(f"enrich: saved input file is gone; starting at the oldest file of {path}", file=sys.stderr)
            self._open(self._gen(self._oldest()), 0)
            self.on_lost("restart")

    def _gen(self, n):
        return self.path if n == 0 else f"{self.path}.{n}"

    @staticmethod
    def _stat(p):
        try:
            return os.stat(p)
        except OSError:
            return None

    def _index(self, ino):
        """Generation number of the file with this inode (0 = the current file), or None."""
        for n in range(1000):
            st = self._stat(self._gen(n))
            if st is None and n:
                return None
            if st is not None and st.st_ino == ino:
                return n
        return None

    def _oldest(self):
        n = 0
        while self._stat(self._gen(n + 1)) is not None:
            n += 1
        return n

    def _open(self, p, offset):
        f = open(p, "rb")
        if self.f:
            self.f.close()
        self.f = f
        self.ino = os.fstat(f.fileno()).st_ino
        size = os.fstat(f.fileno()).st_size
        self.pos = offset if offset <= size else 0  # end of the last line handed out
        f.seek(self.pos)
        self.buf = b""

    def position(self):
        return self.ino, self.pos

    def _next(self):
        """Open the file after the current one; False when the current one is still the newest."""
        for _ in range(10):
            n = self._index(self.ino)
            if n == 0:
                return False
            if n is None:  # rotated out while (or before) it was read to the end: newer files may be gone too
                self.on_lost("behind")
                try:
                    self._open(self._gen(self._oldest()), 0)
                except OSError:
                    continue
                return True
            try:
                f = open(self._gen(n - 1), "rb")
            except OSError:
                continue
            if self._index(self.ino) == n:  # no rotation in between: f is the successor
                self.f.close()
                self.f, self.ino, self.pos, self.buf = f, os.fstat(f.fileno()).st_ino, 0, b""
                return True
            f.close()
        return False

    def lines(self):
        """Yield the complete lines available now; return when there are none."""
        while True:
            chunk = self.f.read(1 << 20)
            if chunk:
                self.buf += chunk
                *done, self.buf = self.buf.split(b"\n")
                for ln in done:
                    self.pos += len(ln) + 1
                    yield ln
                continue
            st = self._stat(self.path)
            if st is not None and st.st_ino == self.ino:
                return
            # Laurel renamed the file and started a new one; the old one is complete (drained above)
            if self.buf:
                ln = self.buf
                self.buf = b""
                yield ln
            if not self._next():
                return


def main():
    # Our process name starts with "auditd-modular-": a "pkill -HUP auditd" without -x must not kill us
    signal.signal(signal.SIGHUP, signal.SIG_IGN)
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--input", default="/var/log/laurel/audit.log")
    p.add_argument("--output", default="/var/log/auditd-modular/audit.log")
    p.add_argument("--state", default="/var/lib/auditd-modular-enrich/state.json")
    p.add_argument("--size", type=int, default=50_000_000, help="rotate output at this many bytes")
    p.add_argument("--generations", type=int, default=10)
    p.add_argument("--cache-entries", type=int, default=100_000)
    p.add_argument("--cache-mb", type=int, default=128,
                   help="memory bound of the command-line cache (MB); the least recently used are dropped first")
    p.add_argument("--state-entries", type=int, default=20_000, help="command lines kept across restarts")
    p.add_argument("--proc-max-age", type=float, default=10.0,
                   help="read /proc only for events younger than this many seconds")
    p.add_argument("--once", action="store_true", help="process what is there now, then exit (tests)")
    p.add_argument("--slow", action="store_true",
                   help="parse and rewrite every event as JSON (the reference path; slower, same fields)")
    a = p.parse_args()

    en = Enricher(a)
    ino = offset = None
    argv_file = a.state + ".argv"
    try:
        with open(a.state) as f:
            st = json.load(f)
        ino, offset = st["ino"], st["offset"]
        en.cache.load(st.get("argv", []))  # state files written before the command lines had their own file
    except FileNotFoundError:
        pass
    except (OSError, ValueError, KeyError, TypeError) as e:
        print(f"enrich: ignoring unreadable state {a.state}: {e}", file=sys.stderr)
    try:
        with open(argv_file) as f:
            en.cache.load(json.load(f))
    except FileNotFoundError:
        pass
    except (OSError, ValueError, TypeError) as e:
        print(f"enrich: ignoring unreadable state {argv_file}: {e}", file=sys.stderr)
    have_argv_file = os.path.exists(argv_file)
    en.cache.changes = 0 if have_argv_file else len(en.cache.d)  # an old-format state: move its command lines

    first_run = ino is None
    lost = {"n": 0, "t": 0.0}

    def on_lost(why):
        # rate-limited: one record per 10 s, with the number of losses since the last one
        lost["n"] += 1
        now = time.monotonic()
        if now - lost["t"] >= 10:
            alert(f"ALERT input_lost reason={why} count={lost['n']} input={a.input} (Laurel rotated away log files "
                  f"before they were read; events are missing: docs/design.md, Log storage)")
            lost["n"], lost["t"] = 0, now
    src = Follower(a.input, ino, offset or 0, on_lost)
    out = RotatingWriter(a.output, a.size, a.generations)
    if first_run and not a.once:
        # First start: learn the command lines already logged (rotated files oldest first), but do not copy
        # old events (the SIEM has them)
        def learn(lines):
            for ln in lines:
                if en.enrich_line(ln.rstrip(b"\n")) is SLOW:
                    try:
                        en.enrich(json.loads(ln))
                    except ValueError:
                        pass
        for i in range(a.generations, 0, -1):
            try:
                with open(f"{a.input}.{i}", "rb") as f:
                    learn(f)
            except OSError:
                pass
        learn(src.lines())
        print(f"enrich: first start, learned {len(en.cache.d)} command lines from {a.input}", file=sys.stderr)

    stop = []
    signal.signal(signal.SIGTERM, lambda *_: stop.append(1))
    signal.signal(signal.SIGINT, lambda *_: stop.append(1))

    def write(path, obj):
        tmp = path + ".new"
        with open(tmp, "w") as f:
            json.dump(obj, f, separators=(",", ":"))
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)

    def save(final=False):
        # The read position is saved every SAVE_EVERY s. The command lines (several MB with the default
        # --state-entries) are rewritten only when the cache changed, at most every ARGV_SAVE_EVERY s, and at
        # stop: rewriting them every 30 s cost 0.15 s of CPU and 6.5 MB of disk writes each time on an idle
        # host (docs/performance.md). They are written first, so a saved position never refers to command lines
        # that were not saved. After a crash, the command lines of at most the last ARGV_SAVE_EVERY s are
        # missing; events of those processes then take the command line from /proc or PROCTITLE.
        nonlocal last_argv
        out.flush()
        now = time.monotonic()
        if en.cache.changes and (final or now - last_argv >= ARGV_SAVE_EVERY):
            write(argv_file, en.cache.dump(a.state_entries))
            last_argv = now
        i, o = src.position()
        write(a.state, {"ino": i, "offset": o})

    last_argv = time.monotonic() if have_argv_file else float("-inf")
    last_save = time.monotonic()
    while not stop:
        n = 0
        for ln in src.lines():
            n += 1
            res = SLOW if a.slow else en.enrich_line(ln)
            if res is SLOW:
                en.stats["slow"] += 1
                try:
                    ev = json.loads(ln)
                except ValueError:
                    ev = None
                if isinstance(ev, dict) and en.enrich(ev):
                    res = json.dumps(ev, ensure_ascii=False, separators=(",", ":")).encode()
                else:
                    res = None
            out.write((ln if res is None else res) + b"\n")  # unchanged lines keep their original bytes
            if stop:
                break
        if n:
            out.f.flush()
        if time.monotonic() - last_save >= SAVE_EVERY:
            save()
            last_save = time.monotonic()
        if a.once:
            break
        if not n:
            time.sleep(POLL)
    save(final=True)
    print(f"enrich: stopped; {dict(en.stats)}", file=sys.stderr)


if __name__ == "__main__":
    main()
