"""CPU, memory, I/O and file descriptors of the pipeline's daemons from /proc."""
import os


TCK = os.sysconf("SC_CLK_TCK")


def pids(name, arg=None):
    """Processes whose comm is name; with arg, also one of whose arguments ends in arg. comm is cut at 15
    characters, so the enricher, the process watcher and the capacity monitor all show "auditd-modular-"."""
    out = []
    for p in os.listdir("/proc"):
        if p.isdigit():
            try:
                with open(f"/proc/{p}/comm") as f:
                    if f.read().strip() != name:
                        continue
                if arg:
                    with open(f"/proc/{p}/cmdline", "rb") as f:
                        if not any(a.endswith(arg.encode()) for a in f.read().split(b"\0")):
                            continue
                out.append(int(p))
            except OSError:
                pass
    return out


def daemons():
    return {"auditd": pids("auditd"), "laurel": pids("laurel"),
            "enrich": pids("auditd-modular-", "-enrich"), "procwatch": pids("auditd-modular-", "-procwatch"),
            "capacity": pids("auditd-modular-", "-capacity")}


def cpu_ticks(ps):
    t = 0
    for p in ps:
        try:
            with open(f"/proc/{p}/stat") as f:
                fields = f.read().rsplit(")", 1)[1].split()
            t += int(fields[11]) + int(fields[12])
        except (OSError, IndexError):
            pass
    return t


def rss_mb(ps):
    t = 0
    for p in ps:
        try:
            with open(f"/proc/{p}/status") as f:
                for ln in f:
                    if ln.startswith("VmRSS:"):
                        t += int(ln.split()[1])
        except OSError:
            pass
    return t / 1024


def proc_sum(ps, fn):
    t = 0
    for p in ps:
        try:
            t += fn(p)
        except (OSError, ValueError, IndexError):
            pass
    return t


def _io_wchar(p):
    # bytes passed to write(2) and similar: the daemon's own log writes plus anything else it writes (state)
    with open(f"/proc/{p}/io") as f:
        for ln in f:
            if ln.startswith("wchar:"):
                return int(ln.split()[1])
    return 0


def _ctxt(p):
    # context switches: each one is a wakeup of the daemon
    n = 0
    with open(f"/proc/{p}/status") as f:
        for ln in f:
            if ln.startswith(("voluntary_ctxt_switches", "nonvoluntary_ctxt_switches")):
                n += int(ln.split()[1])
    return n


def _fds(p):
    return len(os.listdir(f"/proc/{p}/fd"))


def snapshot(d):
    """CPU ticks, written bytes, context switches, open files and RSS of each daemon."""
    return {k: {"cpu": cpu_ticks(v), "wchar": proc_sum(v, _io_wchar), "ctxt": proc_sum(v, _ctxt),
                "fds": proc_sum(v, _fds), "rss": rss_mb(v)} for k, v in d.items()}


def add_deltas(r, d, s0, s1, wall):
    for k in d:
        cpu_s = (s1[k]["cpu"] - s0[k]["cpu"]) / TCK
        r[f"{k}_cpu"] = round(cpu_s / wall * 100, 1)
        r[f"{k}_cpu_s"] = round(cpu_s, 3)
        r[f"{k}_wchar_MB"] = round((s1[k]["wchar"] - s0[k]["wchar"]) / 1e6, 3)
        r[f"{k}_wakeups_s"] = round((s1[k]["ctxt"] - s0[k]["ctxt"]) / wall, 1)
        r[f"{k}_fds"] = s1[k]["fds"]
        r[f"{k}_fds_start"] = s0[k]["fds"]
        r[f"{k}_rss"] = round(s1[k]["rss"], 1)
        r[f"{k}_rss_start"] = round(s0[k]["rss"], 1)
