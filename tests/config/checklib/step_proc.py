"""Step 6: command lines read from /proc in Laurel's encoding."""
import glob
import json
import os
import subprocess
import time

from .common import BIN, check


def step_proc(d):
    print("== 6. /proc command lines in Laurel's encoding")
    base = None
    for f in sorted(glob.glob("/var/log/laurel/audit.log*")):
        for ln in open(f, errors="replace"):
            # a connect with the network key (EventID 3, which carries EVENT.Process); not any SOCKADDR line: a
            # sendto of auditctl is 16 and a sendmsg is 133 or 0, and those carry no Process
            if ('"SOCKADDR"' in ln and '"PID":{"EVENT_ID"' in ln and '"EXECVE"' not in ln
                    and '"SYSCALL":"connect"' in ln and '"key":"tactic_c2_network_out"' in ln):
                base = json.loads(ln)
                break
        if base:
            break
    if not base:
        check(False, "no network event in Laurel's log to build the test from")
        return
    child = "import ctypes, time; ctypes.CDLL(None).prctl(15, b'g++', 0, 0, 0); time.sleep(60)"
    p = subprocess.Popen(["python3", "-I", "-c", child, "tail", "-n", "+5", "%x", "a\tb"])
    try:
        time.sleep(0.7)
        for comm in ("g%2b%2b",):
            e = json.loads(json.dumps(base))
            e["ID"] = "%.3f:99" % time.time()
            e.pop("PROCTITLE", None)
            sc = e["SYSCALL"]
            sc.update({"pid": p.pid, "comm": comm, "exe": "/usr/bin/python3.14"})
            sc["PID"] = {"EVENT_ID": "%.3f:1" % (time.time() - 1), "comm": comm, "exe": "/usr/bin/python3.14", "pid": p.pid}
            for k in ("PPID", "SPAWNED_BY"):
                sc.pop(k, None)
            o = d + "/proc"
            os.mkdir(o)
            with open(o + "/in.log", "w") as f:
                f.write(json.dumps(e, separators=(",", ":")) + "\n")
            subprocess.run([BIN, "--input", o + "/in.log", "--output", o + "/out.log", "--state", o + "/state.json",
                            "--once", "--config", "none"], capture_output=True)
            pr = json.loads(open(o + "/out.log").readline())["EVENT"].get("Process", {})
            want = "python3 -I -c %s tail -n %%2b5 %%25x a%%09b" % child.replace("+", "%2b")
            check(pr.get("CommandLineSource") == "proc" and pr.get("CommandLine") == want,
                  "process named g++ (comm %s) found in /proc; command line %r" % (comm, pr.get("CommandLine")))
    finally:
        p.kill()
        p.wait()
