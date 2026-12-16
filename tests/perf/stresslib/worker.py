"""The scenarios and the worker process that runs one of them at a rate."""
import json
import os
import threading
import time

from .auditnl import audit_status
from .wl_files import (w_chmod_chown, w_chmod_setuid, w_file_churn, w_setuid, w_shadow_read, w_tmpfile, w_var_log,
                       w_watch_cron, w_watch_profile, w_watch_systemd)
from .wl_net import w_bind_udp, w_connect_forked, w_connect_tcp_lo, w_connect_udp, w_sendto_udp
from .wl_proc import (_victim, setup_dirs, w_exec, w_exec_kill9, w_exec_longargv, w_exec_setuid, w_exec_tmp, w_fork,
                      w_kill, w_memfd, w_syscall_mix, w_thread, w_unaudited)


SCENARIOS = {
    # name: (function, modules, auid-dependent)
    "control_getppid": (w_unaudited, "none (control)", False),
    "exec": (w_exec, "10 + 12 (+04/05 checked, no match)", False),
    "exec_tmp": (w_exec_tmp, "05 + 10", False),
    "exec_setuid": (w_exec_setuid, "04 + 10 + 11 + 40", False),
    "fork": (w_fork, "11", False),
    "thread": (w_thread, "11 (clone3: threads not excluded)", False),
    "memfd": (w_memfd, "20", False),
    "kill_sigterm": (w_kill, "25", True),
    "watch_cron_d": (w_watch_cron, "30 (watch)", False),
    "watch_profile_d": (w_watch_profile, "30 (watch)", False),
    "watch_systemd": (w_watch_systemd, "30 (watch)", False),
    "shadow_read": (w_shadow_read, "40 (watch r)", False),
    "file_churn": (w_file_churn, "35", True),
    "var_log_trunc": (w_var_log, "35 (/var/log)", False),
    "chmod_chown": (w_chmod_chown, "40 + 45", True),
    "chmod_setuid": (w_chmod_setuid, "34 + 40", False),
    "setresuid": (w_setuid, "40", True),
    "tmpfile": (w_tmpfile, "45", True),
    "connect_tcp_lo": (w_connect_tcp_lo, "50", False),
    "connect_udp": (w_connect_udp, "50", False),
    "bind_udp": (w_bind_udp, "50", False),
    "sendto_udp": (w_sendto_udp, "50 (sendto)", False),
    "exec_kill9": (w_exec_kill9, "10 + 12 + 25 + process watcher", False),
    "exec_longargv": (w_exec_longargv, "10 + 12 (8 kB command lines)", False),
    "connect_forked": (w_connect_forked, "11 + 50 (forked child, no exec)", False),
    "syscall_mix": (w_syscall_mix, "none (unaudited syscalls)", False),
}


def worker(name, rate, secs, guard):
    """Run one scenario; rate 0 = as fast as possible. Prints a JSON result line."""
    setup_dirs()
    fn = SCENARIOS[name][0]
    fn()  # warm-up (creates listeners, files)
    stop_flag = []
    # Reading the audit status needs root; a worker under --as-uid runs only unaudited syscalls (no guard needed)
    guarded = os.geteuid() == 0

    def watch():
        while guarded and not stop_flag:
            try:
                if audit_status()["backlog"] > guard:
                    stop_flag.append("guard")
            except OSError:
                pass
            time.sleep(0.1)
    threading.Thread(target=watch, daemon=True).start()
    r0 = os.times()
    t0 = time.monotonic()
    n = 0
    end = t0 + secs
    while not stop_flag:
        now = time.monotonic()
        if now >= end:
            break
        if rate:
            due = t0 + n / rate
            if due > now:
                time.sleep(min(due - now, 0.05))
                continue
        fn()
        n += 1
        # The watcher thread can be starved (GIL) by a tight loop: a single process reached 15 844 of 16 384
        # in the lab. Check synchronously as well.
        if guarded and n % 256 == 0 and audit_status()["backlog"] > guard:
            stop_flag.append("guard")
    el = time.monotonic() - t0
    r1 = os.times()
    stop_flag.append("done")
    for v in _victim:
        v.kill()
        v.wait()
    sys_t = (r1.system - r0.system) + (r1.children_system - r0.children_system)
    usr_t = (r1.user - r0.user) + (r1.children_user - r0.children_user)
    print(json.dumps({"ops": n, "elapsed": el, "sys": sys_t, "user": usr_t,
                      "guard": stop_flag[0] == "guard"}))
