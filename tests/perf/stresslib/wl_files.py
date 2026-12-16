"""Workloads: files (watched directories, /etc/shadow, churn, /var/log, chmod/chown, O_TMPFILE)."""
import os

from . import common
from .common import WORK


def _write(path):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.write(fd, b"x")
    os.close(fd)


def w_watch_cron():
    # dot-file: cron ignores names containing '.' (watch on /etc/cron.d, module 30)
    _write(f"/etc/cron.d/.{common.TAG}")


def w_watch_profile():
    # profile.d sources only *.sh (watch on /etc/profile.d, module 30)
    _write(f"/etc/profile.d/.{common.TAG}")


def w_watch_systemd():
    # not a unit name, ignored by systemd (watch on /etc/systemd/system, module 30)
    _write(f"/etc/systemd/system/.{common.TAG}")


def w_shadow_read():
    # -w /etc/shadow -p rwa (module 40): every read is audited
    with open("/etc/shadow", "rb") as f:
        f.read(1)


def w_file_churn():
    # create, rename, truncate, utime, unlink with auid set (module 35)
    p = f"{WORK}/f"
    _write(p)
    os.rename(p, p + "2")
    os.truncate(p + "2", 0)
    os.utime(p + "2", (0, 0))
    os.unlink(p + "2")


def w_var_log():
    # open with O_TRUNC and unlink under /var/log (module 35)
    p = f"/var/log/.{common.TAG}"
    _write(p)
    os.unlink(p)


def w_chmod_chown():
    # chmod and chown with auid set (modules 40, 45)
    p = f"{WORK}/c"
    if not os.path.exists(p):
        _write(p)
    os.chmod(p, 0o640)
    os.chown(p, 0, 0)


def w_chmod_setuid():
    # chmod with the setuid bit (module 34)
    p = f"{WORK}/s"
    if not os.path.exists(p):
        _write(p)
    os.chmod(p, 0o4700)
    os.chmod(p, 0o700)


def w_setuid():
    # setresuid with auid set (module 40); root setting its own ids is a no-op
    os.setresuid(0, 0, 0)


def w_tmpfile():
    # O_TMPFILE with auid set (module 45)
    os.close(os.open(WORK, os.O_TMPFILE | os.O_WRONLY, 0o600))
