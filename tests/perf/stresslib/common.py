"""Paths and the run's tag, shared by the orchestrator and the worker processes."""
import ctypes
import time


WORK = "/var/tmp/auditd-modular-perf"
LAUREL_LOG = "/var/log/laurel/audit.log"
ENRICH_LOG = "/var/log/auditd-modular/audit.log"
TAG = f"perf{int(time.time())}"
libc = ctypes.CDLL(None, use_errno=True)
