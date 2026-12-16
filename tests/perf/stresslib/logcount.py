"""Lines and bytes appended to a rotated log, and waiting for a marker in it."""
import os
import time


class LogCounter:
    """Counts lines and bytes appended to a file that is rotated by rename (file -> file.1), and optionally
    watches for a text. poll() keeps the file open, so a rotation is followed however often it happens."""

    def __init__(self, path, from_end=True, count=None):
        self.path = path
        self.f = open(path, "rb")
        if from_end:
            self.f.seek(0, 2)
        self.lines = self.bytes = 0
        self.tail = b""
        self.count, self.hits, self.part = count, 0, b""  # complete lines that contain count

    def _take(self, chunk, find):
        self.lines += chunk.count(b"\n")
        self.bytes += len(chunk)
        if self.count:
            *full, self.part = (self.part + chunk).split(b"\n")
            self.hits += sum(1 for ln in full if self.count in ln)
        if find:
            data = self.tail + chunk
            self.tail = data[-len(find):]
            return find in data
        return False

    def poll(self, find=None):
        hit = False
        while True:
            chunk = self.f.read(1 << 20)
            if chunk:
                hit = self._take(chunk, find) or hit
                continue
            try:
                if os.stat(self.path).st_ino != os.fstat(self.f.fileno()).st_ino:
                    # rotated: the writer may have added lines to the old file after our last read and before
                    # the rename; read them before moving on (they were missed before)
                    while chunk := self.f.read(1 << 20):
                        hit = self._take(chunk, find) or hit
                    self.f.close()
                    self.f = open(self.path, "rb")
                    continue
            except OSError:
                pass
            return hit


def wait_marker(lc, marker, timeout=120):
    """Seconds until marker appears in the counter's file, or None."""
    t0 = time.monotonic()
    m = marker.encode()
    while time.monotonic() - t0 < timeout:
        if lc.poll(m):
            return time.monotonic() - t0
        time.sleep(0.05)
    return None
