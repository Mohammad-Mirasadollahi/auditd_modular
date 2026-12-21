# Test #85: turn on TTY auditing for this process (AUDIT_TTY_SET over the audit netlink socket, what pam_tty_audit
# does at login; inherited by children), type lines into an interactive bash on a pseudo-terminal, let it exit (the
# kernel writes the input then), and turn TTY auditing off again. Prints this process's pid (the pid of both
# CONFIG_CHANGE op=tty_set records). Usage: python3 -I tty_session.py LINE... (\x7f and other escapes allowed)
# Sources: linux/audit.h (AUDIT_TTY_SET 1017, struct audit_tty_status), netlink(7), pam_tty_audit(8).
import os, pty, select, socket, struct, sys, time

AUDIT_TTY_SET, NLM_F_REQUEST, NLM_F_ACK, NETLINK_AUDIT = 1017, 1, 4, 9

def tty_set(enabled):
    s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_AUDIT)
    payload = struct.pack("II", enabled, 0)  # enabled, log_passwd=0
    s.send(struct.pack("IHHII", 16 + len(payload), AUDIT_TTY_SET, NLM_F_REQUEST | NLM_F_ACK, 1, 0) + payload)
    err = struct.unpack("i", s.recv(256)[16:20])[0]
    s.close()
    if err:
        sys.exit("AUDIT_TTY_SET failed: %d" % err)

def drain(fd, t):
    end = time.time() + t
    while time.time() < end:
        try:
            if select.select([fd], [], [], 0.05)[0]:
                os.read(fd, 4096)
        except OSError:
            return

print(os.getpid(), flush=True)
tty_set(1)
pid, fd = pty.fork()
if pid == 0:
    # Ubuntu's default .bashrc sets HISTCONTROL=ignoreboth
    os.environ.update(HISTCONTROL="ignoreboth", HISTFILE="/dev/null", PS1="$ ", TERM="dumb")
    os.execvp("bash", ["bash", "--norc", "-i"])
drain(fd, 0.8)
for line in sys.argv[1:]:
    os.write(fd, line.encode().decode("unicode_escape").encode("latin-1") + b"\r")
    drain(fd, 0.4)
os.write(fd, b"exit\r")
drain(fd, 0.5)
os.waitpid(pid, 0)
tty_set(0)
