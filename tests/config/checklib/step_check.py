"""Step 4: --config-check on good and broken files."""
import os
import subprocess

from .common import BIN, REPO, check


def step_check(d):
    print("== 4. --config-check")
    bad = d + "/bad.toml"
    with open(bad, "w") as f:
        f.write('version = 1\n[[exclude]]\nname = "x"\neventid = [1]\n[exclude.match]\n'
                '"SYSCALL.exe" = { contians = "a", is = "b" }\n')
    r = subprocess.run([BIN, "--config-check", bad], capture_output=True, text=True)
    check(r.returncode == 1 and "unknown operator 'contians'; did you mean 'contains'" in r.stdout,
          "typo in an operator: " + r.stdout.strip().splitlines()[1])
    with open(bad, "w") as f:
        f.write('version = 1\n[[exclude]]\nname = "x"\neventid = [143]\n[exclude.match]\n"USER.msg" = { contains = "a" }\n')
    r = subprocess.run([BIN, "--config-check", bad], capture_output=True, text=True)
    check(r.returncode == 1 and "protected" in r.stdout, "protected EventID refused: " + r.stdout.strip().splitlines()[1])
    with open(bad, "w") as f:
        f.write('version = 1\n[[exclude]]\nname = "x"\neventid = [1]\n[exclude.match]\n"SYSCALL.exe" = { is = "a" \n')
    r = subprocess.run([BIN, "--config-check", bad], capture_output=True, text=True)
    check(r.returncode == 1 and "line 6" in r.stdout, "syntax error with its line: " + r.stdout.strip().splitlines()[1])
    # every problem of a file in one run, in file order, each with the text of its line and how to write it
    src = ['version = 1', 'mode = "dorp"', '[[exclude]]', 'name = "backup agent"', 'eventid = [3, 143, 999]',
           '[exclude.match]', '"EVENT.Network.DestinationIp" = { cidr = ["192.0.2.0/24", "10.0.0.0/33"] }',
           '"SYSCALL.uid" = { gt = "1000" }', '"SYSCALL.exe" = "/usr/bin/true"', '[[exclude]]', 'name = "jobs"',
           'eventids = [1]', '[exclude.match]', '"SYSCALL.UID" = { equals = "root" }']
    with open(bad, "w") as f:
        f.write("\n".join(src) + "\n")
    r = subprocess.run([BIN, "--config-check", bad], capture_output=True, text=True)
    want = [(2, '"drop"'), (4, '"backup-agent"'), (5, "143 is protected"), (5, "999 does not exist"), (7, "10.0.0.0/33"),
            (8, "write gt = 1000"), (9, '{ is = "/usr/bin/true" }'), (10, "'eventid' is missing"),
            (12, "did you mean 'eventid'"), (14, "did you mean 'is'")]
    out = r.stdout.splitlines()
    errs = [ln for ln in out if ln.startswith("ERROR: line ")]
    ok = r.returncode == 1 and out[0].endswith("%d problems; the file is not used (the enricher keeps the rules it has):" % len(want))
    ok = ok and len(errs) == len(want)
    for (n, has), ln in zip(want, errs):
        i = out.index(ln)
        ok = ok and ln.startswith("ERROR: line %d: " % n) and has in ln and out[i + 1].endswith("| " + src[n - 1])
    check(ok, "%d problems on 9 lines: all reported at once, in file order, each with its line" % len(errs))
    if not ok:
        print(r.stdout)
    r = subprocess.run([BIN, "--config-dry-run", bad, "--input", bad], capture_output=True, text=True)
    check(r.returncode == 1 and sum(ln.startswith("ERROR: line ") for ln in r.stdout.splitlines()) == len(want),
          "--config-dry-run refuses the file with the same list")
    with open(bad, "w") as f:
        f.write('version = 1\n[[exclude]]\nname = "x"\neventid = [1]\n[exclude.match]\n"EXECVE.ARGV" = { is = "+5" }\n')
    r = subprocess.run([BIN, "--config-check", bad], capture_output=True, text=True)
    check(r.returncode == 0 and "%2b" in r.stdout and "chooses itself" in r.stdout, "warnings printed, file accepted")
    ex = os.path.join(REPO, "auditd/config.example.toml")
    if os.path.exists(ex):
        r = subprocess.run([BIN, "--config-check", ex], capture_output=True, text=True)
        check(r.returncode == 0, "the example file is valid: " + r.stdout.strip().splitlines()[-1])
