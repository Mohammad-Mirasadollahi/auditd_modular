# shellcheck shell=sh
# Test 69: the filters moved into the config file (builtin-* rules).
# Sourced by tests/acceptance/run.sh (uses its helpers and counters); not run on its own.
# The filters moved from the kernel rules and Laurel into the config file (docs/config.md section 15), on a host with
# the enricher: each event now reaches Laurel's log and is left out of the final log by its builtin-* rule; the
# control events and a path that only looks like cgroupfs are kept.
t69() { elog=/var/log/auditd-modular/audit.log; llog=/var/log/laurel/audit.log; tf=/etc/auditd-modular/config.toml
        { [ -f "$elog" ] && systemctl is-active --quiet auditd-modular-enrich && grep -q '^name = "builtin-threads"' "$tf" 2>/dev/null; } ||
          { echo "SKIP  #69 the shipped filters are not config rules on this host (enricher, deploy.sh --config)"; return; }
        es=$(wc -l < "$elog"); ei=$(stat -c %i "$elog"); ls=$(wc -l < "$llog"); li=$(stat -c %i "$llog"); rm -f "$CAP/CONFIG-test69.json"
        d=$(mktemp -d /var/tmp/acc69.XXXXXX); chmod 755 "$d"; thr=no
        if command -v cc >/dev/null; then
          printf '%s\n' '#define _GNU_SOURCE' '#include <sched.h>' '#include <stdlib.h>' '#include <sys/wait.h>' \
            'static int f(void *a) { (void)a; return 0; }' \
            'int main(void) { char *s = malloc(65536); for (int i = 0; i < 20; i++) { int p = clone(f, s + 65536, CLONE_VM | SIGCHLD, 0); if (p > 0) waitpid(p, 0, 0); } return 0; }' > "$d/t.c"
          cc -O2 -o "$d/clonevm-$TAG" "$d/t.c" 2>/dev/null && "$d/clonevm-$TAG" && thr=yes
        fi
        python3 -I -c "
import os, socket
tag = '$TAG'
for _ in range(20):  # forks
    p = os.fork()
    if p == 0: os._exit(0)
    os.waitpid(p, 0)
s4 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
s4.sendto(tag.encode(), ('127.0.0.1', 9)); s6.sendto(tag.encode(), ('::1', 9))
s6.sendto(tag.encode(), ('::ffff:127.0.0.1', 9)); s4.sendto(tag.encode(), ('192.0.2.31', 9))
cg = '/sys/fs/cgroup/acc69-' + tag
os.mkdir(cg)
for p in (cg, '/sys/fs/cgroup/../../$d/'.replace('//', '/') + 'x-' + tag):
    if not p.startswith('/sys/fs/cgroup/acc'): open(p.replace('/sys/fs/cgroup/../..', ''), 'w').close()
    try: os.setxattr(p, 'user.acc69', b'1')
    except OSError: pass
os.rmdir(cg)" 2>/dev/null
        sleep 4
        newlines "$llog" "$li" "$ls" > "$d/laurel"; newlines "$elog" "$ei" "$es" > "$d/final"
        python3 -I - "$TAG" "$d" "$thr" "$CAP/CONFIG-test69.json" <<'PY'
import json, sys
tag, d, thr, cap = sys.argv[1:]
def load(f):
    out = []
    for ln in open(f):
        try: out.append((json.loads(ln), ln))
        except ValueError: pass
    return out
lau, fin = load(d + "/laurel"), load(d + "/final")
fin_ids = {e.get("ID") for e, _ in fin}
def mine(e):
    return tag in json.dumps(e.get("PROCTITLE")) or tag in (e.get("SYSCALL") or {}).get("exe", "")
def sc(e): return e.get("SYSCALL") or {}
def first(e): return e.get("ID") == (sc(e).get("PID") or {}).get("EVENT_ID")
fail = 0
def res(ok, text, skip=False):
    global fail
    if skip: print("SKIP  #69 " + text); return
    fail += not ok; print(("PASS" if ok else "FAIL") + "  #69 " + text)
def moved(name, sel, skip=False):
    ev = [(e, ln) for e, ln in lau if mine(e) and sel(e)]
    kept = [ln for e, ln in ev if e["ID"] in fin_ids]
    bad = [ln for e, ln in ev if e["ID"] in fin_ids and not first(e)]
    for ln in kept[:1]: open(cap, "a").write(ln)
    res(len(ev) > 0 and not bad, "%s: %d in Laurel's log, %d in the final log (first event of a process only)" % (name, len(ev), len(kept)), skip)
clone = lambda e: sc(e).get("SYSCALL") == "clone" and sc(e).get("key") == "fork_tracking"
moved("threads (clone, CLONE_VM)", lambda e: clone(e) and int(sc(e)["ARGV"][0], 16) & 0x100, thr != "yes")
moved("forks (key fork_tracking)", lambda e: clone(e) and not int(sc(e)["ARGV"][0], 16) & 0x100)
def addr(e): return [(s.get("SADDR") or {}).get("addr") for s in e.get("SOCKADDR") or []]
for a in ("127.0.0.1", "::1", "::ffff:127.0.0.1"):
    moved("loopback " + a, lambda e, a=a: a in addr(e))
ctl = [e for e, _ in lau if mine(e) and "192.0.2.31" in addr(e)]
res(bool(ctl) and all(e["ID"] in fin_ids for e in ctl), "control: 192.0.2.31 kept")
def path(e): return [p.get("name", "") for p in e.get("PATH") or []]
xa = lambda e: sc(e).get("SYSCALL") in ("setxattr", "lsetxattr") and any(tag in p for p in path(e))
cg = [(e, ln) for e, ln in lau if xa(e) and any(p.startswith("/sys/fs/cgroup/acc69") for p in path(e))]
res(bool(cg) and not any(e["ID"] in fin_ids for e, _ in cg), "xattr on cgroupfs: %d in Laurel's log, left out of the final log" % len(cg))
tr = [(e, ln) for e, ln in lau if xa(e) and any("/../" in p for p in path(e))]
fin_by = {e.get("ID"): e for e, _ in fin}
fe = [fin_by[e["ID"]] for e, _ in tr if e["ID"] in fin_by]
for e, ln in tr[:1]: open(cap, "a").write(ln)
res(bool(fe) and all(x["EVENT"]["EventID"] == 105 and "DET-052" in x["EVENT"].get("DET", []) for x in fe),
    "xattr through /sys/fs/cgroup/../.. (another file): kept, EventID 105, DET-052")
sys.exit(fail)
PY
        r=$?; n=7; [ "$thr" = yes ] && n=8
        PASS=$((PASS + n - r)); FAIL=$((FAIL + r)); rm -rf "$d"; }
