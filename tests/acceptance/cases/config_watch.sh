# shellcheck shell=sh
# Test 70: [[watch]] entries of the config file.
# Sourced by tests/acceptance/run.sh (uses its helpers and counters); not run on its own.
# [[watch]] of the config file (docs/config.md section 22): deploy.sh --config writes 98-config-watch.rules and loads
# it (skip rule and read gate regenerated); a read of the file is EventID 106 and a write EventID 11, both with the
# watch's name as key and no DET; /etc/shadow keeps the project's key (its rule matches first); removed again.
t70() { elog=/var/log/auditd-modular/audit.log; tf=/etc/auditd-modular/config.toml; wf=/etc/audit/rules.d/98-config-watch.rules
        [ -f "$elog" ] && [ -f "$tf" ] || { echo "SKIP  #70 no enricher or config file (deploy.sh --enrich --config)"; return; }
        /usr/local/sbin/auditd-modular-enrich --help 2>&1 | grep -q -- --config-watch-rules ||
          { echo "SKIP  #70 the installed enricher has no [[watch]] (deploy.sh --enrich)"; return; }
        [ -f "$wf" ] && { echo "SKIP  #70 this host has its own watches ($wf)"; return; }
        # the file is under /srv, not /tmp or /var/tmp: module 36 records creating opens there with its own key
        rm -f "$CAP/WATCH-test70.json"; bak=$(mktemp); cp -p "$tf" "$bak"; d="/srv/$TAG-t70"; mkdir -p "$d"; echo x > "$d/f"
        printf '\n[[watch]]\nname = "acc-t70"\npath = "%s/f"\naccess = ["read", "write"]\n\n[[watch]]\nname = "acc-t70-shadow"\npath = "/etc/shadow"\naccess = ["read"]\n' "$d" >> "$tf"
        sh "$REPO/scripts/deploy.sh" --config --apply > "$CAP/WATCH-test70-deploy.txt" 2>&1
        if grep -q -- "-k acc-t70$" "$wf" 2>/dev/null && auditctl -l | grep -q "key=acc-t70$"; then
          echo "PASS  #70 deploy: $wf written and loaded"; PASS=$((PASS + 1))
        else echo "FAIL  #70 deploy: $wf written and loaded (see $CAP/WATCH-test70-deploy.txt)"; FAIL=$((FAIL + 1)); fi
        es=$(wc -l < "$elog"); ei=$(stat -c %i "$elog")
        cat "$d/f" > /dev/null; echo y >> "$d/f"; head -c1 /etc/shadow > /dev/null
        sleep 4
        cp -p "$bak" "$tf"; rm -f "$bak"
        sh "$REPO/scripts/deploy.sh" --config --apply >> "$CAP/WATCH-test70-deploy.txt" 2>&1
        newlines "$elog" "$ei" "$es" | python3 -I -c '
import json, sys
d, cap = sys.argv[1], sys.argv[2]
seen = []
for ln in sys.stdin:
    if d not in ln and "/etc/shadow" not in ln:
        continue
    e = json.loads(ln); s = e.get("SYSCALL") or {}
    names = [p.get("name") for p in (e.get("PATH") or []) if isinstance(p, dict)]
    if d + "/f" in names or "/etc/shadow" in names:
        seen.append((s.get("key"), s.get("SYSCALL"), e["EVENT"]["EventID"], e["EVENT"].get("DET"), names))
        open(cap, "a").write(ln)
def has(key, eid, det=None):
    return any(k == key and i == eid and (det is None and not t or det is not None and det in (t or [])) for k, _, i, t, _ in seen)
r = [(has("acc-t70", 106), "read of the watched file: EventID 106, key acc-t70, no DET"),
     (has("acc-t70", 11), "write of the watched file: EventID 11, key acc-t70, no DET"),
     (has("tactic_cred_access", 106, "DET-025") and not any(k == "acc-t70-shadow" for k, *_ in seen),
      "/etc/shadow keeps the project key tactic_cred_access (DET-025)")]
for ok, t in r:
    print(("PASS" if ok else "FAIL") + "  #70 " + t)
sys.exit(sum(1 for ok, _ in r if not ok))' "$d" "$CAP/WATCH-test70.json"
        r=$?; PASS=$((PASS + 3 - r)); FAIL=$((FAIL + r))
        if [ ! -f "$wf" ] && ! auditctl -l | grep -q "acc-t70" && /usr/local/sbin/auditd-modular-skip-rules --check >/dev/null; then
          echo "PASS  #70 removed again: no $wf, no rule, skip rule OK"; PASS=$((PASS + 1))
        else echo "FAIL  #70 removed again: no $wf, no rule, skip rule OK"; FAIL=$((FAIL + 1)); fi
        rm -rf "$d"; }
