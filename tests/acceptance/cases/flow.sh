# shellcheck shell=sh
# Tests 105-106: bytes that leave the host (ATT&CK TA0010), DET-132 to DET-134, with programs of our own (tests/acceptance/flow.py).
# Sourced by tests/acceptance/run.sh (uses its helpers and counters, and corr_start, corr_check of correlated.sh); not run on
# its own. Nothing leaves the host: the other side is a network namespace with addresses for documentation.

flow_net() { # flow_net <N>: the other side, with its listeners; sets peer
  command -v ip >/dev/null 2>&1 || { echo "SKIP  #$1 no ip command"; return 1; }
  ip route get 192.0.2.2 2>/dev/null | grep -q 'dev amodflow0' && { echo "SKIP  #$1 the test network is there already"; return 1; }
  python3 -I "$REPO/tests/acceptance/flow.py" net up || { python3 -I "$REPO/tests/acceptance/flow.py" net down; echo "SKIP  #$1 no network namespace"; return 1; }
  ip netns exec amodflow python3 -I "$REPO/tests/acceptance/flow.py" peer & peer=$!
  sleep 1
}
flow_end() { kill "$peer"; wait "$peer" 2>/dev/null; python3 -I "$REPO/tests/acceptance/flow.py" net down; }
FLOW='P = json.loads("""%s""")
def fl(n, d="DET-132"): return [e for e in evs if d in dets(e) and (" pid=%%s " %% P.get(n)) in msg(e)]
def net(e): return e["EVENT"]["Network"]
'

# 105: the right number of bytes and the right process, however they are sent
t105() { systemctl is-active --quiet auditd-modular-flowwatch || { echo "SKIP  #105 flowwatch not installed"; return; }
  flow_net 105 || return
  if ! corr_start 105; then flow_end; return; fi
  f="$REPO/tests/acceptance/flow.py"; d=$(mktemp -d /var/tmp/acc105.XXXXXX)
  w=$(python3 -I "$f" ways "$TAG")
  # a renamed copy of the interpreter, and of a usual tool
  py=$(python3 -I -c 'import os, sys; print(os.path.realpath(sys.executable))'); cp "$py" "$d/sshd"; copy=$("$d/sshd" -I "$f" send "$TAG" 1000000)
  tool=0
  if command -v curl >/dev/null 2>&1; then
    cp "$(command -v curl)" "$d/kworker"; head -c 1000000 /dev/zero > "$d/f"
    "$d/kworker" -s -m 2 -H Expect: -T "$d/f" http://192.0.2.2:9001/ >/dev/null 2>&1 & tool=$!; wait "$tool"
  fi
  in=$(python3 -I "$f" serve "$TAG"); get=$(python3 -I "$f" get "$TAG")
  # to this host itself: not told
  lo=$(python3 -I -c '
import os, socket, threading
l = socket.create_server(("127.0.0.1", 0)); c = socket.create_connection(l.getsockname()); s, _ = l.accept()
t = threading.Thread(target=lambda: [None for _ in iter(lambda: s.recv(1 << 20), b"")]); t.start(); c.sendall(b"x" * 1000000); c.close(); t.join(); print(os.getpid())')
  sleep 19; flow_end; rm -rf "$d"
  # shellcheck disable=SC2059
  { printf "$FLOW" "$(printf '%s' "$w" | sed "s/}/, \"copy\": $copy, \"tool\": $tool, \"in\": $in, \"get\": $get, \"lo\": $lo}/")"; cat; } > "$CAP/.code" <<'P'
for way in ("send", "write", "sendfile", "splice", "fastopen", "iouring", "thread", "tcp6", "udp", "udpto", "udp6to", "icmp", "copy"):
    g = fl(way); sent = sum(net(e)["BytesSent"] for e in g)
    ip = "2001:db8:77::2" if "6" in way else "192.0.2.2"
    report("DET-132 %s: %d bytes" % (way, sent), g, abs(sent - 1000000) <= 10000 and {net(e).get("DestinationIp") for e in g} == {ip} and {eid(e) for e in g} == {158})
g = fl("tool"); sent = sum(net(e)["BytesSent"] for e in g); report("DET-132 renamed copy of curl: %d bytes" % sent, g, not P["tool"] or 1000000 <= sent <= 1010000)
g = fl("in"); report("DET-132 data fetched from this host", g, sum(net(e)["BytesSent"] for e in g) == 1000000 and net(g[0])["Direction"] == "inbound" and net(g[0])["SourceIp"] == "192.0.2.2")
g = fl("send"); report("EVENT.Process names the script", g, bool(g) and "flow.py" in g[0]["EVENT"]["Process"]["CommandLine"])
report("no record of a download and of loopback", [], not fl("get") and not fl("lo"))
P
  corr_check 105 17 < "$CAP/.code"; rm -f "$CAP/.code"; }

# 106: large uploads and new senders. The installed watcher learns in its first week, so another one runs in its place, with a state of its own
t106() { systemctl is-active --quiet auditd-modular-flowwatch || { echo "SKIP  #106 flowwatch not installed"; return; }
  flow_net 106 || return
  if ! corr_start 106; then flow_end; return; fi
  f="$REPO/tests/acceptance/flow.py"; d=$(mktemp -d /var/tmp/acc106.XXXXXX); mkdir "$d/state"
  systemctl stop auditd-modular-flowwatch
  /usr/local/sbin/auditd-modular-flowwatch --state "$d/state" --learn-days 0 > "$d/log" & fw=$!
  sleep 2
  cp "$f" "$d/a.py"; { cat "$f"; echo "# another content"; } > "$d/b.py"
  first=$(python3 -I "$d/a.py" send "$TAG" 2000000); sleep 1.2
  mv "$d/a.py" "$d/renamed.py"; same=$(python3 -I "$d/renamed.py" send "$TAG" 2000000); sleep 1.2
  other=$(python3 -I "$d/b.py" send "$TAG" 2000000); little=$(python3 -I "$REPO/tests/acceptance/flow.py" send "$TAG" 500000); sleep 1.2
  # 60 MB over 30 connections; 9 MB fetched
  large=$(python3 -I "$d/b.py" send "$TAG" 60000000 30); get=$(python3 -I "$f" get "$TAG"); sleep 1.5
  kill "$fw"; wait "$fw" 2>/dev/null; systemctl start auditd-modular-flowwatch
  sleep 7; flow_end; rm -rf "$d"
  # shellcheck disable=SC2059
  { printf "$FLOW" "{\"first\": $first, \"same\": $same, \"other\": $other, \"little\": $little, \"large\": $large, \"get\": $get}"; cat; } > "$CAP/.code" <<'P'
new = lambda n: fl(n, "DET-134")
g = new("first"); report("DET-134 script that never sent there", g, len(g) == 1 and eid(g[0]) == 159 and "program=script" in msg(g[0]) and net(g[0])["DestinationNetwork"] == "192.0.2.0/24")
report("DET-134 not for the same script under another name", [], not new("same"))
report("DET-134 another content", new("other"))
report("DET-134 not below 1 MB", [], not new("little"))
g = fl("large", "DET-133"); report("DET-133 60 MB over 30 connections, told once", g, len(g) == 1 and eid(g[0]) == 159 and net(g[0])["BytesSent"] >= 50000000)
report("DET-133 names the program and that no package has it", g, bool(g) and g[0]["EVENT"]["Program"]["Packaged"] is False and g[0]["EVENT"]["Program"]["Path"].endswith("/b.py"))
report("DET-133 not for a download", [], not fl("get", "DET-133") and not new("get"))
P
  corr_check 106 7 < "$CAP/.code"; rm -f "$CAP/.code"; }
