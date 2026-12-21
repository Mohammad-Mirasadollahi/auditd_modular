# shellcheck shell=sh
# Test 81: server-role labels for Laurel (scripts/gen-laurel-roles.sh, deploy.sh --host-rules; DET-091).
# Sourced by tests/acceptance/run.sh (uses its helpers and counters); not run on its own.
# Programs that only sleep, named like servers and placed outside the usual paths, run as processes; the generator must
# write an anchored label-exe line for each web server, a label-argv line for Tomcat and Jetty, none for other
# programs, and none for a path it cannot quote; the lines must merge into a config that still parses as TOML.
t81() { command -v gcc >/dev/null && command -v python3 >/dev/null || { echo "SKIP  #81 no gcc or python3"; return; }
        d=$(mktemp -d /var/tmp/amod-roles.XXXXXX); mkdir -p "$d/opt/ngx.v1+2/sbin" "$d/odd'dir" "$d/bin"
        printf 'int main(void){ for(;;) pause(); }\n' | sed '1i #include <unistd.h>' > "$d/s.c"
        gcc -O1 -o "$d/prog" "$d/s.c" 2>/dev/null || { echo "SKIP  #81 gcc failed"; rm -rf "$d"; return; }
        cp "$d/prog" "$d/opt/ngx.v1+2/sbin/nginx"; cp "$d/prog" "$d/bin/php-fpm8.3"; cp "$d/prog" "$d/bin/java"
        cp "$d/prog" "$d/bin/sleeper"; cp "$d/prog" "$d/odd'dir/nginx"; cp "$d/prog" "$d/bin/httpd"
        pids=""
        "$d/opt/ngx.v1+2/sbin/nginx" & pids="$pids $!"
        "$d/bin/php-fpm8.3" & pids="$pids $!"
        "$d/bin/sleeper" & pids="$pids $!"
        "$d/odd'dir/nginx" & pids="$pids $!"
        "$d/bin/httpd" & pids="$pids $!"
        # Tomcat and Jetty: java with their property; plain java: nothing
        "$d/bin/java" -Dcatalina.base=/srv/tc org.apache.catalina.startup.Bootstrap & pids="$pids $!"
        sleep 1
        sh scripts/gen-laurel-roles.sh > "$d/out.conf" 2>"$d/err"; rc=$?
        # the same fake servers with no Tomcat: java alone gives no line (a second run with the java copy renamed)
        kill $pids 2>/dev/null; wait 2>/dev/null
        "$d/bin/java" -Xmx1m -jar /srv/app.jar & jp=$!
        sleep 1
        sh scripts/gen-laurel-roles.sh > "$d/plain.conf" 2>&1
        kill $jp 2>/dev/null; wait 2>/dev/null
        # deploy's own merge (scripts/deploy/filters.sh), with a line the shipped config already has (a Caddy at its usual
        # path): it must be left out, or the key would be there twice and Laurel would not start
        { cat "$d/out.conf"; echo "label-exe.'^/usr/bin/caddy\$' = 'web_server'"; } > "$d/roles.conf"
        (REPO="$REPO" NO_ENRICH=0 DO_ENRICH=1 AMOD_ROLES_OUT="$d/roles.conf"; . "$REPO/scripts/deploy/filters.sh"; laurel_conf_render) > "$d/merged.toml"
        python3 -I -c '
import re, sys, tomllib
d = sys.argv[1]; out = open(d + "/out.conf").read(); plain = open(d + "/plain.conf").read()
lines = [l for l in out.splitlines() if l.startswith("label")]
exe = [l for l in lines if l.startswith("label-exe.") and "web_server" in l]
app = [l for l in lines if l.startswith("label-exe.") and "app_server" in l]
argv = [l for l in lines if l.startswith("label-argv.")]
def rx(l): return re.match(r"label-(?:exe|argv)\.\x27(.*)\x27 = \x27web_server\x27$", l).group(1)
paths = [d + "/opt/ngx.v1+2/sbin/nginx", d + "/bin/php-fpm8.3", d + "/bin/httpd"]
ok_exe = all(any(re.search(rx(l), p) for l in exe) for p in paths)
anchored = all(rx(l).startswith("^") and rx(l).endswith("$") for l in exe)
# the line for one path matches only that path (the "." and "+" of the directory name are escaped)
one = [l for l in exe if "ngx" in l]
exact = len(one) == 1 and re.search(rx(one[0]), paths[0]) and not re.search(rx(one[0]), d + "/opt/ngxXv1+2/sbin/nginx") \
        and not re.search(rx(one[0]), d + "/opt/ngx.v1+2/sbin/nginx2")
r = [(ok_exe and anchored, "web servers outside the usual paths: one anchored label-exe line each (nginx, php-fpm8.3, httpd)"),
     (bool(exact), "the path is escaped: the line matches that path only"),
     (not any("sleeper" in l for l in lines) and not any("odd" in l for l in lines),
      "another program gets no line, and a path with a quote (cannot be a TOML literal) is left out"),
     (len(argv) == 1 and re.search(rx(argv[0]), "/usr/bin/java -Dcatalina.base=/srv/tc org.apache.catalina.startup.Bootstrap")
      and not re.search(rx(argv[0]), "/usr/bin/java -jar app.jar"), "Tomcat (java -Dcatalina.base): one label-argv line, only for it"),
     (not [l for l in plain.splitlines() if l.startswith("label-argv")], "java without a Tomcat or Jetty property: no line"),
     (len(app) == 1 and "/bin/java" in app[0], "java at a path of its own: one label-exe line app_server (DET-100)"),
     (out.splitlines()[0].startswith("# Generated"), "the file starts with the generated-file notice")]
# the lines merged into the shipped config by deploy: still TOML (no key twice), the labels are in [label-process]
try:
    t = tomllib.loads(open(d + "/merged.toml").read())
except Exception as e:
    print("      merged config:", e); t = {}
lp = t.get("label-process", {}); keys = list(lp.get("label-exe", {}))
r.append((all(rx(l) in keys for l in exe) and any(v == "web_server" for v in lp.get("label-exe", {}).values())
          and rx(argv[0]) in lp.get("label-argv", {}), "merged by deploy into the Laurel config: parses (a key the config has is not added twice), the lines are in [label-process]"))
for ok, t_ in r:
    print(("PASS" if ok else "FAIL") + "  #81 " + t_)
sys.exit(sum(1 for ok, _ in r if not ok))' "$d" "$REPO" | pyc cat
        tally 81 8
        rm -rf "$d"; }
