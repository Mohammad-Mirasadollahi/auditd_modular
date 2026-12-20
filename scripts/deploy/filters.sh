# shellcheck shell=sh
# Where the shipped filters live: the config file with the enricher, else Laurel and the kernel rules.
# Part of scripts/deploy.sh, sourced by it: uses and sets its variables; not run on its own.
# ---- where the shipped filters live (docs/config.md section 15)
# With the enricher (installed, or installed now) they are rules of the config file: Laurel's filter-keys and
# filter-sockaddr are empty, 03-kernel-filters.rules is not installed and 49-network-trusted.rules has no "never"
# rule. Without the enricher (--no-enrich) nothing reads the config file, so the old filters stay.
CFGMODE=0
if [ "$NO_ENRICH" -eq 0 ]; then
  if [ "$DO_ENRICH" -eq 1 ] || systemctl is-enabled --quiet auditd-modular-enrich.service 2>/dev/null; then CFGMODE=1; fi
fi
LAUREL_CONF=/etc/laurel/config.toml
NETF=/etc/audit/rules.d/49-network-trusted.rules
ROLES=${AMOD_ROLES_OUT:-/etc/auditd-modular/laurel-roles.conf}   # written by scripts/gen-laurel-roles.sh (--host-rules)
laurel_conf_render() {  # laurel/config.toml as this host needs it, with this host's server roles at the marker line
  # a generated line whose key the config already has is left out: TOML refuses a key twice, and Laurel would not start
  # (lab: label-exe.'^/usr/bin/caddy$' is in the shipped config and is what the generator writes for a running Caddy)
  laurel_conf_base | awk -v roles="$ROLES" '
    { line[NR] = $0; k = $0; sub(/ = .*/, "", k); if ($0 !~ /^[ \t]*#/ && $0 ~ /=/) have[k] = 1 }
    END { for (i = 1; i <= NR; i++) {
            print line[i]
            if (line[i] ~ /^# @host-roles@/) while ((getline l < roles) > 0) {
              k = l; sub(/ = .*/, "", k)
              if (l ~ /^[ \t]*#/ || !(k in have)) { print l; have[k] = 1 }
            }
          } }'
}
laurel_conf_base() {  # laurel/config.toml: with the enricher, without the two filter lists
  if [ "$CFGMODE" -eq 1 ]; then
    awk '/^filter-keys *=/ { print "filter-keys = [ ]   # with the enricher: config file, builtin-fork-tracking"; next }
         /^filter-sockaddr *=/ { print "filter-sockaddr = [ ]   # with the enricher: config file, builtin-loopback-*"
                                 if ($0 !~ /]/) skip = 1; next }
         skip { if ($0 ~ /]/) skip = 0; next }
         { print }' "$REPO/laurel/config.toml"
  else
    cat "$REPO/laurel/config.toml"
  fi
}
laurel_filters_match() {  # 0 when the installed Laurel config's filter lists fit this host's mode
  [ -f "$LAUREL_CONF" ] || return 0
  if [ "$CFGMODE" -eq 1 ]; then ! grep -qE '^filter-keys *= *\[ *"|^filter-sockaddr *= *\[ *("|$)' "$LAUREL_CONF"
  else grep -qE '^filter-keys *= *\[ *"' "$LAUREL_CONF"; fi
}
nf_gen() {  # 49-network-trusted.rules for this host's mode, to stdout (notes on stderr)
  if [ "$CFGMODE" -eq 1 ]; then "$BIN/auditd-modular-net-filter" --config "$CFGF"
  else "$BIN/auditd-modular-net-filter" --shipped "$REPO/auditd/network-trusted.conf"; fi
}
