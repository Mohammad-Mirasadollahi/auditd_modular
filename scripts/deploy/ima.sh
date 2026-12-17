# shellcheck shell=sh
# The IMA policy for the hash of loaded kernel modules (--ima; EventID 6, docs/event-ids.md "Kernel modules").
# Part of scripts/deploy.sh, sourced by it: uses and sets its variables; not run on its own.
# The kernel takes a policy once per boot when CONFIG_IMA_WRITE_POLICY is off (Ubuntu): the policy file in securityfs
# exists until then and is gone after (ima_policy ABI). So this step writes the policy now only when none is loaded,
# installs /etc/ima/ima-policy for every boot (systemd loads it early), and never replaces another policy.
IMA_DIR=/sys/kernel/security/ima
IMA_RULE="audit func=MODULE_CHECK"
IMA_FILE=/etc/ima/ima-policy
if [ "$DO_IMA" -eq 1 ]; then
  echo "== IMA policy (hash of loaded kernel modules)"
  if [ ! -d "$IMA_DIR" ]; then
    echo "WARNING: this kernel has no IMA ($IMA_DIR): EventID 6 has no hash (EVENT.Module.Hashes null)"
  elif [ -f "$IMA_FILE" ] && ! cmp -s "$REPO/ima/ima-policy" "$IMA_FILE"; then
    if grep -qx "$IMA_RULE" "$IMA_FILE"; then
      echo "unchanged: $IMA_FILE (another policy that has the line \"$IMA_RULE\")"
    else
      echo "WARNING: $IMA_FILE holds another IMA policy: not changed. Add the line \"$IMA_RULE\" to it (it applies"
      echo "         from the next boot); until then EventID 6 has no hash"
    fi
  else
    if [ -f "$IMA_FILE" ]; then echo "unchanged: $IMA_FILE"; else
      echo "install: $IMA_FILE"
      run install -d -m 0755 /etc/ima
      run install -m 0644 "$REPO/ima/ima-policy" "$IMA_FILE"
    fi
    if [ -e "$IMA_DIR/policy" ]; then
      # no policy loaded yet in this boot: load it now (the kernel reads the file named; one rule per line)
      echo "load: IMA policy now (until the next boot nothing else can load one: CONFIG_IMA_WRITE_POLICY is off)"
      if [ "$APPLY" -eq 1 ]; then
        echo "$IMA_FILE" > "$IMA_DIR/policy" || echo "ERROR: the kernel refused the IMA policy (dmesg says why)" >&2
      fi
    else
      echo "NOTE: an IMA policy is already loaded in this boot (written at boot from $IMA_FILE, or by another tool):"
      echo "      EventID 6 has the hash once $IMA_FILE is loaded, at the latest after the next boot"
    fi
  fi
fi
