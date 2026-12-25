#!/bin/bash
# Exercises insforge-imds-guard with iptables, systemctl, install, sudo, id and
# the container CLIs stubbed onto PATH, so it runs unprivileged on a laptop
# (bash 3.2 included) and never touches the host firewall.
#
# The first case is the one that matters most: the pinned MAC is a literal in
# three files that cannot share a variable, and a drift between them leaves a
# rule that matches nothing while `status` still reports ACTIVE.
#
# Usage: insforge-imds-guard.test.sh   (from the insforge-standalone checkout)
set -uo pipefail

cd "$(dirname "$0")"
GUARD=$PWD/insforge-imds-guard
STUBS=$(mktemp -d)
export IPT_STATE=$STUBS/iptables.state IPT_LOG=$STUBS/iptables.log CALL_LOG=$STUBS/calls.log
export DOCKER_MAC="" DOCKER_EXEC_RC=124 DOCKER_EXEC_APP_RC=124 DOCKER_IP=172.18.0.6
export NFT_STATE=$STUBS/nft.state
export INSFORGE_IMDS_ALLOWLIST=$PWD/insforge-imds-allowlist
trap 'rm -rf "$STUBS"' EXIT
: > "$IPT_STATE"

pass=0
fail=0
ok()  { echo "PASS: $1"; pass=$((pass+1)); }
bad() { echo "FAIL: $1"; fail=$((fail+1)); }
reset() { : > "$IPT_STATE"; : > "$IPT_LOG"; : > "$CALL_LOG"; rm -f "$NFT_STATE"; }

# --- stubs -------------------------------------------------------------------
# iptables keeps the rule set in a file. The op flag is stripped so -C/-I/-D
# compare the same key, which is exactly what the real chain would do.
cat > "$STUBS/iptables" <<'STUB'
#!/bin/bash
args="$*"
case " $args " in
  *" -C "*) op=C ;; *" -I "*) op=I ;; *" -D "*) op=D ;; *" -S "*) op=S ;; *) op=other ;;
esac
key=$(printf '%s' "$args" | sed -E 's/^-w 5 -t raw -[CID] //')
echo "$op $key" >> "$IPT_LOG"
case $op in
  C) grep -qxF -- "$key" "$IPT_STATE" ;;
  I) echo "$key" >> "$IPT_STATE" ;;
  D) awk -v k="$key" '$0==k && !done {done=1; next} {print}' "$IPT_STATE" > "$IPT_STATE.tmp"; mv "$IPT_STATE.tmp" "$IPT_STATE" ;;
  S) chain=${args##* -S }; grep "^$chain " "$IPT_STATE" | sed 's/^/-A /' ;;
esac
STUB
cat > "$STUBS/id" <<'STUB'
#!/bin/bash
echo 0
STUB
cat > "$STUBS/sudo" <<'STUB'
#!/bin/bash
while [ "${1#-}" != "$1" ]; do shift; done
exec "$@"
STUB
for tool in systemctl install; do
  cat > "$STUBS/$tool" <<STUB
#!/bin/bash
echo "$tool \$*" >> "\$CALL_LOG"
STUB
done
cat > "$STUBS/podman" <<'STUB'
#!/bin/bash
exit 1
STUB
cat > "$STUBS/docker" <<'STUB'
#!/bin/bash
case "$1" in
  ps)      exit 0 ;;
  inspect) if [ "$2" = -f ] && [ "${3#*IPAddress}" != "$3" ]; then   # allowlist lookup
             [ "$4" = insforge ] && printf '%s \n' "$DOCKER_IP"; exit 0
           fi
           [ -n "$DOCKER_MAC" ] || exit 1            # no MAC = no container
           if [ "$2" = -f ]; then printf '%s\n' "$DOCKER_MAC"; fi
           exit 0 ;;
  exec)    case "$*" in *insforge/7130*) exit "$DOCKER_EXEC_APP_RC" ;; esac
           exit "$DOCKER_EXEC_RC" ;;
esac
STUB
# nft: "list table" succeeds once a ruleset was loaded with -f; "delete table"
# forgets it.
cat > "$STUBS/nft" <<'STUB'
#!/bin/bash
case "$1 $2" in
  "-f -")       cat > "$NFT_STATE" ;;
  "list table") [ -f "$NFT_STATE" ] ;;
  "delete table") rm -f "$NFT_STATE" ;;
esac
STUB
chmod +x "$STUBS"/*
export PATH="$STUBS:$PATH"

# --- 1. the three MAC literals agree ---------------------------------------
mac_script=$(sed -nE 's/^PG_MAC=([0-9a-f:]+)$/\1/p' insforge-imds-guard)
mac_compose=$(sed -nE 's/^[[:space:]]*mac_address:[[:space:]]*"?([0-9a-f:]+)"?.*/\1/p' docker-compose.yml)
mac_quadlet=$(sed -nE 's/.*--mac-address=([0-9a-f:]+).*/\1/p' systemd/insforge-postgres.container)
if [ -n "$mac_script" ] && [ "$mac_script" = "$mac_compose" ] && [ "$mac_script" = "$mac_quadlet" ]; then
  ok "MAC literal agrees across script, docker-compose.yml and quadlet ($mac_script)"
else
  bad "MAC drift: script='$mac_script' compose='$mac_compose' quadlet='$mac_quadlet'"
fi
grep -q "^ExecStart=/usr/local/bin/insforge-imds-guard apply$" insforge-imds-guard.service \
  && ok "unit ExecStart points at the installed guard" || bad "unit ExecStart mismatch"

# --- 2. apply is idempotent; remove clears; status reports -----------------
reset
"$GUARD" status >/dev/null 2>&1 && bad "status exits 0 with no rule" || ok "status exits 1 with no rule"
"$GUARD" apply >/dev/null && "$GUARD" apply >/dev/null
inserts=$(grep -c '^I ' "$IPT_LOG")
[ "$inserts" = 3 ] && ok "two applies insert each of the 3 raw rules once" || bad "two applies inserted $inserts times"
grep -qxF "PREROUTING -m mac --mac-source $mac_script -d 169.254.169.254/32 -m comment --comment insforge-imds-guard -j DROP" "$IPT_STATE" \
  && ok "IMDS rule shape: raw/PREROUTING, mac-source, IMDS /32, DROP" || bad "IMDS rule missing: $(cat "$IPT_STATE")"
grep -qxF "PREROUTING -m mac --mac-source $mac_script -p tcp -m multiport --dports 7130,7131 -m comment --comment insforge-imds-guard-app -j DROP" "$IPT_STATE" \
  && ok "app rule shape: raw/PREROUTING, mac-source, tcp 7130,7131, DROP" || bad "app rule missing: $(cat "$IPT_STATE")"
grep -qxF "PREROUTING -d 169.254.169.254/32 -j INSFORGE-IMDS" "$IPT_STATE" \
  && ok "allowlist chain hooked on IMDS" || bad "allowlist hook missing"
grep -q -- "-A INSFORGE-IMDS -s 172.18.0.6/32 -j RETURN" "$IPT_LOG" && grep -q -- "-A INSFORGE-IMDS -j DROP" "$IPT_LOG" \
  && ok "allowlist: RETURN for the app's IP, then DROP" || bad "allowlist chain content: $(grep INSFORGE-IMDS "$IPT_LOG")"
grep -q "ether saddr $mac_script ip protocol tcp tcp dport { 7130, 7131 }" "$NFT_STATE" 2>/dev/null \
  && ok "bridge rule: nft bridge table drops postgres -> 7130/7131" || bad "nft bridge rule missing"
"$GUARD" status >/dev/null && ok "status exits 0 with all rules" || bad "status exits 1 with all rules"
"$GUARD" remove >/dev/null
[ ! -s "$IPT_STATE" ] && ok "remove clears the raw rules" || bad "remove left: $(cat "$IPT_STATE")"
[ ! -f "$NFT_STATE" ] && ok "remove deletes the bridge table" || bad "remove left the bridge table"

# --- 3. install: copies, enables, applies ------------------------------------
reset
"$GUARD" install >/dev/null || bad "install exited non-zero"
grep -q "^install -m 0755 $GUARD /usr/local/bin/insforge-imds-guard$" "$CALL_LOG" \
  && ok "install copies the script to /usr/local/bin" || bad "script not installed: $(cat "$CALL_LOG")"
grep -q "^install -m 0644 $PWD/insforge-imds-guard.service /etc/systemd/system/insforge-imds-guard.service$" "$CALL_LOG" \
  && ok "install copies the unit" || bad "unit not installed"
grep -q "^systemctl enable --now insforge-imds-guard.service$" "$CALL_LOG" \
  && ok "install enables the unit" || bad "unit not enabled"
[ -s "$IPT_STATE" ] && ok "install applies the rule immediately" || bad "install did not apply"
grep -q "^install -m 0644 $PWD/insforge-imds-allowlist.timer /etc/systemd/system/insforge-imds-allowlist.timer$" "$CALL_LOG" \
  && grep -q "^systemctl enable --now insforge-imds-allowlist.timer$" "$CALL_LOG" \
  && ok "install copies and enables the allowlist timer" || bad "allowlist timer not installed/enabled"
grep -q "^install -m 0755 $PWD/insforge-imds-allowlist /usr/local/sbin/insforge-imds-allowlist$" "$CALL_LOG" \
  && ok "install copies the allowlist script to /usr/local/sbin" || bad "allowlist script not installed"
grep -q "^ExecStart=/usr/local/sbin/insforge-imds-allowlist$" insforge-imds-allowlist.service \
  && ok "allowlist unit runs the installed guard" || bad "allowlist unit ExecStart mismatch"

# --- 4. verify: MAC pin and connect probe ----------------------------------
reset; "$GUARD" apply >/dev/null
out=$(DOCKER_MAC=$mac_script DOCKER_EXEC_RC=124 "$GUARD" verify 2>&1); rc=$?
if [ "$rc" = 0 ] && printf '%s' "$out" | grep -q "carries the pinned MAC" && printf '%s' "$out" | grep -q "cannot connect to IMDS" && printf '%s' "$out" | grep -q "cannot connect to insforge:7130"; then
  ok "verify passes: rule + pinned MAC checked + connect times out"
else
  bad "verify good case: rc=$rc, output: $out"
fi
DOCKER_MAC=02:42:ac:11:00:02 DOCKER_EXEC_RC=124 "$GUARD" verify >/dev/null 2>&1 \
  && bad "verify passed with the wrong MAC" || ok "verify fails when the container is not pinned"
DOCKER_MAC=$mac_script DOCKER_EXEC_RC=0 "$GUARD" verify >/dev/null 2>&1 \
  && bad "verify passed although the container reached IMDS" || ok "verify fails when the connect succeeds"
DOCKER_MAC=$mac_script DOCKER_EXEC_RC=124 DOCKER_EXEC_APP_RC=0 "$GUARD" verify >/dev/null 2>&1 \
  && bad "verify passed although postgres reached the app" || ok "verify fails when postgres connects to insforge:7130"
DOCKER_MAC="" "$GUARD" verify >/dev/null 2>&1 \
  && ok "verify passes on rule alone when no container is running" || bad "verify failed with no container"

# --- 5. ebtables path (AL2023: no nft, ebtables-nft without -C) -------------
reset
mv "$STUBS/nft" "$STUBS/nft.off"
export EBT_STATE=$STUBS/ebt.state; : > "$EBT_STATE"
cat > "$STUBS/ebtables" <<'STUB'
#!/bin/bash
# ebtables -t filter -L FORWARD | -I FORWARD <match> | -D FORWARD <match>; -C is unsupported (rc 2).
shift 2
op=$1; shift 2
rule=$(printf '%s ' "$@" | sed 's/ $//')
case $op in
  -L) cat "$EBT_STATE" ;;
  -C) exit 2 ;;
  -I) echo "$rule" | sed -E 's/^-s ([^ ]+) -p IPv4 (.*)$/-p IPv4 -s \1 \2/' >> "$EBT_STATE" ;;
  -D) want=$(echo "$rule" | sed -E 's/^-s ([^ ]+) -p IPv4 (.*)$/-p IPv4 -s \1 \2/')
      grep -vxF -- "$want" "$EBT_STATE" > "$EBT_STATE.tmp"; mv "$EBT_STATE.tmp" "$EBT_STATE" ;;
esac
STUB
chmod +x "$STUBS/ebtables"
"$GUARD" apply >/dev/null; "$GUARD" apply >/dev/null
[ "$(wc -l < "$EBT_STATE" | tr -d ' ')" = 2 ] && ok "ebtables: two applies leave exactly 2 rules" || bad "ebtables rules: $(cat "$EBT_STATE")"
"$GUARD" status >/dev/null && ok "ebtables: status sees the bridge rules" || bad "ebtables: status misses the bridge rules"
[ "$(grep -cxF "PREROUTING -d 169.254.169.254/32 -j INSFORGE-IMDS" "$IPT_STATE")" = 1 ] \
  && ok "allowlist hook present exactly once after repeated applies" || bad "allowlist hooks: $(grep -c INSFORGE "$IPT_STATE")"
"$GUARD" remove >/dev/null
[ ! -s "$EBT_STATE" ] && ok "ebtables: remove clears the bridge rules" || bad "ebtables left: $(cat "$EBT_STATE")"
rm -f "$STUBS/ebtables"; mv "$STUBS/nft.off" "$STUBS/nft"

echo
echo "passed=$pass failed=$fail"
[ "$fail" -eq 0 ]
