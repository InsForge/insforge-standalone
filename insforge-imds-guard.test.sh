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
export IPT_STATE=$STUBS/iptables.state IPT_CHAINS=$STUBS/iptables.chains IPT_LOG=$STUBS/iptables.log CALL_LOG=$STUBS/calls.log
export DOCKER_MAC="" DOCKER_EXEC_RC=124 DOCKER_EXEC_APP_RC=124 DOCKER_IP=172.18.0.6 DOCKER_VECTOR_IP=172.18.0.5
export DOCKER_HANG=0 DOCKER_HANG_ON=""
export NFT_STATE=$STUBS/nft.state NFT_FAIL=0 IPT_RESTORE_FAIL=0 FLOCK_RC=0 PODMAN_PS_OK=0
export INSFORGE_IMDS_ALLOWLIST=$PWD/insforge-imds-allowlist
export INSFORGE_IMDS_ALLOWLIST_LOCK=$STUBS/allowlist.lock
export INSFORGE_BRNF_FILE=$STUBS/brnf
trap 'rm -rf "$STUBS"' EXIT
: > "$IPT_STATE"

pass=0
fail=0
ok()  { echo "PASS: $1"; pass=$((pass+1)); }
bad() { echo "FAIL: $1"; fail=$((fail+1)); }
reset() { : > "$IPT_STATE"; : > "$IPT_CHAINS"; : > "$IPT_LOG"; : > "$CALL_LOG"; rm -f "$NFT_STATE"; echo 0 > "$INSFORGE_BRNF_FILE"; }
# The raw table as `iptables -S <chain>` prints it, -A lines only.
chain() { "$STUBS/iptables" -w 5 -t raw -S "$1" 2>/dev/null | grep '^-A ' || true; }

# --- stubs -------------------------------------------------------------------
# iptables/iptables-restore share one model of the raw table: IPT_STATE holds
# one "<chain> <rule args>" line per rule in order, IPT_CHAINS the user chains.
# -I inserts at the head of its chain, -A appends, -D deletes the first match,
# -C checks, -S lists, -N/-F/-X manage user chains. iptables-restore applies a
# --noflush batch, where declaring a chain flushes it; IPT_RESTORE_FAIL=1 makes
# it fail without changing anything, as the kernel would.
cat > "$STUBS/iptables-model" <<'STUB'
#!/bin/bash
op_rule() {   # op_rule <op> <chain> <args...>
  local op=$1 ch=$2; shift 2; local key="$ch $*"
  case $op in
    -C) grep -qxF -- "$key" "$IPT_STATE" ;;
    -A) echo "$key" >> "$IPT_STATE" ;;
    -I) { echo "$key"; cat "$IPT_STATE"; } > "$IPT_STATE.tmp"; mv "$IPT_STATE.tmp" "$IPT_STATE" ;;
    -D) grep -qxF -- "$key" "$IPT_STATE" || return 1
        awk -v k="$key" '$0==k && !done {done=1; next} {print}' "$IPT_STATE" > "$IPT_STATE.tmp"; mv "$IPT_STATE.tmp" "$IPT_STATE" ;;
    -N) grep -qxF -- "$ch" "$IPT_CHAINS" && return 1; echo "$ch" >> "$IPT_CHAINS" ;;
    -F) grep -v "^$ch " "$IPT_STATE" > "$IPT_STATE.tmp"; mv "$IPT_STATE.tmp" "$IPT_STATE" ;;
    -X) grep -vxF -- "$ch" "$IPT_CHAINS" > "$IPT_CHAINS.tmp"; mv "$IPT_CHAINS.tmp" "$IPT_CHAINS" ;;
    -S) if [ "$ch" != PREROUTING ] && ! grep -qxF -- "$ch" "$IPT_CHAINS"; then return 1; fi
        grep "^$ch " "$IPT_STATE" | sed 's/^/-A /' ; return 0 ;;
  esac
}
STUB
cat > "$STUBS/iptables" <<'STUB'
#!/bin/bash
. "$(dirname "$0")/iptables-model"
echo "$*" >> "$IPT_LOG"
while [ "${1:-}" = -w ] || [ "${1:-}" = -t ]; do shift 2; done
op_rule "$@"
STUB
cat > "$STUBS/iptables-restore" <<'STUB'
#!/bin/bash
. "$(dirname "$0")/iptables-model"
batch=$(cat); echo "restore: $batch" >> "$IPT_LOG"
[ "$IPT_RESTORE_FAIL" = 1 ] && exit 1
cp "$IPT_STATE" "$IPT_STATE.bak"; cp "$IPT_CHAINS" "$IPT_CHAINS.bak"
while IFS= read -r line; do
  case "$line" in
    "*raw"|COMMIT|"") ;;
    :*) ch=${line#:}; ch=${ch%% *}
        grep -qxF -- "$ch" "$IPT_CHAINS" || echo "$ch" >> "$IPT_CHAINS"
        op_rule -F "$ch" ;;
    -*) # shellcheck disable=SC2086
        op_rule $line || { mv "$IPT_STATE.bak" "$IPT_STATE"; mv "$IPT_CHAINS.bak" "$IPT_CHAINS"; exit 1; } ;;
  esac
done <<< "$batch"
STUB
cat > "$STUBS/flock" <<'STUB'
#!/bin/bash
exit "$FLOCK_RC"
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
# DOCKER_UNIT_DOWN=1 is the host at boot: docker.service queued, not active.
[ "$tool \$1" = "systemctl is-active" ] && [ "\$DOCKER_UNIT_DOWN" = 1 ] && exit 3
exit 0
STUB
done
# podman: present but owns no containers. PODMAN_PS_OK=1 makes `podman ps`
# succeed, the "both CLIs installed" case.
cat > "$STUBS/podman" <<'STUB'
#!/bin/bash
[ "$1" = ps ] && [ "$PODMAN_PS_OK" = 1 ] && exit 0
exit 1
STUB
# DOCKER_HANG=1 is the CLI against a socket nobody answers yet: it blocks.
# DOCKER_HANG=deaf blocks and ignores SIGTERM as well. DOCKER_HANG_ON=<name>
# blocks only the lookup of that container.
cat > "$STUBS/docker" <<'STUB'
#!/bin/bash
echo "docker $*" >> "$CALL_LOG"
[ "$DOCKER_HANG" = 1 ] && sleep 30
[ "$DOCKER_HANG" = deaf ] && { trap '' TERM; exec sleep 30; }
[ -n "$DOCKER_HANG_ON" ] && [ "${4:-}" = "$DOCKER_HANG_ON" ] && sleep 30
case "$1" in
  ps)      exit 0 ;;
  inspect) if [ "$2" = -f ] && [ "${3#*IPAddress}" != "$3" ]; then   # allowlist lookup
             case "$4" in
               insforge)        printf '%s \n' "$DOCKER_IP" ;;
               insforge-vector) printf '%s \n' "$DOCKER_VECTOR_IP" ;;
             esac
             exit 0
           fi
           [ -n "$DOCKER_MAC" ] || exit 1            # no MAC = no container
           if [ "$2" = -f ]; then printf '%s\n' "$DOCKER_MAC"; fi
           exit 0 ;;
  exec)    case "$*" in *insforge/7130*) exit "$DOCKER_EXEC_APP_RC" ;; esac
           exit "$DOCKER_EXEC_RC" ;;
esac
STUB
# nft: -f loads a ruleset (NFT_FAIL=1 refuses it), "list chain" prints what
# was loaded, "delete table" forgets it.
cat > "$STUBS/nft" <<'STUB'
#!/bin/bash
case "$1 $2" in
  "-f -")         [ "$NFT_FAIL" = 1 ] && { cat >/dev/null; exit 1; }; cat > "$NFT_STATE" ;;
  "list chain")   [ -f "$NFT_STATE" ] || exit 1
                  cat "$NFT_STATE"
                  # A long tail after the rule, as a busy host prints: a reader
                  # that stops at the first match makes this write fail (SIGPIPE).
                  if [ "${NFT_LONG:-0}" = 1 ]; then yes '# filler' | head -n 200000 || exit 141; fi ;;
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
pre=$(chain PREROUTING)
[ "$(printf '%s\n' "$pre" | grep -cxF -- "-A PREROUTING -m mac --mac-source $mac_script -d 169.254.169.254/32 -m comment --comment insforge-imds-guard -j DROP")" = 1 ] \
  && ok "IMDS rule present once after two applies" || bad "IMDS rule: $pre"
[ "$(printf '%s\n' "$pre" | grep -cxF -- "-A PREROUTING -m mac --mac-source $mac_script -p tcp -m multiport --dports 7130,7131 -m comment --comment insforge-imds-guard-app -j DROP")" = 1 ] \
  && ok "app rule present once: raw/PREROUTING, mac-source, tcp 7130,7131, DROP" || bad "app rule: $pre"
[ "$(printf '%s\n' "$pre" | grep -cxF -- "-A PREROUTING -d 169.254.169.254/32 -j INSFORGE-IMDS")" = 1 ] \
  && ok "allowlist chain hooked exactly once" || bad "allowlist hook: $pre"
want=$(printf '%s\n' "-A INSFORGE-IMDS -s 172.18.0.6/32 -j RETURN" "-A INSFORGE-IMDS -s 172.18.0.5/32 -j RETURN" "-A INSFORGE-IMDS -j DROP")
[ "$(chain INSFORGE-IMDS)" = "$want" ] \
  && ok "allowlist chain: RETURN for app and vector, then DROP" || bad "allowlist chain: $(chain INSFORGE-IMDS)"
grep -q "ether saddr $mac_script ip protocol tcp tcp dport { 7130, 7131 } counter drop comment \"insforge-imds-guard-app\"" "$NFT_STATE" 2>/dev/null \
  && ok "bridge rule: nft drops postgres -> 7130/7131 (counter drop, commented)" || bad "nft bridge rule missing"
"$GUARD" status >/dev/null && ok "status exits 0 with all rules" || bad "status exits 1 with all rules"
"$GUARD" remove >/dev/null
[ ! -s "$IPT_STATE" ] && ok "remove clears the raw rules and the chain" || bad "remove left: $(cat "$IPT_STATE")"
[ ! -f "$NFT_STATE" ] && ok "remove deletes the bridge table" || bad "remove left the bridge table"
grep -q "^systemctl stop --no-block insforge-imds-allowlist.timer insforge-imds-allowlist.service$" "$CALL_LOG" \
  && ok "remove stops the allowlist timer first" || bad "remove did not stop the timer"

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
[ "$(chain PREROUTING | grep -cxF -- "-A PREROUTING -d 169.254.169.254/32 -j INSFORGE-IMDS")" = 1 ] \
  && ok "allowlist hook present exactly once after repeated applies" || bad "allowlist hooks: $(grep -c INSFORGE "$IPT_STATE")"
"$GUARD" remove >/dev/null
[ ! -s "$EBT_STATE" ] && ok "ebtables: remove clears the bridge rules" || bad "ebtables left: $(cat "$EBT_STATE")"
rm -f "$STUBS/ebtables"; mv "$STUBS/nft.off" "$STUBS/nft"

# --- 5b. a long listing does not fake a missing rule (pipefail + grep -q) ----
reset; "$GUARD" apply >/dev/null
ok_runs=0; for _ in 1 2 3 4 5; do NFT_LONG=1 "$GUARD" status >/dev/null 2>&1 && ok_runs=$((ok_runs+1)); done
[ "$ok_runs" = 5 ] && ok "status sees the bridge rule even when nft's listing is long" || bad "status missed the bridge rule $((5-ok_runs))/5 times with a long listing"

# --- 6. failure paths fail closed --------------------------------------------
reset; "$GUARD" apply >/dev/null
good=$(chain INSFORGE-IMDS)
IPT_RESTORE_FAIL=1 "$INSFORGE_IMDS_ALLOWLIST" >/dev/null 2>&1 \
  && bad "allowlist exits 0 when iptables-restore fails" || ok "allowlist exits non-zero when iptables-restore fails"
[ "$(chain INSFORGE-IMDS)" = "$good" ] && ok "a failed rebuild leaves the previous chain in force" || bad "chain after failed rebuild: $(chain INSFORGE-IMDS)"
grep -q "^restore: \*raw" "$IPT_LOG" && ! grep -qE -- "-t raw -F INSFORGE-IMDS" "$IPT_LOG" \
  && ok "rebuild goes through one iptables-restore batch, never a live flush" || bad "rebuild flushed the live chain"
FLOCK_RC=1 "$INSFORGE_IMDS_ALLOWLIST" >/dev/null 2>&1 \
  && bad "allowlist rebuilt without the lock" || ok "allowlist exits non-zero when the lock is busy"
PODMAN_PS_OK=1 "$INSFORGE_IMDS_ALLOWLIST" >/dev/null 2>&1
chain INSFORGE-IMDS | grep -qxF -- "-A INSFORGE-IMDS -s 172.18.0.6/32 -j RETURN" \
  && ok "allowlist picks the runtime that runs the app, not the first CLI found" || bad "allowlist with podman present: $(chain INSFORGE-IMDS)"

# --- 6b. boot: the guard runs before dockerd, and must not wait for it -------
# Before this was handled, `docker inspect` blocked on the socket-activated
# daemon that was itself ordered after the guard, and the host never got its
# containers back after a reboot.
reset; : > "$CALL_LOG"
start=$SECONDS
DOCKER_UNIT_DOWN=1 DOCKER_HANG=1 "$GUARD" apply >/dev/null 2>&1; rc=$?
took=$((SECONDS - start))
[ "$rc" = 0 ] && [ "$took" -lt 10 ] \
  && ok "apply returns at boot while docker.service is not active (${took}s)" || bad "apply at boot: rc=$rc after ${took}s"
grep -q "^docker " "$CALL_LOG" \
  && bad "allowlist called the docker CLI while its unit was down: $(grep '^docker ' "$CALL_LOG" | head -1)" || ok "allowlist does not touch the docker CLI while its unit is down"
[ "$(chain INSFORGE-IMDS)" = "-A INSFORGE-IMDS -j DROP" ] \
  && ok "with the runtime down the chain allows nobody" || bad "chain at boot: $(chain INSFORGE-IMDS)"
"$INSFORGE_IMDS_ALLOWLIST" >/dev/null 2>&1
chain INSFORGE-IMDS | grep -qxF -- "-A INSFORGE-IMDS -s 172.18.0.6/32 -j RETURN" \
  && ok "the next run after docker is up allows the app again" || bad "chain after docker came up: $(chain INSFORGE-IMDS)"
if command -v timeout >/dev/null 2>&1; then
  # A runtime that is up but does not answer in time (a thrashing host) is not
  # the same as an app that is gone: the last good chain stays.
  APP_RULE_LINE="-A INSFORGE-IMDS -s 172.18.0.6/32 -j RETURN"
  hung() { DOCKER_HANG=1 INSFORGE_IMDS_RUNTIME_TIMEOUT=1 INSFORGE_IMDS_KEEP_RUNS=2 "$INSFORGE_IMDS_ALLOWLIST" >/dev/null 2>&1; }
  before=$(chain INSFORGE-IMDS)
  start=$SECONDS
  hung; rc=$?
  took=$((SECONDS - start))
  [ "$rc" = 75 ] && [ "$took" -lt 10 ] && [ "$(chain INSFORGE-IMDS)" = "$before" ] && echo "$before" | grep -qxF -- "$APP_RULE_LINE" \
    && ok "a runtime that does not answer in time keeps the previous allowlist (rc 75, ${took}s)" || bad "hung daemon: rc=$rc after ${took}s, chain: $(chain INSFORGE-IMDS)"
  hung; rc=$?
  [ "$rc" = 75 ] && [ "$(chain INSFORGE-IMDS)" = "$before" ] \
    && ok "it is kept for a second unanswered run" || bad "second hung run: rc=$rc, chain: $(chain INSFORGE-IMDS)"
  hung; rc=$?
  [ "$rc" = 0 ] && [ "$(chain INSFORGE-IMDS)" = "-A INSFORGE-IMDS -j DROP" ] \
    && ok "past the limit of unanswered runs nobody is allowed" || bad "third hung run: rc=$rc, chain: $(chain INSFORGE-IMDS)"
  "$INSFORGE_IMDS_ALLOWLIST" >/dev/null 2>&1
  chain INSFORGE-IMDS | grep -qxF -- "$APP_RULE_LINE" \
    && ok "an answer allows the app again" || bad "chain after the runtime answered: $(chain INSFORGE-IMDS)"
  hung; rc=$?
  [ "$rc" = 75 ] && chain INSFORGE-IMDS | grep -qxF -- "$APP_RULE_LINE" \
    && ok "an answer resets the count of unanswered runs" || bad "hung run after an answer: rc=$rc, chain: $(chain INSFORGE-IMDS)"
  "$INSFORGE_IMDS_ALLOWLIST" >/dev/null 2>&1
  # With no chain to keep there is nothing to fall back on: DROP-only.
  reset; rm -f "${INSFORGE_IMDS_ALLOWLIST_LOCK%.lock}.unanswered"
  hung; rc=$?
  [ "$rc" = 0 ] && [ "$(chain INSFORGE-IMDS)" = "-A INSFORGE-IMDS -j DROP" ] \
    && ok "with no chain to keep, an unanswered run allows nobody" || bad "hung run with no chain: rc=$rc, chain: $(chain INSFORGE-IMDS)"
  # The app answered and the log shipper's lookup did not: half an answer is
  # no answer, and the app's address must not be let in on its own.
  reset; rm -f "${INSFORGE_IMDS_ALLOWLIST_LOCK%.lock}.unanswered"
  DOCKER_HANG_ON=insforge-vector INSFORGE_IMDS_RUNTIME_TIMEOUT=1 "$INSFORGE_IMDS_ALLOWLIST" >/dev/null 2>&1; rc=$?
  [ "$rc" = 0 ] && [ "$(chain INSFORGE-IMDS)" = "-A INSFORGE-IMDS -j DROP" ] \
    && ok "an answer that stops halfway is discarded whole" || bad "partial answer: rc=$rc, chain: $(chain INSFORGE-IMDS)"
  "$GUARD" apply >/dev/null 2>&1
  # A CLI that ignores SIGTERM is killed, not waited for.
  start=$SECONDS
  DOCKER_HANG=deaf INSFORGE_IMDS_RUNTIME_TIMEOUT=1 "$INSFORGE_IMDS_ALLOWLIST" >/dev/null 2>&1; rc=$?
  took=$((SECONDS - start))
  [ "$rc" = 75 ] && [ "$took" -lt 10 ] \
    && ok "a runtime CLI that ignores SIGTERM is still bounded (${took}s)" || bad "deaf CLI: rc=$rc after ${took}s"
  "$INSFORGE_IMDS_ALLOWLIST" >/dev/null 2>&1
  # If the count of unanswered runs cannot be written, the limit cannot be
  # enforced, so nothing is kept.
  mkdir "${INSFORGE_IMDS_ALLOWLIST_LOCK%.lock}.unanswered"
  hung; rc=$?
  [ "$rc" = 0 ] && [ "$(chain INSFORGE-IMDS)" = "-A INSFORGE-IMDS -j DROP" ] \
    && ok "an unwritable count falls closed instead of keeping the chain" || bad "unwritable count: rc=$rc, chain: $(chain INSFORGE-IMDS)"
  rmdir "${INSFORGE_IMDS_ALLOWLIST_LOCK%.lock}.unanswered"
  "$GUARD" apply >/dev/null 2>&1
  # 0 means "no limit" to timeout(1); it must not switch the bound off.
  start=$SECONDS
  DOCKER_HANG=1 INSFORGE_IMDS_RUNTIME_TIMEOUT=0 "$INSFORGE_IMDS_ALLOWLIST" >/dev/null 2>&1; rc=$?
  took=$((SECONDS - start))
  [ "$rc" = 75 ] && [ "$took" -lt 25 ] \
    && ok "a runtime timeout of 0 falls back to the default bound (${took}s)" || bad "timeout=0: rc=$rc after ${took}s"
  "$INSFORGE_IMDS_ALLOWLIST" >/dev/null 2>&1
else
  echo "SKIP: no timeout(1) here; the hung-daemon bound is not exercised"
fi
grep -qxF "TimeoutStartSec=90" insforge-imds-guard.service \
  && ok "the guard unit cannot hold the boot forever" || bad "guard unit has no start timeout"

"$STUBS/iptables" -w 5 -t raw -D INSFORGE-IMDS -j DROP
"$GUARD" status >/dev/null 2>&1 && bad "status ACTIVE with the chain's DROP missing" || ok "status fails when the chain no longer ends in DROP"

reset
NFT_FAIL=1 "$GUARD" apply >/dev/null 2>&1 \
  && bad "apply exits 0 when nft fails and br_netfilter is off" || ok "apply fails when nft fails and br_netfilter is off"
echo 1 > "$INSFORGE_BRNF_FILE"
NFT_FAIL=1 "$GUARD" apply >/dev/null 2>&1 \
  && ok "apply passes when nft fails but br_netfilter covers bridged traffic" || bad "apply failed although br_netfilter is on"
reset; "$GUARD" apply >/dev/null
printf 'table bridge insforge_imds_guard {\n}\n' > "$NFT_STATE"
"$GUARD" status >/dev/null 2>&1 && bad "status ACTIVE with an empty bridge table" || ok "status fails on an empty bridge table"
reset
INSFORGE_IMDS_ALLOWLIST=$STUBS/missing "$GUARD" apply >/dev/null 2>&1 \
  && bad "apply exits 0 with the allowlist missing" || ok "apply fails when the allowlist script is missing"

echo
echo "passed=$pass failed=$fail"
[ "$fail" -eq 0 ]
