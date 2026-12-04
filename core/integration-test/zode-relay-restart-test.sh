#!/usr/bin/env bash
#
# The relay Zode restarts while the visa service it hosts keeps running
# (zl-zipline#276).
#
# It restores the restart coverage of node-restart-test.sh
# (org-zpr/zipline#167), which #234 deleted with the adapters; the other
# Zode scripts restart only endpoint Zodes. This one restarts the relay,
# which hosts the visa service (docs/ZODE_LINKS.md, "The relay hosts the
# visa service (#229)").
#
# zb and zc join through the relay (pregen/zodes-pair.zplc) and ping each
# other and the visa service. Then the relay's `ph` is killed (SIGKILL)
# three times and stopped gracefully (SIGINT) once, and started again each
# time. The visa service is never touched. Each round checks:
#   - on SIGINT, the relay deregisters (NodeShutdown) before it exits,
#     and the visa service does not fail to remove its actor;
#   - while the relay is down, vs.zpr is still on its TUN and the visa
#     service still runs. The TUN persists across a `ph` restart, as in
#     ZIPLINE's relay container, and `ph` never removes its addresses, so
#     restarting `ph` never takes vs.zpr away from the visa service;
#   - the relay registers its VSS again and reports zb and zc up;
#   - each end of relay-zb and relay-zc has exactly one Active link;
#   - zb and zc register their VSS again (re-authenticated or rejoined);
#   - zb and zc ping each other and the visa service again;
#   - the visa service is the same process throughout;
#   - no Zode refused a Stream ID Request. The relay's counter is per
#     process, so it covers the new relay; zb's and zc's counters, and
#     every log, cover the whole run. No traffic is in flight when the
#     relay goes down, so no refusal is expected.
#
# Takes about two and a half minutes: about 30 s to set up and about 30 s
# per round.
#
set -euo pipefail

source "$(dirname "$0")/lib/common_funcs.sh"
source "$(dirname "$0")/lib/zode_funcs.sh"

enter_test_namespace "$@"

ZODE_POLICY_BIN=zodes-pair.bin2
zode_begin

# What the visa service logs (connection_control.rs teardown_actor) when it
# cannot remove the relay's actor on a disconnect.
REMOVE_FAILED="failed to remove disconnected actor with addr $(ere_escape "$RELAY_ZPR_ADDR") "

# The first echoes after a restart wait for new visas.
RECOVERY_WARMUP=10

# Ping zb -> zc, zc -> zb, and both to the visa service, with up to $2
# warm-up echoes each; $1 prefixes the messages. Returns non-zero if any
# ping fails, after trying all four.
function ping_all() {
  local WHEN=$1 WARMUP=$2 RESULT=0
  zode_ping zb "$ZC_ZPR_ADDR" "$WHEN: zb pings zc" "$WARMUP" || RESULT=1
  zode_ping zc "$ZB_ZPR_ADDR" "$WHEN: zc pings zb" "$WARMUP" || RESULT=1
  zode_ping zb "$VS_ZPR_ADDR" "$WHEN: zb pings the visa service" "$WARMUP" || RESULT=1
  zode_ping zc "$VS_ZPR_ADDR" "$WHEN: zc pings the visa service" "$WARMUP" || RESULT=1
  return "$RESULT"
}

# Assert that the visa service is still the process it was at the start
# ($VS_PID); $1 is the assertion message.
function assert_same_vs() {
  local NOW
  NOW=$(vs_pid)
  if [[ -n "$NOW" && "$NOW" == "$VS_PID" ]]; then
    echo "assertion OK: $1"
  else
    echo "ASSERTION FAILED: $1 (visa service PID was $VS_PID, now '$NOW')"
    return 1
  fi
}

# Stop the relay's `ph` with signal $1 (KILL or INT), start it again, and
# check the recovery listed in the header. Returns non-zero if any
# assertion fails.
function restart_relay() {
  local SIGNAL=$1 RESULT=0 PID
  local RELAY_REG ZB_UP ZC_UP ZB_REG ZC_REG SHUTDOWNS
  local SHUTDOWN
  SHUTDOWN=$(disconnected "$RELAY_ZPR_ADDR" NodeShutdown)

  echo "== the relay restarts after SIG$SIGNAL"
  # Every baseline is taken before the signal: launch_relay appends to
  # relay.log, so the counts only rise.
  RELAY_REG=$(log_count relay.log "$REGISTERED")
  ZB_UP=$(log_count relay.log "$(link_report zb Up)")
  ZC_UP=$(log_count relay.log "$(link_report zc Up)")
  ZB_REG=$(log_count zb.log "$REGISTERED")
  ZC_REG=$(log_count zc.log "$REGISTERED")
  SHUTDOWNS=$(log_count vs.log "$SHUTDOWN")

  PID=$(signal_zode relay "$SIGNAL") || return 1
  if [[ "$SIGNAL" == INT ]]; then
    wait_log_after 10 vs.log "$SHUTDOWN" "$SHUTDOWNS" \
      "SIG$SIGNAL: the relay deregisters (NodeShutdown)" || RESULT=1
  fi
  wait_zode_exit relay "$PID" || return 1
  if [[ "$SIGNAL" == INT ]]; then
    assert_no_log vs.log "$REMOVE_FAILED" \
      "SIG$SIGNAL: the visa service removed the relay's actor" || RESULT=1
  fi

  if relay_has_vs_addr; then
    echo "assertion OK: SIG$SIGNAL: vs.zpr stays on the relay's TUN while ph is down"
  else
    echo "ASSERTION FAILED: SIG$SIGNAL: vs.zpr left the relay's TUN while ph is down"
    RESULT=1
  fi
  assert_same_vs "SIG$SIGNAL: the visa service keeps running while the relay is down" || RESULT=1

  launch_relay || return 1
  wait_log_after 30 relay.log "$REGISTERED" "$RELAY_REG" \
    "SIG$SIGNAL: the relay registers its VSS again" || RESULT=1
  wait_log_after 30 relay.log "$(link_report zb Up)" "$ZB_UP" \
    "SIG$SIGNAL: the relay reports zb up again" || RESULT=1
  wait_log_after 30 relay.log "$(link_report zc Up)" "$ZC_UP" \
    "SIG$SIGNAL: the relay reports zc up again" || RESULT=1
  assert_active_links 20 relay "$ZB_SUBSTRATE_ADDR" 1 "SIG$SIGNAL: the relay has one Active link to zb" || RESULT=1
  assert_active_links 20 relay "$ZC_SUBSTRATE_ADDR" 1 "SIG$SIGNAL: the relay has one Active link to zc" || RESULT=1
  assert_active_links 20 zb "$RELAY_SUBSTRATE_ADDR" 1 "SIG$SIGNAL: zb has one Active link to the relay" || RESULT=1
  assert_active_links 20 zc "$RELAY_SUBSTRATE_ADDR" 1 "SIG$SIGNAL: zc has one Active link to the relay" || RESULT=1
  wait_log_after 45 zb.log "$REGISTERED" "$ZB_REG" "SIG$SIGNAL: zb registers its VSS again" || RESULT=1
  wait_log_after 45 zc.log "$REGISTERED" "$ZC_REG" "SIG$SIGNAL: zc registers its VSS again" || RESULT=1
  ping_all "SIG$SIGNAL" "$RECOVERY_WARMUP" || RESULT=1
  assert_same_vs "SIG$SIGNAL: the visa service is the same process" || RESULT=1
  assert_no_refusals relay zb zc || RESULT=1
  return "$RESULT"
}

create_zode_network "zb:$ZB_SUBSTRATE_ADDR" "zc:$ZC_SUBSTRATE_ADDR"
PASS=0
launch_relay || PASS=1
launch_zode_vs || PASS=1
launch_zode zb "$ZB_SUBSTRATE_ADDR" "$ZB_ZPR_ADDR" "$PREGEN/zb-rsa-key.pem"
launch_zode zc "$ZC_SUBSTRATE_ADDR" "$ZC_ZPR_ADDR" "$PREGEN/zc-rsa-key.pem"
wait_log_after 45 zb.log "$TOPOLOGY" 0 "zb joins and receives its topology" || PASS=1
wait_log_after 45 zc.log "$TOPOLOGY" 0 "zc joins and receives its topology" || PASS=1

if [[ "$PASS" == 0 ]]; then
  ping_all "before" 3 || PASS=1
  VS_PID=$(vs_pid)
fi

if [[ "$PASS" == 0 ]]; then
  for SIGNAL in KILL KILL KILL INT
  do
    restart_relay "$SIGNAL" || PASS=1
  done
fi

zode_stop_all
zode_report "$PASS"
